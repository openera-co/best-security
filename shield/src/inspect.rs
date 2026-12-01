//! Request inspection: every place an attacker can put data (path, query,
//! headers, cookies, form fields, JSON keys and values, XML bodies) is
//! decoded and scored. A rule counts once per request; the request is blocked
//! when the total score reaches the threshold.

use crate::{anomaly::{self, Profile}, normalize, rules::RuleSet};
use axum::http::{header, request::Parts};
use regex::Regex;
use serde::Serialize;
use std::{collections::HashSet, sync::OnceLock};

#[derive(Serialize, Clone, Debug)]
pub struct Finding {
    pub rule: String,
    pub category: String,
    pub score: i32,
    pub location: String,
}

pub struct Ctx<'a> {
    rules: &'a RuleSet,
    profile: &'a Profile,
    pub out: Vec<Finding>,
    seen: HashSet<String>,
}

fn crlf_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\r\n]\s*[a-z0-9_-]+\s*:").unwrap())
}

const MAX_JSON_DEPTH: usize = 32;

pub fn pairs(q: &str) -> Vec<(&str, &str)> {
    q.split(['&', ';']).filter(|p| !p.is_empty()).map(|p| p.split_once('=').unwrap_or((p, ""))).collect()
}

impl<'a> Ctx<'a> {
    pub fn new(rules: &'a RuleSet, profile: &'a Profile) -> Self {
        Ctx { rules, profile, out: Vec::new(), seen: HashSet::new() }
    }

    pub fn add(&mut self, rule: &str, category: &str, score: i32, loc: &str) {
        if self.seen.insert(rule.to_string()) {
            self.out.push(Finding { rule: rule.into(), category: category.into(), score, location: loc.into() });
        }
    }

    pub fn score(&self) -> i32 {
        self.out.iter().map(|f| f.score).sum()
    }

    /// Signature scan of one raw value. Returns the fully decoded value.
    pub fn scan(&mut self, loc: &str, raw: &str, crlf: bool) -> String {
        if raw.is_empty() {
            return String::new();
        }
        let decoded = normalize::decode_all(raw);
        let norm = normalize::canonical(&decoded);
        let folded = normalize::fold(&decoded);
        let rules = self.rules;
        let mut hits = rules.matches(&norm);
        if folded != norm {
            hits.extend(rules.matches(&folded));
        }
        for i in hits {
            let d = &rules.defs[i];
            self.add(&d.id, &d.category, d.score, loc);
        }
        if crlf && (decoded.contains('\n') || decoded.contains('\r')) && crlf_re().is_match(&decoded.to_lowercase()) {
            self.add("crlf-header-injection", "crlf", 5, loc);
        }
        decoded
    }

    /// A named parameter: signatures, structural heuristic and the learned
    /// per-parameter profile.
    pub fn param(&mut self, loc: &str, path: &str, key: &str, raw: &str, crlf: bool) {
        let key_dec = self.scan(&format!("{loc}.key"), key, crlf);
        let decoded = self.scan(loc, raw, crlf);
        if decoded.is_empty() {
            return;
        }
        let h = anomaly::heuristic(&normalize::canonical(&decoded));
        if h > 0 {
            self.add(&format!("heuristic:{loc}:{key_dec}"), "anomaly", h, loc);
        }
        let profile = self.profile;
        if let Some(p) = profile.params.get(&format!("{path} {key_dec}")) {
            let foreign = p.foreign_chars(&decoded);
            if !foreign.is_empty() {
                self.add(&format!("profile:{path}:{key_dec}"), "anomaly", p.score, loc);
            }
            if decoded.chars().count() > p.max_len * 3 + 32 {
                self.add(&format!("profile-length:{path}:{key_dec}"), "anomaly", 2, loc);
            }
        }
    }

    fn json(&mut self, path: &str, key: &str, v: &serde_json::Value, depth: usize) {
        use serde_json::Value;
        if depth > MAX_JSON_DEPTH {
            self.add("json-too-deep", "dos", 5, "json");
            return;
        }
        match v {
            Value::String(s) => self.param("json", path, key, s, false),
            Value::Array(a) => a.iter().for_each(|x| self.json(path, key, x, depth + 1)),
            Value::Object(m) => {
                for (k, x) in m {
                    if k.starts_with('$') {
                        self.add("nosql-operator-key", "nosql", 5, "json.key");
                    }
                    if k == "__proto__" || (k == "prototype" && depth > 0) {
                        self.add("prototype-pollution-key", "proto", 5, "json.key");
                    }
                    self.scan("json.key", k, false);
                    self.json(path, k, x, depth + 1);
                }
            }
            _ => {}
        }
    }
}

/// UTF-16 bodies (with a BOM, or declared in the content type) are decoded
/// before inspection; XML parsers honour them, so attackers use them to hide.
fn body_text(body: &[u8], content_type: &str) -> String {
    let utf16 = |be: bool, b: &[u8]| -> String {
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| if be { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) })
            .collect();
        String::from_utf16_lossy(&units)
    };
    if body.starts_with(&[0xFF, 0xFE]) {
        return utf16(false, &body[2..]);
    }
    if body.starts_with(&[0xFE, 0xFF]) {
        return utf16(true, &body[2..]);
    }
    if content_type.contains("utf-16") {
        let be = content_type.contains("utf-16be");
        return utf16(be, body);
    }
    // UTF-16 without a BOM: lots of NUL bytes in ASCII positions.
    if body.len() >= 8 && body.iter().filter(|&&b| b == 0).count() * 3 > body.len() {
        let be = body[0] == 0;
        return utf16(be, body);
    }
    String::from_utf8_lossy(body).into_owned()
}

pub fn inspect(rules: &RuleSet, profile: &Profile, parts: &Parts, body: &[u8]) -> Vec<Finding> {
    let mut c = Ctx::new(rules, profile);
    let path = parts.uri.path();
    c.scan("path", path, true);

    if let Some(q) = parts.uri.query() {
        c.scan("query", q, true);
        for (k, v) in pairs(q) {
            c.param("query", path, k, v, true);
        }
    }

    for (name, value) in parts.headers.iter() {
        let v = String::from_utf8_lossy(value.as_bytes());
        if name == header::COOKIE {
            for part in v.split(';') {
                let (k, vv) = part.trim().split_once('=').unwrap_or((part.trim(), ""));
                c.scan("cookie.key", k, true);
                c.scan("cookie", vv, true);
            }
        } else {
            c.scan(&format!("header:{}", name.as_str()), &v, true);
        }
    }

    if !body.is_empty() {
        let ct = parts
            .headers
            .get(header::CONTENT_TYPE)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).to_lowercase())
            .unwrap_or_default();
        let text = body_text(body, &ct);
        let trimmed = text.trim_start();
        let looks_json = trimmed.starts_with('{') || trimmed.starts_with('[');
        if ct.contains("json") || looks_json {
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(v) => c.json(path, "", &v, 0),
                Err(_) => {
                    c.scan("body", &text, false);
                }
            }
        } else if ct.contains("x-www-form-urlencoded") || (!ct.contains("xml") && !ct.contains("multipart") && text.contains('=') && !text.contains('<')) {
            c.scan("body", &text, false);
            for (k, v) in pairs(&text) {
                c.param("form", path, k, v, false);
            }
        } else {
            c.scan("body", &text, false);
        }
    }
    c.out
}
