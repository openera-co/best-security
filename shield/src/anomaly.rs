//! Defence against attacks nobody has written a rule for yet.
//!
//! 1. Positive security model: the learner records which characters each
//!    parameter legitimately uses (from real traffic). A `host` parameter that
//!    has only ever held `example.com` style values never needs `;`, `|`, `$`
//!    or backticks, so any value containing them is rejected - whatever new
//!    trick produced it.
//! 2. A structural heuristic: real input rarely mixes many different code
//!    syntax characters; injected code almost always does.

use serde::Deserialize;
use std::{collections::HashMap, path::Path};

#[derive(Deserialize, Default, Debug)]
pub struct Profile {
    #[serde(default)]
    pub params: HashMap<String, ParamProfile>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ParamProfile {
    /// Non-alphanumeric characters seen in legitimate values.
    pub allowed: String,
    pub max_len: usize,
    /// Score for a value that uses characters outside `allowed`.
    pub score: i32,
}

impl Profile {
    pub fn load(p: &Path) -> Result<Profile, String> {
        if !p.exists() {
            return Ok(Profile::default());
        }
        let t = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
        serde_json::from_str(&t).map_err(|e| format!("{}: {e}", p.display()))
    }
}

impl ParamProfile {
    /// Returns the characters that legitimate traffic never used.
    pub fn foreign_chars(&self, value: &str) -> String {
        let mut out = String::new();
        for c in value.chars() {
            if c.is_alphanumeric() || c == ' ' || self.allowed.contains(c) || out.contains(c) {
                continue;
            }
            out.push(c);
        }
        out
    }
}

const SYNTAX: &str = "'\"<>;|&$`(){}[]\\";

pub fn heuristic(norm: &str) -> i32 {
    let n = SYNTAX.chars().filter(|c| norm.contains(*c)).count();
    match n {
        0..=2 => 0,
        3..=4 => 2,
        _ => 4,
    }
}
