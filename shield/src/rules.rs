//! Signature rules, loaded from JSON and hot-reloaded. The learner appends
//! new rules to the same file; a bad rule is skipped rather than crashing the
//! shield, and a corrupt file keeps the previous rule set in force.

use regex::{RegexBuilder, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct RuleDef {
    pub id: String,
    pub category: String,
    pub pattern: String,
    pub score: i32,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Deserialize)]
struct RuleFile {
    rules: Vec<RuleDef>,
}

pub struct RuleSet {
    pub defs: Vec<RuleDef>,
    set: RegexSet,
}

impl RuleSet {
    pub fn load(path: &Path) -> Result<RuleSet, String> {
        let txt = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file: RuleFile = serde_json::from_str(&txt).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut good = Vec::with_capacity(file.rules.len());
        for d in file.rules {
            match RegexBuilder::new(&d.pattern).size_limit(1 << 20).build() {
                Ok(_) => good.push(d),
                Err(e) => eprintln!("[shield] skipping invalid rule {}: {e}", d.id),
            }
        }
        let set = RegexSetBuilder::new(good.iter().map(|d| d.pattern.as_str()))
            .size_limit(128 << 20)
            .dfa_size_limit(128 << 20)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(RuleSet { defs: good, set })
    }

    pub fn matches(&self, text: &str) -> Vec<usize> {
        if text.is_empty() {
            return Vec::new();
        }
        self.set.matches(text).into_iter().collect()
    }
}
