//! Detection rule catalogue. Rules live in `rules/*.toml` and are compiled
//! into the binary so a scan never depends on files next to the executable.

use crate::model::{FileKind, Priority, Status};
use regex::Regex;
use serde::Deserialize;

pub const TOOL_NAME: &str = "PQC Readiness Auditor";
pub const RULES_VERSION: &str = "0.1.0";

#[derive(Debug, Deserialize)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub scope: Scope,
    pub category: String,
    pub patterns: Vec<String>,
    #[serde(default)]
    pub algorithm: String,
    pub status: Status,
    pub priority: Priority,
    pub explanation: String,
    #[serde(default)]
    pub limitations: Vec<String>,
    pub recommendation: String,
    #[serde(default)]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Php,
    Rust,
    Cargo,
    Config,
}

impl Scope {
    pub fn kind(self) -> FileKind {
        match self {
            Scope::Php => FileKind::Php,
            Scope::Rust => FileKind::Rust,
            Scope::Cargo => FileKind::Cargo,
            Scope::Config => FileKind::Config,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Scope::Php => "php",
            Scope::Rust => "rust",
            Scope::Cargo => "cargo",
            Scope::Config => "config",
        }
    }

    pub fn technology(self) -> &'static str {
        match self {
            Scope::Php => "PHP",
            Scope::Rust => "Rust",
            Scope::Cargo => "Cargo",
            Scope::Config => "TLS configuration",
        }
    }
}

pub struct CompiledRule {
    pub rule: Rule,
    pub patterns: Vec<Regex>,
}

#[derive(Deserialize)]
struct RuleFile {
    rule: Vec<Rule>,
}

const RULE_SOURCES: [(&str, &str); 3] = [
    ("rules/php.toml", include_str!("../rules/php.toml")),
    ("rules/rust.toml", include_str!("../rules/rust.toml")),
    ("rules/tls.toml", include_str!("../rules/tls.toml")),
];

pub fn load() -> Result<Vec<CompiledRule>, String> {
    let mut compiled = Vec::new();
    for (name, source) in RULE_SOURCES {
        let file: RuleFile =
            toml::from_str(source).map_err(|e| format!("invalid rule file {name}: {e}"))?;
        for rule in file.rule {
            let patterns = rule
                .patterns
                .iter()
                .map(|pattern| {
                    Regex::new(pattern)
                        .map_err(|e| format!("invalid pattern in rule {}: {e}", rule.id))
                })
                .collect::<Result<Vec<_>, _>>()?;
            compiled.push(CompiledRule { rule, patterns });
        }
    }
    Ok(compiled)
}

pub fn catalogue_table() -> Result<String, String> {
    let rules = load()?;
    let mut out = format!(
        "{} {} (rules {})\n\n",
        TOOL_NAME,
        env!("CARGO_PKG_VERSION"),
        RULES_VERSION
    );
    out.push_str(&format!(
        "{:<28} {:<7} {:<13} {:<8} {}\n",
        "ID", "SCOPE", "STATUS", "PRIORITY", "TITLE"
    ));
    for compiled in rules {
        let rule = compiled.rule;
        out.push_str(&format!(
            "{:<28} {:<7} {:<13} {:<8} {}\n",
            rule.id,
            rule.scope.label(),
            rule.status.label(),
            rule.priority.label(),
            rule.title
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalogue_loads_and_ids_are_unique() {
        let rules = load().expect("rules load");
        assert!(rules.len() >= 20, "expected a populated catalogue");
        let ids: HashSet<_> = rules.iter().map(|r| r.rule.id.as_str()).collect();
        assert_eq!(ids.len(), rules.len(), "rule ids must be unique");
        for compiled in &rules {
            assert!(
                !compiled.patterns.is_empty(),
                "rule {} has no patterns",
                compiled.rule.id
            );
        }
    }
}
