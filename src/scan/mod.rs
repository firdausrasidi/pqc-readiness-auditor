//! Read-only scanning: discovery, rule matching, and coverage reporting.

mod matcher;
mod walk;

use crate::model::{
    sort_findings, Evidence, FileKind, Finding, Priority, Report, ScanInfo, Status, Summary,
    ToolInfo,
};
use crate::rules::{self, CompiledRule};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub struct ScanOptions {
    pub root: PathBuf,
    pub kinds: Vec<FileKind>,
    pub excludes: Vec<String>,
    pub max_file_size: u64,
    pub verbose: bool,
}

const SCHEMA_VERSION: &str = "0.1";
pub const UNREADABLE_RULE_ID: &str = "FILE-UNREADABLE-001";
pub const DISCLAIMER: &str = "PQC Readiness Auditor is a discovery and assessment aid. It does not certify that an application, server, network, or organization is quantum-safe or PQC-compliant. Results are limited by scanner coverage, static-analysis capabilities, runtime behaviour, configuration visibility, and the TLS client capabilities used during testing. Findings must be reviewed by qualified personnel before production changes are made.";

pub fn run(opts: &ScanOptions) -> Result<Report, String> {
    let compiled = rules::load()?;
    let discovery = walk::collect(opts)?;
    let mut findings = Vec::new();
    let mut matched_rules: HashSet<String> = HashSet::new();
    let mut counts: HashMap<FileKind, usize> = HashMap::new();
    let mut unreadable = discovery.errors;

    for (path, kind) in &discovery.files {
        let file_label = display_path(path, &opts.root);
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) => {
                unreadable += 1;
                if opts.verbose {
                    eprintln!("unreadable: {}: {error}", path.display());
                }
                findings.push(unreadable_finding(&file_label, &error.to_string()));
                continue;
            }
        };
        *counts.entry(*kind).or_insert(0) += 1;
        if opts.verbose {
            eprintln!("scanning: {}", path.display());
        }

        let text = String::from_utf8_lossy(&bytes);
        let stripped = matcher::strip_comments(&text, matcher::style_for(*kind));

        for rule in &compiled {
            if rule.rule.scope.kind() != *kind {
                continue;
            }
            if let Some((line, column, identifier)) =
                matcher::first_match(&stripped, &rule.patterns)
            {
                matched_rules.insert(rule.rule.id.clone());
                findings.push(finding_from_rule(
                    rule,
                    &file_label,
                    line,
                    column,
                    identifier,
                ));
            }
        }
    }

    // Every requested check gets a result, so a negative is scoped and a
    // missing input becomes Not Verified rather than a silent pass.
    for rule in &compiled {
        if !opts.kinds.contains(&rule.rule.scope.kind()) {
            continue;
        }
        if matched_rules.contains(&rule.rule.id) {
            continue;
        }
        let inspected = counts.get(&rule.rule.scope.kind()).copied().unwrap_or(0);
        findings.push(coverage_finding(rule, opts, inspected));
    }

    sort_findings(&mut findings);
    let summary = Summary::from_findings(&findings);
    let files_scanned = counts.values().sum();

    Ok(Report {
        schema_version: SCHEMA_VERSION,
        tool: ToolInfo {
            name: rules::TOOL_NAME,
            version: env!("CARGO_PKG_VERSION"),
            rules_version: rules::RULES_VERSION,
        },
        scan: ScanInfo {
            root: opts.root.display().to_string(),
            timestamp: timestamp(),
            languages: opts
                .kinds
                .iter()
                .map(|kind| kind.label().to_string())
                .collect(),
            files_scanned,
            files_skipped: discovery.skipped,
            files_unreadable: unreadable,
        },
        summary,
        findings,
        disclaimer: DISCLAIMER,
    })
}

fn finding_from_rule(
    rule: &CompiledRule,
    file: &str,
    line: u32,
    column: u32,
    matched_identifier: String,
) -> Finding {
    let definition = &rule.rule;
    Finding {
        rule_id: definition.id.clone(),
        title: definition.title.clone(),
        status: definition.status,
        priority: definition.priority,
        category: definition.category.clone(),
        technology: definition.scope.technology().to_string(),
        algorithm: non_empty(&definition.algorithm),
        evidence: Evidence {
            file: file.to_string(),
            line,
            column,
            matched_identifier,
        },
        explanation: definition.explanation.clone(),
        limitations: definition.limitations.clone(),
        recommendation: definition.recommendation.clone(),
        references: definition.references.clone(),
    }
}

fn coverage_finding(rule: &CompiledRule, opts: &ScanOptions, inspected: usize) -> Finding {
    let definition = &rule.rule;
    let kind = definition.scope.kind();
    let (status, explanation) = if inspected == 0 {
        (
            Status::NotVerified,
            format!(
                "No {} input was found under the scan root, so this check could not run.",
                kind.label()
            ),
        )
    } else {
        (
            Status::NotDetected,
            format!(
                "Checked {inspected} {} file(s); no matching evidence was found.",
                kind.label()
            ),
        )
    };

    let mut limitations = definition.limitations.clone();
    limitations.push(
        "A negative result covers only the files this scan inspected, within the declared scope."
            .to_string(),
    );

    Finding {
        rule_id: definition.id.clone(),
        title: definition.title.clone(),
        status,
        priority: definition.priority,
        category: definition.category.clone(),
        technology: definition.scope.technology().to_string(),
        algorithm: non_empty(&definition.algorithm),
        evidence: Evidence {
            file: opts.root.display().to_string(),
            line: 0,
            column: 0,
            matched_identifier: String::new(),
        },
        explanation,
        limitations,
        recommendation: definition.recommendation.clone(),
        references: definition.references.clone(),
    }
}

fn unreadable_finding(file: &str, error: &str) -> Finding {
    Finding {
        rule_id: UNREADABLE_RULE_ID.to_string(),
        title: "File could not be read".to_string(),
        status: Status::NotVerified,
        priority: Priority::Low,
        category: "coverage".to_string(),
        technology: "Filesystem".to_string(),
        algorithm: None,
        evidence: Evidence {
            file: file.to_string(),
            line: 0,
            column: 0,
            matched_identifier: String::new(),
        },
        explanation: format!(
            "The file could not be read ({error}); its contents were not scanned."
        ),
        limitations: vec![
            "Any check that would have matched content in this file was not run.".to_string(),
        ],
        recommendation: "Check file permissions and re-run the scan.".to_string(),
        references: Vec::new(),
    }
}

fn non_empty(value: &str) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn display_path(path: &Path, root: &Path) -> String {
    if root.is_file() {
        return path
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());
    }
    // Reports use forward slashes on every platform so JSON output and tests
    // are portable.
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn timestamp() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}
