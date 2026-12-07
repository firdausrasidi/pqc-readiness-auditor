//! Report data model shared by the scanners and the reporters.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    #[serde(rename = "Detected")]
    Detected,
    #[serde(rename = "Not Detected")]
    NotDetected,
    #[serde(rename = "Need Review")]
    NeedReview,
    #[serde(rename = "Not Verified")]
    NotVerified,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Detected => "Detected",
            Status::NotDetected => "Not Detected",
            Status::NeedReview => "Need Review",
            Status::NotVerified => "Not Verified",
        }
    }

    /// Statuses that carry evidence the user should act on.
    pub fn has_evidence(self) -> bool {
        matches!(self, Status::Detected | Status::NeedReview)
    }

    pub fn rank(self) -> u8 {
        match self {
            Status::Detected => 0,
            Status::NeedReview => 1,
            Status::NotVerified => 2,
            Status::NotDetected => 3,
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Low,
    Medium,
    High,
}

impl Priority {
    pub fn label(self) -> &'static str {
        match self {
            Priority::Low => "low",
            Priority::Medium => "medium",
            Priority::High => "high",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Priority::Low => 0,
            Priority::Medium => 1,
            Priority::High => 2,
        }
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    Php,
    Rust,
    Cargo,
    Config,
}

impl FileKind {
    pub fn label(self) -> &'static str {
        match self {
            FileKind::Php => "PHP",
            FileKind::Rust => "Rust",
            FileKind::Cargo => "Cargo",
            FileKind::Config => "TLS configuration",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Evidence {
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub matched_identifier: String,
}

#[derive(Debug, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub status: Status,
    pub priority: Priority,
    pub category: String,
    pub technology: String,
    pub algorithm: Option<String>,
    pub evidence: Evidence,
    pub explanation: String,
    pub limitations: Vec<String>,
    pub recommendation: String,
    pub references: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ToolInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub rules_version: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ScanInfo {
    pub root: String,
    pub timestamp: String,
    pub languages: Vec<String>,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub files_unreadable: usize,
}

#[derive(Debug, Default, Serialize)]
pub struct Summary {
    pub detected: usize,
    pub need_review: usize,
    pub not_detected: usize,
    pub not_verified: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

impl Summary {
    pub fn from_findings(findings: &[Finding]) -> Self {
        let mut summary = Summary::default();
        for finding in findings {
            match finding.status {
                Status::Detected => summary.detected += 1,
                Status::NeedReview => summary.need_review += 1,
                Status::NotDetected => summary.not_detected += 1,
                Status::NotVerified => summary.not_verified += 1,
            }
            if finding.status.has_evidence() {
                match finding.priority {
                    Priority::High => summary.high += 1,
                    Priority::Medium => summary.medium += 1,
                    Priority::Low => summary.low += 1,
                }
            }
        }
        summary
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: &'static str,
    pub tool: ToolInfo,
    pub scan: ScanInfo,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub disclaimer: &'static str,
}

/// Order findings the same way in every report: actionable evidence first.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.status
            .rank()
            .cmp(&b.status.rank())
            .then(b.priority.rank().cmp(&a.priority.rank()))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.evidence.file.cmp(&b.evidence.file))
    });
}
