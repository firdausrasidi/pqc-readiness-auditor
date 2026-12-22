//! Terminal and JSON report rendering.

use crate::model::{Finding, Priority, Report, Status};
use crate::scan::UNREADABLE_RULE_ID;

pub fn render_json(report: &Report) -> Result<String, String> {
    serde_json::to_string_pretty(report)
        .map(|json| format!("{json}\n"))
        .map_err(|e| format!("cannot serialise report: {e}"))
}

pub fn render_text(report: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} {} (rules {})\n",
        report.tool.name, report.tool.version, report.tool.rules_version
    ));
    out.push_str(&format!("Scan root: {}\n", report.scan.root));
    out.push_str(&format!(
        "Files scanned: {} | skipped: {} | unreadable: {}\n",
        report.scan.files_scanned, report.scan.files_skipped, report.scan.files_unreadable
    ));
    out.push_str(&format!(
        "Status: {} Detected | {} Need Review | {} Not Detected | {} Not Verified\n",
        report.summary.detected,
        report.summary.need_review,
        report.summary.not_detected,
        report.summary.not_verified
    ));
    out.push_str(&format!(
        "Priority: {} high | {} medium | {} low\n",
        report.summary.high, report.summary.medium, report.summary.low
    ));

    let evidence: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.status.has_evidence())
        .collect();
    out.push_str("\nFindings\n");
    if evidence.is_empty() {
        out.push_str("  (none)\n");
    }
    for finding in &evidence {
        out.push_str(&format!(
            "\n[{}] {} - {}\n",
            finding.priority, finding.rule_id, finding.title
        ));
        out.push_str(&format!(
            "  Status: {} | Category: {}\n",
            finding.status, finding.category
        ));
        if finding.evidence.matched_identifier.is_empty() {
            out.push_str(&format!("  Evidence: {}\n", finding.evidence.file));
        } else {
            out.push_str(&format!(
                "  Evidence: {}:{}:{} ({})\n",
                finding.evidence.file,
                finding.evidence.line,
                finding.evidence.column,
                finding.evidence.matched_identifier
            ));
        }
        out.push_str(&format!("  Why: {}\n", finding.explanation));
        for limitation in &finding.limitations {
            out.push_str(&format!("  Limit: {limitation}\n"));
        }
        out.push_str(&format!("  Next: {}\n", finding.recommendation));
        if !finding.references.is_empty() {
            out.push_str(&format!("  Refs: {}\n", finding.references.join(", ")));
        }
    }

    let unverified: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.status == Status::NotVerified)
        .collect();
    if !unverified.is_empty() {
        out.push_str("\nNot verified\n");
        // Missing-scope checks share one explanation, so collapse them into a
        // single line per scope; per-file gaps keep their own line.
        let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
        let mut per_file: Vec<&Finding> = Vec::new();
        for finding in unverified {
            if finding.rule_id == UNREADABLE_RULE_ID {
                per_file.push(finding);
                continue;
            }
            let explanation = finding.explanation.as_str();
            match groups.iter_mut().find(|(text, _)| *text == explanation) {
                Some((_, ids)) => ids.push(finding.rule_id.as_str()),
                None => groups.push((explanation, vec![finding.rule_id.as_str()])),
            }
        }
        for (explanation, ids) in groups {
            if ids.len() == 1 {
                out.push_str(&format!("  {} - {explanation}\n", ids[0]));
            } else {
                out.push_str(&format!(
                    "  {explanation} ({} rules: {})\n",
                    ids.len(),
                    ids.join(", ")
                ));
            }
        }
        for finding in per_file {
            out.push_str(&format!(
                "  {} - {}\n",
                finding.rule_id, finding.explanation
            ));
        }
    }

    let negative: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.status == Status::NotDetected)
        .collect();
    if !negative.is_empty() {
        out.push_str("\nChecked, no evidence found\n");
        for finding in negative {
            out.push_str(&format!(
                "  {} - {}\n",
                finding.rule_id, finding.explanation
            ));
        }
    }

    out.push_str("\nDisclaimer\n");
    out.push_str(&wrap(report.disclaimer, 76));
    out
}

/// Exit 1 only for high-priority confirmed detections; review items never fail
/// CI by default.
pub fn exit_code(report: &Report) -> u8 {
    let fails = report
        .findings
        .iter()
        .any(|finding| finding.status == Status::Detected && finding.priority == Priority::High);
    u8::from(fails)
}

fn wrap(text: &str, width: usize) -> String {
    let mut out = String::new();
    let mut line_width = 0;
    for word in text.split_whitespace() {
        if line_width + word.len() + 1 > width && line_width > 0 {
            out.push('\n');
            line_width = 0;
        }
        if line_width > 0 {
            out.push(' ');
            line_width += 1;
        }
        out.push_str(word);
        line_width += word.len();
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_respects_width_and_keeps_words() {
        let wrapped = wrap("one two three four five six", 9);
        assert_eq!(wrapped, "one two\nthree\nfour five\nsix\n");
    }
}
