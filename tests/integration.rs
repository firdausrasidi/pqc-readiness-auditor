use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pqc-audit")
}

fn fixture(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(relative)
}

fn run(command: &str, path: &Path, extra: &[&str]) -> Output {
    let mut process = Command::new(bin());
    process
        .arg(command)
        .arg(path)
        .arg("--format")
        .arg("json")
        .args(extra);
    process.output().expect("run pqc-audit")
}

fn as_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "invalid json: {error}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn findings_for<'a>(report: &'a Value, rule_id: &str) -> Vec<&'a Value> {
    report["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter(|finding| finding["rule_id"] == rule_id)
        .collect()
}

#[test]
fn scans_php_source_and_reports_evidence() {
    let path = fixture("php");
    let output = run("scan", &path, &[]);
    assert_eq!(output.status.code(), Some(0), "no high-priority detections");
    let report = as_json(&output);

    let rules: Vec<&str> = findings_for(&report, "PHP-OPENSSL-SIGN-001")
        .iter()
        .map(|finding| finding["status"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"Need Review"));

    let sign = findings_for(&report, "PHP-OPENSSL-SIGN-001")
        .into_iter()
        .find(|finding| finding["evidence"]["file"] == "app.php")
        .expect("signing finding for app.php");
    assert!(sign["evidence"]["line"].as_u64().unwrap() > 0);
    assert_eq!(sign["evidence"]["matched_identifier"], "openssl_sign");
}

#[test]
fn comments_are_not_reported_as_usage() {
    let path = fixture("php/comments.php");
    let output = run("scan", &path, &[]);
    let report = as_json(&output);

    for rule in [
        "PHP-OPENSSL-SIGN-001",
        "PHP-LARAVEL-CRYPT-001",
        "PHP-ALGO-RSA-001",
    ] {
        for finding in findings_for(&report, rule) {
            assert_eq!(
                finding["status"], "Not Detected",
                "comment-only match reported for {rule}"
            );
        }
    }
}

#[test]
fn secret_values_are_not_emitted() {
    let output = run("scan", &fixture("php"), &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("DummySecretValue123"));
    assert!(!stdout.contains("DummyEnvSecret456"));
}

#[test]
fn hidden_secret_files_are_skipped() {
    let output = run("scan", &fixture("php"), &[]);
    let report = as_json(&output);
    let files: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["evidence"]["file"].as_str().unwrap())
        .collect();
    assert!(!files.contains(&".env"), "secret file was scanned");
}

#[test]
fn scans_rust_source_and_manifest() {
    let path = fixture("rust");
    let output = run("scan", &path, &["--language", "rust"]);
    let report = as_json(&output);

    let api = findings_for(&report, "RUST-API-RSA-001");
    assert!(api
        .iter()
        .any(|finding| finding["evidence"]["file"] == "src/lib.rs"));
    let crate_rule = findings_for(&report, "RUST-CRATE-RSA-001");
    assert!(crate_rule
        .iter()
        .any(|finding| finding["evidence"]["file"] == "Cargo.toml"));
    assert!(crate_rule
        .iter()
        .any(|finding| finding["evidence"]["file"] == "Cargo.lock"));
}

#[test]
fn gitignore_is_respected_outside_a_git_repo() {
    let directory = std::env::temp_dir().join(format!("pqc-gitignore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("create temp dir");
    std::fs::write(directory.join(".gitignore"), "ignored.php\n").expect("write gitignore");
    std::fs::write(
        directory.join("ignored.php"),
        "<?php openssl_sign($a, $b, $c);\n",
    )
    .expect("write ignored file");
    std::fs::write(
        directory.join("kept.php"),
        "<?php openssl_sign($a, $b, $c);\n",
    )
    .expect("write kept file");

    let output = run("scan", &directory, &["--language", "php"]);
    let report = as_json(&output);
    let files: Vec<&str> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["evidence"]["file"].as_str().expect("file"))
        .collect();
    assert!(files.contains(&"kept.php"));
    assert!(
        !files.contains(&"ignored.php"),
        "gitignored file was scanned"
    );

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn exclude_option_skips_matching_files() {
    let output = run("scan", &fixture("php"), &["--exclude", "extras.php"]);
    let report = as_json(&output);
    let files: Vec<&str> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["evidence"]["file"].as_str().expect("file"))
        .collect();
    assert!(files.contains(&"app.php"));
    assert!(!files.contains(&"extras.php"), "excluded file was scanned");
    assert_eq!(report["scan"]["files_skipped"], 1);
}

#[cfg(unix)]
#[test]
fn unreadable_file_is_reported_as_not_verified() {
    use std::os::unix::fs::PermissionsExt;

    let directory = std::env::temp_dir().join(format!("pqc-unreadable-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("create temp dir");
    let locked = directory.join("locked.php");
    std::fs::write(&locked, "<?php openssl_sign($a, $b, $c);\n").expect("write locked file");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("lock file");

    if std::fs::read(&locked).is_ok() {
        // Privileged environments can read the file anyway; nothing to assert.
        let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::remove_dir_all(&directory);
        return;
    }

    let output = run("scan", &directory, &["--language", "php"]);
    let report = as_json(&output);
    let finding = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["rule_id"] == "FILE-UNREADABLE-001")
        .expect("unreadable finding");
    assert_eq!(finding["status"], "Not Verified");
    assert_eq!(finding["evidence"]["file"], "locked.php");
    assert_eq!(report["scan"]["files_unreadable"], 1);
    assert_eq!(report["scan"]["files_scanned"], 0);

    let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644));
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn legacy_tls_configuration_fails_with_high_priority() {
    let output = run("config", &fixture("tls/legacy"), &[]);
    assert_eq!(output.status.code(), Some(1));
    let report = as_json(&output);
    assert!(findings_for(&report, "TLS-PROTOCOL-LEGACY-001")
        .iter()
        .any(|finding| finding["status"] == "Detected"));
    assert!(findings_for(&report, "TLS-CIPHER-LEGACY-001")
        .iter()
        .any(|finding| finding["status"] == "Detected"));
}

#[test]
fn modern_tls_configuration_is_not_flagged_as_legacy() {
    let output = run("config", &fixture("tls/modern"), &[]);
    assert_eq!(output.status.code(), Some(0));
    let report = as_json(&output);
    for finding in findings_for(&report, "TLS-PROTOCOL-LEGACY-001") {
        assert_eq!(finding["status"], "Not Detected");
    }
}

#[test]
fn missing_scope_is_not_verified_not_not_detected() {
    let output = run("config", &fixture("php/comments.php"), &[]);
    let report = as_json(&output);
    let statuses: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["status"].as_str().unwrap())
        .collect();
    assert!(!statuses.is_empty());
    assert!(statuses.iter().all(|status| *status == "Not Verified"));
}

#[test]
fn scan_does_not_modify_the_target() {
    let path = fixture("php");
    let before = snapshot(&path);
    let _ = run("scan", &path, &[]);
    let after = snapshot(&path);
    assert_eq!(before, after, "scan modified the target directory");
}

#[test]
fn writes_report_only_to_the_selected_output_path() {
    let output_path = std::env::temp_dir().join(format!("pqc-report-{}.json", std::process::id()));
    let process = Command::new(bin())
        .args(["scan"])
        .arg(fixture("php"))
        .args(["--format", "json", "--output"])
        .arg(&output_path)
        .output()
        .expect("run pqc-audit");
    assert!(process.status.success() || process.status.code() == Some(1));
    let written = std::fs::read(&output_path).expect("report file");
    let report: Value = serde_json::from_slice(&written).expect("valid json on disk");
    assert!(report["findings"].is_array());
    assert!(!process.stdout.is_empty() || !report["findings"].as_array().unwrap().is_empty());
    std::fs::remove_file(&output_path).ok();
}

#[test]
fn rules_and_version_commands_work() {
    let listed = Command::new(bin())
        .args(["rules", "list"])
        .output()
        .expect("rules list");
    assert!(listed.status.success());
    let text = String::from_utf8_lossy(&listed.stdout);
    assert!(text.contains("PHP-OPENSSL-SIGN-001"));
    assert!(text.contains("TLS-PROTOCOL-LEGACY-001"));

    let version = Command::new(bin())
        .arg("version")
        .output()
        .expect("version");
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).contains("PQC Readiness Auditor"));
}

#[test]
fn every_bundled_rule_has_a_positive_fixture() {
    let listed = Command::new(bin())
        .args(["rules", "list"])
        .output()
        .expect("rules list");
    let catalogue: HashSet<String> = String::from_utf8_lossy(&listed.stdout)
        .lines()
        .skip(2)
        .filter_map(|line| line.split_whitespace().next())
        .filter(|token| token.contains('-'))
        .map(str::to_string)
        .collect();
    assert!(!catalogue.is_empty(), "rule catalogue is empty");

    let mut exercised = HashSet::new();
    let scans: [(&str, PathBuf); 4] = [
        ("scan", fixture("php")),
        ("scan", fixture("rust")),
        ("config", fixture("tls/modern")),
        ("config", fixture("tls/legacy")),
    ];
    for (command, path) in scans {
        let output = run(command, &path, &[]);
        let report = as_json(&output);
        for finding in report["findings"].as_array().expect("findings") {
            let status = finding["status"].as_str().expect("status");
            if status == "Detected" || status == "Need Review" {
                exercised.insert(finding["rule_id"].as_str().expect("rule id").to_string());
            }
        }
    }

    let mut missing: Vec<_> = catalogue.difference(&exercised).cloned().collect();
    missing.sort();
    assert!(
        missing.is_empty(),
        "rules without a positive fixture: {missing:?}"
    );
}

#[test]
fn openssl_config_directives_are_audited() {
    let modern = as_json(&run("config", &fixture("tls/openssl"), &[]));
    assert!(findings_for(&modern, "TLS-GROUPS-001")
        .iter()
        .any(|finding| finding["status"] == "Detected"));
    for rule in ["TLS-PROTOCOL-LEGACY-001", "TLS-CIPHER-LEGACY-001"] {
        for finding in findings_for(&modern, rule) {
            assert_eq!(
                finding["status"], "Not Detected",
                "{rule} matched a modern OpenSSL configuration"
            );
        }
    }

    let legacy = as_json(&run("config", &fixture("tls/openssl-legacy"), &[]));
    for rule in ["TLS-PROTOCOL-LEGACY-001", "TLS-CIPHER-LEGACY-001"] {
        assert!(
            findings_for(&legacy, rule)
                .iter()
                .any(|finding| finding["status"] == "Detected"),
            "{rule} missed a legacy OpenSSL configuration"
        );
    }
}

#[test]
fn max_file_size_skips_large_files() {
    let directory = std::env::temp_dir().join(format!("pqc-size-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).expect("create temp dir");
    std::fs::write(
        directory.join("small.php"),
        "<?php openssl_sign($a, $b, $c);\n",
    )
    .expect("write small file");
    let mut large = String::from("<?php openssl_sign($a, $b, $c);\n");
    large.push_str(&"// padding\n".repeat(40));
    std::fs::write(directory.join("large.php"), large).expect("write large file");

    let output = run(
        "scan",
        &directory,
        &["--language", "php", "--max-file-size", "100"],
    );
    let report = as_json(&output);
    let files: Vec<&str> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["evidence"]["file"].as_str().expect("file"))
        .collect();
    assert!(files.contains(&"small.php"));
    assert!(!files.contains(&"large.php"), "oversized file was scanned");
    assert_eq!(report["scan"]["files_scanned"], 1);

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn text_report_collapses_missing_scope_not_verified() {
    let output = Command::new(bin())
        .args(["scan"])
        .arg(fixture("php"))
        .arg("--format")
        .arg("text")
        .output()
        .expect("run pqc-audit");
    let text = String::from_utf8_lossy(&output.stdout);
    let section = text
        .split("Not verified\n")
        .nth(1)
        .expect("not verified section");
    let section = &section[..section.find("\nDisclaimer").unwrap_or(section.len())];
    let lines: Vec<&str> = section
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        2,
        "expected one line per missing scope: {lines:?}"
    );
    assert!(lines
        .iter()
        .any(|line| line.contains("No Rust input") && line.contains("(5 rules:")));
    assert!(lines
        .iter()
        .any(|line| line.contains("No Cargo input") && line.contains("(4 rules:")));
}

#[test]
fn quiet_suppresses_text_output() {
    let output = Command::new(bin())
        .args(["scan"])
        .arg(fixture("php"))
        .arg("--quiet")
        .output()
        .expect("run pqc-audit");
    assert!(output.status.success());
    assert!(output.stdout.is_empty(), "quiet mode printed to stdout");
    assert!(output.stderr.is_empty());
}

#[test]
fn invalid_arguments_exit_with_code_2() {
    let output = Command::new(bin())
        .args(["scan", ".", "--format", "xml"])
        .output()
        .expect("run pqc-audit");
    assert_eq!(output.status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed() {
    let base = std::env::temp_dir().join(format!("pqc-symlink-{}", std::process::id()));
    let root = base.join("root");
    let outside = base.join("outside");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&root).expect("create root");
    std::fs::create_dir_all(&outside).expect("create outside");
    std::fs::write(
        outside.join("secret.php"),
        "<?php openssl_sign($a, $b, $c);\n",
    )
    .expect("write outside file");
    std::fs::write(root.join("real.php"), "<?php openssl_sign($a, $b, $c);\n")
        .expect("write real file");
    std::os::unix::fs::symlink(outside.join("secret.php"), root.join("link.php"))
        .expect("create file symlink");
    std::os::unix::fs::symlink(&outside, root.join("linkdir")).expect("create dir symlink");

    let output = run("scan", &root, &["--language", "php"]);
    let report = as_json(&output);
    let files: Vec<&str> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["evidence"]["file"].as_str().expect("file"))
        .collect();
    assert!(files.contains(&"real.php"));
    assert!(
        files.iter().all(|file| !file.contains("link.php")
            && !file.contains("linkdir")
            && !file.contains("secret.php")),
        "a symlink was followed: {files:?}"
    );
    assert_eq!(report["scan"]["files_scanned"], 1);

    let _ = std::fs::remove_dir_all(&base);
}

fn snapshot(directory: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(directory: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for entry in std::fs::read_dir(directory).expect("read dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push((path.clone(), std::fs::read(&path).expect("read file")));
            }
        }
    }
    let mut out = Vec::new();
    walk(directory, &mut out);
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}
