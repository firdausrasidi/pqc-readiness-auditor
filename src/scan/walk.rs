//! Safe, read-only file discovery for a scan.

use super::ScanOptions;
use crate::model::FileKind;
use ignore::WalkBuilder;
use regex::Regex;
use std::fs;
use std::path::{Path, PathBuf};

const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    "vendor",
    "node_modules",
    "target",
    "dist",
    "build",
    ".idea",
    ".vscode",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".next",
    ".cache",
];

const SECRET_NAMES: &[&str] = &[
    ".env",
    ".netrc",
    ".npmrc",
    ".pgpass",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
];

pub struct Discovery {
    pub files: Vec<(PathBuf, FileKind)>,
    pub skipped: usize,
    pub errors: usize,
}

/// Collect files to scan.
///
/// `errors` counts walker entries that could not be read. Files ignored by
/// `.gitignore` or hidden-file filtering are not counted because the walker
/// does not report them.
pub fn collect(opts: &ScanOptions) -> Result<Discovery, String> {
    let root = &opts.root;
    let metadata =
        fs::metadata(root).map_err(|e| format!("cannot read {}: {e}", root.display()))?;
    let excludes = compile_globs(&opts.excludes)?;
    let mut skipped = 0usize;
    let mut errors = 0usize;

    if metadata.is_file() {
        return match classify(root) {
            Some(kind) if opts.kinds.contains(&kind) => Ok(Discovery {
                files: vec![(root.clone(), kind)],
                skipped: 0,
                errors: 0,
            }),
            Some(_) => Ok(Discovery {
                files: Vec::new(),
                skipped: 1,
                errors: 0,
            }),
            None => Err(format!("unsupported file type: {}", root.display())),
        };
    }

    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(true)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        // Honour .gitignore even when the scan root is not a git repository.
        .require_git(false)
        .follow_links(false)
        .max_filesize(Some(opts.max_file_size))
        .filter_entry(|entry| {
            entry.depth() == 0
                || !DEFAULT_EXCLUDED_DIRS.contains(&entry.file_name().to_string_lossy().as_ref())
        });

    let mut files = Vec::new();
    for entry in builder.build() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                errors += 1;
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let Some(file_type) = entry.file_type() else {
            skipped += 1;
            continue;
        };
        if file_type.is_dir() {
            continue;
        }
        if !file_type.is_file() {
            skipped += 1;
            continue;
        }

        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if is_secret_file(&name) {
            skipped += 1;
            continue;
        }

        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if excludes.iter().any(|pattern| pattern.is_match(&relative)) {
            skipped += 1;
            continue;
        }

        match classify(entry.path()) {
            Some(kind) if opts.kinds.contains(&kind) => {
                files.push((entry.path().to_path_buf(), kind))
            }
            Some(_) => skipped += 1,
            None => {}
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Discovery {
        files,
        skipped,
        errors,
    })
}

pub fn classify(path: &Path) -> Option<FileKind> {
    let name = path.file_name()?.to_string_lossy();
    match name.as_ref() {
        "Cargo.toml" | "Cargo.lock" => return Some(FileKind::Cargo),
        "nginx.conf" | "httpd.conf" | "haproxy.cfg" | "openssl.cnf" => {
            return Some(FileKind::Config)
        }
        _ => {}
    }
    let extension = path.extension()?.to_string_lossy().to_ascii_lowercase();
    match extension.as_str() {
        "php" | "phtml" => Some(FileKind::Php),
        "rs" => Some(FileKind::Rust),
        "conf" | "cnf" | "cfg" => Some(FileKind::Config),
        _ => None,
    }
}

fn is_secret_file(lower_name: &str) -> bool {
    if lower_name.starts_with(".env") {
        return true;
    }
    if [".pem", ".key", ".p12", ".pfx"]
        .iter()
        .any(|suffix| lower_name.ends_with(suffix))
    {
        return true;
    }
    SECRET_NAMES.iter().any(|name| lower_name.starts_with(name))
}

fn compile_globs(patterns: &[String]) -> Result<Vec<Regex>, String> {
    patterns
        .iter()
        .map(|pattern| {
            Regex::new(&glob_to_regex(pattern))
                .map_err(|e| format!("invalid --exclude pattern {pattern:?}: {e}"))
        })
        .collect()
}

/// Translate a small glob subset: `*` and `?` stay inside one path segment,
/// `**` crosses segments, everything else is literal.
fn glob_to_regex(pattern: &str) -> String {
    let mut out = String::from("^");
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => {
                if chars.peek() == Some(&'*') {
                    chars.next();
                    out.push_str(".*");
                } else {
                    out.push_str("[^/]*");
                }
            }
            '?' => out.push_str("[^/]"),
            other => out.push_str(&regex::escape(&other.to_string())),
        }
    }
    out.push('$');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_supported_files() {
        assert_eq!(classify(Path::new("a.php")), Some(FileKind::Php));
        assert_eq!(classify(Path::new("a.rs")), Some(FileKind::Rust));
        assert_eq!(classify(Path::new("Cargo.toml")), Some(FileKind::Cargo));
        assert_eq!(classify(Path::new("nginx.conf")), Some(FileKind::Config));
        assert_eq!(classify(Path::new("README.md")), None);
    }

    #[test]
    fn secret_files_are_recognised() {
        assert!(is_secret_file(".env.production"));
        assert!(is_secret_file("server.key"));
        assert!(is_secret_file("id_rsa"));
        assert!(!is_secret_file("app.php"));
    }

    #[test]
    fn globs_match_paths() {
        let re = Regex::new(&glob_to_regex("**/fixtures/*.php")).unwrap();
        assert!(re.is_match("tests/fixtures/a.php"));
        assert!(!re.is_match("tests/fixtures/nested/a.php"));
        let re = Regex::new(&glob_to_regex("*.lock")).unwrap();
        assert!(re.is_match("Cargo.lock"));
        assert!(!re.is_match("sub/Cargo.lock"));
    }
}
