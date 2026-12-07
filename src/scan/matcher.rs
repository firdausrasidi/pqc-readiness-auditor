//! Shared line scanning helper: comment stripping and first-match lookup.
//!
//! Detection is lexical, not a full parse. Comments are blanked so that
//! documentation is not reported as executable usage; string literals are
//! kept because algorithm names are often passed as strings.

use crate::model::FileKind;
use regex::Regex;

#[derive(Clone, Copy)]
pub struct CommentStyle {
    pub hash: bool,
    pub slash_slash: bool,
    pub block: bool,
    pub single_quote: bool,
}

pub fn style_for(kind: FileKind) -> CommentStyle {
    match kind {
        FileKind::Php => CommentStyle {
            hash: true,
            slash_slash: true,
            block: true,
            single_quote: true,
        },
        FileKind::Rust => CommentStyle {
            hash: false,
            slash_slash: true,
            block: true,
            single_quote: false,
        },
        FileKind::Cargo | FileKind::Config => CommentStyle {
            hash: true,
            slash_slash: false,
            block: false,
            single_quote: true,
        },
    }
}

/// Replace comment text with spaces while preserving newlines and offsets.
///
/// shortcut: no heredoc or nested block comment handling; upgrade if PHP
/// heredoc or nested Rust comments cause false positives in real projects.
pub fn strip_comments(src: &str, style: CommentStyle) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();

    while let Some(c) = chars.next() {
        let is_string_start = c == '"' || (style.single_quote && c == '\'');
        if is_string_start {
            out.push(c);
            while let Some(n) = chars.next() {
                out.push(n);
                if n == '\\' {
                    if let Some(escaped) = chars.next() {
                        out.push(escaped);
                    }
                    continue;
                }
                if n == c {
                    break;
                }
            }
            continue;
        }

        if style.block && c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            out.push_str("  ");
            let mut prev_star = false;
            for n in chars.by_ref() {
                match n {
                    '\n' => {
                        out.push('\n');
                        prev_star = false;
                    }
                    '/' if prev_star => {
                        out.push(' ');
                        break;
                    }
                    _ => {
                        out.push(' ');
                        prev_star = n == '*';
                    }
                }
            }
            continue;
        }

        if style.slash_slash && c == '/' && chars.peek() == Some(&'/') {
            chars.next();
            out.push_str("  ");
            for n in chars.by_ref() {
                if n == '\n' {
                    out.push('\n');
                    break;
                }
                out.push(' ');
            }
            continue;
        }

        if style.hash && c == '#' {
            out.push(' ');
            for n in chars.by_ref() {
                if n == '\n' {
                    out.push('\n');
                    break;
                }
                out.push(' ');
            }
            continue;
        }

        out.push(c);
    }
    out
}

/// Find the earliest match across a rule's patterns and return its 1-based
/// line, 1-based column, and a short identifier for the evidence field.
pub fn first_match(content: &str, patterns: &[Regex]) -> Option<(u32, u32, String)> {
    let mut earliest: Option<(usize, String)> = None;
    for pattern in patterns {
        if let Some(found) = pattern.find(content) {
            if earliest
                .as_ref()
                .is_none_or(|(position, _)| found.start() < *position)
            {
                earliest = Some((found.start(), identifier(found.as_str())));
            }
        }
    }

    earliest.map(|(position, identifier)| {
        let prefix = &content[..position];
        let line = prefix.bytes().filter(|b| *b == b'\n').count() as u32 + 1;
        let column = prefix
            .rsplit('\n')
            .next()
            .map(|tail| tail.chars().count())
            .unwrap_or(0) as u32
            + 1;
        (line, column, identifier)
    })
}

fn identifier(matched: &str) -> String {
    matched
        .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != ':')
        .chars()
        .take(80)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn php_pattern() -> Regex {
        Regex::new(r"openssl_sign\s*\(").unwrap()
    }

    #[test]
    fn comments_do_not_match() {
        let source = "<?php\n// openssl_sign($a);\n/* openssl_sign($b); */\n# openssl_sign($c);\n";
        let stripped = strip_comments(source, style_for(FileKind::Php));
        assert!(first_match(&stripped, &[php_pattern()]).is_none());
    }

    #[test]
    fn strings_keep_content_but_not_url_comments() {
        let source = "<?php\n$url = \"https://example.test/x\";\nopenssl_sign($a);\n";
        let stripped = strip_comments(source, style_for(FileKind::Php));
        let (line, column, id) = first_match(&stripped, &[php_pattern()]).expect("match");
        assert_eq!((line, column), (3, 1));
        assert_eq!(id, "openssl_sign");
    }

    #[test]
    fn rust_lifetimes_are_not_treated_as_strings() {
        let source = "fn f<'a>(key: &'a RsaPrivateKey) {}\nuse rsa::RsaPrivateKey;\n";
        let stripped = strip_comments(source, style_for(FileKind::Rust));
        assert_eq!(stripped.matches("RsaPrivateKey").count(), 2);
    }
}
