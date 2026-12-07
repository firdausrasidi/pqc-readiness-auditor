# PQC Readiness Auditor

A read-only command-line tool that finds cryptographic usage in PHP and Rust
source code, audits TLS configuration files, and reports what a move to
Post-Quantum Cryptography (PQC) would affect.

The tool reports **evidence**, not a verdict. A finding tells you what was
found, where, why it may matter, what could not be verified, and what to review
next. It never modifies the target, never uploads code, and never calls the
network.

> PQC Readiness Auditor is a discovery and assessment aid. It does not certify
> that an application, server, network, or organization is quantum-safe or
> PQC-compliant. Results are limited by scanner coverage, static-analysis
> capabilities, runtime behaviour, configuration visibility, and the TLS client
> capabilities used during testing. Findings must be reviewed by qualified
> personnel before production changes are made.

## What it does

- Scans `.php` files for OpenSSL, Laravel, password-hashing, and algorithm
  references.
- Scans `.rs`, `Cargo.toml`, and `Cargo.lock` for crypto crates and API usage.
- Audits Apache, Nginx, HAProxy, and OpenSSL-style configuration files.
- Classifies every check with one of four statuses.
- Emits a readable terminal report or versioned JSON.
- Ships with tests for every detection rule, including negative and
  secret-redaction cases.

## What it does not do

- No live TLS endpoint testing. That is a planned separate module, because a
  client can only observe what it is capable of offering.
- No HTML report, CBOM export, or CI threshold configuration yet.
- No automatic fixes, code generation, or dependency installation.
- No cryptography, decryption, exploitation, or key handling.
- No telemetry, analytics, remote scanning, or source-code upload.

## Install

Requires Rust 1.82 or newer.

```bash
git clone https://github.com/<your-account>/pqc-readiness-auditor.git
cd pqc-readiness-auditor
cargo build --release
./target/release/pqc-audit --help
```

Or install into `~/.cargo/bin`:

```bash
cargo install --path .
```

Prebuilt binaries are not published yet.

## Usage

```bash
# Scan PHP and Rust source under the current directory
pqc-audit scan .

# Scan one project and include TLS configuration files
pqc-audit scan ./my-app --include-config

# Limit the scan to one language
pqc-audit scan . --language php
pqc-audit scan . --language rust

# Audit configuration only
pqc-audit config ./deployment

# Machine-readable report
pqc-audit scan . --format json --output pqc-report.json

# Inspect the bundled catalogue
pqc-audit rules list
pqc-audit version
```

### Options

| Option | Applies to | Meaning |
| --- | --- | --- |
| `--format text\|json` | `scan`, `config` | Output format. Default `text`. |
| `--output <path>` | `scan`, `config` | Write the report to this path instead of stdout. |
| `--language php\|rust\|all` | `scan` | Source languages. Default `all`. |
| `--include-config` | `scan` | Also scan TLS configuration files. |
| `--exclude <glob>` | `scan`, `config` | Skip matching paths. Repeatable. `*` stays in one segment, `**` crosses segments. |
| `--max-file-size <bytes>` | `scan`, `config` | Largest file to read. Default 1 MiB. |
| `--no-network` | `scan`, `config` | Accepted for compatibility. Local scans never use the network. |
| `--quiet` | `scan`, `config` | Suppress the text report on stdout. |
| `--verbose` | `scan`, `config` | List scanned files and read errors on stderr. |

### Example

```text
PQC Readiness Auditor 0.1.0 (rules 0.1.0)
Scan root: tests/fixtures/php
Files scanned: 3 | skipped: 0 | unreadable: 0
Status: 3 Detected | 4 Need Review | 6 Not Detected | 9 Not Verified
Priority: 0 high | 4 medium | 3 low

Findings

[medium] PHP-OPENSSL-SIGN-001 - OpenSSL signing API detected
  Status: Need Review | Category: digital_signature
  Evidence: app.php:4:1 (openssl_sign)
  Why: The code calls an API that creates or verifies a digital signature. The call alone does
       not prove which key type or signature algorithm is used.
  Limit: The key type and signature algorithm are not resolved statically.
  Next: Confirm the key type and signature algorithm, list signature consumers, and plan a
        migration to a standards-based PQC signature such as ML-DSA where appropriate.
```

## Statuses

Every check produces exactly one status.

| Status | Meaning |
| --- | --- |
| `Detected` | Direct evidence of the condition described by the rule. Never a synonym for "vulnerable". |
| `Not Detected` | The check ran and found no matching evidence in the files it inspected. Not proof of absence. |
| `Need Review` | Evidence exists, but purpose, runtime use, or risk cannot be determined statically. |
| `Not Verified` | The check could not run: no input, unsupported file, or unreadable data. |

Status and priority are separate. A `Detected` RSA API can be `medium` priority
in one context and `high` in another; the scanner does not know your data
lifetime or threat model.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed; no high-priority confirmed detection. |
| `1` | Scan completed; at least one `Detected` finding with `high` priority. |
| `2` | Invalid arguments (handled by the CLI parser). |
| `3` | Scan could not complete, for example an unreadable scan root. |

`Need Review` never fails CI by default. A configurable threshold is planned.

## How detection works

Rules live in [`rules/php.toml`](rules/php.toml),
[`rules/rust.toml`](rules/rust.toml), and [`rules/tls.toml`](rules/tls.toml).
They are compiled into the binary with `include_str!`, so a deployed scanner
never depends on loose files.

Detection is lexical:

- Comments are blanked before matching, so documentation and commented-out
  code are not reported as usage.
- String literals are kept, because algorithm names are often passed as
  strings.
- PHP heredocs, nested block comments, macro-generated Rust code, and runtime
  configuration are not resolved. Those limits are listed in each finding.
- A rule reports at most one finding per file, at the first match, with line and
  column evidence.

Each rule defines `id`, `title`, `scope`, `category`, `patterns`, `status`,
`priority`, `explanation`, `limitations`, `recommendation`, and `references`.
See [`CONTRIBUTING.md`](CONTRIBUTING.md) to add one.

## File handling and privacy

- Read-only. The scanner never edits, formats, renames, or deletes target files.
- The only write is the report, and only to an explicit `--output` path.
- No network access in `scan` or `config`. There is no live TLS command in this
  release.
- `.gitignore` files are respected. `.git`, `vendor`, `node_modules`, `target`,
  and common build/cache directories are excluded by default.
- Hidden files are skipped by default. `.env` files, private keys (`.pem`,
  `.key`, `.p12`, `.pfx`), and credential files are never read.
- Symlinks are not followed.
- Source text is never included in a report. Files are decoded lossily so the
  scan does not stop on invalid UTF-8.
- Errors and diagnostics never print file contents or environment values.

## Known limitations

- A static scanner cannot see runtime key types, environment-driven cipher
  choices, generated code, or vendor code that is excluded.
- Regex rules can miss unusual formatting and can produce false positives on
  identifiers that merely contain an algorithm name. `Need Review` exists for
  that reason.
- A TLS configuration finding describes text, not a negotiated handshake.
- Negative results cover only the files the scan actually read, within the
  selected scope. Coverage counts are reported so the limits are visible.

## References

- NIST PQC project: <https://csrc.nist.gov/projects/post-quantum-cryptography>
- FIPS 203 (ML-KEM): <https://csrc.nist.gov/pubs/fips/203/final>
- FIPS 204 (ML-DSA): <https://csrc.nist.gov/pubs/fips/204/final>
- FIPS 205 (SLH-DSA): <https://csrc.nist.gov/pubs/fips/205/final>
- NCCoE migration guidance:
  <https://www.nccoe.nist.gov/crypto-agility-considerations-migrating-post-quantum-cryptographic-algorithms>

## Contributing

Bug reports, rule improvements, and new language scanners are welcome. Read
[CONTRIBUTING.md](CONTRIBUTING.md) first, and report security issues as
described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
