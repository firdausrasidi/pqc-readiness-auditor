# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- OpenSSL configuration directives `MinProtocol`, `CipherString`, `CipherSuites`,
  `Groups`, and `Curves` are now audited.
- Crate metadata for repository, keywords, and categories.

### Changed

- The text report now collapses missing-scope `Not Verified` checks into one
  line per scope. JSON output is unchanged.

### Fixed

- `.gitignore` files are now honoured even when the scan root is not a git
  repository.
- `--exclude` globs now match paths on Windows.
- `Cargo.lock` package entries are now matched by the Cargo crate rules.
- Files that cannot be read are now reported as `Not Verified` findings with
  their path and the reason.

### Planned

- Live TLS endpoint audit (`pqc-audit tls host:port`) with a capability
  disclaimer.
- HTML report.
- Configurable CI failure threshold.
- Syntax-aware PHP and Rust parsing.
- External, versioned rule packs.

## [0.1.0]

### Added

- Read-only CLI (`pqc-audit`) with `scan`, `config`, `rules list`, and
  `version` commands.
- Safe file discovery: `.gitignore` support, default exclusions, hidden and
  secret-bearing file skipping, symlink traversal off, file-size limit.
- PHP scanner: OpenSSL APIs, Laravel `Crypt` and hash APIs, RSA/ECC/AES/SHA-2
  and PQC references.
- Rust scanner: crypto crate declarations in `Cargo.toml`/`Cargo.lock` and
  crypto API/type usage in `.rs` files.
- TLS configuration scanner: protocol versions, cipher suites, key-exchange
  groups, certificate and key paths, includes, and PQC group references.
- Four-status model with per-check coverage results.
- Text and versioned JSON reports, with a published JSON schema.
- Apache-2.0 license, README, contributing and security documentation.
- Unit and integration tests, including read-only, secret-redaction, comment
  handling, and Not Verified behaviour.
