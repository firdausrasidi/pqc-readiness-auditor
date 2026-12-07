# Contributing

Thanks for helping. This project values cautious findings over broad ones: a
rule that produces noisy false positives is worse than a missing rule.

## Setup

```bash
cargo build
cargo test
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

CI runs the same commands on Linux, macOS, and Windows. All four must pass
before a change is ready.

## Adding or changing a rule

1. Edit the right file under `rules/`:
   - `php.toml` for PHP source
   - `rust.toml` for Rust source (`scope = "rust"`) and Cargo files
     (`scope = "cargo"`)
   - `tls.toml` for configuration files
2. Fill every field. Keep the ID stable and prefixed with the technology, for
   example `PHP-OPENSSL-SIGN-001`.
3. Choose the status honestly:
   - `Detected` only when the matched text proves the condition.
   - `Need Review` when purpose or algorithm is ambiguous.
   - `Not Verified` cannot come from a match; it is produced when a scope has no
     input.
4. Add a fixture that triggers the rule and one that must not.
5. Add or extend a test in `tests/integration.rs`. A rule without a test is not
   supported.
6. Run the checks above.

### Rule fields

| Field | Notes |
| --- | --- |
| `id` | Stable, unique, uppercase. |
| `title` | Short sentence. |
| `scope` | `php`, `rust`, `cargo`, or `config`. |
| `category` | One of the existing categories where possible (`digital_signature`, `key_establishment`, `symmetric_encryption`, `hash`, `password_hashing`, `key_management`, `certificate`, `tls_protocol`, `tls_cipher`, `key_exchange`, `configuration_coverage`, `public_key`, `pqc`, `tls`). |
| `patterns` | Rust `regex` syntax. Use `(?m)` if the pattern is anchored with `^` or `$`. No lookaround. |
| `status` | `Detected`, `Not Detected`, `Need Review`, or `Not Verified`. |
| `priority` | `low`, `medium`, or `high`. |
| `explanation` | Why the evidence matters, without claiming exploitability. |
| `limitations` | What the check cannot conclude. |
| `recommendation` | A concrete next action. |
| `references` | Authoritative documentation. |

## Tests

Fixtures live in `tests/fixtures/`. Keep them small and self-contained.
Include:

- positive cases,
- negative cases (comments, unrelated code),
- ambiguous cases,
- a file with a dummy secret to verify it is not printed,
- malformed or unsupported configuration where relevant.

Tests must never require network access.

## Pull requests

- Keep commits small and focused.
- Explain what was implemented, what was tested, and what remains unsupported.
- Do not claim a check is supported unless a test demonstrates the behaviour.
- Do not add telemetry, remote services, or automatic remediation.

## License

By contributing you agree that your contribution is licensed under
Apache-2.0.
