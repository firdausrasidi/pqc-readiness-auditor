# PQC Readiness Auditor

## Product Requirements & AI Agent Development Specification

**Project type:** Open-source command-line security auditing tool\
**Initial scope:** PHP source code, Rust source code, and TLS
configuration/endpoint assessment\
**Core language:** Rust\
**Working repository name:** `pqc-readiness-auditor`\
**Document status:** Initial development specification\
**License recommendation:** Apache-2.0 (or MIT, subject to maintainer
decision)

------------------------------------------------------------------------

## 1. Project Overview

Build **PQC Readiness Auditor**, a read-only Rust CLI that helps
developers and system administrators discover cryptographic usage and
assess selected aspects of an application's and server's readiness for
migration to Post-Quantum Cryptography (PQC).

The initial release must focus on three audit areas:

1.  Static inspection of PHP and Rust source code.
2.  Inspection of selected TLS-related configuration files.
3.  Optional live TLS assessment of a user-specified endpoint.

The tool is an **assessment and discovery tool**, not a cryptographic
implementation, penetration-testing framework, compliance certification
tool, or automatic migration utility.

It must identify evidence, explain why it matters, state what could not
be verified, and provide practical next steps.

### 1.1 Primary goal

Help users answer:

-   Which cryptographic algorithms and APIs can be found in my source
    code?
-   Where were they found?
-   What purpose might they serve?
-   Which findings may be affected by a sufficiently capable
    cryptographically relevant quantum computer?
-   Which TLS settings and endpoint behaviours can be observed?
-   What additional checks are needed before making a PQC migration
    decision?

### 1.2 Non-goals for the initial release

Do **not** implement these in the MVP:

-   Cryptographic algorithms or custom cryptographic primitives.
-   Automatic source-code, server, certificate, or configuration
    modification.
-   Automatic replacement of RSA/ECC with PQC algorithms.
-   Password cracking, key extraction, secret collection, or
    exploitation.
-   A claim that a project or server is "quantum safe" or fully PQC
    compliant.
-   A complete operating-system, cloud, network, or container security
    audit.
-   Automatic upload of source code, scan results, configuration, or
    telemetry.
-   Framework-specific runtime instrumentation.

------------------------------------------------------------------------

## 2. Non-Negotiable Project Principles

Every feature and implementation decision must respect these principles.

### 2.1 Read-only

The tool must inspect but never modify the target project or system.

Requirements:

-   Never rewrite, format, patch, delete, rename, or generate files
    inside the target project.
-   Never install packages or change system configuration.
-   Never restart services or alter TLS settings.
-   Never change certificates, private keys, environment files, or
    application settings.
-   Reports may be written only to an explicitly selected output path.
    If no output path is specified, print a concise report to stdout.
-   Do not follow symlinks by default. If symlink traversal is later
    supported, it must be opt-in and must prevent traversal outside the
    selected scan root unless explicitly allowed.
-   Make it clear that live TLS checks create network connections, but
    do not change the remote endpoint.

### 2.2 Privacy-first

The tool must work locally and must not transmit scanned source code or
findings to an external service.

Requirements:

-   No telemetry, analytics, crash upload, or background network calls.
-   No remote AI service or cloud scanning.
-   No source-code upload.
-   Do not read or print secret values.
-   Detect and redact likely secret material if it appears in matched
    source lines.
-   Avoid scanning common secret-bearing files and directories by
    default, including `.env`, private-key files, credential files, and
    common build/vendor directories.
-   Do not print private-key contents, passwords, tokens, connection
    strings, or environment variable values.
-   Live TLS checks may connect only to the host explicitly supplied by
    the user.
-   Clearly distinguish local static analysis from network-based
    endpoint checks.
-   Do not resolve or scan arbitrary hosts discovered in source code.
-   Provide a `--no-network` option; local scans must never require
    network access.

### 2.3 Actionable

Every finding must help the user decide what to do next.

A finding should include, where applicable:

-   A stable rule ID.
-   A short title.
-   A status.
-   Severity or priority, clearly separated from PQC status.
-   File path and line/column location, or endpoint evidence.
-   The detected API, algorithm, configuration directive, or observed
    TLS property.
-   Why it matters.
-   What the tool can and cannot conclude.
-   A recommended next action.
-   References to authoritative documentation where practical.

Recommendations must be cautious and context-aware. Do not automatically
state that every occurrence of RSA or ECC is exploitable or must
immediately be replaced. Explain the role of the cryptography and the
migration implications.

------------------------------------------------------------------------

## 3. Status Model

Every audit check must use exactly one of the following statuses:

  -----------------------------------------------------------------------
  Status                              Meaning
  ----------------------------------- -----------------------------------
  `Detected`                          The scanner found direct evidence
                                      that the condition or technology
                                      described by the check is present.

  `Not Detected`                      The scanner completed the relevant
                                      check and found no matching
                                      evidence within its declared scope.
                                      This does not prove that the
                                      technology is absent everywhere.

  `Need Review`                       Evidence was found, but its
                                      purpose, runtime use, configuration
                                      effect, or risk cannot be
                                      determined reliably without human
                                      review.

  `Not Verified`                      The check could not be completed,
                                      was unsupported, lacked sufficient
                                      input, or could not obtain reliable
                                      evidence.
  -----------------------------------------------------------------------

### 3.1 Status rules

-   Do not use `Not Detected` when a scan failed or did not cover the
    relevant files.
-   Do not use `Detected` as a synonym for "vulnerable".
-   Use `Need Review` when a code pattern or dependency is ambiguous.
-   Use `Not Verified` when a required tool, configuration file,
    permission, protocol, or endpoint capability is unavailable.
-   Include a short explanation for every `Not Detected` and
    `Not Verified` result.
-   Report scan coverage so users can understand the limits of a
    negative result.

### 3.2 Status is not a risk rating

Do not combine status and severity into one label.

For example:

-   Status: `Detected`
-   Priority: `High`
-   Rationale: RSA signing API found in a document-signing service;
    confirm signature purpose, key lifecycle, verification consumers,
    and migration requirements.

A detected algorithm is evidence, not a complete risk assessment.

------------------------------------------------------------------------

## 4. Initial Scope and Audit Modules

### 4.1 Module A --- PHP source-code audit

Inspect PHP files (`.php`, and selected PHP templates if appropriate)
for known cryptographic APIs and patterns.

Initial targets include:

-   PHP OpenSSL functions:
    -   `openssl_encrypt`
    -   `openssl_decrypt`
    -   `openssl_sign`
    -   `openssl_verify`
    -   `openssl_public_encrypt`
    -   `openssl_private_decrypt`
    -   `openssl_pkey_get_public`
    -   `openssl_pkey_get_private`
    -   `openssl_pkey_new`
    -   `openssl_csr_new`
    -   `openssl_x509_parse`
-   Common framework APIs and configuration:
    -   Laravel `Crypt` facade and encryption configuration.
    -   Laravel authentication and password hashing APIs.
    -   Symfony or other PHP crypto packages when identifiable.
-   Direct references to algorithm names and key types:
    -   RSA
    -   ECDSA
    -   ECDH / ECDHE
    -   Ed25519 / EdDSA
    -   AES
    -   SHA-256 / SHA-384 / SHA-512
    -   ML-KEM
    -   ML-DSA
    -   SLH-DSA

The scanner must not assume that a function name alone proves the exact
algorithm used. For example, `openssl_sign()` can use different key
types and signature algorithms. Inspect nearby code and literals where
feasible; otherwise return `Need Review`.

### 4.2 Module B --- Rust source-code audit

Inspect Rust source files (`.rs`) for cryptographic crates, imports,
types, and API usage.

Initial targets may include known identifiers from crates such as:

-   `rsa`
-   `ring`
-   `rustls`
-   `openssl`
-   `p256`
-   `p384`
-   `k256`
-   `ed25519-dalek`
-   `x25519-dalek`
-   `aes-gcm`
-   `chacha20poly1305`
-   PQC-related crates, if explicitly supported and validated.

Inspect:

-   `Cargo.toml`
-   `Cargo.lock`
-   `use` declarations
-   Type names and function calls
-   TLS configuration references

Dependency presence alone must not be treated as proof of runtime use.
Where the scanner cannot establish use, report `Need Review` and
identify the evidence source.

Do not execute build scripts, compile the project, run tests, or fetch
crates during an ordinary scan.

### 4.3 Module C --- TLS configuration audit

Inspect configuration files that users explicitly include or that are
discovered safely under the scan root.

Initial file types may include:

-   Apache configuration (`.conf`)
-   Nginx configuration
-   HAProxy configuration
-   Selected TLS-related application configuration
-   OpenSSL configuration files, when explicitly provided or safely
    discovered

Look for settings and references such as:

-   TLS protocol versions.
-   Cipher suite configuration.
-   Supported groups / curves.
-   Certificate and private-key file paths (record paths only; never
    read private-key contents).
-   Client-certificate settings.
-   TLS termination or proxy configuration.
-   References to RSA, ECDSA, ECDHE, X25519, ML-KEM, or hybrid groups.

Do not claim that a configured cipher suite proves a particular key
exchange was negotiated. Configuration parsing and observed handshake
results must be separate findings.

If configuration includes variables, includes, templates, or environment
substitutions that cannot be resolved, report `Need Review` or
`Not Verified` with an explanation.

### 4.4 Module D --- optional live TLS endpoint audit

Provide an explicit command for checking a hostname and port supplied by
the user.

Example:

``` bash
pqc-audit tls example.com:443
```

The check may report:

-   Whether a TCP connection can be established.
-   Whether TLS negotiation succeeds.
-   Negotiated TLS protocol version.
-   Negotiated cipher suite.
-   Negotiated key-exchange group, if the TLS library exposes it
    reliably.
-   Certificate public-key algorithm and size, where available.
-   Certificate signature algorithm.
-   Whether a tested hybrid PQC key-exchange group was negotiated.
-   Whether a tested PQC group was offered or supported, only if the
    implementation can establish this reliably.

Important constraints:

-   Connect only to the exact host and port supplied by the user.
-   Do not scan ports or enumerate subdomains.
-   Do not perform vulnerability exploitation, fuzzing,
    denial-of-service testing, or certificate bypass.
-   Verify certificates by default.
-   Never silently disable certificate validation.
-   Apply reasonable connection and handshake timeouts.
-   Clearly label the test client/library version and its capabilities.
-   A failed handshake must result in `Not Verified`, not
    `Not Detected`.
-   A successful conventional TLS handshake does not prove PQC support
    or lack of support.
-   A client that does not offer a PQC group cannot establish whether
    the server supports it.
-   Do not infer server capability from the OpenSSL version installed on
    the local machine.

The live TLS module should be optional and separable from offline scans.

------------------------------------------------------------------------

## 5. PQC Knowledge and Classification

Use NIST standards as the primary reference for standardized PQC
algorithm names:

-   ML-KEM --- FIPS 203 (key encapsulation mechanism).
-   ML-DSA --- FIPS 204 (digital signature).
-   SLH-DSA --- FIPS 205 (digital signature).

The rules catalogue should distinguish cryptographic purpose:

  -----------------------------------------------------------------------
  Category                Examples                Quantum-related
                                                  assessment
  ----------------------- ----------------------- -----------------------
  Public-key key          RSA key transport,      Vulnerable to
  establishment           ECDH, ECDHE, X25519     sufficiently capable
                                                  quantum attacks based
                                                  on Shor's algorithm.

  Public-key signatures   RSA signatures, ECDSA,  Vulnerable to
                          EdDSA/Ed25519           sufficiently capable
                                                  quantum attacks based
                                                  on Shor's algorithm.

  Symmetric encryption    AES-128, AES-256,       Not broken by Shor's
                          ChaCha20                algorithm; Grover's
                                                  algorithm changes
                                                  security
                                                  considerations.

  Hash functions          SHA-256, SHA-384,       Not broken by Shor's
                          SHA-512                 algorithm; quantum
                                                  search affects security
                                                  margins.

  Standardized PQC KEM    ML-KEM                  Designed to resist
                                                  known quantum attacks;
                                                  implementation and
                                                  deployment still
                                                  require review.

  Standardized PQC        ML-DSA, SLH-DSA         Designed to resist
  signatures                                      known quantum attacks;
                                                  implementation and
                                                  deployment still
                                                  require review.
  -----------------------------------------------------------------------

Do not label AES or SHA as "quantum-proof". Use careful language such as
"not directly broken by Shor's algorithm" and explain that security
margins and implementation quality still matter.

Do not assume that finding ML-KEM, ML-DSA, or SLH-DSA means a system is
fully PQC-ready. Check actual use, protocol integration, library
maturity, key management, interoperability, and deployment support.

### 5.1 Rules catalogue

Keep detection rules outside core scanner logic where practical, for
example in versioned YAML or TOML files.

Each rule should define:

-   `id`
-   `title`
-   `language` or `scope`
-   `category`
-   `patterns`
-   `status`
-   `default_priority`
-   `explanation`
-   `limitations`
-   `recommendation`
-   `references`

Rules must be reviewed and tested. Avoid overly broad patterns that
produce large numbers of false positives.

------------------------------------------------------------------------

## 6. CLI User Experience

The CLI should be predictable, beginner-friendly, and usable in CI.

Suggested commands:

``` bash
# Scan PHP and Rust source code under the current directory
pqc-audit scan .

# Scan a specific project and include selected configuration files
pqc-audit scan ./my-app --include-config

# Limit scan to PHP
pqc-audit scan . --language php

# Limit scan to Rust
pqc-audit scan . --language rust

# Audit TLS configuration files
pqc-audit config ./deployment

# Test a specific TLS endpoint (explicit network operation)
pqc-audit tls example.com:443

# Generate JSON output
pqc-audit scan . --format json --output pqc-report.json

# Generate HTML output
pqc-audit scan . --format html --output pqc-report.html

# Show scanner and rule catalogue versions
pqc-audit version
pqc-audit rules list

# Show help
pqc-audit --help
```

The exact command structure may be adjusted by the implementation agent,
but command names and behaviour must be documented and consistent.

### 6.1 Useful CLI options

Consider:

-   `--format text|json|html`
-   `--output <path>`
-   `--language php|rust|all`
-   `--include-config`
-   `--exclude <glob>`
-   `--max-file-size <bytes>`
-   `--no-network`
-   `--follow-symlinks` (off by default)
-   `--quiet`
-   `--verbose`

A local `scan` command must not perform network requests, even if
`--no-network` is omitted. Network access must be limited to an explicit
`tls` command or another clearly named future command.

### 6.2 Exit codes

Define and document stable exit codes. Suggested initial behaviour:

-   `0`: scan completed; no findings at or above the configured failure
    threshold.
-   `1`: scan completed; findings met the configured failure threshold.
-   `2`: invalid arguments or configuration.
-   `3`: scan could not complete.
-   `4`: one or more checks were not verified, if a strict verification
    mode is enabled.

Do not make ordinary `Need Review` findings automatically fail CI by
default. Provide a configurable threshold in a later release.

------------------------------------------------------------------------

## 7. Finding and Report Data Model

Use a versioned, documented JSON schema.

Example finding:

``` json
{
  "rule_id": "PHP-OPENSSL-SIGN-001",
  "title": "OpenSSL signing API detected",
  "status": "Need Review",
  "priority": "medium",
  "category": "digital_signature",
  "technology": "PHP OpenSSL",
  "algorithm": null,
  "evidence": {
    "file": "app/Services/DocumentSigner.php",
    "line": 42,
    "matched_identifier": "openssl_sign"
  },
  "explanation": "The code calls an API that creates a digital signature. The actual key type and signature algorithm could not be established statically.",
  "limitations": [
    "The private key type is not resolved by this static check.",
    "Runtime configuration was not inspected."
  ],
  "recommendation": "Review the key type, signature algorithm, document consumers, and signature verification workflow. Plan a standards-based PQC signature migration where appropriate.",
  "references": [
    "https://csrc.nist.gov/pubs/fips/204/final"
  ]
}
```

The report should also contain:

-   Tool name and version.
-   Rule catalogue version.
-   Scan timestamp.
-   Scan root (avoid exposing unnecessary absolute paths by default).
-   Languages and file types included.
-   Files scanned, skipped, and unreadable.
-   Checks completed and not verified.
-   Findings grouped by status, category, and priority.
-   Clear limitations and disclaimer.

Do not include source-code excerpts by default. If excerpts are ever
added, make them opt-in and apply secret redaction.

------------------------------------------------------------------------

## 8. Scanner Implementation Requirements

### 8.1 Rust architecture

Use a modular Rust workspace. A possible structure:

``` text
pqc-readiness-auditor/
├── Cargo.toml
├── crates/
│   ├── cli/
│   ├── core/
│   ├── scanner-php/
│   ├── scanner-rust/
│   ├── scanner-tls-config/
│   ├── scanner-tls-endpoint/
│   ├── rules/
│   └── reporter/
├── rules/
│   ├── php/
│   ├── rust/
│   └── tls/
├── schemas/
│   └── report.schema.json
├── tests/
│   ├── fixtures/
│   └── integration/
├── docs/
├── LICENSE
├── README.md
├── CONTRIBUTING.md
├── SECURITY.md
└── CHANGELOG.md
```

This is a suggested structure, not a requirement to create empty crates
prematurely. Keep the MVP small and split modules only where separation
provides real value.

### 8.2 Parsing strategy

Prefer syntax-aware parsing when practical:

-   PHP: use a maintained PHP parser or a carefully scoped lexical
    scanner. Document parser limitations.
-   Rust: use `syn` for Rust syntax where appropriate.
-   Configuration: use format-aware parsers where reliable; otherwise
    use bounded, tested line-based detection and label limitations.

Do not execute scanned code.

### 8.3 File traversal

-   Respect `.gitignore` where practical, but document whether it is
    enabled by default.
-   Exclude `.git`, `vendor`, `node_modules`, `target`, common
    cache/build directories, and secret-bearing files by default.
-   Allow users to override exclusions explicitly.
-   Enforce a configurable maximum file size.
-   Handle invalid UTF-8 safely.
-   Avoid unbounded memory use.
-   Do not follow symlinks by default.
-   Avoid scanning outside the chosen root.

### 8.4 Detection quality

-   Prefer high-confidence rules.
-   Include test fixtures for positive, negative, and ambiguous cases.
-   Avoid treating comments and documentation as executable usage unless
    the rule explicitly identifies a documentation reference.
-   Distinguish imports/dependency declarations from actual API calls.
-   Preserve line numbers.
-   Deduplicate repeated findings where appropriate.
-   Explain confidence and limitations in human-readable terms; do not
    imply statistical certainty without a defined method.

------------------------------------------------------------------------

## 9. Security and Privacy Requirements

Treat the auditor itself as security-sensitive software.

-   Never request or store private keys.
-   Never attempt to decrypt user data.
-   Never print secret values.
-   Redact likely secrets from diagnostics.
-   Avoid logging full environment variables or command-line values that
    may contain secrets.
-   Do not invoke shell commands by concatenating untrusted input.
-   Use safe process invocation and strict argument handling when
    external tools are required.
-   Do not run `openssl` or other subprocesses unless the relevant check
    requires it and the user invoked that check.
-   Validate and constrain hostname and port input for live TLS checks.
-   Do not follow redirects to a different host unless explicitly
    designed, documented, and approved.
-   Apply timeouts and bounded output.
-   Do not silently accept invalid certificates.
-   Include a `SECURITY.md` with vulnerability reporting instructions.
-   Include a clear privacy statement in the README.

The tool should not need administrator/root privileges for ordinary
source-code scans.

------------------------------------------------------------------------

## 10. Testing and Acceptance Criteria

The MVP is acceptable only when all the following are true.

### 10.1 Functional acceptance

-   [ ] Builds and runs on supported Linux, macOS, and Windows
    environments, or clearly documents initial platform limitations.
-   [ ] Scans PHP source files.
-   [ ] Scans Rust source files.
-   [ ] Detects selected cryptographic APIs and identifiers.
-   [ ] Inspects selected TLS configuration directives.
-   [ ] Supports an explicit TLS endpoint test.
-   [ ] Produces readable terminal output.
-   [ ] Produces valid JSON output.
-   [ ] Produces a usable HTML report, if HTML is included in the MVP.
-   [ ] Uses only the four approved statuses.
-   [ ] Shows file and line evidence for source findings.
-   [ ] Explains limitations and recommended next actions.

### 10.2 Read-only acceptance

-   [ ] A scan does not modify files in the target directory.
-   [ ] A scan does not install dependencies.
-   [ ] A scan does not change system or service configuration.
-   [ ] Report output is written only to the explicitly selected
    destination.
-   [ ] Symlink traversal is disabled by default.

### 10.3 Privacy acceptance

-   [ ] No telemetry or automatic uploads.
-   [ ] Offline source scan works without network access.
-   [ ] Secret values are not printed in reports.
-   [ ] The TLS command connects only to the user-specified endpoint.
-   [ ] The tool does not scan discovered hosts or ports.

### 10.4 Status correctness acceptance

-   [ ] Failed checks produce `Not Verified`, not `Not Detected`.
-   [ ] Ambiguous source patterns produce `Need Review`.
-   [ ] `Not Detected` is scoped to the files and checks actually
    inspected.
-   [ ] `Detected` does not automatically imply exploitable
    vulnerability.
-   [ ] Every finding includes an explanation and next action.

### 10.5 Test fixtures

Create fixture projects containing:

-   PHP code using RSA/OpenSSL signing.
-   PHP code using AES encryption.
-   PHP code using password hashing.
-   Rust code importing RSA/ECC-related crates.
-   Rust code using AES or other symmetric cryptography.
-   Rust code referencing PQC algorithms.
-   TLS configurations with conventional protocol and group settings.
-   Ambiguous patterns in comments and documentation.
-   Files containing dummy secret-like strings to test redaction.
-   Unsupported or malformed configuration files.

Tests must verify both detections and non-detections.

------------------------------------------------------------------------

## 11. Documentation Requirements

The repository README must explain:

1.  What PQC is, at a high level.
2.  What this tool does and does not do.
3.  Installation and build instructions.
4.  Supported platforms.
5.  CLI usage examples.
6.  Meaning of all four statuses.
7.  How rules work and how to contribute rules.
8.  Privacy and read-only guarantees.
9.  Known limitations and false-positive possibilities.
10. How to interpret findings and plan follow-up reviews.
11. How to report security issues.
12. License and contribution process.

Add a clear disclaimer:

> PQC Readiness Auditor is a discovery and assessment aid. It does not
> certify that an application, server, network, or organization is
> quantum-safe or PQC-compliant. Results are limited by scanner
> coverage, static-analysis capabilities, runtime behaviour,
> configuration visibility, and the TLS client capabilities used during
> testing. Findings must be reviewed by qualified personnel before
> production changes are made.

------------------------------------------------------------------------

## 12. Authoritative References

Use authoritative and maintained references when defining rules and
recommendations.

-   NIST Post-Quantum Cryptography project:
    https://csrc.nist.gov/projects/post-quantum-cryptography
-   NIST FIPS 203 --- ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
-   NIST FIPS 204 --- ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
-   NIST FIPS 205 --- SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
-   NIST NCCoE Migration to Post-Quantum Cryptography:
    https://www.nccoe.nist.gov/crypto-agility-considerations-migrating-post-quantum-cryptographic-algorithms
-   OpenSSL documentation: https://docs.openssl.org/
-   RustSec Advisory Database: https://rustsec.org/
-   PHP documentation --- OpenSSL:
    https://www.php.net/manual/en/book.openssl.php

Do not hard-code claims about current library or server support without
checking the relevant version-specific documentation. Record the tested
version where compatibility matters.

------------------------------------------------------------------------

## 13. Development Instructions for the AI Agent

Implement this project incrementally. Do not attempt to build every
proposed module in one pass.

### First milestone: working MVP

Prioritise the following:

1.  Initialise a Rust project/workspace with a clean CLI.
2.  Implement safe, read-only directory traversal.
3.  Implement PHP source scanning for a small set of high-confidence
    cryptographic APIs.
4.  Implement Rust source scanning for a small set of high-confidence
    cryptographic imports and API patterns.
5.  Implement initial TLS configuration scanning for selected Apache and
    Nginx directives.
6.  Implement the four-status model.
7.  Implement terminal and JSON reports.
8.  Add positive, negative, ambiguous, and secret-redaction tests.
9.  Write a useful README and document limitations.

The live TLS endpoint audit may follow as a separate milestone if it
would delay a reliable offline MVP. Do not fake TLS results or infer
remote support from local software versions.

### Agent working rules

-   Before coding, inspect the repository and report the proposed
    implementation plan.
-   If the repository is empty, initialise it without overwriting
    existing user files.
-   Do not overwrite existing files without inspecting them first.
-   Prefer small, reviewable commits or logically separated changes.
-   Keep dependencies minimal and justify security-sensitive
    dependencies.
-   Do not add an external service requirement.
-   Do not add telemetry.
-   Do not introduce automatic remediation.
-   Add tests with every detection rule.
-   Run formatting, linting, unit tests, and integration tests before
    declaring a milestone complete.
-   Report exactly what was implemented, what was tested, and what
    remains unsupported.
-   Never claim a check is supported unless it has a test demonstrating
    the behaviour.

### Definition of done for the first release

A developer can download or build the CLI, run it against a local
PHP/Rust project, receive evidence-based findings with one of the four
approved statuses, and generate a JSON report --- without the tool
modifying the project or transmitting its source code anywhere.

------------------------------------------------------------------------

## 14. Product Direction

The long-term direction is to make PQC Readiness Auditor a practical,
transparent, community-maintained tool for cryptographic discovery and
PQC migration preparation.

Potential future extensions, only after the MVP is stable:

-   More language scanners.
-   More TLS and reverse-proxy configuration formats.
-   CBOM export and import.
-   CI/CD integrations.
-   Laravel-specific reporting adapter.
-   Additional infrastructure checks.
-   Rule packs for organisational policies.
-   Versioned migration guidance.

The project should remain a focused auditor. Its most important
contribution is not to promise that systems are quantum-safe, but to
help developers discover what cryptography they actually use, understand
what remains uncertain, and take the next sensible step.
