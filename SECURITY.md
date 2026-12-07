# Security Policy

## Supported versions

This project is at `0.1.x`. Security fixes are applied to the latest release.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through the repository's
GitHub Security Advisories ("Security" tab, "Report a vulnerability"). Do not
open a public issue for a vulnerability.

Include:

- the version or commit,
- the command that triggers the issue,
- what happens and what you expected,
- a minimal reproducer if possible.

Do not include real private keys, credentials, tokens, or customer data in a
report. Redact or replace them with dummy values.

## Scope

The auditor is security-sensitive software. Areas of particular interest:

- reading files outside the chosen scan root,
- following symlinks when it should not,
- printing secret material or file contents in output or errors,
- shell or subprocess injection,
- network access from `scan` or `config`,
- misleading status reporting (for example a failed check shown as
  `Not Detected`).

## What we will not do

We will not treat a detection finding as a vulnerability report by itself.
"RSA in use" is expected behaviour for many applications, not a defect in the
scanner.
