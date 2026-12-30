# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| `1.0.x` | Yes |

## Reporting a vulnerability

If you discover a security vulnerability — including a secret-leakage bug, ReDoS pattern, unsafe file rewrite, or report-output leak — **do not open a public GitHub issue with sensitive details**.

Instead, report it privately via **GitHub Security Advisories** on the repository (once published at `https://github.com/YOUR_USERNAME/reproscrub/security/advisories/new`) or directly to the maintainer.

When submitting a report:

- **Never include real secrets, credentials, or personal data.** Ironically, run any example logs through `reproscrub` first or replace values with clearly synthetic shapes that reproduce the issue.
- Include the `reproscrub --version` output, Python version, OS, reproduction command, and expected vs. actual behavior.

## Security model

`reproscrub` is designed to minimize risk when sanitizing local text:

- **Offline by design:** Zero network calls, zero telemetry, zero external API keys, and zero third-party runtime dependencies.
- **No raw secrets in findings or reports:** `Finding`, `Report`, `--report`, `--report-json`, and `--verify` output only metadata (rule ID, category, severity, line/column, source path, optional key path, and placeholder label).
- **Safe in-place handling:** `--in-place` writes to a temporary file in the same directory before replacing the target atomically, skips unchanged files, and skips binary files instead of corrupting them.
- **Handle `--map-out` files as secrets:** Reversible mapping files contain exact original secret and PII values. Store them outside version control with restrictive permissions (on POSIX systems, `reproscrub` attempts `chmod 0600`) and delete them when no longer needed.
- **Defense-in-depth, not a formal DLP guarantee:** Heuristic regex and key-name redaction cannot guarantee 100% recall on arbitrary prose or novel secret formats. Always review scrubbed output before posting sensitive data publicly.
