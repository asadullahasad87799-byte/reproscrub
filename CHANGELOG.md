# Changelog

All notable changes to `reproscrub` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

### Added

- Zero-dependency Python 3.10+ package (`reproscrub`) using only the standard library.
- Consistent cross-line redaction modes: `placeholder` (`<EMAIL_1>`), `redact` (`[REDACTED:EMAIL]`), `mask`, and salted/unsalted truncated `hash`.
- Built-in secret, credential, financial, PII, and network detectors:
  - PEM private keys, common cloud/service token prefixes (AWS, OpenAI, Anthropic, GitHub, GitLab, Slack, Stripe, Google, SendGrid, Twilio, npm, PyPI, Hugging Face), webhooks, and JWTs.
  - Credentialed URLs, `Authorization: Bearer` and `Basic` headers, `Cookie`/`Set-Cookie` headers, inline `key=value` secret assignments, and AWS secret assignments.
  - Luhn-validated credit card numbers and hyphenated US SSN patterns.
  - Email addresses (with optional `--preserve-domains`), phone numbers, IPv4 (with optional `--preserve-rfc1918`), and IPv6 addresses.
  - Opt-in `high_entropy_secret` rule (`--enable-high-entropy`).
- Structure-aware format handlers: `auto`, `text`, `json`, `jsonl`, `csv`, `tsv`, and `env`.
- Pipe-friendly CLI with stdin/file/recursive traversal, `--verify`/`--check`, `--fail-on`, `--in-place` atomic rewrites, `--report`, `--report-json`, `--map-out`, `--restore`, `--config`, `--allow`, `--category`, `--disable-category`, `--disable-rule`, and `--list-rules`.
- Python library API (`Redactor`, `RedactionConfig`, `RedactionResult`, `Report`, `Finding`, `Rule`, `scrub_text`, `scrub_json`, `load_config`, `save_map`, `load_map`, `restore_text`, `list_rules`).
- Safe reporting guarantee: `Finding`, `Report`, and CLI verification output never include raw secret values.
- Repository scaffolding: `.pre-commit-hooks.yaml`, GitHub Actions CI matrix (Python 3.10–3.13 on Linux and Windows), issue templates, Apache-2.0 `LICENSE`, and synthetic `examples/`.
