# reproscrub

Zero-dependency, offline Python 3.10+ deterministic PII and secret redactor for bug reports, logs, structured payloads, and AI prompts.

`reproscrub` replaces secrets and personal data with **consistent cross-line pseudonyms** (`<EMAIL_1>`, `<IP_1>`, `<TOKEN_1>`) so you can safely share stack traces, API payloads, and `.env` files in GitHub issues, Slack, or LLM prompts **without breaking correlation**.

- **Zero runtime dependencies** — Python standard library only (`>=3.10`).
- **100% offline** — no telemetry, no network calls, no API keys required.
- **Deterministic** — the same value always maps to the same placeholder within a run (or salted truncated hash across runs).
- **Structure-aware** — handles `text`, `json`, `jsonl`, `csv`, `tsv`, and `env`.
- **Safe reporting** — findings and reports never store or print raw secret values.
- **License** — Apache-2.0.

## Before and after

Input (`examples/sample_app.log` — synthetic data only):

```text
2026-01-15T09:12:01Z INFO  auth: login succeeded user=alice.dev@example.com ip=203.0.113.42 internal_ip=10.0.1.24 tenant=CUST-004219
2026-01-15T09:12:02Z DEBUG http: Authorization: Bearer fake-example-bearer-token-0001
2026-01-15T09:12:05Z WARN  db: retrying postgres://app_user:FAKE_DB_PASS_EXAMPLE@db.example.internal:5432/orders (attempt 2/3)
2026-01-15T09:12:06Z ERROR billing: charge failed user=alice.dev@example.com ip=203.0.113.42 card=4111-1111-1111-1111 ssn=123-45-6789
2026-01-15T09:12:07Z INFO  audit: notified bob.ops@example.org from=198.51.100.17 alt_phone=(415) 555-0192
```

Run `reproscrub examples/sample_app.log`:

```text
2026-01-15T09:12:01Z INFO  auth: login succeeded user=<EMAIL_1> ip=<IP_1> internal_ip=<IP_2> tenant=CUST-004219
2026-01-15T09:12:02Z DEBUG http: Authorization: Bearer <TOKEN_1>
2026-01-15T09:12:05Z WARN  db: retrying postgres://<CREDENTIAL_1>@db.example.internal:5432/orders (attempt 2/3)
2026-01-15T09:12:06Z ERROR billing: charge failed user=<EMAIL_1> ip=<IP_1> card=<CARD_1> ssn=<SSN_1>
2026-01-15T09:12:07Z INFO  audit: notified <EMAIL_2> from=<IP_3> alt_phone=<PHONE_1>
```

Notice `alice.dev@example.com` is `<EMAIL_1>` on both lines, `203.0.113.42` is `<IP_1>` on both lines, and `bob.ops@example.org` becomes `<EMAIL_2>` — debugging flow stays intact. (Add `--config examples/custom_rules.example.json` to also redact `CUST-004219` as `<CUSTOMER_ID_1>` and preserve `10.0.1.24`.)

## Install

From a local checkout:

```bash
pip install .
```

For local development (editable install):

```bash
pip install --editable .
```

To build a wheel locally:

```bash
python -m pip install build
python -m build
pip install dist/reproscrub-1.0.0-py3-none-any.whl
```

> **Note:** `reproscrub` is not yet published to PyPI; install from source or a locally built wheel for now. Once published, replace `YOUR_USERNAME` in repository URLs with your GitHub username or organization.

You can also invoke it without installing the entry script:

```bash
PYTHONPATH=src python -m reproscrub --list-rules
```

## CLI usage recipes

### Pipe from stdin

**Bash / macOS / Linux:**

```bash
cat examples/sample_app.log | reproscrub
cat examples/sample_payload.json | reproscrub --format json --report
```

**Windows PowerShell 5.1:**

```powershell
Get-Content examples\sample_app.log -Raw | reproscrub
Get-Content examples\sample_payload.json -Raw | reproscrub --format json --report
```

### Choose a redaction mode

```bash
# Default consistent pseudonyms (<EMAIL_1>, <TOKEN_1>)
reproscrub examples/sample_app.log --mode placeholder

# Explicit static redaction markers ([REDACTED:EMAIL], [REDACTED:TOKEN])
reproscrub examples/sample_app.log --mode redact

# Minimal partial masking (e.g. a***@example.com, ****-****-****-1111)
reproscrub examples/sample_app.log --mode mask

# Deterministic truncated HMAC-SHA256 for cross-run correlation (always pass --hash-salt for low-entropy values like SSN/CVV/phone)
reproscrub examples/sample_app.log --mode hash --hash-salt "team-run-seed"
```

### Verify clean files in CI or scripts

Exit code is `0` when clean and `1` when findings exist (no raw secrets are printed):

```bash
reproscrub --verify examples/sample_app.log
reproscrub --verify --recursive ./fixtures
reproscrub --fail-on critical examples/sample_payload.json
```

### Rewrite files in place

```bash
reproscrub --in-place ./logs/app.log
reproscrub --in-place --recursive ./bug-bundle
```

Files with no changes are left untouched, and binary files are skipped safely with a warning on `stderr`.

### Inspect findings and JSON reports

```bash
reproscrub examples/sample_app.log --report
reproscrub examples/sample_app.log --report-json report.json
reproscrub examples/sample_app.log --report-json -   # write JSON report to stderr
```

### Save a reversible map and restore locally

```bash
# Scrub and save local mapping (only valid for reversible modes: placeholder / hash)
reproscrub examples/sample_app.log --map-out local.map.json -o scrubbed.log

# Restore original values locally later
reproscrub --restore local.map.json scrubbed.log -o restored.log
```

> **Warning:** `--map-out` files contain your original unredacted secrets and PII. Never commit, upload, or paste them. `.gitignore` ignores `*.map.json` by default.

### Custom rules, allowlists, and tuning

```bash
reproscrub examples/sample_app.log --config examples/custom_rules.example.json
reproscrub examples/sample_app.log --preserve-domains --preserve-rfc1918
reproscrub examples/sample_app.log --allow oncall@example.net --disable-rule ipv6
reproscrub examples/sample_app.log --enable-high-entropy
# Override boolean options set in --config:
#   --no-preserve-domains  --no-preserve-rfc1918  --disable-high-entropy
reproscrub --list-rules
```

## Supported formats

| Format | Flag / Detection | Behavior |
| --- | --- | --- |
| `text` | `--format text` (default fallback) | Line- and span-level detection for secrets, credentials, PII, cards, and IPs. |
| `json` | `--format json` or `.json` / valid JSON | Walks nested objects and arrays, redacts sensitive keys (e.g. `password`, `authorization`, `cookie`, `api_key`, `ssn`), and scans non-sensitive string values. Falls back to `text` on invalid JSON. |
| `jsonl` | `--format jsonl` or `.jsonl` / `.ndjson` | Processes each JSON line independently while preserving line endings and 1-based line numbers for findings. |
| `csv` | `--format csv` or `.csv` | Treats row 0 as headers, redacts cells in sensitive columns, scans remaining cells, and keeps valid CSV escaping. |
| `tsv` | `--format tsv` or `.tsv` | Same header-aware behavior as `csv` using tab delimiters. |
| `env` | `--format env` or `.env` / `.env.*` | Preserves comments (including inline comments verbatim), blank lines, `export ` prefixes, and quote styles while redacting sensitive keys and embedded secrets. |

Use `--format auto` (the default) to detect by filename extension or content sniffing.

## Python library API

```python
from reproscrub import (
    RedactionConfig,
    Redactor,
    restore_text,
    scrub_json,
    scrub_text,
)

# One-shot text scrubbing
clean = scrub_text("login user=alice.dev@example.com ip=203.0.113.42")
print(clean)
# -> login user=<EMAIL_1> ip=<IP_1>

# Structure-aware JSON object scrubbing
payload = {
    "user": {"email": "alice.dev@example.com"},
    "headers": {"authorization": "Bearer fake-example-bearer-token-0001"},
    "password": "FAKE_DEMO_PASSWORD_123",
}
print(scrub_json(payload))

# Stateful session with consistent placeholders, report, and local reversal
config = RedactionConfig(
    mode="placeholder",
    preserve_rfc1918=True,
    store_map=True,
)
redactor = Redactor(config)
result = redactor.scrub_with_result(
    "user=alice.dev@example.com host=10.0.1.24 retry=alice.dev@example.com",
    source="app.log",
)
print(result.text)
# -> user=<EMAIL_1> host=10.0.1.24 retry=<EMAIL_1>
print(result.report.format_text())

mapping = redactor.export_map()
assert restore_text(result.text, mapping).startswith("user=alice.dev@example.com")
```

## Adopt in your OSS project

### Pre-commit hook

Add to `.pre-commit-config.yaml` (replace `YOUR_USERNAME` with your GitHub username or organization once published):

```yaml
repos:
  - repo: https://github.com/YOUR_USERNAME/reproscrub
    rev: v1.0.0
    hooks:
      - id: reproscrub-verify
```

### GitHub issue template snippet

Paste this callout near the top of `.github/ISSUE_TEMPLATE/bug_report.md`:

```markdown
> **Before pasting logs:** please scrub secrets and personal data locally with
> [`reproscrub`](https://github.com/YOUR_USERNAME/reproscrub):
>
> ```bash
> reproscrub app.log
> ```
```

## Security and limitations

`reproscrub` uses deterministic regexes, structural key matching, and algorithmic checks (such as Luhn validation and optional Shannon entropy). It is designed as **defense-in-depth**, not a formal DLP guarantee:

- Novel secret formats, unlabelled internal tokens, and free-form prose PII (names, addresses, medical details) may not be caught automatically.
- Heuristic detectors can occasionally produce false positives; use `--allow`, `--disable-rule`, or `--config` to tune them.
- Always review output manually before publishing logs derived from production systems.
- Never commit or share `--map-out` files.

See [SECURITY.md](SECURITY.md) for the full security model and vulnerability reporting instructions.

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Licensed under the [Apache License 2.0](LICENSE).
