# Contributing to reproscrub

Thank you for helping make bug reports and log sharing safer.

## Local setup

`reproscrub` has **zero runtime and test dependencies** — it runs entirely on the Python 3.10+ standard library.

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell 5.1:
.venv\Scripts\Activate.ps1

pip install --no-build-isolation --no-deps --editable .
```

Run the test suite:

```bash
python -m unittest discover -s tests -v
```

Run a quick CLI smoke check:

```bash
python -m reproscrub --list-rules
python -m reproscrub examples/sample_app.log --report
```

## Adding or changing a detector

Detectors live in `src/reproscrub/detectors.py`. Keep these safety rules in mind:

1. **Avoid ReDoS:** Never use nested quantifiers (such as `(a+)+`) or unbounded ambiguous alternations. Keep quantifiers bounded where practical and prefer explicit character classes.
2. **Minimize false positives:** Test against common non-secrets — UUIDs, git commit SHAs, semver strings, ISO timestamps, URL paths, CSS tokens, and already-redacted placeholders like `<TOKEN_1>`.
3. **Use synthetic fixtures only:** Never commit real keys, tokens, emails, phones, or production logs in tests or examples. Use RFC 5737 IPs (`203.0.113.x`, `198.51.100.x`, `192.0.2.x`), RFC 3849 IPv6 (`2001:db8::/32`), `example.com`/`.org`/`.net`, and clearly marked `FAKE` values.
4. **Add both positive and negative tests:** Every detector change must include true-positive tests (matching real shapes), false-positive tests (ensuring lookalikes stay untouched), and verification that reports/findings never leak raw secret values.
5. **Preserve overlap determinism:** Check rule priority so specific detectors (e.g. `jwt`, `credentialed_url`, `bearer_token`) beat broader fallbacks (e.g. `kv_secret`, `high_entropy_secret`).

## Code style

- Target Python `>=3.10` with modern type annotations (`from __future__ import annotations`, `X | Y`, `tuple[...]`).
- Keep changes stdlib-only — do not add third-party runtime dependencies.
- Use LF line endings (configured in `.gitattributes`).
- Keep functions small, clear, and well-documented with concise docstrings.
- Ensure cross-platform compatibility (Linux, macOS, and Windows PowerShell 5.1).

## Pull request checklist

- [ ] Tests pass: `python -m unittest discover -s tests -v`
- [ ] CLI smoke check works (`--list-rules` and `--verify` on synthetic clean input)
- [ ] New/changed detectors include both true-positive and false-positive tests
- [ ] No real secrets, PII, or `--map-out` files anywhere in the diff
- [ ] Docs and `CHANGELOG.md` updated if CLI flags, config keys, or public API changed
