---
name: Bug report
description: Report a bug, false positive, or missed secret/PII pattern
title: "[Bug]: "
labels: ["bug"]
---

> **Important:** Do **not** paste real secrets, API keys, passwords, tokens, or personal data into this issue.
> Scrub any logs, JSON payloads, or config snippets first with `reproscrub`:
>
> ```bash
> reproscrub your-file.log
> ```
>
> Or on Windows PowerShell 5.1:
>
> ```powershell
> Get-Content your-file.log -Raw | reproscrub
> ```
>
> If reporting a missed detector, replace the secret with a **synthetic** value that has the same shape.

### Summary

A clear description of what went wrong.

### Expected behavior

What you expected `reproscrub` to output or exit with.

### Actual behavior

What happened instead (include exit code if relevant).

### Minimal reproduction

Command and **scrubbed or synthetic** input:

```text
# Command:

# Input (synthetic/scrubbed):

# Output:
```

### Environment

- `reproscrub` version (`reproscrub --version`):
- Python version (`python --version`):
- OS / shell (e.g. Linux bash, macOS zsh, Windows PowerShell 5.1):
- Input format (`--format`):
