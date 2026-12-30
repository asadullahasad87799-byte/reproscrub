"""Core deterministic redaction engine, config/map I/O, and file traversal."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterator, Sequence
import hashlib
import hmac
import json
import os
from pathlib import Path
import re

from .detectors import SpanMatch, compile_custom_rules, find_matches
from .formats import scrub_json_object, scrub_with_format
from .models import (
    DEFAULT_CATEGORIES,
    VALID_MODES,
    Finding,
    RedactionConfig,
    RedactionResult,
    Report,
)

DEFAULT_EXCLUDE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".tox",
        ".nox",
    }
)

_BINARY_SAMPLE_SIZE = 8192
_HASH_DEFAULT_LEN = 8
_HASH_MAX_LEN = 64

_ALLOWED_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "mode",
        "enabled_categories",
        "disabled_rules",
        "enabled_optional_rules",
        "custom_rules",
        "allowlist_values",
        "allowlist_patterns",
        "sensitive_keys",
        "preserve_domains",
        "preserve_rfc1918",
        "hash_salt",
        "min_secret_entropy",
        "max_file_bytes",
        "template",
        "store_map",
    }
)

_NON_DIGITS_RE = re.compile(r"\D")
_PLACEHOLDER_TOKEN_RE = re.compile(r"^<[A-Z][A-Z0-9_]*>$")


class BinaryFileError(ValueError):
    """Raised when a target file appears to be binary or non-UTF-8."""


def is_binary_bytes(sample: bytes) -> bool:
    """Return True if the leading sample bytes contain a NUL byte."""
    return b"\x00" in sample[:_BINARY_SAMPLE_SIZE]


def _build_line_starts(text: str) -> list[int]:
    """Return 0-based start offsets for every line in text."""
    starts = [0]
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


def _offset_to_line_col(
    offset: int,
    line_starts: list[int],
    line_offset: int,
) -> tuple[int, int]:
    """Convert a 0-based character offset into 1-based (line, column)."""
    idx = bisect_right(line_starts, offset) - 1
    line = line_offset + idx + 1
    col = offset - line_starts[idx] + 1
    return line, col


def _safe_mask(value: str, label: str) -> str:
    """Produce a safe partial mask that avoids leaking sensitive material."""
    upper_label = label.upper()
    if upper_label in ("PRIVATE_KEY", "CREDENTIAL"):
        return f"[REDACTED:{upper_label}]"
    if "BEGIN " in value and "PRIVATE KEY" in value:
        return "[REDACTED:PRIVATE_KEY]"

    if upper_label in ("EMAIL",):
        if "@" in value:
            local, _, domain = value.rpartition("@")
            masked_local = f"{local[0]}***" if len(local) >= 2 else "***"
            return f"{masked_local}@{domain}"
        return f"{value[0]}***" if len(value) >= 2 else "***"

    if upper_label in ("IP", "IPV4", "IPV6"):
        if "." in value:
            parts = value.split(".")
            if len(parts) == 4:
                return f"{parts[0]}.{parts[1]}.xxx.xxx"
        return "[MASKED:IP]"

    if upper_label in ("CARD", "CREDIT_CARD"):
        digits = _NON_DIGITS_RE.sub("", value)
        if len(digits) >= 4:
            return f"****-****-****-{digits[-4:]}"
        return "****"

    if upper_label == "SSN":
        digits = _NON_DIGITS_RE.sub("", value)
        if len(digits) == 9:
            return f"***-**-{digits[-4:]}"
        return "***-**-****"

    if upper_label == "PHONE":
        digits = _NON_DIGITS_RE.sub("", value)
        if len(digits) >= 4:
            return f"***-***-{digits[-4:]}"
        return "****"

    return f"[MASKED:{upper_label}]"


class Redactor:
    """Stateful deterministic PII and secret redactor.

    Reuses the same replacement token whenever the same raw sensitive value
    appears across lines, structured fields, or multiple files in a session.
    """

    def __init__(self, config: RedactionConfig | None = None) -> None:
        self.config: RedactionConfig = config if config is not None else RedactionConfig()
        self._compiled_custom = compile_custom_rules(self.config.custom_rules)
        self._allowlist_regexes = tuple(
            re.compile(pattern) for pattern in self.config.allowlist_patterns
        )
        self._value_to_token: dict[tuple[str, str], str] = {}
        self._reverse_map: dict[str, str] = {}
        self._counters: dict[str, int] = {}
        self._seen_values_all: set[tuple[str, str]] = set()
        self._report: Report = Report()
        self._active_report: Report | None = None
        self._active_seen: set[tuple[str, str]] | None = None

    def _is_allowlisted(self, value: str) -> bool:
        if value in self.config.allowlist_values:
            return True
        return any(regex.search(value) for regex in self._allowlist_regexes)

    def _compute_digest(self, value: str) -> str:
        raw_bytes = value.encode("utf-8")
        if self.config.hash_salt:
            return hmac.new(
                self.config.hash_salt.encode("utf-8"),
                raw_bytes,
                hashlib.sha256,
            ).hexdigest()
        return hashlib.sha256(raw_bytes).hexdigest()

    def _next_placeholder(self, label: str) -> str:
        next_num = self._counters.get(label, 0) + 1
        self._counters[label] = next_num
        token = self.config.template.format(LABEL=label, N=next_num)
        if self.config.store_map and token in self._reverse_map:
            if "{N}" not in self.config.template:
                raise ValueError(
                    "Cannot generate unique reversible placeholders when template omits '{N}'."
                )
            while token in self._reverse_map:
                next_num += 1
                self._counters[label] = next_num
                token = self.config.template.format(LABEL=label, N=next_num)
        return token

    def _assign_replacement(self, value: str, label: str) -> str:
        cache_key = (label.upper(), value)
        cached = self._value_to_token.get(cache_key)
        if cached is not None:
            return cached

        mode = self.config.mode
        if mode == "placeholder":
            token = self._next_placeholder(label)
        elif mode == "redact":
            token = f"[REDACTED:{label}]"
        elif mode == "mask":
            token = _safe_mask(value, label)
        elif mode == "hash":
            digest = self._compute_digest(value)
            length = _HASH_DEFAULT_LEN
            token = f"<{label}_{digest[:length]}>"
            while (
                token in self._reverse_map
                and self._reverse_map[token] != value
                and length < _HASH_MAX_LEN
            ):
                length = min(length + 4, _HASH_MAX_LEN)
                token = f"<{label}_{digest[:length]}>"
        else:  # pragma: no cover - guarded by RedactionConfig.__post_init__
            raise ValueError(f"Unsupported redaction mode: {mode!r}")

        self._value_to_token[cache_key] = token
        if self.config.store_map and mode in ("placeholder", "hash"):
            self._reverse_map[token] = value
        return token

    def _finding_label(self, replacement: str, label: str) -> str:
        """Return a secret-free placeholder string for Finding/Report."""
        upper_label = label.upper()
        if self.config.mode == "mask":
            return f"[MASKED:{upper_label}]"
        if self.config.mode == "hash" and not self.config.hash_salt:
            return f"[HASHED:{upper_label}]"
        return replacement

    def _record_redaction(
        self,
        *,
        raw_value: str,
        rule_id: str,
        category: str,
        placeholder_label: str,
        severity: str,
        source: str,
        line: int,
        column: int,
        key_path: str | None,
    ) -> str:
        replacement = self._assign_replacement(raw_value, placeholder_label)
        finding = Finding(
            rule_id=rule_id,
            category=category,
            severity=severity,
            line=line,
            column=column,
            placeholder=self._finding_label(replacement, placeholder_label),
            source=source,
            key_path=key_path,
        )

        seen_key = (placeholder_label.upper(), raw_value)
        self._seen_values_all.add(seen_key)
        self._report.add_finding(finding)
        self._report.unique_values = len(self._seen_values_all)

        if self._active_report is not None and self._active_seen is not None:
            self._active_seen.add(seen_key)
            self._active_report.add_finding(finding)
            self._active_report.unique_values = len(self._active_seen)

        return replacement

    def _scrub_plain_callback(
        self,
        text: str,
        source: str,
        line_offset: int,
        key_path: str | None,
    ) -> str:
        if not text:
            return text
        matches: list[SpanMatch] = find_matches(text, self.config, self._compiled_custom)
        if not matches:
            return text

        line_starts = _build_line_starts(text)
        parts: list[str] = []
        cursor = 0

        for match in matches:
            if match.start > cursor:
                parts.append(text[cursor : match.start])
            line, column = _offset_to_line_col(match.start, line_starts, line_offset)
            replacement = self._record_redaction(
                raw_value=match.value,
                rule_id=match.rule.id,
                category=match.rule.category,
                placeholder_label=match.rule.placeholder,
                severity=match.rule.severity,
                source=source,
                line=line,
                column=column,
                key_path=key_path,
            )
            parts.append(replacement)
            cursor = match.end

        if cursor < len(text):
            parts.append(text[cursor:])
        return "".join(parts)

    def _redact_sensitive_callback(
        self,
        value: str,
        rule_id: str,
        category: str,
        placeholder: str,
        severity: str,
        source: str,
        line: int,
        key_path: str | None,
    ) -> str:
        if not value or _PLACEHOLDER_TOKEN_RE.match(value):
            return value
        if category not in self.config.enabled_categories:
            return value
        if rule_id in self.config.disabled_rules:
            return value
        if self._is_allowlisted(value):
            return value

        if (
            self.config.preserve_domains
            and placeholder.upper() == "EMAIL"
            and "@" in value
        ):
            local, at_sep, domain = value.rpartition("@")
            if not local or _PLACEHOLDER_TOKEN_RE.match(local):
                return value
            if self._is_allowlisted(local):
                return value
            replacement = self._record_redaction(
                raw_value=local,
                rule_id=rule_id,
                category=category,
                placeholder_label=placeholder,
                severity=severity,
                source=source,
                line=line,
                column=0,
                key_path=key_path,
            )
            return f"{replacement}{at_sep}{domain}"

        return self._record_redaction(
            raw_value=value,
            rule_id=rule_id,
            category=category,
            placeholder_label=placeholder,
            severity=severity,
            source=source,
            line=line,
            column=0,
            key_path=key_path,
        )

    def scrub_with_result(
        self,
        text: str,
        *,
        fmt: str = "auto",
        source: str = "<stdin>",
        filename: str | None = None,
    ) -> RedactionResult:
        """Scrub text and return redacted output alongside a per-call report."""
        call_report = Report()
        call_seen: set[tuple[str, str]] = set()
        prev_report = self._active_report
        prev_seen = self._active_seen
        self._active_report = call_report
        self._active_seen = call_seen
        try:
            scrubbed = scrub_with_format(
                text,
                fmt,
                self.config,
                scrub_plain=self._scrub_plain_callback,
                redact_sensitive=self._redact_sensitive_callback,
                source=source,
                filename=filename,
            )
        finally:
            self._active_report = prev_report
            self._active_seen = prev_seen

        mapping = dict(self._reverse_map) if self.config.store_map else None
        return RedactionResult(text=scrubbed, report=call_report, mapping=mapping)

    def scrub(
        self,
        text: str,
        *,
        fmt: str = "auto",
        source: str = "<stdin>",
        filename: str | None = None,
    ) -> str:
        """Scrub text and return only the redacted string."""
        return self.scrub_with_result(
            text,
            fmt=fmt,
            source=source,
            filename=filename,
        ).text

    def scrub_object(self, data: object, *, source: str = "<object>") -> object:
        """Scrub a decoded JSON-compatible Python object recursively."""
        return scrub_json_object(
            data,
            self.config,
            scrub_plain=self._scrub_plain_callback,
            redact_sensitive=self._redact_sensitive_callback,
            source=source,
            key_path="$",
            line_offset=0,
        )

    def scrub_file(
        self,
        path: str | Path,
        *,
        fmt: str = "auto",
    ) -> RedactionResult:
        """Scrub a UTF-8 text file, preserving original line endings and BOM.

        Raises:
            ValueError: If the file exceeds ``config.max_file_bytes``.
            BinaryFileError: If the file contains NUL bytes or invalid UTF-8.
        """
        file_path = Path(path)
        size = file_path.stat().st_size
        if size > self.config.max_file_bytes:
            raise ValueError(
                f"File exceeds max_file_bytes ({self.config.max_file_bytes}): {file_path}"
            )

        raw = file_path.read_bytes()
        if b"\x00" in raw:
            self._report.skipped_binary += 1
            raise BinaryFileError(f"Skipping binary file: {file_path}")

        try:
            original = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            self._report.skipped_binary += 1
            raise BinaryFileError(f"Skipping non-UTF-8 file: {file_path}") from exc

        has_bom = original.startswith("\ufeff")
        body = original[1:] if has_bom else original

        result = self.scrub_with_result(
            body,
            fmt=fmt,
            source=str(file_path),
            filename=file_path.name,
        )
        if has_bom:
            result.text = "\ufeff" + result.text

        self._report.files_scanned += 1
        result.report.files_scanned = 1
        if result.text != original:
            self._report.files_changed += 1
            result.report.files_changed = 1

        return result

    def get_report(self) -> Report:
        """Return the cumulative session report (never contains raw secrets)."""
        return self._report

    def export_map(self) -> dict[str, str]:
        """Return a copy of the reversible replacement map.

        Raises:
            ValueError: If ``config.store_map`` is False.
        """
        if not self.config.store_map:
            raise ValueError("Cannot export map when store_map is False.")
        return dict(self._reverse_map)

    def reset(self) -> None:
        """Clear all accumulated mapping state, counters, and cumulative report."""
        self._value_to_token.clear()
        self._reverse_map.clear()
        self._counters.clear()
        self._seen_values_all.clear()
        self._report = Report()


def scrub_text(
    text: str,
    *,
    config: RedactionConfig | None = None,
    fmt: str = "auto",
    source: str = "<stdin>",
) -> str:
    """One-shot helper to scrub a string using a fresh Redactor."""
    return Redactor(config).scrub(text, fmt=fmt, source=source)


def scrub_json(
    data: object,
    *,
    config: RedactionConfig | None = None,
) -> object:
    """One-shot helper to scrub a decoded JSON-like object using a fresh Redactor."""
    return Redactor(config).scrub_object(data)


def _require_str_list(data: dict[str, object], key: str) -> list[str]:
    value = data[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(f"Config field {key!r} must be a list of strings.")
    return value


def _require_bool(data: dict[str, object], key: str) -> bool:
    value = data[key]
    if not isinstance(value, bool):
        raise ValueError(f"Config field {key!r} must be a boolean.")
    return value


def load_config(path: str | Path) -> RedactionConfig:
    """Load and strictly validate a JSON configuration file."""
    config_path = Path(path)
    try:
        raw_text = config_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValueError(f"Unable to read config file {config_path}: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in config file {config_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Config file must contain a JSON object at the top level.")

    unknown = sorted(set(data.keys()) - _ALLOWED_CONFIG_KEYS)
    if unknown:
        raise ValueError(f"Unknown config key(s): {', '.join(unknown)}")

    kwargs: dict[str, object] = {}

    if "mode" in data:
        mode = data["mode"]
        if not isinstance(mode, str) or mode not in VALID_MODES:
            raise ValueError(
                f"Config field 'mode' must be one of {VALID_MODES}."
            )
        kwargs["mode"] = mode

    if "enabled_categories" in data:
        kwargs["enabled_categories"] = frozenset(
            _require_str_list(data, "enabled_categories")
        )
    else:
        kwargs["enabled_categories"] = DEFAULT_CATEGORIES

    for set_key in ("disabled_rules", "enabled_optional_rules", "allowlist_values", "sensitive_keys"):
        if set_key in data:
            kwargs[set_key] = frozenset(_require_str_list(data, set_key))

    if "allowlist_patterns" in data:
        patterns = tuple(_require_str_list(data, "allowlist_patterns"))
        for pattern in patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex in 'allowlist_patterns': {exc}") from exc
        kwargs["allowlist_patterns"] = patterns

    if "custom_rules" in data:
        raw_rules = data["custom_rules"]
        if not isinstance(raw_rules, list):
            raise ValueError("Config field 'custom_rules' must be a list of objects.")
        validated_rules: list[dict[str, str]] = []
        for idx, entry in enumerate(raw_rules):
            if not isinstance(entry, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in entry.items()
            ):
                raise ValueError(
                    f"Config field 'custom_rules[{idx}]' must be an object mapping strings to strings."
                )
            validated_rules.append(dict(entry))
        rules_tuple = tuple(validated_rules)
        compile_custom_rules(rules_tuple)
        kwargs["custom_rules"] = rules_tuple

    for bool_key in ("preserve_domains", "preserve_rfc1918", "store_map"):
        if bool_key in data:
            kwargs[bool_key] = _require_bool(data, bool_key)

    if "hash_salt" in data:
        salt = data["hash_salt"]
        if salt is not None and not isinstance(salt, str):
            raise ValueError("Config field 'hash_salt' must be a string or null.")
        kwargs["hash_salt"] = salt

    if "min_secret_entropy" in data:
        entropy = data["min_secret_entropy"]
        if isinstance(entropy, bool) or not isinstance(entropy, (int, float)):
            raise ValueError("Config field 'min_secret_entropy' must be a number.")
        if entropy < 0:
            raise ValueError("Config field 'min_secret_entropy' must be non-negative.")
        kwargs["min_secret_entropy"] = float(entropy)

    if "max_file_bytes" in data:
        max_bytes = data["max_file_bytes"]
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise ValueError("Config field 'max_file_bytes' must be an integer.")
        if max_bytes <= 0:
            raise ValueError("Config field 'max_file_bytes' must be positive.")
        kwargs["max_file_bytes"] = max_bytes

    if "template" in data:
        template = data["template"]
        if not isinstance(template, str):
            raise ValueError("Config field 'template' must be a string.")
        kwargs["template"] = template

    return RedactionConfig(**kwargs)


def save_map(mapping: dict[str, str], path: str | Path) -> None:
    """Write a reversible placeholder map as UTF-8 JSON with restricted permissions."""
    if not isinstance(mapping, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in mapping.items()
    ):
        raise ValueError("Mapping must be a dict mapping strings to strings.")

    target = Path(path)
    if target.is_symlink():
        raise ValueError(f"Refusing to write map to symlink: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(mapping, indent=2, ensure_ascii=False) + "\n"

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags, 0o600)
    except OSError as exc:
        if target.is_symlink():
            raise ValueError(f"Refusing to write map to symlink: {target}") from exc
        raise
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(payload)

    if os.name != "nt":
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass


def load_map(path: str | Path) -> dict[str, str]:
    """Load and validate a reversible placeholder map JSON file."""
    map_path = Path(path)
    try:
        raw_text = map_path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValueError(f"Unable to read map file {map_path}: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in map file {map_path}: {exc}") from exc

    if not isinstance(data, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in data.items()
    ):
        raise ValueError("Map file must contain a JSON object mapping strings to strings.")

    return dict(data)


def restore_text(text: str, mapping: dict[str, str]) -> str:
    """Restore redacted placeholders in a single pass (longest keys first)."""
    if not text or not mapping:
        return text

    sorted_keys = sorted(mapping.keys(), key=len, reverse=True)
    pattern = re.compile("|".join(re.escape(key) for key in sorted_keys))
    return pattern.sub(lambda match: mapping[match.group(0)], text)


def iter_target_files(
    paths: Sequence[Path],
    *,
    recursive: bool = False,
    exclude_dirs: frozenset[str] = DEFAULT_EXCLUDE_DIRS,
) -> Iterator[Path]:
    """Yield deduplicated file paths from explicit files and optional directories.

    Raises:
        FileNotFoundError: If an explicit path does not exist.
        ValueError: If a directory is provided while ``recursive`` is False.
    """
    seen: set[Path] = set()

    for raw_path in paths:
        target = Path(raw_path)
        if not target.exists():
            raise FileNotFoundError(f"Path not found: {target}")

        if target.is_file():
            resolved = target.resolve()
            if resolved not in seen:
                seen.add(resolved)
                yield target
            continue

        if target.is_dir():
            if not recursive:
                raise ValueError(
                    f"Directory passed without recursive mode (-r/--recursive): {target}"
                )
            for dirpath, dirnames, filenames in os.walk(target):
                dirnames[:] = sorted(d for d in dirnames if d not in exclude_dirs)
                base = Path(dirpath)
                for filename in sorted(filenames):
                    candidate = base / filename
                    if not candidate.is_file():
                        continue
                    try:
                        resolved = candidate.resolve()
                    except OSError:
                        continue
                    if resolved not in seen:
                        seen.add(resolved)
                        yield candidate
