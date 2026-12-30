"""Structure-aware format detection and scrubbing for reproscrub."""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import TypeAlias

from .detectors import classify_sensitive_key, is_private_or_loopback_ipv4
from .models import RedactionConfig

SUPPORTED_FORMATS: tuple[str, ...] = (
    "auto",
    "text",
    "json",
    "jsonl",
    "csv",
    "tsv",
    "env",
)

ScrubPlainFn: TypeAlias = Callable[[str, str, int, str | None], str]
RedactSensitiveFn: TypeAlias = Callable[
    [str, str, str, str, str, str, int, str | None], str
]

_PLACEHOLDER_RE = re.compile(
    r"^(?:<[A-Z][A-Z0-9_]*_[0-9A-Fa-f]+>|\[REDACTED(?:[:_][A-Z0-9_]+)?\])$"
)
_ENV_REF_RE = re.compile(
    r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*(?::[-?+][^}]*)?\}|\$[A-Za-z_][A-Za-z0-9_]*)$"
)
_ENV_ASSIGN_RE = re.compile(
    r"^(?P<prefix>[ \t]*(?:export[ \t]+)?)"
    r"(?P<key>[A-Za-z_][A-Za-z0-9_]*)"
    r"(?P<eq>[ \t]*=[ \t]*)"
    r"(?P<rest>.*)$"
)
_ENV_SNIFF_STRICT_SINGLE_RE = re.compile(
    r"^(?:export[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*=.*|[A-Z_][A-Z0-9_]*=.*)$"
)
_SIMPLE_JSON_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_CSV_HEADER_TOKEN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_ -]{0,30}$")
_CAMEL_BOUNDARY_1_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_BOUNDARY_2_RE = re.compile(r"([a-z0-9])([A-Z])")

# Keys whose numeric JSON values (e.g. {"cvv": 421, "pin": 1234}) should be
# redacted rather than left untouched as generic numbers.
_NUMERIC_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "cvv",
        "cvc",
        "cvv2",
        "cvc2",
        "pin",
        "passcode",
        "otp",
        "totp",
        "ssn",
        "social_security",
        "social_security_number",
        "credit_card",
        "card_number",
        "pan",
        "account_number",
        "routing_number",
        "tax_id",
        "phone",
        "phone_number",
        "mobile",
        "password",
        "passwords",
        "pass",
        "secret",
        "secrets",
        "token",
        "tokens",
        "api_key",
        "api_keys",
        "api_secret",
        "access_token",
        "auth_token",
    }
)


def _normalize_key(key: str) -> str:
    s = key.strip()
    s = _CAMEL_BOUNDARY_1_RE.sub(r"\1_\2", s)
    s = _CAMEL_BOUNDARY_2_RE.sub(r"\1_\2", s)
    return re.sub(r"[\s-]+", "_", s.lower())


def _is_skippable_value(value: str) -> bool:
    """Return True for empty values, existing placeholders, or env refs."""
    stripped = value.strip()
    if not stripped:
        return True
    if _PLACEHOLDER_RE.match(stripped):
        return True
    if _ENV_REF_RE.match(stripped):
        return True
    return False


def _is_rule_enabled(
    rule_id: str,
    category: str,
    config: RedactionConfig,
) -> bool:
    return (
        category in config.enabled_categories
        and rule_id not in config.disabled_rules
    )


def _apply_sensitive_value(
    value: str,
    classification: tuple[str, str, str, str],
    config: RedactionConfig,
    *,
    redact_sensitive: RedactSensitiveFn,
    source: str,
    line: int,
    key_path: str | None,
) -> str:
    """Redact a sensitive value directly while honoring preserve_* flags."""
    if _is_skippable_value(value):
        return value

    rule_id, category, placeholder, severity = classification

    if rule_id == "sensitive_email" and config.preserve_domains and "@" in value:
        local, sep, domain = value.rpartition("@")
        if not local.strip() or _is_skippable_value(local):
            return value
        redacted_local = redact_sensitive(
            local,
            rule_id,
            category,
            placeholder,
            severity,
            source,
            line,
            key_path,
        )
        return f"{redacted_local}{sep}{domain}"

    if rule_id == "sensitive_ip" and config.preserve_rfc1918:
        if is_private_or_loopback_ipv4(value.strip()):
            return value

    return redact_sensitive(
        value,
        rule_id,
        category,
        placeholder,
        severity,
        source,
        line,
        key_path,
    )


def _extension_format(filename: str | None) -> str | None:
    if not filename:
        return None
    path = Path(filename)
    name = path.name.lower()
    suffix = path.suffix.lower()
    if name == ".env" or name.startswith(".env.") or suffix == ".env":
        return "env"
    if suffix == ".json":
        return "json"
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    if suffix == ".csv":
        return "csv"
    if suffix == ".tsv":
        return "tsv"
    return None


def _looks_like_json_container(text: str) -> bool:
    stripped = text.strip()
    if len(stripped) < 2:
        return False
    if not (
        (stripped[0] == "{" and stripped[-1] == "}")
        or (stripped[0] == "[" and stripped[-1] == "]")
    ):
        return False
    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        return False
    return isinstance(parsed, (dict, list))


def _looks_like_jsonl(non_empty_lines: list[str]) -> bool:
    if len(non_empty_lines) < 2:
        return False
    for line in non_empty_lines:
        stripped = line.strip()
        if len(stripped) < 2:
            return False
        if not (
            (stripped[0] == "{" and stripped[-1] == "}")
            or (stripped[0] == "[" and stripped[-1] == "]")
        ):
            return False
        try:
            parsed = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            return False
        if not isinstance(parsed, (dict, list)):
            return False
    return True


def _looks_like_env(non_empty_lines: list[str]) -> bool:
    candidates = [
        line for line in non_empty_lines if not line.lstrip().startswith("#")
    ]
    if not candidates:
        return False
    matched = sum(1 for line in candidates if _ENV_ASSIGN_RE.match(line))
    if matched == 0:
        return False
    if len(candidates) == 1:
        return bool(_ENV_SNIFF_STRICT_SINGLE_RE.match(candidates[0].strip()))
    return (matched / len(candidates)) > 0.5


def _looks_like_delimited(text: str, delimiter: str) -> bool:
    """Conservatively sniff CSV/TSV only when structure is unmistakable."""
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) < 2:
        return False
    if delimiter not in lines[0]:
        return False
    try:
        rows = list(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter))
    except csv.Error:
        return False
    rows = [row for row in rows if any(cell.strip() for cell in row)]
    if len(rows) < 2:
        return False
    col_count = len(rows[0])
    min_cols = 3 if delimiter == "," else 2
    if col_count < min_cols:
        return False
    if any(len(row) != col_count for row in rows):
        return False
    header = rows[0]
    if any(not _CSV_HEADER_TOKEN_RE.match(cell.strip()) for cell in header):
        return False
    if delimiter == ",":
        has_quotes = any('"' in line for line in lines)
        # Without quotes, require compact comma-separated data (no prose spacing
        # after commas in the header line).
        if not has_quotes and ", " in lines[0]:
            return False
    return True


def detect_format(text: str, filename: str | None = None) -> str:
    """Detect input format from filename extension or conservative sniffing.

    Returns one of ``"text"``, ``"json"``, ``"jsonl"``, ``"csv"``, ``"tsv"``,
    or ``"env"``.
    """
    ext_fmt = _extension_format(filename)
    if ext_fmt is not None:
        return ext_fmt

    body = text.lstrip("\ufeff")
    stripped = body.strip()
    if not stripped:
        return "text"

    if _looks_like_json_container(stripped):
        return "json"

    non_empty_lines = [line for line in stripped.splitlines() if line.strip()]
    if _looks_like_jsonl(non_empty_lines):
        return "jsonl"

    if _looks_like_env(non_empty_lines):
        return "env"

    if _looks_like_delimited(stripped, ","):
        return "csv"

    if _looks_like_delimited(stripped, "\t"):
        return "tsv"

    return "text"


def _child_key_path(parent: str, key: str) -> str:
    if _SIMPLE_JSON_KEY_RE.match(key):
        return f"{parent}.{key}"
    return f"{parent}[{json.dumps(key, ensure_ascii=False)}]"


def _scrub_json_value(
    value: object,
    config: RedactionConfig,
    *,
    scrub_plain: ScrubPlainFn,
    redact_sensitive: RedactSensitiveFn,
    source: str,
    key_path: str,
    line_offset: int,
    parent_classification: tuple[str, str, str, str] | None = None,
    normalized_extra_keys: frozenset[str] = frozenset(),
) -> object:
    if value is None or isinstance(value, bool):
        return value

    if isinstance(value, dict):
        result: dict[str, object] = {}
        for k, v in value.items():
            key_str = k if isinstance(k, str) else str(k)
            child_path = _child_key_path(key_path, key_str)
            classification = classify_sensitive_key(key_str, config.sensitive_keys)
            active_cls = (
                classification
                if classification is not None
                and _is_rule_enabled(classification[0], classification[1], config)
                else None
            )
            if isinstance(v, str):
                if active_cls is not None:
                    result[k] = _apply_sensitive_value(
                        v,
                        active_cls,
                        config,
                        redact_sensitive=redact_sensitive,
                        source=source,
                        line=line_offset + 1,
                        key_path=child_path,
                    )
                else:
                    result[k] = scrub_plain(v, source, line_offset, child_path)
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                norm_key = _normalize_key(key_str)
                if active_cls is not None and (
                    norm_key in _NUMERIC_SENSITIVE_KEYS
                    or norm_key in normalized_extra_keys
                ):
                    rule_id, category, placeholder, severity = active_cls
                    result[k] = redact_sensitive(
                        str(v),
                        rule_id,
                        category,
                        placeholder,
                        severity,
                        source,
                        line_offset + 1,
                        child_path,
                    )
                else:
                    result[k] = v
            elif isinstance(v, (dict, list)):
                result[k] = _scrub_json_value(
                    v,
                    config,
                    scrub_plain=scrub_plain,
                    redact_sensitive=redact_sensitive,
                    source=source,
                    key_path=child_path,
                    line_offset=line_offset,
                    parent_classification=active_cls if isinstance(v, list) else None,
                    normalized_extra_keys=normalized_extra_keys,
                )
            else:
                result[k] = v
        return result

    if isinstance(value, list):
        items: list[object] = []
        for idx, item in enumerate(value):
            item_path = f"{key_path}[{idx}]"
            if isinstance(item, str) and parent_classification is not None:
                items.append(
                    _apply_sensitive_value(
                        item,
                        parent_classification,
                        config,
                        redact_sensitive=redact_sensitive,
                        source=source,
                        line=line_offset + 1,
                        key_path=item_path,
                    )
                )
            else:
                items.append(
                    _scrub_json_value(
                        item,
                        config,
                        scrub_plain=scrub_plain,
                        redact_sensitive=redact_sensitive,
                        source=source,
                        key_path=item_path,
                        line_offset=line_offset,
                        parent_classification=(
                            parent_classification if isinstance(item, list) else None
                        ),
                        normalized_extra_keys=normalized_extra_keys,
                    )
                )
        return items

    if isinstance(value, str):
        return scrub_plain(value, source, line_offset, key_path)

    return value


def scrub_json_object(
    data: object,
    config: RedactionConfig,
    *,
    scrub_plain: ScrubPlainFn,
    redact_sensitive: RedactSensitiveFn,
    source: str = "<object>",
    key_path: str = "$",
    line_offset: int = 0,
) -> object:
    """Recursively scrub a parsed JSON-compatible Python object."""
    normalized_extra = frozenset(_normalize_key(k) for k in config.sensitive_keys)
    return _scrub_json_value(
        data,
        config,
        scrub_plain=scrub_plain,
        redact_sensitive=redact_sensitive,
        source=source,
        key_path=key_path,
        line_offset=line_offset,
        normalized_extra_keys=normalized_extra,
    )


def _split_line_ending(line: str) -> tuple[str, str]:
    if line.endswith("\r\n"):
        return line[:-2], "\r\n"
    if line.endswith("\n"):
        return line[:-1], "\n"
    if line.endswith("\r"):
        return line[:-1], "\r"
    return line, ""


def _detect_json_dump_style(text: str) -> tuple[int | str | None, tuple[str, str] | None]:
    stripped = text.strip()
    if "\n" in stripped:
        tab_indented = False
        min_spaces: int | None = None
        for line in stripped.splitlines()[1:]:
            if not line.strip():
                continue
            if line.startswith("\t"):
                tab_indented = True
                break
            leading = len(line) - len(line.lstrip(" "))
            if leading > 0 and (min_spaces is None or leading < min_spaces):
                min_spaces = leading
        if tab_indented:
            return "\t", None
        indent = min_spaces if min_spaces is not None and 1 <= min_spaces <= 8 else 2
        return indent, None

    # Single-line JSON: preserve compact vs spaced formatting.
    if ": " in stripped or ", " in stripped:
        return None, (", ", ": ")
    return None, (",", ":")


def _scrub_json_text(
    text: str,
    config: RedactionConfig,
    *,
    scrub_plain: ScrubPlainFn,
    redact_sensitive: RedactSensitiveFn,
    source: str,
) -> str:
    bom = "\ufeff" if text.startswith("\ufeff") else ""
    body = text[len(bom) :]

    # Preserve exact leading/trailing whitespace and newline convention.
    uses_crlf = "\r\n" in body
    trailing = ""
    if body.endswith("\r\n"):
        trailing = "\r\n"
    elif body.endswith("\n"):
        trailing = "\n"

    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return scrub_plain(text, source, 0, None)

    scrubbed = scrub_json_object(
        parsed,
        config,
        scrub_plain=scrub_plain,
        redact_sensitive=redact_sensitive,
        source=source,
        key_path="$",
        line_offset=0,
    )
    indent, separators = _detect_json_dump_style(body)
    dumped = json.dumps(
        scrubbed,
        ensure_ascii=False,
        indent=indent,
        separators=separators,
        allow_nan=True,
    )
    if uses_crlf:
        dumped = dumped.replace("\n", "\r\n")
    return f"{bom}{dumped}{trailing}"


def _scrub_jsonl_text(
    text: str,
    config: RedactionConfig,
    *,
    scrub_plain: ScrubPlainFn,
    redact_sensitive: RedactSensitiveFn,
    source: str,
) -> str:
    out: list[str] = []
    normalized_extra = frozenset(_normalize_key(k) for k in config.sensitive_keys)

    for line_idx, raw_line in enumerate(text.splitlines(keepends=True)):
        bom = "\ufeff" if line_idx == 0 and raw_line.startswith("\ufeff") else ""
        line = raw_line[len(bom) :]
        content, ending = _split_line_ending(line)

        if not content.strip():
            out.append(raw_line)
            continue

        leading_ws_len = len(content) - len(content.lstrip())
        leading_ws = content[:leading_ws_len]
        payload = content[leading_ws_len:]

        try:
            parsed = json.loads(payload)
        except (json.JSONDecodeError, ValueError):
            out.append(f"{bom}{scrub_plain(content, source, line_idx, None)}{ending}")
            continue

        if not isinstance(parsed, (dict, list)):
            out.append(f"{bom}{scrub_plain(content, source, line_idx, None)}{ending}")
            continue

        scrubbed = _scrub_json_value(
            parsed,
            config,
            scrub_plain=scrub_plain,
            redact_sensitive=redact_sensitive,
            source=source,
            key_path="$",
            line_offset=line_idx,
            normalized_extra_keys=normalized_extra,
        )
        _, separators = _detect_json_dump_style(payload)
        dumped = json.dumps(
            scrubbed,
            ensure_ascii=False,
            separators=separators,
            allow_nan=True,
        )
        out.append(f"{bom}{leading_ws}{dumped}{ending}")

    return "".join(out)


def _parse_env_value(rest: str) -> tuple[str, str, str]:
    """Split an env assignment RHS into ``(quote, inner_value, suffix)``."""
    if rest.startswith('"'):
        idx = 1
        while idx < len(rest):
            ch = rest[idx]
            if ch == "\\" and idx + 1 < len(rest):
                idx += 2
                continue
            if ch == '"':
                return '"', rest[1:idx], rest[idx + 1 :]
            idx += 1
        # Unclosed double quote: treat whole RHS as unquoted.
        return "", rest, ""

    if rest.startswith("'"):
        end_idx = rest.find("'", 1)
        if end_idx != -1:
            return "'", rest[1:end_idx], rest[end_idx + 1 :]
        return "", rest, ""

    # Unquoted: inline comment starts at '#' preceded by whitespace.
    for idx, ch in enumerate(rest):
        if ch == "#" and idx > 0 and rest[idx - 1] in (" ", "\t"):
            val_part = rest[:idx]
            stripped_val = val_part.rstrip(" \t")
            ws = val_part[len(stripped_val) :]
            return "", stripped_val, ws + rest[idx:]

    stripped_val = rest.rstrip(" \t")
    trailing_ws = rest[len(stripped_val) :]
    return "", stripped_val, trailing_ws


def _scrub_env_text(
    text: str,
    config: RedactionConfig,
    *,
    scrub_plain: ScrubPlainFn,
    redact_sensitive: RedactSensitiveFn,
    source: str,
) -> str:
    out: list[str] = []

    for line_idx, raw_line in enumerate(text.splitlines(keepends=True)):
        bom = "\ufeff" if line_idx == 0 and raw_line.startswith("\ufeff") else ""
        line = raw_line[len(bom) :]
        content, ending = _split_line_ending(line)

        if not content.strip() or content.lstrip().startswith("#"):
            out.append(raw_line)
            continue

        match = _ENV_ASSIGN_RE.match(content)
        if match is None:
            out.append(f"{bom}{scrub_plain(content, source, line_idx, None)}{ending}")
            continue

        prefix = match.group("prefix")
        key = match.group("key")
        eq = match.group("eq")
        rest = match.group("rest")
        quote, inner, suffix = _parse_env_value(rest)

        if _is_skippable_value(inner):
            out.append(raw_line)
            continue

        classification = classify_sensitive_key(key, config.sensitive_keys)
        if classification is not None and _is_rule_enabled(
            classification[0], classification[1], config
        ):
            new_inner = _apply_sensitive_value(
                inner,
                classification,
                config,
                redact_sensitive=redact_sensitive,
                source=source,
                line=line_idx + 1,
                key_path=key,
            )
        else:
            new_inner = scrub_plain(inner, source, line_idx, key)

        out.append(f"{bom}{prefix}{key}{eq}{quote}{new_inner}{quote}{suffix}{ending}")

    return "".join(out)


def _scrub_delimited_text(
    text: str,
    delimiter: str,
    config: RedactionConfig,
    *,
    scrub_plain: ScrubPlainFn,
    redact_sensitive: RedactSensitiveFn,
    source: str,
) -> str:
    if not text:
        return ""

    bom = "\ufeff" if text.startswith("\ufeff") else ""
    body = text[len(bom) :]
    if not body:
        return text

    lineterminator = "\r\n" if "\r\n" in body else "\n"
    ends_with_newline = body.endswith("\r\n") or body.endswith("\n")

    buf = io.StringIO()
    writer = csv.writer(buf, delimiter=delimiter, lineterminator=lineterminator)
    reader = csv.reader(io.StringIO(body, newline=""), delimiter=delimiter)

    headers: list[str] = []
    header_cls: list[tuple[str, str, str, str] | None] = []
    prev_line_num = 0
    row_idx = 0

    try:
        for row in reader:
            row_start_line = prev_line_num + 1
            prev_line_num = reader.line_num

            if row_idx == 0:
                headers = [cell.strip() for cell in row]
                for h in headers:
                    cls = classify_sensitive_key(h, config.sensitive_keys)
                    header_cls.append(
                        cls
                        if cls is not None and _is_rule_enabled(cls[0], cls[1], config)
                        else None
                    )
                writer.writerow(row)
                row_idx += 1
                continue

            new_row: list[str] = []
            for col_idx, cell in enumerate(row):
                header_name = headers[col_idx] if col_idx < len(headers) else ""
                key_path = (
                    f"row[{row_idx}].{header_name}"
                    if header_name
                    else f"row[{row_idx}][{col_idx}]"
                )
                cls = header_cls[col_idx] if col_idx < len(header_cls) else None
                if cls is not None:
                    new_row.append(
                        _apply_sensitive_value(
                            cell,
                            cls,
                            config,
                            redact_sensitive=redact_sensitive,
                            source=source,
                            line=row_start_line,
                            key_path=key_path,
                        )
                    )
                elif cell:
                    new_row.append(
                        scrub_plain(cell, source, row_start_line - 1, key_path)
                    )
                else:
                    new_row.append(cell)

            writer.writerow(new_row)
            row_idx += 1
    except csv.Error:
        return scrub_plain(text, source, 0, None)

    result = buf.getvalue()
    if not ends_with_newline and result.endswith(lineterminator):
        result = result[: -len(lineterminator)]
    return f"{bom}{result}"


def scrub_with_format(
    text: str,
    fmt: str,
    config: RedactionConfig,
    *,
    scrub_plain: ScrubPlainFn,
    redact_sensitive: RedactSensitiveFn,
    source: str = "<stdin>",
    filename: str | None = None,
) -> str:
    """Scrub ``text`` using structure-aware handling for ``fmt``.

    When ``fmt == "auto"``, :func:`detect_format` chooses the format from
    ``filename`` and content heuristics. Raises :class:`ValueError` for an
    unknown explicit format name.
    """
    normalized = fmt.lower()
    if normalized not in SUPPORTED_FORMATS:
        supported = ", ".join(SUPPORTED_FORMATS)
        raise ValueError(f"Unsupported format {fmt!r}. Expected one of: {supported}")

    resolved = detect_format(text, filename=filename) if normalized == "auto" else normalized

    if resolved == "text":
        return scrub_plain(text, source, 0, None)
    if resolved == "json":
        return _scrub_json_text(
            text,
            config,
            scrub_plain=scrub_plain,
            redact_sensitive=redact_sensitive,
            source=source,
        )
    if resolved == "jsonl":
        return _scrub_jsonl_text(
            text,
            config,
            scrub_plain=scrub_plain,
            redact_sensitive=redact_sensitive,
            source=source,
        )
    if resolved == "env":
        return _scrub_env_text(
            text,
            config,
            scrub_plain=scrub_plain,
            redact_sensitive=redact_sensitive,
            source=source,
        )
    if resolved == "csv":
        return _scrub_delimited_text(
            text,
            ",",
            config,
            scrub_plain=scrub_plain,
            redact_sensitive=redact_sensitive,
            source=source,
        )
    if resolved == "tsv":
        return _scrub_delimited_text(
            text,
            "\t",
            config,
            scrub_plain=scrub_plain,
            redact_sensitive=redact_sensitive,
            source=source,
        )

    raise ValueError(f"Unsupported format {resolved!r}")


__all__ = [
    "SUPPORTED_FORMATS",
    "detect_format",
    "scrub_json_object",
    "scrub_with_format",
]
