"""Command-line interface for reproscrub."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

from .detectors import list_rules
from .engine import (
    BinaryFileError,
    Redactor,
    is_binary_bytes,
    iter_target_files,
    load_config,
    load_map,
    restore_text,
    save_map,
)
from .formats import SUPPORTED_FORMATS
from .models import (
    DEFAULT_CATEGORIES,
    RedactionConfig,
    Report,
    SEVERITY_LEVELS,
    VALID_MODES,
)

NON_REVERSIBLE_MODES: frozenset[str] = frozenset({"redact", "mask"})


def _get_version() -> str:
    """Return the package version without causing import-time cycles."""
    from . import __version__

    return __version__


def _configure_utf8_stdio() -> None:
    """Reconfigure standard streams to UTF-8 with replacement on Windows/pipes."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, OSError, ValueError):
                pass


def _err(message: str) -> None:
    """Write a single diagnostic line to stderr."""
    sys.stderr.write(f"reproscrub: {message}\n")


def _write_text_atomic(path: Path, text: str) -> None:
    """Atomically replace ``path`` with ``text`` via a same-directory temp file."""
    if path.is_symlink():
        raise OSError(f"Refusing to replace symlink in place: {path}")

    file_mode: int | None = None
    try:
        file_mode = stat.S_IMODE(path.lstat().st_mode)
    except OSError:
        file_mode = None

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(text)
            handle.flush()

        if file_mode is not None:
            try:
                os.chmod(tmp_path, file_mode)
            except OSError:
                pass

        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _write_output_file(path: Path, text: str) -> None:
    """Write UTF-8 text to ``path``, creating missing parent directories."""
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def _write_report_text(report: Report) -> None:
    """Emit the formatted human-readable report to stderr."""
    rendered = report.format_text()
    if rendered:
        if not rendered.endswith("\n"):
            rendered += "\n"
        sys.stderr.write(rendered)


def _write_report_json(report: Report, target: str) -> None:
    """Write the JSON report to ``target`` (or stderr if ``target == '-'``)."""
    payload = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
    if target == "-":
        sys.stderr.write(payload)
    else:
        _write_output_file(Path(target), payload)


def _print_rules_table() -> None:
    """Print a clean aligned table of all built-in detection rules."""
    rules = list_rules()
    headers = ("ID", "CATEGORY", "SEVERITY", "DEFAULT", "DESCRIPTION")
    rows = [
        (
            rule.id,
            rule.category,
            rule.severity,
            "yes" if rule.enabled_by_default else "no",
            rule.description,
        )
        for rule in rules
    ]

    widths = [len(header) for header in headers]
    for row in rows:
        for idx, value in enumerate(row[:4]):
            widths[idx] = max(widths[idx], len(value))

    header_line = (
        f"{headers[0]:<{widths[0]}}  "
        f"{headers[1]:<{widths[1]}}  "
        f"{headers[2]:<{widths[2]}}  "
        f"{headers[3]:<{widths[3]}}  "
        f"{headers[4]}"
    )
    separator_line = (
        f"{'-' * widths[0]}  "
        f"{'-' * widths[1]}  "
        f"{'-' * widths[2]}  "
        f"{'-' * widths[3]}  "
        f"{'-' * len(headers[4])}"
    )

    sys.stdout.write(header_line + "\n")
    sys.stdout.write(separator_line + "\n")
    for row in rows:
        sys.stdout.write(
            f"{row[0]:<{widths[0]}}  "
            f"{row[1]:<{widths[1]}}  "
            f"{row[2]:<{widths[2]}}  "
            f"{row[3]:<{widths[3]}}  "
            f"{row[4]}\n"
        )


def _normalize_items(values: Sequence[str] | None) -> frozenset[str]:
    if not values:
        return frozenset()
    return frozenset(item.strip() for item in values if item.strip())


def _normalize_lower(values: Sequence[str] | None) -> frozenset[str]:
    if not values:
        return frozenset()
    return frozenset(item.strip().lower() for item in values if item.strip())


def _build_effective_config(args: argparse.Namespace) -> RedactionConfig:
    """Load optional config file and apply explicit CLI flag overrides."""
    base = load_config(args.config) if args.config else RedactionConfig()

    mode = args.mode if args.mode is not None else base.mode

    known_categories = (
        DEFAULT_CATEGORIES
        | {"custom"}
        | {
            str(rule.get("category", "")).strip().lower()
            for rule in base.custom_rules
            if isinstance(rule, dict) and rule.get("category")
        }
    )
    known_rules = {rule.id for rule in list_rules()} | {
        str(rule.get("id", "")).strip()
        for rule in base.custom_rules
        if isinstance(rule, dict) and rule.get("id")
    }

    if args.category is not None:
        enabled_categories = _normalize_lower(args.category)
        for cat in sorted(enabled_categories - known_categories):
            _err(f"warning: unknown category '{cat}'.")
    else:
        enabled_categories = base.enabled_categories

    if args.disable_category:
        disabled_cats = _normalize_lower(args.disable_category)
        for cat in sorted(disabled_cats - known_categories):
            _err(f"warning: unknown category '{cat}'.")
        enabled_categories = enabled_categories - disabled_cats

    cli_disabled_rules = _normalize_items(args.disable_rule)
    for rule_id in sorted(cli_disabled_rules - known_rules):
        _err(f"warning: unknown rule id '{rule_id}'.")
    disabled_rules = base.disabled_rules | cli_disabled_rules

    enabled_optional_rules = base.enabled_optional_rules
    if args.enable_high_entropy is True:
        enabled_optional_rules = enabled_optional_rules | frozenset({"high_entropy_secret"})
    elif args.enable_high_entropy is False:
        enabled_optional_rules = enabled_optional_rules - frozenset({"high_entropy_secret"})

    allowlist_values = base.allowlist_values | _normalize_items(args.allow)

    preserve_domains = (
        args.preserve_domains
        if args.preserve_domains is not None
        else base.preserve_domains
    )
    preserve_rfc1918 = (
        args.preserve_rfc1918
        if args.preserve_rfc1918 is not None
        else base.preserve_rfc1918
    )
    hash_salt = args.hash_salt if args.hash_salt is not None else base.hash_salt
    store_map = True if args.map_out is not None else base.store_map

    if args.map_out is not None and mode in NON_REVERSIBLE_MODES:
        raise ValueError(
            f"--map-out cannot be used with non-reversible mode '{mode}' "
            "(use 'placeholder' or 'hash')."
        )

    return RedactionConfig(
        mode=mode,
        enabled_categories=enabled_categories,
        disabled_rules=disabled_rules,
        enabled_optional_rules=enabled_optional_rules,
        custom_rules=base.custom_rules,
        allowlist_values=allowlist_values,
        allowlist_patterns=base.allowlist_patterns,
        sensitive_keys=base.sensitive_keys,
        preserve_domains=preserve_domains,
        preserve_rfc1918=preserve_rfc1918,
        hash_salt=hash_salt,
        min_secret_entropy=base.min_secret_entropy,
        max_file_bytes=base.max_file_bytes,
        template=base.template,
        store_map=store_map,
    )


def _validate_flag_conflicts(args: argparse.Namespace) -> tuple[bool, str | None]:
    """Validate flag combinations and return ``(uses_stdin, error_message)``."""
    raw_paths: list[str] = list(args.paths)
    has_dash = "-" in raw_paths
    if has_dash and len(raw_paths) > 1:
        return False, "'-' (stdin) cannot be combined with file or directory paths."

    uses_stdin = (not raw_paths) or (raw_paths == ["-"])

    if args.in_place and args.output is not None:
        return uses_stdin, "--in-place cannot be combined with --output."
    if args.in_place and uses_stdin:
        return uses_stdin, "--in-place requires file or directory paths (cannot read stdin)."

    if args.verify:
        if args.in_place:
            return uses_stdin, "--verify cannot be combined with --in-place."
        if args.output is not None:
            return uses_stdin, "--verify cannot be combined with --output."
        if args.map_out is not None:
            return uses_stdin, "--verify cannot be combined with --map-out."
        if args.restore is not None:
            return uses_stdin, "--verify cannot be combined with --restore."

    if args.restore is not None:
        if args.map_out is not None:
            return uses_stdin, "--restore cannot be combined with --map-out."
        if args.fail_on is not None:
            return uses_stdin, "--restore cannot be combined with --fail-on."
        if args.report:
            return uses_stdin, "--restore cannot be combined with --report."
        if args.report_json is not None:
            return uses_stdin, "--restore cannot be combined with --report-json."
        if args.format != "auto":
            return uses_stdin, "--restore cannot be combined with --format."

    return uses_stdin, None


def _emit_multi_file_chunk(path: Path, content: str, *, is_first: bool) -> None:
    """Write a Unix-style headed section for multi-file stdout output."""
    if not is_first:
        sys.stdout.write("\n")
    sys.stdout.write(f"==> {path} <==\n")
    sys.stdout.write(content)
    if content and not content.endswith("\n"):
        sys.stdout.write("\n")


def _run_restore(args: argparse.Namespace, uses_stdin: bool) -> int:
    """Restore placeholders using a previously saved JSON map."""
    try:
        mapping = load_map(args.restore)
    except (OSError, ValueError) as exc:
        _err(f"failed to load map '{args.restore}': {exc}")
        return 2

    if uses_stdin:
        text = sys.stdin.read()
        restored = restore_text(text, mapping)
        if args.output is not None and args.output != "-":
            try:
                _write_output_file(Path(args.output), restored)
            except OSError as exc:
                _err(f"failed to write output '{args.output}': {exc}")
                return 2
        else:
            sys.stdout.write(restored)
        return 0

    try:
        files = list(
            iter_target_files(
                [Path(p) for p in args.paths],
                recursive=args.recursive,
            )
        )
    except (FileNotFoundError, OSError, ValueError) as exc:
        _err(str(exc))
        return 2

    if args.output is not None and args.output != "-" and len(files) > 1:
        _err("--output can only be used with stdin or a single input file.")
        return 2

    if not files:
        return 0

    output_to_file = args.output is not None and args.output != "-"
    multiple = len(files) > 1
    first_emitted = True

    for file_path in files:
        if args.in_place and file_path.is_symlink():
            _err(f"warning: skipping symlink in --in-place mode: {file_path}")
            continue

        try:
            raw = file_path.read_bytes()
        except OSError as exc:
            _err(f"failed to read '{file_path}': {exc}")
            return 2

        if is_binary_bytes(raw):
            _err(f"warning: skipping binary file: {file_path}")
            continue

        try:
            original = raw.decode("utf-8")
        except UnicodeDecodeError:
            _err(f"warning: skipping non-UTF-8/binary file: {file_path}")
            continue

        restored = restore_text(original, mapping)

        if args.in_place:
            if restored != original:
                try:
                    _write_text_atomic(file_path, restored)
                except OSError as exc:
                    _err(f"failed to write '{file_path}': {exc}")
                    return 2
        elif output_to_file:
            try:
                _write_output_file(Path(args.output), restored)
            except OSError as exc:
                _err(f"failed to write output '{args.output}': {exc}")
                return 2
        elif multiple:
            _emit_multi_file_chunk(file_path, restored, is_first=first_emitted)
            first_emitted = False
        else:
            sys.stdout.write(restored)

    return 0


def _run_scrub_or_verify(args: argparse.Namespace, uses_stdin: bool) -> int:
    """Execute scrubbing or read-only verification."""
    try:
        config = _build_effective_config(args)
    except (OSError, ValueError) as exc:
        _err(str(exc))
        return 2

    if config.mode == "hash" and not config.hash_salt:
        _err(
            "warning: --mode hash without --hash-salt produces unsalted hashes; "
            "pass --hash-salt for low-entropy values."
        )

    redactor = Redactor(config)
    output_to_file = args.output is not None and args.output != "-"
    defer_in_place_writes = bool(args.in_place and args.map_out is not None)
    pending_writes: list[tuple[Path, str]] = []

    if uses_stdin:
        text = sys.stdin.read()
        try:
            result = redactor.scrub_with_result(
                text,
                fmt=args.format,
                source="<stdin>",
                filename=None,
            )
        except ValueError as exc:
            _err(str(exc))
            return 2

        if not args.verify:
            if output_to_file:
                try:
                    _write_output_file(Path(args.output), result.text)
                except OSError as exc:
                    _err(f"failed to write output '{args.output}': {exc}")
                    return 2
            else:
                sys.stdout.write(result.text)
    else:
        try:
            files = list(
                iter_target_files(
                    [Path(p) for p in args.paths],
                    recursive=args.recursive,
                )
            )
        except (FileNotFoundError, OSError, ValueError) as exc:
            _err(str(exc))
            return 2

        if output_to_file and len(files) > 1:
            _err("--output can only be used with stdin or a single input file.")
            return 2

        multiple = len(files) > 1
        first_emitted = True

        for file_path in files:
            if args.in_place and file_path.is_symlink():
                _err(f"warning: skipping symlink in --in-place mode: {file_path}")
                continue

            try:
                result = redactor.scrub_file(file_path, fmt=args.format)
            except BinaryFileError:
                _err(f"warning: skipping binary file: {file_path}")
                continue
            except (FileNotFoundError, OSError, ValueError) as exc:
                _err(f"failed to process '{file_path}': {exc}")
                return 2

            if args.verify:
                continue

            if args.in_place:
                if result.report.files_changed > 0:
                    if defer_in_place_writes:
                        pending_writes.append((file_path, result.text))
                    else:
                        try:
                            _write_text_atomic(file_path, result.text)
                        except OSError as exc:
                            _err(f"failed to write '{file_path}': {exc}")
                            return 2
            elif output_to_file:
                try:
                    _write_output_file(Path(args.output), result.text)
                except OSError as exc:
                    _err(f"failed to write output '{args.output}': {exc}")
                    return 2
            elif multiple:
                _emit_multi_file_chunk(file_path, result.text, is_first=first_emitted)
                first_emitted = False
            else:
                sys.stdout.write(result.text)

    report = redactor.get_report()

    if args.map_out is not None:
        try:
            save_map(redactor.export_map(), args.map_out)
        except (OSError, ValueError) as exc:
            _err(f"failed to save map '{args.map_out}': {exc}")
            return 2
        _err(
            f"warning: placeholder map saved to '{args.map_out}' contains sensitive "
            "original values; do not commit or share it."
        )

    if pending_writes:
        for file_path, scrubbed_text in pending_writes:
            try:
                _write_text_atomic(file_path, scrubbed_text)
            except OSError as exc:
                _err(f"failed to write '{file_path}': {exc}")
                return 2

    if args.report_json is not None:
        try:
            _write_report_json(report, args.report_json)
        except OSError as exc:
            _err(f"failed to write JSON report '{args.report_json}': {exc}")
            return 2

    if args.report or (args.verify and report.total_redactions > 0):
        _write_report_text(report)

    if args.verify and report.total_redactions > 0:
        return 1

    if args.fail_on is not None and report.has_severity_at_least(args.fail_on):
        return 1

    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build and return the argument parser for ``reproscrub``."""
    parser = argparse.ArgumentParser(
        prog="reproscrub",
        description=(
            "Deterministic, offline PII and secret redactor for logs, "
            "bug reports, structured data, and AI prompts."
        ),
    )

    parser.add_argument(
        "paths",
        nargs="*",
        help="Input files or directories (reads stdin when omitted or '-').",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=SUPPORTED_FORMATS,
        default="auto",
        help="Input format (default: auto).",
    )
    parser.add_argument(
        "-m",
        "--mode",
        choices=VALID_MODES,
        default=None,
        help="Redaction mode (default: placeholder).",
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="PATH",
        default=None,
        help="Write output to PATH (valid for stdin or a single input file).",
    )
    parser.add_argument(
        "--in-place",
        action="store_true",
        help="Atomically rewrite modified input files in place.",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Recursively traverse input directories.",
    )
    parser.add_argument(
        "--verify",
        "--check",
        dest="verify",
        action="store_true",
        help="Scan only; exit 1 if any findings exist, 0 if clean.",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITY_LEVELS,
        default=None,
        help="Exit 1 if any finding has severity >= threshold.",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Print a summary report (without raw secrets) to stderr.",
    )
    parser.add_argument(
        "--report-json",
        metavar="PATH",
        default=None,
        help="Write a JSON report to PATH ('-' writes to stderr).",
    )
    parser.add_argument(
        "--map-out",
        metavar="PATH",
        default=None,
        help="Save reversible placeholder map JSON to PATH (sensitive!).",
    )
    parser.add_argument(
        "--restore",
        metavar="MAP_PATH",
        default=None,
        help="Restore placeholders from a previously saved JSON map file.",
    )
    parser.add_argument(
        "-c",
        "--config",
        metavar="PATH",
        default=None,
        help="Load JSON configuration file (CLI flags override config values).",
    )
    parser.add_argument(
        "--allow",
        action="append",
        metavar="VALUE",
        default=None,
        help="Literal value to allowlist without redacting (repeatable).",
    )
    parser.add_argument(
        "--category",
        action="append",
        metavar="CAT",
        default=None,
        help="Enable only specified categories (repeatable; overrides config).",
    )
    parser.add_argument(
        "--disable-category",
        action="append",
        metavar="CAT",
        default=None,
        help="Disable a detection category (repeatable).",
    )
    parser.add_argument(
        "--disable-rule",
        action="append",
        metavar="RULE_ID",
        default=None,
        help="Disable a specific detection rule by ID (repeatable).",
    )
    parser.add_argument(
        "--preserve-domains",
        dest="preserve_domains",
        action="store_true",
        default=None,
        help="Keep email domains intact when redacting email addresses.",
    )
    parser.add_argument(
        "--no-preserve-domains",
        dest="preserve_domains",
        action="store_false",
        default=None,
        help="Redact full email addresses (overrides config preserve_domains).",
    )
    parser.add_argument(
        "--preserve-rfc1918",
        dest="preserve_rfc1918",
        action="store_true",
        default=None,
        help="Skip private and loopback IPv4 addresses.",
    )
    parser.add_argument(
        "--no-preserve-rfc1918",
        dest="preserve_rfc1918",
        action="store_false",
        default=None,
        help="Redact private and loopback IPv4 addresses (overrides config).",
    )
    parser.add_argument(
        "--hash-salt",
        metavar="SALT",
        default=None,
        help="Salt string used with --mode hash.",
    )
    parser.add_argument(
        "--enable-high-entropy",
        dest="enable_high_entropy",
        action="store_true",
        default=None,
        help="Enable the opt-in high_entropy_secret detector.",
    )
    parser.add_argument(
        "--disable-high-entropy",
        dest="enable_high_entropy",
        action="store_false",
        default=None,
        help="Disable the high_entropy_secret detector (overrides config).",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="List all built-in detection rules and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"reproscrub {_get_version()}",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning a POSIX-style exit code."""
    _configure_utf8_stdio()
    parser = build_parser()

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code is None:
            return 0
        if isinstance(exc.code, int):
            return exc.code
        return 2

    try:
        if args.list_rules:
            _print_rules_table()
            return 0

        uses_stdin, conflict_error = _validate_flag_conflicts(args)
        if conflict_error is not None:
            _err(conflict_error)
            return 2

        if args.restore is not None:
            return _run_restore(args, uses_stdin)

        return _run_scrub_or_verify(args, uses_stdin)
    except BrokenPipeError:
        try:
            sys.stdout.flush()
        except OSError:
            pass
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
