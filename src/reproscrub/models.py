"""Shared data models and constants for reproscrub."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_LEVELS: tuple[str, ...] = ("critical", "high", "medium", "low")
SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
VALID_MODES: tuple[str, ...] = ("placeholder", "redact", "mask", "hash")
DEFAULT_CATEGORIES: frozenset[str] = frozenset(
    {"secret", "credential", "pii", "network", "financial"}
)


@dataclass(frozen=True, slots=True)
class Rule:
    """Metadata describing a redaction detection rule."""

    id: str
    category: str
    placeholder: str
    severity: str
    description: str
    enabled_by_default: bool = True


@dataclass(frozen=True, slots=True)
class Finding:
    """Location and metadata for a single redaction (never stores raw values)."""

    rule_id: str
    category: str
    severity: str
    line: int
    column: int
    placeholder: str
    source: str = "<stdin>"
    key_path: str | None = None

    def to_dict(self) -> dict[str, object]:
        """Serialize this finding to a JSON-safe dictionary without raw secrets."""
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "line": self.line,
            "column": self.column,
            "placeholder": self.placeholder,
            "source": self.source,
            "key_path": self.key_path,
        }


@dataclass(slots=True)
class RedactionConfig:
    """Runtime configuration controlling detection and replacement behavior."""

    mode: str = "placeholder"
    enabled_categories: frozenset[str] = DEFAULT_CATEGORIES
    disabled_rules: frozenset[str] = frozenset()
    enabled_optional_rules: frozenset[str] = frozenset()
    custom_rules: tuple[dict[str, str], ...] = ()
    allowlist_values: frozenset[str] = frozenset()
    allowlist_patterns: tuple[str, ...] = ()
    sensitive_keys: frozenset[str] = frozenset()
    preserve_domains: bool = False
    preserve_rfc1918: bool = False
    hash_salt: str | None = None
    min_secret_entropy: float = 4.2
    max_file_bytes: int = 10 * 1024 * 1024
    template: str = "<{LABEL}_{N}>"
    store_map: bool = False

    def __post_init__(self) -> None:
        if self.mode not in VALID_MODES:
            valid = ", ".join(VALID_MODES)
            raise ValueError(f"Invalid mode {self.mode!r}; expected one of: {valid}.")
        if self.max_file_bytes <= 0:
            raise ValueError(
                f"max_file_bytes must be positive, got {self.max_file_bytes!r}."
            )
        if "{LABEL}" not in self.template and "{N}" not in self.template:
            raise ValueError(
                f"template {self.template!r} must contain '{{LABEL}}' or '{{N}}'."
            )


@dataclass(slots=True)
class Report:
    """Aggregated redaction statistics and safe finding records."""

    total_redactions: int = 0
    unique_values: int = 0
    by_rule: dict[str, int] = field(default_factory=dict)
    by_category: dict[str, int] = field(default_factory=dict)
    by_severity: dict[str, int] = field(default_factory=dict)
    files_scanned: int = 0
    files_changed: int = 0
    skipped_binary: int = 0
    findings: list[Finding] = field(default_factory=list)

    def add_finding(self, finding: Finding) -> None:
        """Record a finding and update summary counters."""
        self.total_redactions += 1
        self.by_rule[finding.rule_id] = self.by_rule.get(finding.rule_id, 0) + 1
        self.by_category[finding.category] = self.by_category.get(finding.category, 0) + 1
        self.by_severity[finding.severity] = self.by_severity.get(finding.severity, 0) + 1
        self.findings.append(finding)

    def max_severity_rank(self) -> int:
        """Return the highest numeric severity rank among recorded findings (0 if none)."""
        return max(
            (
                SEVERITY_RANK.get(sev, 0)
                for sev, count in self.by_severity.items()
                if count > 0
            ),
            default=0,
        )

    def has_severity_at_least(self, min_severity: str) -> bool:
        """Return True if any finding meets or exceeds ``min_severity``."""
        key = min_severity.lower()
        if key not in SEVERITY_RANK:
            valid = ", ".join(SEVERITY_LEVELS)
            raise ValueError(
                f"Invalid severity {min_severity!r}; expected one of: {valid}."
            )
        return self.max_severity_rank() >= SEVERITY_RANK[key]

    def to_dict(self) -> dict[str, object]:
        """Serialize this report to a JSON-safe dictionary."""
        ordered_severities: dict[str, int] = {
            sev: self.by_severity[sev]
            for sev in SEVERITY_LEVELS
            if sev in self.by_severity
        }
        for sev in sorted(self.by_severity):
            if sev not in ordered_severities:
                ordered_severities[sev] = self.by_severity[sev]
        return {
            "total_redactions": self.total_redactions,
            "unique_values": self.unique_values,
            "by_rule": dict(sorted(self.by_rule.items())),
            "by_category": dict(sorted(self.by_category.items())),
            "by_severity": ordered_severities,
            "files_scanned": self.files_scanned,
            "files_changed": self.files_changed,
            "skipped_binary": self.skipped_binary,
            "findings": [f.to_dict() for f in self.findings],
        }

    def format_text(self, *, max_findings: int = 50) -> str:
        """Render a concise human-readable report without any raw sensitive values."""
        lines: list[str] = [
            f"Redactions: {self.total_redactions} ({self.unique_values} unique)",
        ]
        if self.files_scanned or self.files_changed or self.skipped_binary:
            lines.append(
                f"Files scanned: {self.files_scanned}, "
                f"changed: {self.files_changed}, "
                f"skipped binary: {self.skipped_binary}"
            )
        if self.by_severity:
            sev_parts = [
                f"{sev}={self.by_severity[sev]}"
                for sev in SEVERITY_LEVELS
                if self.by_severity.get(sev, 0) > 0
            ]
            for sev in sorted(self.by_severity):
                if sev not in SEVERITY_RANK and self.by_severity[sev] > 0:
                    sev_parts.append(f"{sev}={self.by_severity[sev]}")
            if sev_parts:
                lines.append("By severity: " + ", ".join(sev_parts))
        if self.by_category:
            cat_parts = [f"{cat}={cnt}" for cat, cnt in sorted(self.by_category.items())]
            lines.append("By category: " + ", ".join(cat_parts))
        if self.by_rule:
            rule_parts = [f"{rule}={cnt}" for rule, cnt in sorted(self.by_rule.items())]
            lines.append("By rule: " + ", ".join(rule_parts))
        if self.findings and max_findings > 0:
            lines.append("Findings:")
            shown = self.findings[:max_findings]
            for f in shown:
                location = f"{f.source}:{f.line}:{f.column}"
                key_suffix = f" (key={f.key_path})" if f.key_path else ""
                lines.append(
                    f"  - [{f.severity}] {f.rule_id} -> {f.placeholder} "
                    f"at {location}{key_suffix}"
                )
            remaining = len(self.findings) - len(shown)
            if remaining > 0:
                lines.append(f"  ... and {remaining} more finding(s)")
        return "\n".join(lines)


@dataclass(slots=True)
class RedactionResult:
    """Result returned by redaction operations."""

    text: str
    report: Report
    mapping: dict[str, str] | None = None
