"""reproscrub: deterministic PII and secret redactor."""

from __future__ import annotations

__version__ = "1.0.0"

from .detectors import BUILTIN_RULES, DEFAULT_SENSITIVE_KEYS, list_rules
from .engine import (
    Redactor,
    load_config,
    load_map,
    restore_text,
    save_map,
    scrub_json,
    scrub_text,
)
from .models import (
    DEFAULT_CATEGORIES,
    SEVERITY_LEVELS,
    SEVERITY_RANK,
    VALID_MODES,
    Finding,
    RedactionConfig,
    RedactionResult,
    Report,
    Rule,
)

__all__ = [
    "BUILTIN_RULES",
    "DEFAULT_CATEGORIES",
    "DEFAULT_SENSITIVE_KEYS",
    "SEVERITY_LEVELS",
    "SEVERITY_RANK",
    "VALID_MODES",
    "Finding",
    "RedactionConfig",
    "RedactionResult",
    "Redactor",
    "Report",
    "Rule",
    "__version__",
    "list_rules",
    "load_config",
    "load_map",
    "restore_text",
    "save_map",
    "scrub_json",
    "scrub_text",
]
