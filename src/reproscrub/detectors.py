"""Deterministic, ReDoS-safe regex and algorithmic PII/secret detectors."""

from __future__ import annotations

import bisect
from dataclasses import dataclass
import ipaddress
import math
import re
from typing import Callable

from .models import RedactionConfig, Rule


@dataclass(frozen=True, slots=True)
class SpanMatch:
    """A matched span within a text buffer."""

    rule: Rule
    start: int
    end: int
    value: str
    priority: int = 100


# Normalized lowercase key -> (rule_id, category, placeholder, severity)
SENSITIVE_KEY_METADATA: dict[str, tuple[str, str, str, str]] = {
    # Credentials / passwords
    "password": ("sensitive_password", "credential", "PASSWORD", "critical"),
    "passwords": ("sensitive_password", "credential", "PASSWORD", "critical"),
    "pass": ("sensitive_password", "credential", "PASSWORD", "critical"),
    "passwd": ("sensitive_password", "credential", "PASSWORD", "critical"),
    "pwd": ("sensitive_password", "credential", "PASSWORD", "critical"),
    "passphrase": ("sensitive_password", "credential", "PASSWORD", "critical"),
    "db_pass": ("sensitive_password", "credential", "PASSWORD", "critical"),
    "db_password": ("sensitive_password", "credential", "PASSWORD", "critical"),
    "credentials": ("sensitive_credential", "credential", "CREDENTIAL", "critical"),
    "creds": ("sensitive_credential", "credential", "CREDENTIAL", "critical"),
    # Connection strings / DSNs
    "database_url": ("sensitive_database_url", "credential", "DB_URL", "critical"),
    "db_url": ("sensitive_database_url", "credential", "DB_URL", "critical"),
    "connection_string": ("sensitive_database_url", "credential", "DB_URL", "critical"),
    "dsn": ("sensitive_database_url", "credential", "DB_URL", "critical"),
    # Headers / sessions / cookies / CSRF
    "authorization": ("sensitive_auth_header", "credential", "TOKEN", "critical"),
    "proxy_authorization": ("sensitive_auth_header", "credential", "TOKEN", "critical"),
    "bearer": ("sensitive_token", "credential", "TOKEN", "critical"),
    "bearer_token": ("sensitive_token", "credential", "TOKEN", "critical"),
    "cookie": ("sensitive_cookie", "credential", "COOKIE", "high"),
    "set_cookie": ("sensitive_cookie", "credential", "COOKIE", "high"),
    "session": ("sensitive_session", "credential", "SESSION", "high"),
    "session_id": ("sensitive_session", "credential", "SESSION", "high"),
    "sid": ("sensitive_session", "credential", "SESSION", "high"),
    "csrf": ("sensitive_token", "credential", "TOKEN", "high"),
    "xsrf": ("sensitive_token", "credential", "TOKEN", "high"),
    "x_csrf_token": ("sensitive_token", "credential", "TOKEN", "high"),
    # Secrets / keys / tokens
    "secret": ("sensitive_secret", "secret", "SECRET", "critical"),
    "secrets": ("sensitive_secret", "secret", "SECRET", "critical"),
    "secret_key": ("sensitive_secret", "secret", "SECRET", "critical"),
    "api_secret": ("sensitive_secret", "secret", "API_SECRET", "critical"),
    "client_secret": ("sensitive_secret", "secret", "SECRET", "critical"),
    "webhook_secret": ("sensitive_secret", "secret", "SECRET", "critical"),
    "signing_secret": ("sensitive_secret", "secret", "SECRET", "critical"),
    "master_key": ("sensitive_secret", "secret", "SECRET", "critical"),
    "encryption_key": ("sensitive_secret", "secret", "SECRET", "critical"),
    "private_key": ("sensitive_private_key", "secret", "PRIVATE_KEY", "critical"),
    "ssh_key": ("sensitive_private_key", "secret", "PRIVATE_KEY", "critical"),
    "pgp_key": ("sensitive_private_key", "secret", "PRIVATE_KEY", "critical"),
    "token": ("sensitive_token", "secret", "TOKEN", "critical"),
    "tokens": ("sensitive_token", "secret", "TOKEN", "critical"),
    "access_token": ("sensitive_token", "secret", "TOKEN", "critical"),
    "refresh_token": ("sensitive_token", "secret", "TOKEN", "critical"),
    "id_token": ("sensitive_token", "secret", "TOKEN", "critical"),
    "auth_token": ("sensitive_token", "secret", "TOKEN", "critical"),
    "x_auth_token": ("sensitive_token", "secret", "TOKEN", "critical"),
    "x_access_token": ("sensitive_token", "secret", "TOKEN", "critical"),
    "api_key": ("sensitive_api_key", "secret", "API_KEY", "critical"),
    "api_keys": ("sensitive_api_key", "secret", "API_KEY", "critical"),
    "apikey": ("sensitive_api_key", "secret", "API_KEY", "critical"),
    "x_api_key": ("sensitive_api_key", "secret", "API_KEY", "critical"),
    # Provider-specific keys / tokens
    "aws_access_key_id": ("sensitive_api_key", "secret", "AWS_KEY", "critical"),
    "aws_secret_access_key": ("sensitive_secret", "secret", "AWS_SECRET", "critical"),
    "aws_session_token": ("sensitive_token", "secret", "AWS_TOKEN", "critical"),
    "github_token": ("sensitive_token", "secret", "GITHUB_TOKEN", "critical"),
    "gitlab_token": ("sensitive_token", "secret", "GITLAB_TOKEN", "critical"),
    "slack_token": ("sensitive_token", "secret", "SLACK_TOKEN", "critical"),
    "stripe_key": ("sensitive_api_key", "secret", "STRIPE_KEY", "critical"),
    "stripe_secret": ("sensitive_secret", "secret", "STRIPE_KEY", "critical"),
    "stripe_secret_key": ("sensitive_secret", "secret", "STRIPE_KEY", "critical"),
    "razorpay_key_secret": ("sensitive_secret", "secret", "API_SECRET", "critical"),
    "sendgrid_api_key": ("sensitive_api_key", "secret", "SENDGRID_KEY", "critical"),
    "twilio_auth_token": ("sensitive_token", "secret", "TWILIO_TOKEN", "critical"),
    "openai_api_key": ("sensitive_api_key", "secret", "OPENAI_KEY", "critical"),
    "anthropic_api_key": ("sensitive_api_key", "secret", "ANTHROPIC_KEY", "critical"),
    "gemini_api_key": ("sensitive_api_key", "secret", "GEMINI_KEY", "critical"),
    "google_api_key": ("sensitive_api_key", "secret", "GOOGLE_API_KEY", "critical"),
    # Financial
    "credit_card": ("sensitive_credit_card", "financial", "CARD", "critical"),
    "card_number": ("sensitive_credit_card", "financial", "CARD", "critical"),
    "pan": ("sensitive_credit_card", "financial", "CARD", "critical"),
    "cvv": ("sensitive_cvv", "financial", "CVV", "critical"),
    "cvc": ("sensitive_cvv", "financial", "CVV", "critical"),
    "pin": ("sensitive_pin", "financial", "PIN", "critical"),
    "iban": ("sensitive_iban", "financial", "IBAN", "high"),
    # PII
    "ssn": ("sensitive_ssn", "pii", "SSN", "high"),
    "social_security": ("sensitive_ssn", "pii", "SSN", "high"),
    "email": ("sensitive_email", "pii", "EMAIL", "medium"),
    "e_mail": ("sensitive_email", "pii", "EMAIL", "medium"),
    "phone": ("sensitive_phone", "pii", "PHONE", "medium"),
    "phone_number": ("sensitive_phone", "pii", "PHONE", "medium"),
    "mobile": ("sensitive_phone", "pii", "PHONE", "medium"),
    # Network
    "ip": ("sensitive_ip", "network", "IP", "low"),
    "ip_address": ("sensitive_ip", "network", "IP", "low"),
    "client_ip": ("sensitive_ip", "network", "IP", "low"),
    "remote_addr": ("sensitive_ip", "network", "IP", "low"),
}

DEFAULT_SENSITIVE_KEYS: frozenset[str] = frozenset(SENSITIVE_KEY_METADATA.keys())

_RFC1918_OR_LOCAL_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

_PLACEHOLDER_RE = re.compile(
    r"^(?:<[A-Z][A-Z0-9_]*_\d+>|<[A-Z][A-Z0-9_]*>|\[REDACTED(?:_[A-Z0-9_]+)?\]|\*{3,})$"
)

_ENV_REF_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|\$\([^)]+\)|\{\{[^}]+\}\}|%\([^)]+\)[sd])$"
)

_NON_SECRET_LITERALS: frozenset[str] = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "nil",
        "undefined",
        "nan",
        "empty",
    }
)

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

_HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")

_NON_EMAIL_TLDS: frozenset[str] = frozenset(
    {
        "avif",
        "bmp",
        "css",
        "eot",
        "gif",
        "go",
        "htm",
        "html",
        "ico",
        "jpeg",
        "jpg",
        "js",
        "json",
        "map",
        "md",
        "otf",
        "png",
        "py",
        "rs",
        "svg",
        "tiff",
        "ts",
        "ttf",
        "webp",
        "woff",
        "woff2",
        "xml",
        "yaml",
        "yml",
    }
)

_ISO_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:$|[ T\-])")

_KV_KEY_NAMES = (
    r"password|passwd|pwd|passphrase|secret_key|secret|client_secret|webhook_secret|"
    r"signing_secret|master_key|encryption_key|api_key|api-key|apikey|"
    r"access_token|refresh_token|id_token|auth_token|bearer_token|token|"
    r"private_key|ssh_key|pgp_key|db_pass|db_password|aws_session_token|"
    r"session_id|csrf|xsrf|x-api-key|x_api_key|x-auth-token|x_auth_token|"
    r"x-access-token|x_access_token|x-csrf-token|x_csrf_token|"
    r"proxy-authorization|authorization|dsn|connection_string|database_url|db_url"
)

_CLI_FLAG_NAMES = (
    r"password|passwd|passphrase|secret|client-secret|client_secret|"
    r"api-key|api_key|apikey|token|access-token|access_token|"
    r"auth-token|auth_token|refresh-token|refresh_token"
)

# Built-in rule definitions
_RULE_PRIVATE_KEY = Rule(
    id="private_key",
    category="secret",
    placeholder="PRIVATE_KEY",
    severity="critical",
    description="PEM-encoded private key block (RSA, EC, DSA, OpenSSH, PGP, encrypted, generic).",
)
_RULE_AWS_ACCESS_KEY = Rule(
    id="aws_access_key",
    category="secret",
    placeholder="AWS_KEY",
    severity="critical",
    description="AWS access key ID (AKIA/ASIA/AIDA/AROA prefix).",
)
_RULE_AWS_SECRET = Rule(
    id="aws_secret_assignment",
    category="credential",
    placeholder="AWS_SECRET",
    severity="critical",
    description="AWS secret access key assignment.",
)
_RULE_ANTHROPIC_KEY = Rule(
    id="anthropic_key",
    category="secret",
    placeholder="ANTHROPIC_KEY",
    severity="critical",
    description="Anthropic API key (sk-ant- prefix).",
)
_RULE_OPENAI_KEY = Rule(
    id="openai_key",
    category="secret",
    placeholder="OPENAI_KEY",
    severity="critical",
    description="OpenAI API key (sk-/sk-proj-/sk-svcacct-/sk-admin- prefix).",
)
_RULE_GITHUB_TOKEN = Rule(
    id="github_token",
    category="secret",
    placeholder="GITHUB_TOKEN",
    severity="critical",
    description="GitHub personal access, OAuth, app, or refresh token.",
)
_RULE_GITLAB_TOKEN = Rule(
    id="gitlab_token",
    category="secret",
    placeholder="GITLAB_TOKEN",
    severity="critical",
    description="GitLab personal access token (glpat- prefix).",
)
_RULE_SLACK_TOKEN = Rule(
    id="slack_token",
    category="secret",
    placeholder="SLACK_TOKEN",
    severity="critical",
    description="Slack bot, user, app, or legacy token (xox[baprs]- prefix).",
)
_RULE_SLACK_WEBHOOK = Rule(
    id="slack_webhook",
    category="secret",
    placeholder="SLACK_WEBHOOK",
    severity="critical",
    description="Slack incoming webhook URL.",
)
_RULE_STRIPE_KEY = Rule(
    id="stripe_key",
    category="secret",
    placeholder="STRIPE_KEY",
    severity="critical",
    description="Stripe API or webhook signing secret (sk_/rk_/whsec_ prefix).",
)
_RULE_GOOGLE_API_KEY = Rule(
    id="google_api_key",
    category="secret",
    placeholder="GOOGLE_API_KEY",
    severity="critical",
    description="Google API key (AIza prefix).",
)
_RULE_SENDGRID_KEY = Rule(
    id="sendgrid_key",
    category="secret",
    placeholder="SENDGRID_KEY",
    severity="critical",
    description="SendGrid API key (SG. prefix).",
)
_RULE_TWILIO_KEY = Rule(
    id="twilio_key",
    category="secret",
    placeholder="TWILIO_KEY",
    severity="critical",
    description="Twilio API key SID (SK + 32 hex chars).",
)
_RULE_NPM_TOKEN = Rule(
    id="npm_token",
    category="secret",
    placeholder="NPM_TOKEN",
    severity="critical",
    description="npm automation or publish token (npm_ prefix).",
)
_RULE_PYPI_TOKEN = Rule(
    id="pypi_token",
    category="secret",
    placeholder="PYPI_TOKEN",
    severity="critical",
    description="PyPI API token (pypi- prefix).",
)
_RULE_HUGGINGFACE_TOKEN = Rule(
    id="huggingface_token",
    category="secret",
    placeholder="HF_TOKEN",
    severity="critical",
    description="Hugging Face user access token (hf_ prefix).",
)
_RULE_DISCORD_WEBHOOK = Rule(
    id="discord_webhook",
    category="secret",
    placeholder="DISCORD_WEBHOOK",
    severity="critical",
    description="Discord webhook URL.",
)
_RULE_JWT = Rule(
    id="jwt",
    category="secret",
    placeholder="JWT",
    severity="critical",
    description="JSON Web Token (3-part base64url starting with eyJ).",
)
_RULE_HIGH_ENTROPY = Rule(
    id="high_entropy_secret",
    category="secret",
    placeholder="SECRET",
    severity="high",
    description="Opt-in high-entropy token-like string detector.",
    enabled_by_default=False,
)
_RULE_CREDENTIALED_URL = Rule(
    id="credentialed_url",
    category="credential",
    placeholder="CREDENTIAL",
    severity="critical",
    description="Embedded user:password credentials inside a URL.",
)
_RULE_BEARER_TOKEN = Rule(
    id="bearer_token",
    category="credential",
    placeholder="TOKEN",
    severity="critical",
    description="Bearer authentication token value.",
)
_RULE_BASIC_AUTH = Rule(
    id="basic_auth",
    category="credential",
    placeholder="CREDENTIAL",
    severity="critical",
    description="HTTP Basic authentication credential value.",
)
_RULE_COOKIE_HEADER = Rule(
    id="cookie_header",
    category="credential",
    placeholder="COOKIE",
    severity="high",
    description="HTTP Cookie or Set-Cookie header value.",
)
_RULE_KV_SECRET = Rule(
    id="kv_secret",
    category="credential",
    placeholder="SECRET",
    severity="high",
    description="Inline secret/password/token assignment, header, or CLI flag value.",
)
_RULE_CREDIT_CARD = Rule(
    id="credit_card",
    category="financial",
    placeholder="CARD",
    severity="critical",
    description="Luhn-validated payment card number (13-19 digits).",
)
_RULE_SSN = Rule(
    id="ssn",
    category="pii",
    placeholder="SSN",
    severity="high",
    description="US Social Security Number in strict hyphenated format.",
)
_RULE_EMAIL = Rule(
    id="email",
    category="pii",
    placeholder="EMAIL",
    severity="medium",
    description="Email address (local-part only when preserve_domains is enabled).",
)
_RULE_PHONE = Rule(
    id="phone",
    category="pii",
    placeholder="PHONE",
    severity="medium",
    description="International or formatted phone number (10-15 digits).",
)
_RULE_IPV4 = Rule(
    id="ipv4",
    category="network",
    placeholder="IP",
    severity="low",
    description="IPv4 address (optionally preserves RFC1918/loopback/link-local).",
)
_RULE_IPV6 = Rule(
    id="ipv6",
    category="network",
    placeholder="IP",
    severity="low",
    description="IPv6 address (validated via ipaddress.IPv6Address).",
)

BUILTIN_RULES: tuple[Rule, ...] = (
    _RULE_PRIVATE_KEY,
    _RULE_AWS_ACCESS_KEY,
    _RULE_AWS_SECRET,
    _RULE_ANTHROPIC_KEY,
    _RULE_OPENAI_KEY,
    _RULE_GITHUB_TOKEN,
    _RULE_GITLAB_TOKEN,
    _RULE_SLACK_TOKEN,
    _RULE_SLACK_WEBHOOK,
    _RULE_STRIPE_KEY,
    _RULE_GOOGLE_API_KEY,
    _RULE_SENDGRID_KEY,
    _RULE_TWILIO_KEY,
    _RULE_NPM_TOKEN,
    _RULE_PYPI_TOKEN,
    _RULE_HUGGINGFACE_TOKEN,
    _RULE_DISCORD_WEBHOOK,
    _RULE_JWT,
    _RULE_HIGH_ENTROPY,
    _RULE_CREDENTIALED_URL,
    _RULE_BEARER_TOKEN,
    _RULE_BASIC_AUTH,
    _RULE_COOKIE_HEADER,
    _RULE_KV_SECRET,
    _RULE_CREDIT_CARD,
    _RULE_SSN,
    _RULE_EMAIL,
    _RULE_PHONE,
    _RULE_IPV4,
    _RULE_IPV6,
)


def list_rules() -> tuple[Rule, ...]:
    """Return all built-in detection rules."""
    return BUILTIN_RULES


_CAMEL_BOUNDARY_1_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_BOUNDARY_2_RE = re.compile(r"([a-z0-9])([A-Z])")


def _normalize_key(key: str) -> str:
    s = key.strip()
    s = _CAMEL_BOUNDARY_1_RE.sub(r"\1_\2", s)
    s = _CAMEL_BOUNDARY_2_RE.sub(r"\1_\2", s)
    return re.sub(r"[\s\-]+", "_", s).lower()


def classify_sensitive_key(
    key: str, extra_keys: frozenset[str] = frozenset()
) -> tuple[str, str, str, str] | None:
    """Return ``(rule_id, category, placeholder, severity)`` for a sensitive key."""
    norm = _normalize_key(key)
    if not norm:
        return None
    meta = SENSITIVE_KEY_METADATA.get(norm)
    if meta is not None:
        return meta
    if extra_keys:
        normalized_extras = {_normalize_key(k) for k in extra_keys}
        if norm in normalized_extras:
            return ("custom_sensitive_key", "secret", "SECRET", "high")
    return None


def is_sensitive_key(key: str, extra_keys: frozenset[str] = frozenset()) -> bool:
    """Return True if *key* is a built-in or configured sensitive key name."""
    return classify_sensitive_key(key, extra_keys) is not None


def is_valid_luhn(digits: str) -> bool:
    """Return True if *digits* is a numeric string passing the Luhn checksum."""
    if not digits or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character for *value*."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def is_private_or_loopback_ipv4(ip: str) -> bool:
    """Return True if *ip* is a valid RFC1918, loopback, or link-local IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError:
        return False
    return any(addr in network for network in _RFC1918_OR_LOCAL_NETWORKS)


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.match(value.strip()))


def _is_env_ref_at(text: str, start: int, end: int) -> bool:
    """Return True if text[start:end] is (or opens) a template/env-var reference."""
    value = text[start:end]
    if _ENV_REF_RE.match(value):
        return True
    # _PAT_KV_UNQUOTED stops before '}', ')', etc., so inspect up to 2 trailing chars.
    if value.startswith(("${", "{{", "$(", "%(")):
        max_end = len(text)
        for extra in (1, 2):
            if end + extra <= max_end and _ENV_REF_RE.match(text[start : end + extra]):
                return True
    return False


def _is_non_secret_value(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if _is_placeholder(stripped):
        return True
    if _ENV_REF_RE.match(stripped):
        return True
    if stripped.lower() in _NON_SECRET_LITERALS:
        return True
    return False


# Compiled ReDoS-safe built-in patterns
_PAT_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----"
    r"[\s\S]{1,16384}?"
    r"-----END (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----"
)
_PAT_AWS_ACCESS_KEY = re.compile(
    r"(?<![A-Z0-9])(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}(?![A-Z0-9])"
)
_PAT_AWS_SECRET = re.compile(
    r"(?i)\baws_secret_access_key\b[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{32,64})(?![A-Za-z0-9/+=])"
)
_PAT_ANTHROPIC_KEY = re.compile(
    r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,255}(?![A-Za-z0-9_-])"
)
_PAT_OPENAI_KEY = re.compile(
    r"(?<![A-Za-z0-9_-])sk-(proj-|svcacct-|admin-)?(?!ant-)([A-Za-z0-9_-]{20,255})(?![A-Za-z0-9_-])"
)
_PAT_GITHUB_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})(?![A-Za-z0-9_])"
)
_PAT_GITLAB_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_-])glpat-[A-Za-z0-9_-]{20,255}(?![A-Za-z0-9_-])"
)
_PAT_SLACK_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{10,255}(?![A-Za-z0-9_-])"
)
_PAT_SLACK_WEBHOOK = re.compile(
    r"https://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+"
)
_PAT_STRIPE_KEY = re.compile(
    r"(?<![A-Za-z0-9_])(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}|whsec_[A-Za-z0-9]{16,255})(?![A-Za-z0-9_])"
)
_PAT_GOOGLE_API_KEY = re.compile(
    r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])"
)
_PAT_SENDGRID_KEY = re.compile(
    r"(?<![A-Za-z0-9._-])SG\.[A-Za-z0-9_-]{16,128}\.[A-Za-z0-9_-]{24,256}(?![A-Za-z0-9._-])"
)
_PAT_TWILIO_KEY = re.compile(r"(?<![A-Za-z0-9])SK[0-9a-f]{32}(?![A-Za-z0-9])")
_PAT_NPM_TOKEN = re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{30,255}(?![A-Za-z0-9_])")
_PAT_PYPI_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{40,300}(?![A-Za-z0-9_-])"
)
_PAT_HUGGINGFACE_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{25,255}(?![A-Za-z0-9_])"
)
_PAT_DISCORD_WEBHOOK = re.compile(
    r"https://discord(?:app)?\.com/api/webhooks/\d{10,25}/[A-Za-z0-9_-]{20,128}"
)
_PAT_JWT = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"
)
_PAT_CREDENTIALED_URL = re.compile(
    r"\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|s?ftp|ssh|mssql)"
    r"://([^\s/@:?#\"'<>]*:[^\s/@?#\"'<>]+)@[^\s/\"'<>:]+"
)
_PAT_BEARER_TOKEN = re.compile(
    r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{12,})(?![A-Za-z0-9._~+/=-])"
)
_PAT_BASIC_AUTH = re.compile(
    r"(?i)((?:proxy-)?authorization[\"']?\s*[:=]\s*[\"']?)?\bbasic\s+([A-Za-z0-9+/]{8,}={0,2})(?![A-Za-z0-9+/=])"
)
_PAT_COOKIE_HEADER = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?:set-)?cookie\s*:\s*([^\r\n]+)"
)
_PAT_KV_QUOTED = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])(?:{_KV_KEY_NAMES})\s*[:=]\s*([\"'])([^\"'\r\n]{{1,512}})\1"
)
_PAT_KV_UNQUOTED = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])(?:{_KV_KEY_NAMES})\s*[:=]\s*([^\s\"',;\r\n\]}})]{{1,512}})"
)
_PAT_CLI_FLAG = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])--(?:{_CLI_FLAG_NAMES})(?:=|\s+)(?:([\"'])([^\"'\r\n]{{1,512}})\1|([^\s\"',;\r\n]{{1,512}}))"
)
_PAT_CURL_USER = re.compile(
    r"(?<![A-Za-z0-9_-])(?:-u|--user)(?:=|\s+)(?:([\"'])([^\"'\r\n:]+:[^\"'\r\n]+)\1|([^\s\"':]+:[^\s\"']+))"
)
_PAT_CREDIT_CARD = re.compile(
    r"(?<![0-9A-Za-z_-])(?:\d[ -]?){12,18}\d(?![0-9A-Za-z_-])"
)
_PAT_SSN = re.compile(
    r"(?<![0-9A-Za-z_-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![0-9A-Za-z_-])"
)
_PAT_EMAIL = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9][A-Za-z0-9._%+-]{0,63})"
    r"@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.([A-Za-z]{2,24}))"
    r"(?![A-Za-z0-9._-])"
)
_PAT_PHONE_FORMATTED = re.compile(
    r"(?<![0-9A-Za-z_+])(?:\+\d{1,3}[\s.-]?)?"
    r"(?:\(\d{2,4}\)[\s.-]?|\d{2,5}[\s.-])\d{3,5}[\s.-]\d{3,5}(?:[\s.-]\d{1,4})?"
    r"(?![0-9A-Za-z_-])"
)
_PAT_PHONE_E164 = re.compile(r"(?<![0-9A-Za-z_+])\+[1-9]\d{9,14}(?![0-9A-Za-z_-])")
_PAT_IPV4 = re.compile(
    r"(?<![0-9A-Za-z._-])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9A-Za-z._-])"
)
_PAT_IPV6 = re.compile(
    r"(?<![0-9A-Fa-f:])("
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|:(?::[0-9A-Fa-f]{1,4}){1,7}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r")(?![0-9A-Fa-f:])"
)
_PAT_HIGH_ENTROPY = re.compile(
    r"(?:([\"'])([A-Za-z0-9+/=_-]{20,256})\1|[:=]\s*([A-Za-z0-9+/=_-]{20,256})(?![A-Za-z0-9+/=_-]))"
)


def _rule_is_active(rule: Rule, config: RedactionConfig) -> bool:
    if rule.category not in config.enabled_categories:
        return False
    if rule.id in config.disabled_rules:
        return False
    if not rule.enabled_by_default and rule.id not in config.enabled_optional_rules:
        return False
    return True


def _custom_rule_is_active(rule: Rule, config: RedactionConfig) -> bool:
    if rule.category not in config.enabled_categories:
        return False
    if rule.id in config.disabled_rules:
        return False
    return True


def _is_allowlisted(
    value: str,
    allowlist_values: frozenset[str],
    allowlist_patterns: list[re.Pattern[str]],
) -> bool:
    if value in allowlist_values:
        return True
    return any(pat.search(value) is not None for pat in allowlist_patterns)


def compile_custom_rules(
    raw_rules: tuple[dict[str, str], ...],
) -> list[tuple[Rule, re.Pattern[str]]]:
    """Validate and compile user-supplied custom rule definitions."""
    compiled: list[tuple[Rule, re.Pattern[str]]] = []
    for idx, entry in enumerate(raw_rules, start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"Custom rule #{idx} must be a mapping")
        pattern_str = entry.get("pattern")
        if not pattern_str or not isinstance(pattern_str, str):
            raise ValueError(f"Custom rule #{idx} is missing a non-empty 'pattern'")
        rule_id = entry.get("id") or f"custom_{idx}"
        placeholder = (entry.get("placeholder") or rule_id).upper()
        category = entry.get("category") or "secret"
        severity = entry.get("severity") or "high"
        description = entry.get("description") or f"Custom rule {rule_id}"
        try:
            pattern = re.compile(pattern_str)
        except re.error as exc:
            raise ValueError(f"Invalid regex in custom rule '{rule_id}': {exc}") from exc
        rule = Rule(
            id=rule_id,
            category=category,
            placeholder=placeholder,
            severity=severity,
            description=description,
        )
        compiled.append((rule, pattern))
    return compiled


def _is_valid_openai_key(match: re.Match[str]) -> bool:
    prefix = match.group(1)
    body = match.group(2)
    if prefix:
        return True
    return any(ch.isdigit() or ch.isupper() for ch in body)


def _is_valid_credit_card(raw: str) -> bool:
    has_space = " " in raw
    has_dash = "-" in raw
    if has_space and has_dash:
        return False
    digits = raw.replace(" ", "").replace("-", "")
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    return is_valid_luhn(digits)


def _is_valid_phone(raw: str) -> bool:
    stripped = raw.strip()
    if _ISO_DATE_PREFIX_RE.match(stripped):
        return False
    digits = "".join(ch for ch in stripped if ch.isdigit())
    if not (10 <= len(digits) <= 15):
        return False
    if len(set(digits)) == 1:
        return False
    if not stripped.startswith("+") and "." in stripped and " " not in stripped and "-" not in stripped:
        try:
            ipaddress.IPv4Address(stripped)
            return False
        except ipaddress.AddressValueError:
            pass
    return True


def _is_high_entropy_candidate(value: str, min_entropy: float) -> bool:
    if _is_non_secret_value(value):
        return False
    if _UUID_RE.match(value):
        return False
    if _HEX_HASH_RE.match(value):
        return False
    if value.startswith(("/", "./", "../", "http://", "https://")):
        return False
    if "://" in value or "\\" in value:
        return False
    # Skip dotted module/class identifiers like com.example.ServiceImpl
    if "." in value and all(part.isidentifier() for part in value.split(".")):
        return False
    has_lower = any(ch.islower() for ch in value)
    has_upper = any(ch.isupper() for ch in value)
    has_digit = any(ch.isdigit() for ch in value)
    has_sym = any(ch in "+/=_-." for ch in value)
    classes = sum((has_lower, has_upper, has_digit, has_sym))
    if classes < 3 and not (classes == 2 and has_digit):
        return False
    return shannon_entropy(value) >= min_entropy


def _resolve_overlaps(candidates: list[SpanMatch]) -> list[SpanMatch]:
    """Deterministically keep non-overlapping matches by priority, length, start."""
    if len(candidates) <= 1:
        return candidates
    ordered = sorted(
        candidates,
        key=lambda m: (-m.priority, -(m.end - m.start), m.start),
    )
    selected: list[SpanMatch] = []
    starts: list[int] = []
    ends: list[int] = []
    for match in ordered:
        idx = bisect.bisect_left(starts, match.start)
        if idx > 0 and ends[idx - 1] > match.start:
            continue
        if idx < len(starts) and starts[idx] < match.end:
            continue
        starts.insert(idx, match.start)
        ends.insert(idx, match.end)
        selected.append(match)
    selected.sort(key=lambda m: m.start)
    return selected


def _is_valid_bearer_token(value: str) -> bool:
    if _is_non_secret_value(value):
        return False
    return len(value) >= 20 or any(not ch.islower() for ch in value)


def _scan_simple(
    candidates: list[SpanMatch],
    text: str,
    rule: Rule,
    pattern: re.Pattern[str],
    priority: int,
    config: RedactionConfig,
    allowlist_patterns: list[re.Pattern[str]],
    *,
    group: int = 0,
    validator: Callable[[str], bool] | None = None,
    match_validator: Callable[[re.Match[str]], bool] | None = None,
) -> None:
    if not _rule_is_active(rule, config):
        return
    for match in pattern.finditer(text):
        if match_validator is not None and not match_validator(match):
            continue
        value = match.group(group)
        if not value or _is_placeholder(value):
            continue
        if validator is not None and not validator(value):
            continue
        if _is_allowlisted(value, config.allowlist_values, allowlist_patterns):
            continue
        start, end = match.span(group)
        candidates.append(SpanMatch(rule, start, end, value, priority))


def find_matches(
    text: str,
    config: RedactionConfig,
    compiled_custom: list[tuple[Rule, re.Pattern[str]]] | None = None,
) -> list[SpanMatch]:
    """Find non-overlapping sensitive spans in *text* according to *config*."""
    if not text:
        return []

    allowlist_patterns = [re.compile(p) for p in config.allowlist_patterns]
    allowlist_values = config.allowlist_values
    candidates: list[SpanMatch] = []

    # 1. PEM private keys (highest built-in priority)
    _scan_simple(
        candidates, text, _RULE_PRIVATE_KEY, _PAT_PRIVATE_KEY, 160, config, allowlist_patterns
    )

    # 2. Specific provider secrets and webhooks
    _scan_simple(
        candidates, text, _RULE_AWS_ACCESS_KEY, _PAT_AWS_ACCESS_KEY, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates,
        text,
        _RULE_AWS_SECRET,
        _PAT_AWS_SECRET,
        150,
        config,
        allowlist_patterns,
        group=1,
        validator=lambda v: not _is_non_secret_value(v),
    )
    _scan_simple(
        candidates, text, _RULE_ANTHROPIC_KEY, _PAT_ANTHROPIC_KEY, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates,
        text,
        _RULE_OPENAI_KEY,
        _PAT_OPENAI_KEY,
        150,
        config,
        allowlist_patterns,
        match_validator=_is_valid_openai_key,
    )
    _scan_simple(
        candidates, text, _RULE_GITHUB_TOKEN, _PAT_GITHUB_TOKEN, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates, text, _RULE_GITLAB_TOKEN, _PAT_GITLAB_TOKEN, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates,
        text,
        _RULE_SLACK_TOKEN,
        _PAT_SLACK_TOKEN,
        150,
        config,
        allowlist_patterns,
        validator=lambda v: any(ch.isdigit() for ch in v),
    )
    _scan_simple(
        candidates, text, _RULE_SLACK_WEBHOOK, _PAT_SLACK_WEBHOOK, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates, text, _RULE_STRIPE_KEY, _PAT_STRIPE_KEY, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates, text, _RULE_GOOGLE_API_KEY, _PAT_GOOGLE_API_KEY, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates, text, _RULE_SENDGRID_KEY, _PAT_SENDGRID_KEY, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates, text, _RULE_TWILIO_KEY, _PAT_TWILIO_KEY, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates, text, _RULE_NPM_TOKEN, _PAT_NPM_TOKEN, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates, text, _RULE_PYPI_TOKEN, _PAT_PYPI_TOKEN, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates,
        text,
        _RULE_HUGGINGFACE_TOKEN,
        _PAT_HUGGINGFACE_TOKEN,
        150,
        config,
        allowlist_patterns,
    )
    _scan_simple(
        candidates, text, _RULE_DISCORD_WEBHOOK, _PAT_DISCORD_WEBHOOK, 150, config, allowlist_patterns
    )
    _scan_simple(
        candidates, text, _RULE_JWT, _PAT_JWT, 150, config, allowlist_patterns
    )

    # 3. Credentialed URLs (redact only user:password segment)
    if _rule_is_active(_RULE_CREDENTIALED_URL, config):
        for match in _PAT_CREDENTIALED_URL.finditer(text):
            creds = match.group(1)
            if _is_placeholder(creds):
                continue
            user, _, password = creds.partition(":")
            if not password or _is_non_secret_value(password):
                continue
            if _ENV_REF_RE.match(user) and _ENV_REF_RE.match(password):
                continue
            if _is_allowlisted(creds, allowlist_values, allowlist_patterns):
                continue
            start, end = match.span(1)
            candidates.append(SpanMatch(_RULE_CREDENTIALED_URL, start, end, creds, 140))

    # 4. Authorization headers & cookies
    _scan_simple(
        candidates,
        text,
        _RULE_BEARER_TOKEN,
        _PAT_BEARER_TOKEN,
        135,
        config,
        allowlist_patterns,
        group=1,
        validator=_is_valid_bearer_token,
    )
    if _rule_is_active(_RULE_BASIC_AUTH, config):
        for match in _PAT_BASIC_AUTH.finditer(text):
            has_header = match.group(1) is not None
            token = match.group(2)
            if _is_non_secret_value(token):
                continue
            if not has_header and not any(not ch.islower() for ch in token):
                continue
            if _is_allowlisted(token, allowlist_values, allowlist_patterns):
                continue
            start, end = match.span(2)
            candidates.append(SpanMatch(_RULE_BASIC_AUTH, start, end, token, 135))

    if _rule_is_active(_RULE_COOKIE_HEADER, config):
        for match in _PAT_COOKIE_HEADER.finditer(text):
            raw_value = match.group(1).strip()
            if not raw_value or _is_non_secret_value(raw_value):
                continue
            if _is_allowlisted(raw_value, allowlist_values, allowlist_patterns):
                continue
            # Preserve trailing whitespace alignment by stripping right only
            start = match.start(1)
            end = start + len(match.group(1).rstrip())
            value = text[start:end]
            if value and not _is_placeholder(value):
                candidates.append(SpanMatch(_RULE_COOKIE_HEADER, start, end, value, 135))

    # 5. Financial & strict PII
    _scan_simple(
        candidates,
        text,
        _RULE_CREDIT_CARD,
        _PAT_CREDIT_CARD,
        130,
        config,
        allowlist_patterns,
        validator=_is_valid_credit_card,
    )
    _scan_simple(
        candidates, text, _RULE_SSN, _PAT_SSN, 125, config, allowlist_patterns
    )

    if _rule_is_active(_RULE_EMAIL, config):
        for match in _PAT_EMAIL.finditer(text):
            full_email = match.group(0)
            tld = match.group(3).lower()
            if tld in _NON_EMAIL_TLDS:
                continue
            if _is_placeholder(full_email):
                continue
            if _is_allowlisted(full_email, allowlist_values, allowlist_patterns):
                continue
            if config.preserve_domains:
                local_part = match.group(1)
                if _is_allowlisted(local_part, allowlist_values, allowlist_patterns):
                    continue
                start, end = match.span(1)
                candidates.append(SpanMatch(_RULE_EMAIL, start, end, local_part, 120))
            else:
                start, end = match.span(0)
                candidates.append(SpanMatch(_RULE_EMAIL, start, end, full_email, 120))

    # 6. Generic key-value assignments, CLI flags, and cURL -u credentials
    if _rule_is_active(_RULE_KV_SECRET, config):
        for match in _PAT_KV_QUOTED.finditer(text):
            value = match.group(2)
            if _is_non_secret_value(value):
                continue
            if _is_allowlisted(value, allowlist_values, allowlist_patterns):
                continue
            start, end = match.span(2)
            candidates.append(SpanMatch(_RULE_KV_SECRET, start, end, value, 115))
        for match in _PAT_KV_UNQUOTED.finditer(text):
            value = match.group(1)
            start, end = match.span(1)
            if _is_non_secret_value(value) or _is_env_ref_at(text, start, end):
                continue
            # Avoid redacting quoted values already matched or lone quote marks
            if value[0] in ("'", '"'):
                continue
            # Keep auth scheme intact when followed by a token (handled by bearer/basic/jwt)
            if value.lower() in {"bearer", "basic", "digest"}:
                after = match.end(1)
                if after < len(text) and text[after] in (" ", "\t"):
                    continue
            if _is_allowlisted(value, allowlist_values, allowlist_patterns):
                continue
            candidates.append(SpanMatch(_RULE_KV_SECRET, start, end, value, 115))
        for match in _PAT_CLI_FLAG.finditer(text):
            group_idx = 2 if match.group(2) is not None else 3
            value = match.group(group_idx)
            if not value or _is_non_secret_value(value):
                continue
            if _is_allowlisted(value, allowlist_values, allowlist_patterns):
                continue
            start, end = match.span(group_idx)
            candidates.append(SpanMatch(_RULE_KV_SECRET, start, end, value, 115))
        for match in _PAT_CURL_USER.finditer(text):
            group_idx = 2 if match.group(2) is not None else 3
            value = match.group(group_idx)
            if not value or _is_non_secret_value(value):
                continue
            if _is_allowlisted(value, allowlist_values, allowlist_patterns):
                continue
            start, end = match.span(group_idx)
            candidates.append(SpanMatch(_RULE_KV_SECRET, start, end, value, 115))

    # 7. Phone numbers
    _scan_simple(
        candidates,
        text,
        _RULE_PHONE,
        _PAT_PHONE_FORMATTED,
        110,
        config,
        allowlist_patterns,
        validator=_is_valid_phone,
    )
    _scan_simple(
        candidates,
        text,
        _RULE_PHONE,
        _PAT_PHONE_E164,
        110,
        config,
        allowlist_patterns,
        validator=_is_valid_phone,
    )

    # 8. Network addresses (IPv4 / IPv6)
    if _rule_is_active(_RULE_IPV4, config):
        for match in _PAT_IPV4.finditer(text):
            ip_str = match.group(1)
            try:
                ipaddress.IPv4Address(ip_str)
            except ipaddress.AddressValueError:
                continue
            if config.preserve_rfc1918 and is_private_or_loopback_ipv4(ip_str):
                continue
            if _is_allowlisted(ip_str, allowlist_values, allowlist_patterns):
                continue
            start, end = match.span(1)
            candidates.append(SpanMatch(_RULE_IPV4, start, end, ip_str, 105))

    if _rule_is_active(_RULE_IPV6, config):
        for match in _PAT_IPV6.finditer(text):
            ip_str = match.group(1)
            if ip_str == "::":
                continue
            try:
                addr = ipaddress.IPv6Address(ip_str)
            except ipaddress.AddressValueError:
                continue
            if config.preserve_rfc1918 and (addr.is_loopback or addr.is_link_local):
                continue
            if _is_allowlisted(ip_str, allowlist_values, allowlist_patterns):
                continue
            start, end = match.span(1)
            candidates.append(SpanMatch(_RULE_IPV6, start, end, ip_str, 105))

    # 9. Opt-in high-entropy secret fallback
    if _rule_is_active(_RULE_HIGH_ENTROPY, config):
        for match in _PAT_HIGH_ENTROPY.finditer(text):
            group_idx = 2 if match.group(2) is not None else 3
            value = match.group(group_idx)
            if not _is_high_entropy_candidate(value, config.min_secret_entropy):
                continue
            if _is_allowlisted(value, allowlist_values, allowlist_patterns):
                continue
            start, end = match.span(group_idx)
            candidates.append(SpanMatch(_RULE_HIGH_ENTROPY, start, end, value, 90))

    # 10. Custom user rules (highest priority)
    custom_entries = compiled_custom
    if custom_entries is None and config.custom_rules:
        custom_entries = compile_custom_rules(config.custom_rules)
    if custom_entries:
        for rule, pattern in custom_entries:
            if not _custom_rule_is_active(rule, config):
                continue
            for match in pattern.finditer(text):
                value = match.group(0)
                if not value or _is_placeholder(value):
                    continue
                if _is_allowlisted(value, allowlist_values, allowlist_patterns):
                    continue
                candidates.append(SpanMatch(rule, match.start(), match.end(), value, 200))

    return _resolve_overlaps(candidates)
