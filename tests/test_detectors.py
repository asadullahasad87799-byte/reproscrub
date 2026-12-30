"""Unit tests for reproscrub.detectors."""

from __future__ import annotations

from pathlib import Path
import sys
import time
import unittest

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from reproscrub.detectors import (
    BUILTIN_RULES,
    classify_sensitive_key,
    compile_custom_rules,
    find_matches,
    is_private_or_loopback_ipv4,
    is_sensitive_key,
    is_valid_luhn,
    list_rules,
    shannon_entropy,
)
from reproscrub.models import DEFAULT_CATEGORIES, RedactionConfig


def _build_pem_block() -> str:
    begin = "-----BEGIN " + "RSA PRIVATE KEY-----"
    end = "-----END " + "RSA PRIVATE KEY-----"
    body = "MIIEFAKEBODYDATA" * 4
    return f"{begin}\n{body}\n{end}"


def _build_jwt() -> str:
    header = "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    payload = "eyJ" + "zdWIiOiJzeW50aGV0aWMtdXNlci0xIn0"
    sig = "FAKE_SIG_" + "0" * 16
    return f"{header}.{payload}.{sig}"


def _build_vendor_samples() -> dict[str, tuple[str, str]]:
    """Return mapping of rule_id -> (input_text, expected_matched_value).

    All values are unmistakably synthetic and assembled via concatenation so
    static secret scanners do not mistake test fixtures for real credentials.
    """
    pem = _build_pem_block()
    aws_key = "AKIA" + "0123456789ABCDEF"
    aws_sec_val = "FakeAwsSec" + "0123456789" * 3
    ant_key = "sk-" + "ant-" + "api03-" + "FAKE_" + "A" * 24
    oai_key = "sk-" + "proj-" + "FAKE_" + "B" * 24
    gh_tok = "ghp_" + "A1b2" * 9
    gl_tok = "glpat-" + "FAKE_" + "C" * 20
    sl_tok = "xoxb-" + "1234567890-" + "FAKE-TOKEN-0"
    sl_hook = "https://hooks.slack.com/services/" + "T00000000/B00000000/FAKEHOOK0000"
    stripe_key = "sk_" + "test_" + "FAKE0123456789abcdef"
    google_key = "AIza" + "0" * 35
    sg_key = "SG." + "FAKE0123456789ab" + "." + "FAKE0123456789abcdefghij"
    twilio_key = "SK" + "0123456789abcdef" * 2
    npm_tok = "npm_" + "F" * 32
    pypi_tok = "pypi-" + "FAKE_" + "D" * 40
    hf_tok = "hf_" + "E" * 28
    discord_hook = "https://discord.com/api/webhooks/" + "123456789012345678/" + "FAKE_WEBHOOK_TOKEN_012345"
    jwt_tok = _build_jwt()
    high_ent = "aB3xY9_mK7-pQ2+rT5/wN8=zL1qW4"
    cred_val = "fake_user:FAKE_PASS_123"
    bearer_val = "fake-bearer-token-0001"
    basic_val = "ZmFrZS11c2VyOnBhc3M="
    cookie_val = "session_id=FAKE_SESS_999; theme=dark"
    kv_val = "FAKE_KV_PASS_42"
    card_val = "4111-1111-1111-1111"
    ssn_val = "123-45-6789"
    email_val = "alice.dev@example.com"
    phone_val = "+1-202-555-0148"
    ipv4_val = "203.0.113.42"
    ipv6_val = "2001:db8:85a3::8a2e:370:7334"

    return {
        "private_key": (f"key:\n{pem}\ndone", pem),
        "aws_access_key": (f"id={aws_key}", aws_key),
        "aws_secret_assignment": (f"aws_secret_access_key={aws_sec_val}", aws_sec_val),
        "anthropic_key": (f"token={ant_key}", ant_key),
        "openai_key": (f"token={oai_key}", oai_key),
        "github_token": (f"token={gh_tok}", gh_tok),
        "gitlab_token": (f"token={gl_tok}", gl_tok),
        "slack_token": (f"token={sl_tok}", sl_tok),
        "slack_webhook": (f"webhook={sl_hook}", sl_hook),
        "stripe_key": (f"key={stripe_key}", stripe_key),
        "google_api_key": (f"key={google_key}", google_key),
        "sendgrid_key": (f"key={sg_key}", sg_key),
        "twilio_key": (f"key={twilio_key}", twilio_key),
        "npm_token": (f"token={npm_tok}", npm_tok),
        "pypi_token": (f"token={pypi_tok}", pypi_tok),
        "huggingface_token": (f"token={hf_tok}", hf_tok),
        "discord_webhook": (f"hook={discord_hook}", discord_hook),
        "jwt": (f"jwt={jwt_tok}", jwt_tok),
        "high_entropy_secret": (f"opaque={high_ent}", high_ent),
        "credentialed_url": (f"postgres://{cred_val}@db.example.internal:5432/app", cred_val),
        "bearer_token": (f"Authorization: Bearer {bearer_val}", bearer_val),
        "basic_auth": (f"Authorization: Basic {basic_val}", basic_val),
        "cookie_header": (f"Cookie: {cookie_val}", cookie_val),
        "kv_secret": (f"password={kv_val}", kv_val),
        "credit_card": (f"card={card_val}", card_val),
        "ssn": (f"ssn={ssn_val}", ssn_val),
        "email": (f"user={email_val}", email_val),
        "phone": (f"tel={phone_val}", phone_val),
        "ipv4": (f"ip={ipv4_val}", ipv4_val),
        "ipv6": (f"ip={ipv6_val}", ipv6_val),
    }


class TestBuiltinRules(unittest.TestCase):
    def test_thirty_builtin_rules_present(self) -> None:
        rules = list_rules()
        self.assertEqual(len(rules), 30)
        self.assertEqual(rules, BUILTIN_RULES)
        self.assertEqual(len({r.id for r in rules}), 30)

    def test_every_builtin_rule_true_positive(self) -> None:
        samples = _build_vendor_samples()
        self.assertEqual(set(samples.keys()), {r.id for r in BUILTIN_RULES})

        default_cfg = RedactionConfig()
        opt_in_cfg = RedactionConfig(
            enabled_optional_rules=frozenset({"high_entropy_secret"}),
            min_secret_entropy=3.5,
        )

        for rule_id, (text, expected_val) in samples.items():
            cfg = opt_in_cfg if rule_id == "high_entropy_secret" else default_cfg
            with self.subTest(rule_id=rule_id):
                matches = find_matches(text, cfg)
                hit = [m for m in matches if m.rule.id == rule_id]
                self.assertTrue(
                    hit,
                    f"Expected rule {rule_id!r} to match {text!r}, got {[(m.rule.id, m.value) for m in matches]}",
                )
                self.assertEqual(hit[0].value, expected_val)

    def test_high_entropy_secret_opt_in_only(self) -> None:
        candidate = "opaque=" + "aB3xY9_mK7-pQ2+rT5/wN8=zL1qW4"
        default_matches = find_matches(candidate, RedactionConfig())
        self.assertFalse(any(m.rule.id == "high_entropy_secret" for m in default_matches))

        enabled_cfg = RedactionConfig(
            enabled_optional_rules=frozenset({"high_entropy_secret"}),
            min_secret_entropy=4.0,
        )
        enabled_matches = find_matches(candidate, enabled_cfg)
        self.assertTrue(any(m.rule.id == "high_entropy_secret" for m in enabled_matches))

    def test_high_entropy_skips_uuid_and_hex_hash(self) -> None:
        cfg = RedactionConfig(
            enabled_optional_rules=frozenset({"high_entropy_secret"}),
            min_secret_entropy=2.0,
        )
        text = (
            'id="550e8400-e29b-41d4-a716-446655440000" '
            'sha="0123456789abcdef0123456789abcdef01234567" '
            'pkg="com.example.ServiceImpl"'
        )
        self.assertEqual(find_matches(text, cfg), [])

    def test_openai_lowercase_word_skipped(self) -> None:
        # Plain lowercase words starting with sk- should not trigger openai_key
        text = "token=sk-" + "abcdefghijklmnopqrstuvwx"
        cfg = RedactionConfig(disabled_rules=frozenset({"kv_secret"}))
        self.assertEqual(find_matches(text, cfg), [])

    def test_curl_user_and_cli_flags_matched(self) -> None:
        text = "curl -u demo:FAKE_CURL_PASS https://example.com --api-key=FAKE_CLI_KEY_99"
        matches = find_matches(text, RedactionConfig())
        values = {m.value for m in matches}
        self.assertIn("demo:FAKE_CURL_PASS", values)
        self.assertIn("FAKE_CLI_KEY_99", values)

    def test_slack_token_requires_digit(self) -> None:
        # Synthetic all-alpha token should not match slack_token
        text = "xoxb-" + "abcdef-ghijkl-mnopqr"
        matches = find_matches(text, RedactionConfig())
        self.assertFalse(any(m.rule.id == "slack_token" for m in matches))

    def test_discord_app_webhook_matched(self) -> None:
        hook = "https://discordapp.com/api/webhooks/" + "123456789012345678/" + "FAKE_DISCORD_TOKEN_012345"
        matches = find_matches(hook, RedactionConfig())
        self.assertEqual([m.rule.id for m in matches], ["discord_webhook"])

    def test_phone_e164_matched(self) -> None:
        matches = find_matches("call +12025550148 now", RedactionConfig())
        self.assertEqual([(m.rule.id, m.value) for m in matches], [("phone", "+12025550148")])


class TestFalsePositiveRegressions(unittest.TestCase):
    def test_benign_tokens_and_prose_not_matched(self) -> None:
        cfg = RedactionConfig()
        benign_samples = [
            "uuid=550e8400-e29b-41d4-a716-446655440000",
            "commit=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
            "date=2026-01-15",
            "ts=2026-01-15T09:12:01Z",
            "time=09:12:01",
            "version=1.2.3",
            "release=v1.2.3.4",
            "dep=pkg@1.2.3",
            "asset=icon@2x.png",
            "already=<EMAIL_1>@example.com",
            "already=<EMAIL_1>",
            "masked=[REDACTED]",
            "password=${DB_PASS}",
            "password=$SECRET",
            "password={{TEMPLATE}}",
            "password=$(cmd)",
            "password=None",
            "password=null",
            "password=true",
            "password=false",
            "card=4111-1111-1111-1112",  # invalid Luhn
            "ssn=000-12-3456",
            "ssn=666-12-3456",
            "ssn=900-12-3456",
            "ssn=123-00-6789",
            "ssn=123-45-0000",
            "Supports basic authentication and bearer tokens",
            "Supports Bearer authentication and Bearer authorization",
            "Basic authentication is disabled by default",
            "1.2.3.999 is not an IPv4 address",
            "repeated=4444-4444-4444-4444",
        ]
        for sample in benign_samples:
            with self.subTest(sample=sample):
                matches = find_matches(sample, cfg)
                self.assertEqual(
                    matches,
                    [],
                    f"False positive on {sample!r}: {[(m.rule.id, m.value) for m in matches]}",
                )

    def test_ipv6_valid_vs_timestamps(self) -> None:
        cfg = RedactionConfig()
        self.assertEqual(find_matches("at 12:34:56 and 23:59:59 done", cfg), [])
        self.assertEqual(find_matches("unspecified :: ok", cfg), [])
        matches = find_matches("client fe80::1 and 2001:db8::1", cfg)
        self.assertEqual([(m.rule.id, m.value) for m in matches], [("ipv6", "fe80::1"), ("ipv6", "2001:db8::1")])

        rfc_cfg = RedactionConfig(preserve_rfc1918=True)
        matches_rfc = find_matches("client ::1 fe80::1 and 2001:db8::1", rfc_cfg)
        self.assertEqual([(m.rule.id, m.value) for m in matches_rfc], [("ipv6", "2001:db8::1")])


class TestFlagsAndFiltering(unittest.TestCase):
    def test_preserve_domains(self) -> None:
        cfg = RedactionConfig(preserve_domains=True)
        matches = find_matches("contact alice.dev@example.com", cfg)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].rule.id, "email")
        self.assertEqual(matches[0].value, "alice.dev")

    def test_preserve_rfc1918(self) -> None:
        cfg = RedactionConfig(preserve_rfc1918=True)
        text = "priv=10.0.0.5 loop=127.0.0.1 link=169.254.1.2 c172=172.16.5.4 lan=192.168.1.9 pub=203.0.113.42"
        matches = find_matches(text, cfg)
        self.assertEqual([(m.rule.id, m.value) for m in matches], [("ipv4", "203.0.113.42")])

    def test_overlap_resolution_priority(self) -> None:
        cfg = RedactionConfig()
        # JWT inside a Bearer header -> JWT (150) beats Bearer (135)
        jwt_tok = _build_jwt()
        matches = find_matches(f"Authorization: Bearer {jwt_tok}", cfg)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].rule.id, "jwt")
        self.assertEqual(matches[0].value, jwt_tok)

        # Credentialed URL (140) beats email-like match (120) inside user:pass@host
        url = "https://alice:FAKE_PASS@example.com/path"
        url_matches = find_matches(url, cfg)
        self.assertEqual([(m.rule.id, m.value) for m in url_matches], [("credentialed_url", "alice:FAKE_PASS")])

        # Private key (160) beats embedded emails/IPs/API keys
        pem = (
            "-----BEGIN " + "PRIVATE KEY-----\n"
            "alice@example.com 203.0.113.42\n"
            "-----END " + "PRIVATE KEY-----"
        )
        pem_matches = find_matches(pem, cfg)
        self.assertEqual([(m.rule.id, m.value) for m in pem_matches], [("private_key", pem)])

        # AWS access key (150) inside kv assignment (115) -> AWS key wins
        aws_key = "AKIA" + "0123456789ABCDEF"
        kv_matches = find_matches(f"api_key={aws_key}", cfg)
        self.assertEqual([(m.rule.id, m.value) for m in kv_matches], [("aws_access_key", aws_key)])

    def test_allowlist_literal_and_regex(self) -> None:
        cfg = RedactionConfig(
            allowlist_values=frozenset({"safe@example.com"}),
            allowlist_patterns=(r"^192\.0\.2\.\d+$",),
        )
        text = "ok=safe@example.com bad=real@example.com doc=192.0.2.10 pub=203.0.113.10"
        matches = find_matches(text, cfg)
        self.assertEqual([m.value for m in matches], ["real@example.com", "203.0.113.10"])

    def test_enabled_categories_and_disabled_rules(self) -> None:
        text = "alice@example.com 203.0.113.10 ssn=123-45-6789"
        only_net = RedactionConfig(enabled_categories=frozenset({"network"}))
        self.assertEqual([m.rule.id for m in find_matches(text, only_net)], ["ipv4"])

        no_ssn = RedactionConfig(
            enabled_categories=DEFAULT_CATEGORIES,
            disabled_rules=frozenset({"ssn"}),
        )
        self.assertEqual(
            sorted(m.rule.id for m in find_matches(text, no_ssn)),
            ["email", "ipv4"],
        )

    def test_compile_custom_rules_valid_and_invalid(self) -> None:
        compiled = compile_custom_rules(
            (
                {
                    "id": "cust_id",
                    "pattern": r"\bCUST-\d{6}\b",
                    "placeholder": "customer_id",
                    "category": "pii",
                    "severity": "medium",
                },
            )
        )
        self.assertEqual(len(compiled), 1)
        rule, _ = compiled[0]
        self.assertEqual(rule.id, "cust_id")
        self.assertEqual(rule.placeholder, "CUSTOMER_ID")

        cfg = RedactionConfig(
            custom_rules=(
                {"id": "cust_id", "pattern": r"\bCUST-\d{6}\b", "category": "pii"},
            )
        )
        matches = find_matches("tenant=CUST-004219", cfg)
        self.assertEqual([(m.rule.id, m.value) for m in matches], [("cust_id", "CUST-004219")])

        with self.assertRaises(ValueError):
            compile_custom_rules(({"id": "bad_rx", "pattern": "[unclosed"},))
        with self.assertRaises(ValueError):
            compile_custom_rules(({"id": "missing_pat"},))
        with self.assertRaises(ValueError):
            compile_custom_rules(("not_a_dict",))  # type: ignore[arg-type]


class TestHelpersAndReDoS(unittest.TestCase):
    def test_is_valid_luhn(self) -> None:
        self.assertTrue(is_valid_luhn("4111111111111111"))
        self.assertTrue(is_valid_luhn("4242424242424242"))
        self.assertFalse(is_valid_luhn("4111111111111112"))
        self.assertFalse(is_valid_luhn(""))
        self.assertFalse(is_valid_luhn("4111-1111"))

    def test_shannon_entropy(self) -> None:
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaaaaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0, places=6)
        self.assertGreater(shannon_entropy("aB3xY9_mK7-pQ2+r"), 3.5)

    def test_is_private_or_loopback_ipv4(self) -> None:
        for priv in ("10.0.0.1", "127.0.0.1", "169.254.10.20", "172.16.0.1", "172.31.255.254", "192.168.0.1"):
            with self.subTest(ip=priv):
                self.assertTrue(is_private_or_loopback_ipv4(priv))
        for pub in ("1.1.1.1", "8.8.8.8", "172.15.255.255", "172.32.0.1", "203.0.113.42", "not-an-ip"):
            with self.subTest(ip=pub):
                self.assertFalse(is_private_or_loopback_ipv4(pub))

    def test_sensitive_key_helpers(self) -> None:
        self.assertTrue(is_sensitive_key("password"))
        self.assertTrue(is_sensitive_key("X-API-Key"))
        self.assertTrue(is_sensitive_key("  client secret  "))
        self.assertTrue(is_sensitive_key("accessToken"))
        self.assertTrue(is_sensitive_key("clientSecret"))
        self.assertTrue(is_sensitive_key("dbPassword"))
        self.assertTrue(is_sensitive_key("sessionId"))
        self.assertTrue(is_sensitive_key("phoneNumber"))
        self.assertTrue(is_sensitive_key("passwords"))
        self.assertTrue(is_sensitive_key("tokens"))
        self.assertTrue(is_sensitive_key("secrets"))
        self.assertTrue(is_sensitive_key("api_keys"))
        self.assertTrue(is_sensitive_key("pass"))
        self.assertTrue(is_sensitive_key("api_secret"))
        self.assertFalse(is_sensitive_key("username"))
        self.assertTrue(is_sensitive_key("partner_token", frozenset({"partner-token"})))

        self.assertEqual(
            classify_sensitive_key("api-key"),
            ("sensitive_api_key", "secret", "API_KEY", "critical"),
        )
        self.assertEqual(
            classify_sensitive_key("partner_token", frozenset({"partner_token"})),
            ("custom_sensitive_key", "secret", "SECRET", "high"),
        )
        self.assertIsNone(classify_sensitive_key("display_name"))
        self.assertIsNone(classify_sensitive_key("   "))

    def test_redos_sanity(self) -> None:
        cfg = RedactionConfig(
            enabled_optional_rules=frozenset({"high_entropy_secret"}),
        )
        adversarial_inputs = [
            "a" * 5000 + "@",
            "1 " * 1000 + "x",
            "1-" * 1000 + "x",
            "1:" * 1000 + "z",
            "password=" + "a" * 4000,
            "-----BEGIN " + "RSA PRIVATE KEY-----" + "A" * 20000,
            "eyJ" + "a" * 4000 + "." + "b" * 4000,
            "https://" + "a" * 2000 + ":" + "b" * 2000,
            "0." * 1000 + "0",
        ]
        for payload in adversarial_inputs:
            start = time.perf_counter()
            find_matches(payload, cfg)
            elapsed = time.perf_counter() - start
            self.assertLess(
                elapsed,
                0.5,
                f"Potential ReDoS ({elapsed:.3f}s) on payload prefix {payload[:40]!r}",
            )


if __name__ == "__main__":
    unittest.main()
