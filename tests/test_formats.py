"""Unit tests for reproscrub.formats."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from reproscrub.formats import SUPPORTED_FORMATS, detect_format, scrub_with_format
from reproscrub.models import RedactionConfig


class _Recorder:
    """Deterministic stub callbacks for testing format adapters directly."""

    def __init__(self) -> None:
        self.plain_calls: list[tuple[str, str, int, str | None]] = []
        self.sensitive_calls: list[tuple[str, str, str, str, str, str, int, str | None]] = []
        self._counter = 0

    def scrub_plain(self, text: str, source: str, line_offset: int, key_path: str | None) -> str:
        self.plain_calls.append((text, source, line_offset, key_path))
        return text

    def redact_sensitive(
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
        self.sensitive_calls.append(
            (value, rule_id, category, placeholder, severity, source, line, key_path)
        )
        self._counter += 1
        return f"<{placeholder}_{self._counter}>"


class TestDetectFormat(unittest.TestCase):
    def test_extension_detection(self) -> None:
        cases = [
            ("payload.json", "not json", "json"),
            ("events.jsonl", "x", "jsonl"),
            ("events.ndjson", "x", "jsonl"),
            ("data.csv", "x", "csv"),
            ("data.tsv", "x", "tsv"),
            (".env", "x", "env"),
            (".env.local", "x", "env"),
            ("prod.env", "x", "env"),
        ]
        for filename, content, expected in cases:
            with self.subTest(filename=filename):
                self.assertEqual(detect_format(content, filename=filename), expected)

    def test_content_sniffing(self) -> None:
        self.assertEqual(detect_format('{"a": 1}'), "json")
        self.assertEqual(detect_format('[1, 2, 3]'), "json")
        self.assertEqual(detect_format('\ufeff{"a": 1}'), "json")
        self.assertEqual(detect_format('{"a": 1}\n{"a": 2}\n'), "jsonl")
        self.assertEqual(detect_format("DB_PASS=fake\nAPI_KEY=demo\n"), "env")
        self.assertEqual(detect_format("export SECRET_VAL=fake\n"), "env")
        self.assertEqual(detect_format("name,email,role\nalice,a@example.com,admin\n"), "csv")
        self.assertEqual(detect_format("name\temail\nalice\ta@example.com\n"), "tsv")
        self.assertEqual(detect_format("just plain log prose with words"), "text")
        self.assertEqual(detect_format(""), "text")
        # Single lowercase key=val should not sniff as env
        self.assertEqual(detect_format("status=ok"), "text")
        # Prose with commas and spaces should not sniff as CSV
        self.assertEqual(detect_format("hello, world, friend\nhow, are, you\n"), "text")
        # Quoted multiline CSV/TSV where inner line lacks delimiter still sniffs correctly
        self.assertEqual(
            detect_format('name,email,note\nAlice,alice@example.com,"line1\nline2"\n'),
            "csv",
        )
        self.assertEqual(
            detect_format('name\tnote\nAlice\t"line1\nline2"\n'),
            "tsv",
        )

    def test_unknown_explicit_format_raises(self) -> None:
        rec = _Recorder()
        self.assertIn("auto", SUPPORTED_FORMATS)
        with self.assertRaises(ValueError):
            scrub_with_format(
                "hello",
                "yaml",
                RedactionConfig(),
                scrub_plain=rec.scrub_plain,
                redact_sensitive=rec.redact_sensitive,
            )


class TestJsonFormat(unittest.TestCase):
    def test_nested_objects_arrays_sensitive_keys_and_types(self) -> None:
        payload = {
            "auth": {
                "password": "FAKE_PASSWORD",
                "authorization": "Bearer FAKE_BEARER",
                "api_key": "FAKE_API_KEY",
                "enabled": True,
                "empty_val": None,
                "retries": 3,
                "aliases": ["FAKE_KEY_A", {"token": "FAKE_KEY_B"}],
            },
            "payment": {
                "card_number": 4111111111111111,
                "cvv": 421,
                "amount": 99,
            },
            "user": {
                "email": "alice@example.com",
                "ip": "203.0.113.42",
                "note": "hello world",
            },
        }
        text = json.dumps(payload, indent=2)
        rec = _Recorder()
        out = scrub_with_format(
            text,
            "json",
            RedactionConfig(),
            scrub_plain=rec.scrub_plain,
            redact_sensitive=rec.redact_sensitive,
        )
        parsed = json.loads(out)

        self.assertEqual(parsed["auth"]["password"], "<PASSWORD_1>")
        self.assertEqual(parsed["auth"]["authorization"], "<TOKEN_2>")
        self.assertEqual(parsed["auth"]["api_key"], "<API_KEY_3>")
        self.assertIs(parsed["auth"]["enabled"], True)
        self.assertIsNone(parsed["auth"]["empty_val"])
        self.assertEqual(parsed["auth"]["retries"], 3)
        # Nested list/dict under sensitive key is recursed
        self.assertEqual(parsed["auth"]["aliases"][0], "FAKE_KEY_A")
        self.assertEqual(parsed["auth"]["aliases"][1]["token"], "<TOKEN_4>")
        # Numeric sensitive keys are redacted; normal numeric keys untouched
        self.assertEqual(parsed["payment"]["card_number"], "<CARD_5>")
        self.assertEqual(parsed["payment"]["cvv"], "<CVV_6>")
        self.assertEqual(parsed["payment"]["amount"], 99)
        self.assertEqual(parsed["user"]["email"], "<EMAIL_7>")
        self.assertEqual(parsed["user"]["ip"], "<IP_8>")
        self.assertEqual(parsed["user"]["note"], "hello world")

        # Sensitive list values inherit parent classification
        list_rec = _Recorder()
        list_out = scrub_with_format(
            json.dumps({"api_key": ["FAKE_A", ["FAKE_B"], {"nested": "ok"}]}),
            "json",
            RedactionConfig(),
            scrub_plain=list_rec.scrub_plain,
            redact_sensitive=list_rec.redact_sensitive,
        )
        list_parsed = json.loads(list_out)
        self.assertEqual(list_parsed["api_key"][0], "<API_KEY_1>")
        self.assertEqual(list_parsed["api_key"][1][0], "<API_KEY_2>")
        self.assertEqual(list_parsed["api_key"][2]["nested"], "ok")

    def test_json_formatting_bom_crlf_unicode_and_invalid_fallback(self) -> None:
        # 4-space indentation, BOM, CRLF, trailing newline, non-ASCII preserved
        src = '\ufeff{\r\n    "password": "FAKE",\r\n    "greeting": "héllo 日本語"\r\n}\r\n'
        rec = _Recorder()
        out = scrub_with_format(
            src,
            "json",
            RedactionConfig(),
            scrub_plain=rec.scrub_plain,
            redact_sensitive=rec.redact_sensitive,
        )
        self.assertTrue(out.startswith("\ufeff"))
        self.assertTrue(out.endswith("\r\n"))
        self.assertIn("\r\n    \"password\": \"<PASSWORD_1>\"", out)
        self.assertIn("héllo 日本語", out)

        # Compact single-line without trailing newline
        compact = '{"password":"FAKE","ok":1}'
        rec2 = _Recorder()
        compact_out = scrub_with_format(
            compact,
            "json",
            RedactionConfig(),
            scrub_plain=rec2.scrub_plain,
            redact_sensitive=rec2.redact_sensitive,
        )
        self.assertEqual(compact_out, '{"password":"<PASSWORD_1>","ok":1}')

        # Invalid JSON falls back to plain-text callback
        invalid = "{not valid json"
        rec3 = _Recorder()
        invalid_out = scrub_with_format(
            invalid,
            "json",
            RedactionConfig(),
            scrub_plain=rec3.scrub_plain,
            redact_sensitive=rec3.redact_sensitive,
        )
        self.assertEqual(invalid_out, invalid)
        self.assertEqual(len(rec3.plain_calls), 1)
        self.assertEqual(rec3.plain_calls[0][0], invalid)

    def test_json_numeric_password_and_camel_case_keys(self) -> None:
        rec = _Recorder()
        out = scrub_with_format(
            json.dumps({"password": 123456, "api_key": 111222333, "apiKey": 999888777, "accessToken": "FAKE_TOK"}),
            "json",
            RedactionConfig(),
            scrub_plain=rec.scrub_plain,
            redact_sensitive=rec.redact_sensitive,
        )
        parsed = json.loads(out)
        self.assertEqual(parsed["password"], "<PASSWORD_1>")
        self.assertEqual(parsed["api_key"], "<API_KEY_2>")
        self.assertEqual(parsed["apiKey"], "<API_KEY_3>")
        self.assertEqual(parsed["accessToken"], "<TOKEN_4>")

    def test_json_preserve_domains_and_rfc1918_decoupled_from_plain(self) -> None:
        cfg = RedactionConfig(
            preserve_domains=True,
            preserve_rfc1918=True,
            disabled_rules=frozenset({"email", "ipv4"}),
        )
        rec = _Recorder()
        out = scrub_with_format(
            json.dumps(
                {
                    "email": "alice@example.com",
                    "priv_ip": "10.0.0.1",
                    "ip": "203.0.113.42",
                }
            ),
            "json",
            cfg,
            scrub_plain=rec.scrub_plain,
            redact_sensitive=rec.redact_sensitive,
        )
        parsed = json.loads(out)
        self.assertEqual(parsed["email"], "<EMAIL_1>@example.com")
        self.assertEqual(parsed["ip"], "<IP_2>")
        # sensitive_email and sensitive_ip invoke redact_sensitive directly (not scrub_plain)
        self.assertEqual([(c[0], c[1]) for c in rec.sensitive_calls], [("alice", "sensitive_email"), ("203.0.113.42", "sensitive_ip")])
        # Plain text key still flows to scrub_plain, while disabled sensitive check skips private IP
        rec_priv = _Recorder()
        priv_out = scrub_with_format(
            json.dumps({"ip": "10.0.0.1"}),
            "json",
            cfg,
            scrub_plain=rec_priv.scrub_plain,
            redact_sensitive=rec_priv.redact_sensitive,
        )
        self.assertEqual(json.loads(priv_out)["ip"], "10.0.0.1")
        self.assertEqual(rec_priv.sensitive_calls, [])
        self.assertEqual(rec_priv.plain_calls, [])


class TestJsonlFormat(unittest.TestCase):
    def test_jsonl_line_offsets_blanks_invalid_and_crlf(self) -> None:
        text = (
            '{"password":"ONE"}\r\n'
            "\r\n"
            "not-json line\r\n"
            '{"api_key":"TWO"}\r\n'
        )
        rec = _Recorder()
        out = scrub_with_format(
            text,
            "jsonl",
            RedactionConfig(),
            scrub_plain=rec.scrub_plain,
            redact_sensitive=rec.redact_sensitive,
        )
        expected = (
            '{"password":"<PASSWORD_1>"}\r\n'
            "\r\n"
            "not-json line\r\n"
            '{"api_key":"<API_KEY_2>"}\r\n'
        )
        self.assertEqual(out, expected)
        # Sensitive calls carry 1-based line numbers: line 1 and line 4
        self.assertEqual([(c[0], c[6]) for c in rec.sensitive_calls], [("ONE", 1), ("TWO", 4)])
        # Invalid line fallback passes 0-based line_offset=2
        self.assertEqual([(c[0], c[2]) for c in rec.plain_calls], [("not-json line", 2)])


class TestEnvFormat(unittest.TestCase):
    def test_env_syntax_preservation_and_redaction(self) -> None:
        text = (
            "# top comment\n"
            "\n"
            "export API_KEY = \"escaped \\\"quote\\\" secret\" # trailing\n"
            "PASSWORD='single_secret'  # inline\n"
            "TOKEN=unquoted_val # note\n"
            "DB_PASS=${OTHER_VAR}\n"
            "PLAIN_HOST=example.internal\n"
            "ALREADY=<SECRET_1>\n"
        )
        rec = _Recorder()
        out = scrub_with_format(
            text,
            "env",
            RedactionConfig(),
            scrub_plain=rec.scrub_plain,
            redact_sensitive=rec.redact_sensitive,
        )
        lines = out.splitlines()
        self.assertEqual(lines[0], "# top comment")
        self.assertEqual(lines[1], "")
        self.assertEqual(lines[2], 'export API_KEY = "<API_KEY_1>" # trailing')
        self.assertEqual(lines[3], "PASSWORD='<PASSWORD_2>'  # inline")
        self.assertEqual(lines[4], "TOKEN=<TOKEN_3> # note")
        self.assertEqual(lines[5], "DB_PASS=${OTHER_VAR}")
        self.assertEqual(lines[6], "PLAIN_HOST=example.internal")
        self.assertEqual(lines[7], "ALREADY=<SECRET_1>")

        self.assertEqual(
            [c[0] for c in rec.sensitive_calls],
            ['escaped \\"quote\\" secret', "single_secret", "unquoted_val"],
        )


class TestDelimitedFormats(unittest.TestCase):
    def test_csv_header_quoting_ragged_newlines_and_terminator(self) -> None:
        src = (
            "name,email,note\r\n"
            'Alice,alice@example.com,"line1\nline2"\r\n'
            'Bob,"bob@example.com","quoted ""hi""",extra\r\n'
        )
        rec = _Recorder()
        out = scrub_with_format(
            src,
            "csv",
            RedactionConfig(),
            scrub_plain=rec.scrub_plain,
            redact_sensitive=rec.redact_sensitive,
        )
        self.assertTrue(out.endswith("\r\n"))
        self.assertIn("<EMAIL_1>", out)
        self.assertIn("<EMAIL_2>", out)
        self.assertIn('"line1\nline2"', out)
        self.assertIn('quoted ""hi""', out)
        self.assertIn(",extra\r\n", out)
        self.assertEqual([(c[0], c[6]) for c in rec.sensitive_calls], [("alice@example.com", 2), ("bob@example.com", 4)])

    def test_tsv_and_empty_input(self) -> None:
        rec = _Recorder()
        self.assertEqual(
            scrub_with_format(
                "",
                "csv",
                RedactionConfig(),
                scrub_plain=rec.scrub_plain,
                redact_sensitive=rec.redact_sensitive,
            ),
            "",
        )
        tsv_in = "user\tapi_key\r\nalice\tFAKE_KEY_TSV"
        tsv_out = scrub_with_format(
            tsv_in,
            "tsv",
            RedactionConfig(),
            scrub_plain=rec.scrub_plain,
            redact_sensitive=rec.redact_sensitive,
        )
        # No trailing newline originally -> preserved
        self.assertEqual(tsv_out, "user\tapi_key\r\nalice\t<API_KEY_1>")


if __name__ == "__main__":
    unittest.main()
