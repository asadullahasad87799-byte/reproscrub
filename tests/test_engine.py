"""Unit tests for reproscrub.engine."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

_SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from reproscrub.engine import (
    BinaryFileError,
    Redactor,
    iter_target_files,
    load_config,
    load_map,
    restore_text,
    save_map,
    scrub_json,
    scrub_text,
)
from reproscrub.models import RedactionConfig


def _assert_no_raw_secrets(testcase: unittest.TestCase, report_dict: dict[str, object], report_text: str, secrets: list[str]) -> None:
    serialized = json.dumps(report_dict)
    for secret in secrets:
        testcase.assertNotIn(secret, serialized, f"Raw secret leaked into report.to_dict(): {secret!r}")
        testcase.assertNotIn(secret, report_text, f"Raw secret leaked into report.format_text(): {secret!r}")


class TestRedactorModesAndConsistency(unittest.TestCase):
    def test_consistent_deterministic_pseudonyms_across_calls_and_files(self) -> None:
        redactor = Redactor()
        first = redactor.scrub("u=alice@example.com ip=203.0.113.10", source="a.log")
        second = redactor.scrub("u=bob@example.com u2=alice@example.com", source="b.log")
        self.assertEqual(first, "u=<EMAIL_1> ip=<IP_1>")
        self.assertEqual(second, "u=<EMAIL_2> u2=<EMAIL_1>")

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "c.json"
            p.write_text(json.dumps({"email": "alice@example.com", "ip": "203.0.113.10"}), encoding="utf-8")
            res = redactor.scrub_file(p)
            parsed = json.loads(res.text)
            self.assertEqual(parsed["email"], "<EMAIL_1>")
            self.assertEqual(parsed["ip"], "<IP_1>")
            self.assertEqual(redactor.get_report().files_scanned, 1)
            self.assertEqual(redactor.get_report().files_changed, 1)
            self.assertEqual(redactor.get_report().unique_values, 3)

    def test_placeholder_and_redact_modes(self) -> None:
        raw_pw = "FAKE_SUPER_SECRET_PASSWORD_999"
        sample = f"password={raw_pw} user=alice@example.com"
        p_res = Redactor(RedactionConfig(mode="placeholder")).scrub_with_result(sample)
        self.assertEqual(p_res.text, "password=<SECRET_1> user=<EMAIL_1>")
        _assert_no_raw_secrets(self, p_res.report.to_dict(), p_res.report.format_text(), [raw_pw, "alice@example.com"])

        r_res = Redactor(RedactionConfig(mode="redact")).scrub_with_result(sample)
        self.assertEqual(r_res.text, "password=[REDACTED:SECRET] user=[REDACTED:EMAIL]")
        _assert_no_raw_secrets(self, r_res.report.to_dict(), r_res.report.format_text(), [raw_pw, "alice@example.com"])

    def test_mask_mode_safe_for_short_and_long_secrets(self) -> None:
        short_pw = "shortpw"
        long_pw = "FAKE_LONG_SECRET_VALUE_987654"
        sample = f"password={short_pw} token={long_pw} email=alice@example.com"
        res = Redactor(RedactionConfig(mode="mask")).scrub_with_result(sample)
        self.assertNotIn(short_pw, res.text)
        self.assertIn("password=[MASKED:SECRET]", res.text)
        self.assertIn("token=[MASKED:SECRET]", res.text)
        self.assertNotIn(long_pw, res.text)
        self.assertIn("email=a***@example.com", res.text)
        # Card and IPv4 use structured partial masking; IPv6 and secrets never slice prefix/suffix
        pii_res = Redactor(RedactionConfig(mode="mask")).scrub(
            "card=4111-1111-1111-1111 ip=203.0.113.42 ip6=2001:db8:85a3::8a2e:370:7334"
        )
        self.assertEqual(pii_res, "card=****-****-****-1111 ip=203.0.xxx.xxx ip6=[MASKED:IP]")
        # Reports in mask mode use [MASKED:LABEL] and never leak raw values
        _assert_no_raw_secrets(self, res.report.to_dict(), res.report.format_text(), [short_pw, long_pw, "alice@example.com"])
        for f in res.report.findings:
            self.assertTrue(f.placeholder.startswith("[MASKED:"))

    def test_hash_mode_determinism_and_salt(self) -> None:
        sample = "password=FAKE_HASH_TARGET_123"
        h1_res = Redactor(RedactionConfig(mode="hash")).scrub_with_result(sample)
        h1 = h1_res.text
        h2 = Redactor(RedactionConfig(mode="hash")).scrub(sample)
        h_salted_res = Redactor(RedactionConfig(mode="hash", hash_salt="salt-a")).scrub_with_result(sample)
        h_salted = h_salted_res.text
        h_salted_b = Redactor(RedactionConfig(mode="hash", hash_salt="salt-b")).scrub(sample)
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h_salted)
        self.assertNotEqual(h_salted, h_salted_b)
        self.assertRegex(h1, r"^password=<SECRET_[0-9a-f]{8}>$")
        # Unsalted hash findings hide raw truncated hash from reports
        self.assertEqual(h1_res.report.findings[0].placeholder, "[HASHED:SECRET]")
        self.assertRegex(h_salted_res.report.findings[0].placeholder, r"^<SECRET_[0-9a-f]{8}>$")

    def test_preserve_domains_no_cross_label_collision(self) -> None:
        redactor = Redactor(RedactionConfig(preserve_domains=True, store_map=True))
        out = redactor.scrub(json.dumps({"email": "alice@example.com", "password": "alice"}), fmt="json")
        parsed = json.loads(out)
        self.assertEqual(parsed["email"], "<EMAIL_1>@example.com")
        self.assertEqual(parsed["password"], "<PASSWORD_1>")

    def test_report_never_contains_raw_secrets_across_all_modes_and_formats(self) -> None:
        secret_pw = "FAKE_LEAK_CHECK_PW_9090"
        secret_key = "ghp_" + "Z9y8" * 9
        secret_email = "leakcheck@example.com"
        secret_ip = "198.51.100.77"
        payloads = {
            "text": f"password={secret_pw} token={secret_key} user={secret_email} ip={secret_ip}",
            "json": json.dumps({"password": secret_pw, "api_key": secret_key, "email": secret_email, "ip": secret_ip}),
            "jsonl": json.dumps({"password": secret_pw}) + "\n" + json.dumps({"email": secret_email}) + "\n",
            "env": f"PASSWORD={secret_pw}\nAPI_KEY={secret_key}\nEMAIL={secret_email}\n",
            "csv": f"email,password,ip\n{secret_email},{secret_pw},{secret_ip}\n",
        }
        for mode in ("placeholder", "redact", "mask", "hash"):
            for fmt, text in payloads.items():
                with self.subTest(mode=mode, fmt=fmt):
                    res = Redactor(RedactionConfig(mode=mode)).scrub_with_result(text, fmt=fmt)
                    _assert_no_raw_secrets(
                        self,
                        res.report.to_dict(),
                        res.report.format_text(),
                        [secret_pw, secret_key, secret_email, secret_ip],
                    )


class TestMapAndRestore(unittest.TestCase):
    def test_export_map_raises_when_store_map_false(self) -> None:
        redactor = Redactor(RedactionConfig(store_map=False))
        redactor.scrub("alice@example.com")
        with self.assertRaises(ValueError):
            redactor.export_map()

    def test_save_load_restore_roundtrip_including_preserve_domains(self) -> None:
        original = "user=alice.dev@example.com peer=bob@example.org ip=203.0.113.42 password=FAKE_PW_777"
        cfg = RedactionConfig(store_map=True, preserve_domains=True)
        redactor = Redactor(cfg)
        scrubbed = redactor.scrub(original)
        self.assertIn("@example.com", scrubbed)
        self.assertNotIn("alice.dev", scrubbed)
        self.assertNotIn("FAKE_PW_777", scrubbed)

        mapping = redactor.export_map()
        with tempfile.TemporaryDirectory() as tmp:
            map_path = Path(tmp) / "nested" / "maps" / "map.json"
            save_map(mapping, map_path)
            self.assertTrue(map_path.exists())
            loaded = load_map(map_path)
            self.assertEqual(loaded, mapping)
            self.assertEqual(restore_text(scrubbed, loaded), original)

    def test_restore_single_pass_no_double_substitution(self) -> None:
        # Raw value literally equals another placeholder token
        mapping = {
            "<EMAIL_1>": "<EMAIL_2>",
            "<EMAIL_2>": "real@example.com",
            "<EMAIL_10>": "ten@example.com",
        }
        scrubbed = "a=<EMAIL_1> b=<EMAIL_2> c=<EMAIL_10>"
        restored = restore_text(scrubbed, mapping)
        self.assertEqual(restored, "a=<EMAIL_2> b=real@example.com c=ten@example.com")

    def test_convenience_helpers(self) -> None:
        out = scrub_text("alice@example.com", config=RedactionConfig(mode="redact"))
        self.assertEqual(out, "[REDACTED:EMAIL]")
        obj = scrub_json({"password": "FAKE", "ok": True})
        self.assertEqual(obj, {"password": "<PASSWORD_1>", "ok": True})


class TestFileOperationsAndTraversal(unittest.TestCase):
    def test_scrub_file_utf8_binary_invalid_utf8_and_max_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "app.log"
            good.write_text("email=alice@example.com\n", encoding="utf-8", newline="\n")

            null_bin = root / "blob.bin"
            null_bin.write_bytes(b"abc\x00def")

            late_null = root / "late.bin"
            late_null.write_bytes(b"a" * 9000 + b"\x00tail")

            bom_file = root / "bom.log"
            bom_file.write_bytes(b"\xef\xbb\xbfemail=alice@example.com\n")

            bad_utf8 = root / "latin.txt"
            bad_utf8.write_bytes(b"\xff\xfe\xfd")

            big = root / "big.txt"
            big.write_text("a" * 200, encoding="utf-8")

            redactor = Redactor(RedactionConfig(max_file_bytes=100))
            res = redactor.scrub_file(good)
            self.assertEqual(res.text, "email=<EMAIL_1>\n")

            bom_res = redactor.scrub_file(bom_file)
            self.assertEqual(bom_res.text, "\ufeffemail=<EMAIL_1>\n")
            self.assertEqual(bom_res.report.findings[0].column, 7)

            with self.assertRaises(BinaryFileError):
                redactor.scrub_file(null_bin)
            with self.assertRaises(BinaryFileError):
                redactor.scrub_file(bad_utf8)
            self.assertEqual(redactor.get_report().skipped_binary, 2)

            with self.assertRaises(ValueError):
                redactor.scrub_file(big)

            large_redactor = Redactor()
            with self.assertRaises(BinaryFileError):
                large_redactor.scrub_file(late_null)

    def test_iter_target_files_recursive_excludes_dedup_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.log").write_text("a", encoding="utf-8")
            sub = root / "sub"
            sub.mkdir()
            (sub / "b.log").write_text("b", encoding="utf-8")
            for excluded in (".git", "node_modules", "__pycache__", ".venv"):
                d = root / excluded
                d.mkdir()
                (d / "skip.txt").write_text("skip", encoding="utf-8")

            with self.assertRaises(FileNotFoundError):
                list(iter_target_files([root / "missing.txt"]))

            with self.assertRaises(ValueError):
                list(iter_target_files([root], recursive=False))

            found = list(iter_target_files([root, root / "a.log"], recursive=True))
            names = [p.name for p in found]
            self.assertEqual(names, ["a.log", "b.log"])


class TestLoadConfig(unittest.TestCase):
    def test_load_config_valid_and_validation_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid = root / "ok.json"
            valid.write_text(
                json.dumps(
                    {
                        "mode": "hash",
                        "hash_salt": "demo-salt",
                        "preserve_domains": True,
                        "preserve_rfc1918": True,
                        "enabled_categories": ["pii", "secret"],
                        "disabled_rules": ["phone"],
                        "enabled_optional_rules": ["high_entropy_secret"],
                        "allowlist_values": ["ok@example.com"],
                        "allowlist_patterns": [r"^192\.0\.2\.\d+$"],
                        "sensitive_keys": ["partner_key"],
                        "custom_rules": [{"id": "cid", "pattern": r"CID-\d+"}],
                        "min_secret_entropy": 4.5,
                        "max_file_bytes": 4096,
                        "template": "[{LABEL}#{N}]",
                        "store_map": True,
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_config(valid)
            self.assertEqual(cfg.mode, "hash")
            self.assertEqual(cfg.hash_salt, "demo-salt")
            self.assertTrue(cfg.preserve_domains)
            self.assertEqual(cfg.max_file_bytes, 4096)
            self.assertEqual(cfg.template, "[{LABEL}#{N}]")

            bad_cases = [
                ("unknown_key.json", json.dumps({"nope": True})),
                ("bad_mode.json", json.dumps({"mode": "explode"})),
                ("bad_bool.json", json.dumps({"preserve_domains": "yes"})),
                ("bad_list.json", json.dumps({"allowlist_values": "not-a-list"})),
                ("bad_entropy.json", json.dumps({"min_secret_entropy": True})),
                ("bad_max_bytes.json", json.dumps({"max_file_bytes": 0})),
                ("bad_allow_regex.json", json.dumps({"allowlist_patterns": ["[abc"]})),
                ("bad_custom_regex.json", json.dumps({"custom_rules": [{"id": "x", "pattern": "(unclosed"}]})),
                ("bad_json.json", "{invalid"),
                ("not_obj.json", "[]"),
            ]
            for name, content in bad_cases:
                with self.subTest(case=name):
                    p = root / name
                    p.write_text(content, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_config(p)


if __name__ == "__main__":
    unittest.main()
