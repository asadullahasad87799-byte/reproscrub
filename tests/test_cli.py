"""End-to-end subprocess tests for the reproscrub CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src"
_EXAMPLES_DIR = _REPO_ROOT / "examples"


def _run_cli(
    args: list[str],
    *,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(_SRC_DIR) if not existing_pp else f"{_SRC_DIR}{os.pathsep}{existing_pp}"
    env["PYTHONUTF8"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "reproscrub", *args],
        input=stdin_text,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        env=env,
        cwd=str(_REPO_ROOT),
        check=False,
    )


class TestCliBasics(unittest.TestCase):
    def test_version_and_list_rules(self) -> None:
        ver = _run_cli(["--version"])
        self.assertEqual(ver.returncode, 0, ver.stderr)
        self.assertIn("reproscrub ", ver.stdout)

        rules = _run_cli(["--list-rules"])
        self.assertEqual(rules.returncode, 0, rules.stderr)
        self.assertIn("private_key", rules.stdout)
        self.assertIn("high_entropy_secret", rules.stdout)
        self.assertIn("ipv6", rules.stdout)

    def test_stdin_pipe_scrub_and_utf8_safety(self) -> None:
        sample = "héllo 日本語 user=alice@example.com password=FAKE_UTF8_PASS\n"
        res = _run_cli([], stdin_text=sample)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("héllo 日本語", res.stdout)
        self.assertIn("<EMAIL_1>", res.stdout)
        self.assertNotIn("alice@example.com", res.stdout)
        self.assertNotIn("FAKE_UTF8_PASS", res.stdout)


class TestCliVerifyAndReports(unittest.TestCase):
    def test_verify_and_check_clean_vs_dirty(self) -> None:
        clean = _run_cli(["--verify"], stdin_text="all clear, nothing sensitive here\n")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(clean.stdout, "")

        secret = "FAKE_VERIFY_SECRET_42"
        dirty = _run_cli(["--check"], stdin_text=f"password={secret}\n")
        self.assertEqual(dirty.returncode, 1)
        self.assertEqual(dirty.stdout, "")
        self.assertNotIn(secret, dirty.stderr)
        self.assertIn("Redactions:", dirty.stderr)

    def test_fail_on_severity_threshold(self) -> None:
        ip_only = "request from 203.0.113.42\n"
        crit_res = _run_cli(["--fail-on", "critical"], stdin_text=ip_only)
        self.assertEqual(crit_res.returncode, 0, crit_res.stderr)

        low_res = _run_cli(["--fail-on", "low"], stdin_text=ip_only)
        self.assertEqual(low_res.returncode, 1)

    def test_report_stderr_and_report_json(self) -> None:
        secret = "FAKE_REPORT_SECRET_77"
        with tempfile.TemporaryDirectory() as tmp:
            rep_file = Path(tmp) / "report.json"
            res = _run_cli(
                ["--report", "--report-json", str(rep_file)],
                stdin_text=f"password={secret} email=alice@example.com\n",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Redactions: 2", res.stderr)
            self.assertNotIn(secret, res.stderr)
            data = json.loads(rep_file.read_text(encoding="utf-8"))
            self.assertEqual(data["total_redactions"], 2)
            self.assertNotIn(secret, json.dumps(data))

        dash = _run_cli(["--report-json", "-"], stdin_text=f"password={secret}\n")
        self.assertEqual(dash.returncode, 0)
        parsed = json.loads(dash.stderr)
        self.assertEqual(parsed["total_redactions"], 1)
        self.assertNotIn(secret, json.dumps(parsed))


class TestCliMapRestoreAndFiles(unittest.TestCase):
    def test_map_out_and_restore_roundtrip(self) -> None:
        original = "user=alice@example.com ip=203.0.113.42 password=FAKE_ROUNDTRIP_PW\n"
        with tempfile.TemporaryDirectory() as tmp:
            map_path = Path(tmp) / "map.json"
            scrub = _run_cli(["--map-out", str(map_path)], stdin_text=original)
            self.assertEqual(scrub.returncode, 0, scrub.stderr)
            self.assertNotIn("alice@example.com", scrub.stdout)
            self.assertNotIn("FAKE_ROUNDTRIP_PW", scrub.stdout)
            self.assertTrue(map_path.exists())

            restored = _run_cli(["--restore", str(map_path)], stdin_text=scrub.stdout)
            self.assertEqual(restored.returncode, 0, restored.stderr)
            self.assertEqual(restored.stdout, original)

    def test_map_out_rejected_with_non_reversible_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            map_path = Path(tmp) / "map.json"
            for mode in ("redact", "mask"):
                with self.subTest(mode=mode):
                    res = _run_cli(["--mode", mode, "--map-out", str(map_path)], stdin_text="a@example.com")
                    self.assertEqual(res.returncode, 2)
                    self.assertFalse(map_path.exists())

    def test_in_place_recursive_and_binary_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dirty = root / "dirty.log"
            clean = root / "clean.log"
            binary = root / "image.bin"
            dirty.write_text("email=alice@example.com\n", encoding="utf-8")
            clean.write_text("nothing secret here\n", encoding="utf-8")
            binary.write_bytes(b"PNG\x00\x01\x02")
            clean_before = clean.read_bytes()

            res = _run_cli(["--in-place", "-r", str(root)])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(dirty.read_text(encoding="utf-8"), "email=<EMAIL_1>\n")
            self.assertEqual(clean.read_bytes(), clean_before)
            self.assertIn("skipping binary file", res.stderr.lower())

    def test_output_nested_dir_and_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = root / "one.log"
            f2 = root / "two.log"
            f1.write_text("email=alice@example.com\n", encoding="utf-8")
            f2.write_text("email=bob@example.org\n", encoding="utf-8")
            out_file = root / "nested" / "dir" / "out.log"

            ok = _run_cli(["-o", str(out_file), str(f1)])
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(out_file.read_text(encoding="utf-8"), "email=<EMAIL_1>\n")

            multi_err = _run_cli(["-o", str(out_file), str(f1), str(f2)])
            self.assertEqual(multi_err.returncode, 2)

            in_place_out = _run_cli(["--in-place", "-o", str(out_file), str(f1)])
            self.assertEqual(in_place_out.returncode, 2)

            in_place_stdin = _run_cli(["--in-place"], stdin_text="hi")
            self.assertEqual(in_place_stdin.returncode, 2)

    def test_multi_file_stdout_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = root / "a.log"
            f2 = root / "b.log"
            f1.write_text("alice@example.com\n", encoding="utf-8")
            f2.write_text("alice@example.com\n", encoding="utf-8")

            res = _run_cli([str(f1), str(f2)])
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(f"==> {f1} <==", res.stdout)
            self.assertIn(f"==> {f2} <==", res.stdout)
            # Consistent placeholder across files
            self.assertEqual(res.stdout.count("<EMAIL_1>"), 2)


class TestCliConfigAndExamples(unittest.TestCase):
    def test_config_and_cli_override(self) -> None:
        cfg_path = _EXAMPLES_DIR / "custom_rules.example.json"
        text = "oncall=oncall@example.net doc=192.0.2.5 cust=CUST-123456 user=alice@example.com priv=10.0.0.1\n"
        res = _run_cli(["-c", str(cfg_path), "--mode", "redact"], stdin_text=text)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("oncall@example.net", res.stdout)
        self.assertIn("192.0.2.5", res.stdout)
        self.assertIn("10.0.0.1", res.stdout)
        self.assertIn("[REDACTED:CUSTOMER_ID]", res.stdout)
        self.assertIn("[REDACTED:EMAIL]", res.stdout)

    def test_config_boolean_negative_overrides_and_restore_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "cfg.json"
            cfg.write_text(
                json.dumps(
                    {
                        "preserve_domains": True,
                        "preserve_rfc1918": True,
                        "enabled_optional_rules": ["high_entropy_secret"],
                    }
                ),
                encoding="utf-8",
            )
            res = _run_cli(
                [
                    "-c",
                    str(cfg),
                    "--no-preserve-domains",
                    "--no-preserve-rfc1918",
                    "--disable-high-entropy",
                ],
                stdin_text="alice@example.com 10.0.0.1\n",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("@example.com", res.stdout)
            self.assertNotIn("10.0.0.1", res.stdout)

            map_path = root / "m.json"
            map_path.write_text("{}", encoding="utf-8")
            bad_fmt = _run_cli(["--restore", str(map_path), "--format", "json"], stdin_text="{}")
            self.assertEqual(bad_fmt.returncode, 2)
            bad_rep = _run_cli(["--restore", str(map_path), "--report"], stdin_text="hi")
            self.assertEqual(bad_rep.returncode, 2)

            # Unsalted --mode hash warns on stderr
            unsalted = _run_cli(["--mode", "hash"], stdin_text="alice@example.com\n")
            self.assertEqual(unsalted.returncode, 0)
            self.assertIn("hash-salt", unsalted.stderr.lower())

            # Unknown --category / --disable-rule warn on stderr
            unk = _run_cli(
                ["--category", "nonexistent_cat", "--disable-rule", "nonexistent_rule"],
                stdin_text="hello\n",
            )
            self.assertEqual(unk.returncode, 0)
            self.assertIn("nonexistent_cat", unk.stderr)
            self.assertIn("nonexistent_rule", unk.stderr)

            # --in-place with failing --map-out (destination is an existing directory) leaves file untouched
            target = root / "keep.log"
            target.write_text("email=alice@example.com\n", encoding="utf-8", newline="\n")
            fail_map_dir = root / "map_dir"
            fail_map_dir.mkdir()
            failed = _run_cli(["--in-place", "--map-out", str(fail_map_dir), str(target)])
            self.assertEqual(failed.returncode, 2)
            self.assertEqual(target.read_text(encoding="utf-8"), "email=alice@example.com\n")

    def test_example_sample_app_log_end_to_end(self) -> None:
        sample_log = _EXAMPLES_DIR / "sample_app.log"
        res = _run_cli(["-c", str(_EXAMPLES_DIR / "custom_rules.example.json"), str(sample_log)])
        self.assertEqual(res.returncode, 0, res.stderr)
        for raw in (
            "alice.dev@example.com",
            "bob.ops@example.org",
            "203.0.113.42",
            "198.51.100.17",
            "2001:db8:85a3::8a2e:370:7334",
            "+1-202-555-0148",
            "(415) 555-0192",
            "fake-example-bearer-token-0001",
            "FAKE_SESSION_EXAMPLE_987654",
            "FAKE_SIG_NOT_A_REAL_TOKEN_0000",
            "ZmFrZS11c2VyOkZBS0UtUEFTUw==",
            "FAKE_DB_PASS_EXAMPLE",
            "4111-1111-1111-1111",
            "123-45-6789",
            "FAKE_DEMO_PASSWORD_123",
            "FAKE_API_KEY_EXAMPLE_0001",
            "CUST-004219",
        ):
            with self.subTest(raw=raw):
                self.assertNotIn(raw, res.stdout)
        # RFC1918 preserved by custom_rules.example.json
        self.assertIn("10.0.1.24", res.stdout)

    def test_example_sample_payload_json_end_to_end(self) -> None:
        sample_json = _EXAMPLES_DIR / "sample_payload.json"
        res = _run_cli(["-c", str(_EXAMPLES_DIR / "custom_rules.example.json"), str(sample_json)])
        self.assertEqual(res.returncode, 0, res.stderr)
        parsed = json.loads(res.stdout)
        self.assertEqual(parsed["event"], "billing.charge_failed")
        self.assertEqual(parsed["payment"]["amount_cents"], 4900)
        for raw in (
            "CUST-004219",
            "alice.dev@example.com",
            "bob.ops@example.org",
            "+1-202-555-0148",
            "203.0.113.42",
            "198.51.100.17",
            "2001:db8:85a3::8a2e:370:7334",
            "123-45-6789",
            "4111-1111-1111-1111",
            "fake-example-bearer-token-0001",
            "FAKE_SESSION_EXAMPLE_987654",
            "FAKE_API_KEY_EXAMPLE_0001",
            "FAKE_DEMO_PASSWORD_123",
            "FAKE_CLIENT_SECRET_EXAMPLE",
            "FAKE_SIG_NOT_A_REAL_TOKEN_0000",
            "FAKE_DB_PASS_EXAMPLE",
        ):
            with self.subTest(raw=raw):
                self.assertNotIn(raw, res.stdout)
        # CVV "000" should also be replaced in payment.cvv
        self.assertNotEqual(parsed["payment"]["cvv"], "000")


if __name__ == "__main__":
    unittest.main()
