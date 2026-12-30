"""CLI integration tests for ShareClean."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from io import BytesIO, StringIO
from pathlib import Path
from unittest.mock import patch


def run_cli(*args: str, stdin_text: str | None = None) -> tuple[int, str, str]:
    argv = ["shareclean"] + list(args)
    stdin = StringIO(stdin_text or "")
    stdout = StringIO()
    stderr = StringIO()

    with (
        patch("sys.argv", argv),
        patch("sys.stdin", stdin),
        patch("sys.stdout", stdout),
        patch("sys.stderr", stderr),
    ):
        from shareclean.cli import main  # noqa: PLC0415

        exit_code = main()

    return exit_code, stdout.getvalue(), stderr.getvalue()


def _write_tempfile(content: str) -> str:
    fd, path = tempfile.mkstemp(suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    return path


class TestVersionFlag(unittest.TestCase):
    def test_version_flag_prints_version(self) -> None:
        stdout = StringIO()
        stderr = StringIO()
        with (
            patch("sys.argv", ["shareclean", "--version"]),
            patch("sys.stdout", stdout),
            patch("sys.stderr", stderr),
        ):
            from shareclean.cli import main  # noqa: PLC0415

            with self.assertRaises(SystemExit) as ctx:
                main()
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("shareclean 0.3.13", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")


class TestNormalMode(unittest.TestCase):
    def test_sanitized_text_written_to_stdout(self) -> None:
        path = _write_tempfile("password=fake-secret-value\n")
        try:
            code, out, err = run_cli(path)
            self.assertEqual(code, 0)
            self.assertIn("password=[REDACTED]", out)
            self.assertNotIn("fake-secret-value", out)
            self.assertIn("replacement(s) made", err)
        finally:
            os.unlink(path)

    def test_explain_requires_report(self) -> None:
        path = _write_tempfile("password=fake-secret-value\n")
        try:
            code, out, err = run_cli("--explain", path)
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("--explain requires --report", err)
        finally:
            os.unlink(path)

    def test_output_writes_sanitized_content_to_new_file(self) -> None:
        input_path = _write_tempfile("api_key=fake-api-key\n")
        fd, output_path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        try:
            code, out, _err = run_cli("--output", output_path, input_path)
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
            with open(output_path, encoding="utf-8") as handle:
                self.assertEqual(handle.read(), "api_key=[REDACTED]\n")
        finally:
            os.unlink(input_path)
            os.unlink(output_path)

    def test_output_rejects_equivalent_input_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            input_path = os.path.join(tmp_dir, "input.txt")
            with open(input_path, mode="w", encoding="utf-8", newline="") as handle:
                handle.write("password=fake-secret-value\n")

            previous_cwd = os.getcwd()
            try:
                os.chdir(tmp_dir)
                code, out, err = run_cli(
                    "--output",
                    os.path.join(".", "input.txt"),
                    "input.txt",
                )
            finally:
                os.chdir(previous_cwd)

            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("Output path must differ from input path", err)
            with open(input_path, encoding="utf-8", newline="") as handle:
                self.assertEqual(handle.read(), "password=fake-secret-value\n")

    def test_missing_file_exits_2(self) -> None:
        code, out, err = run_cli("/nonexistent/path/to/missing_file.txt")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("File not found", err)

    def test_missing_config_exits_2_without_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "missing.toml"
            code, out, err = run_cli("--config", str(path), stdin_text="example input\n")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, f"Config error: config file not found: {path}\n")

    def test_stdin_io_failures_exit_2(self) -> None:
        class ReadErrorStdin:
            def read(self) -> str:
                raise OSError("stdin closed")

        class DecodeErrorStdin:
            encoding = "utf-8"
            errors = "strict"
            buffer = BytesIO(b"password=fake-secret-\xff")

        class BufferErrorStdin:
            @property
            def buffer(self) -> object:
                raise OSError("buffer unavailable")

        cases = [
            ("read", ReadErrorStdin(), "stdin closed"),
            ("decode", DecodeErrorStdin(), "utf-8"),
            ("buffer", BufferErrorStdin(), "buffer unavailable"),
        ]
        for label, fake_stdin, expected_detail in cases:
            with self.subTest(case=label):
                stdout = StringIO()
                stderr = StringIO()
                with (
                    patch("sys.argv", ["shareclean"]),
                    patch("sys.stdin", fake_stdin),
                    patch("sys.stdout", stdout),
                    patch("sys.stderr", stderr),
                ):
                    from shareclean.cli import main  # noqa: PLC0415

                    code = main()

                self.assertEqual(code, 2)
                self.assertEqual(stdout.getvalue(), "")
                err = stderr.getvalue()
                self.assertIn("Error: Cannot read from stdin:", err)
                self.assertIn(expected_detail, err)
                self.assertNotIn("fake-secret", err)

    def test_stdout_io_failures_exit_2(self) -> None:
        class WriteErrorStdout:
            def write(self, text: str) -> int:
                raise OSError("broken pipe")

        class EncodeErrorStdout:
            encoding = "ascii"
            errors = "strict"

            def __init__(self) -> None:
                self.buffer = BytesIO()

        class BufferErrorStdout:
            @property
            def buffer(self) -> object:
                raise OSError("buffer unavailable")

        cases = [
            ("write", WriteErrorStdout(), "password=fake-secret-value\n", "broken pipe"),
            ("encode", EncodeErrorStdout(), "note=\u2603 password=fake-secret-value\n", "ascii"),
            ("buffer", BufferErrorStdout(), "password=fake-secret-value\n", "buffer unavailable"),
        ]
        for label, fake_stdout, stdin_text, expected_detail in cases:
            with self.subTest(case=label):
                stderr = StringIO()
                with (
                    patch("sys.argv", ["shareclean"]),
                    patch("sys.stdin", StringIO(stdin_text)),
                    patch("sys.stdout", fake_stdout),
                    patch("sys.stderr", stderr),
                ):
                    from shareclean.cli import main  # noqa: PLC0415

                    code = main()

                self.assertEqual(code, 2)
                err = stderr.getvalue()
                self.assertIn("Error: Cannot write to stdout:", err)
                self.assertIn(expected_detail, err)
                self.assertNotIn("fake-secret", err)
                if isinstance(fake_stdout, EncodeErrorStdout):
                    self.assertEqual(fake_stdout.buffer.getvalue(), b"")

    def test_configured_check_policy_does_not_fail_normal_sanitization(self) -> None:
        path = _write_tempfile("password=fake-secret-value\n")
        try:
            with patch.dict(os.environ, {"SHARECLEAN_FAIL_ON": "severity:high"}):
                code, out, err = run_cli(path)
            self.assertEqual(code, 0)
            self.assertIn("password=[REDACTED]", out)
            self.assertIn("replacement(s) made", err)
        finally:
            os.unlink(path)


class TestRedactionFlags(unittest.TestCase):
    def test_no_email_alias_disables_email_detection(self) -> None:
        path = _write_tempfile("Contact: user@example.com\n")
        try:
            code, out, _err = run_cli("--no-email", path)
            self.assertEqual(code, 0)
            self.assertIn("user@example.com", out)
        finally:
            os.unlink(path)

    def test_redact_email_reenables_after_config_or_env(self) -> None:
        path = _write_tempfile("Contact: user@example.com\n")
        try:
            with patch.dict(os.environ, {"SHARECLEAN_REDACT_EMAIL": "false"}):
                code, out, _err = run_cli("--redact-email", path)
            self.assertEqual(code, 0)
            self.assertIn("[EMAIL REDACTED]", out)
        finally:
            os.unlink(path)

    def test_redact_private_ip_flag(self) -> None:
        path = _write_tempfile("Server: 192.168.1.50\n")
        try:
            code, out, _err = run_cli("--redact-private-ip", path)
            self.assertEqual(code, 0)
            self.assertIn("[PRIVATE-IP]", out)
        finally:
            os.unlink(path)

    def test_private_ip_short_alias(self) -> None:
        path = _write_tempfile("Server: 10.0.0.42\n")
        try:
            code, out, _err = run_cli("--private-ip", path)
            self.assertEqual(code, 0)
            self.assertIn("[PRIVATE-IP]", out)
        finally:
            os.unlink(path)

    def test_private_ip_redacted_by_default(self) -> None:
        path = _write_tempfile("Server: 192.168.1.25\n")
        try:
            code, out, _err = run_cli(path)
            self.assertEqual(code, 0)
            self.assertIn("[PRIVATE-IP]", out)
        finally:
            os.unlink(path)

    def test_no_redact_private_ip_flag_preserves_private_ip(self) -> None:
        path = _write_tempfile("Server: 192.168.1.25\n")
        try:
            code, out, _err = run_cli("--no-redact-private-ip", path)
            self.assertEqual(code, 0)
            self.assertIn("192.168.1.25", out)
        finally:
            os.unlink(path)

    def test_redact_phone_flag(self) -> None:
        path = _write_tempfile("Call +1 555-010-1234\n")
        try:
            code, out, _err = run_cli("--redact-phone", path)
            self.assertEqual(code, 0)
            self.assertIn("[PHONE REDACTED]", out)
        finally:
            os.unlink(path)

    def test_phone_short_alias(self) -> None:
        path = _write_tempfile("Call +1 555-010-1234\n")
        try:
            code, out, _err = run_cli("--phone", path)
            self.assertEqual(code, 0)
            self.assertIn("[PHONE REDACTED]", out)
        finally:
            os.unlink(path)

    def test_phone_redacted_by_default(self) -> None:
        path = _write_tempfile("Call +1 555-010-1234\n")
        try:
            code, out, _err = run_cli(path)
            self.assertEqual(code, 0)
            self.assertIn("[PHONE REDACTED]", out)
        finally:
            os.unlink(path)

    def test_no_redact_phone_flag_preserves_phone(self) -> None:
        path = _write_tempfile("Call +1 555-010-1234\n")
        try:
            code, out, _err = run_cli("--no-redact-phone", path)
            self.assertEqual(code, 0)
            self.assertIn("+1 555-010-1234", out)
        finally:
            os.unlink(path)

    def test_mac_address_redacted_by_default(self) -> None:
        path = _write_tempfile("mac=00:11:22:33:44:55\n")
        try:
            code, out, _err = run_cli(path)
            self.assertEqual(code, 0)
            self.assertIn("[MAC REDACTED]", out)
        finally:
            os.unlink(path)

    def test_redact_mac_address_flag(self) -> None:
        path = _write_tempfile("mac=00:11:22:33:44:55\n")
        try:
            code, out, _err = run_cli("--redact-mac-address", path)
            self.assertEqual(code, 0)
            self.assertIn("[MAC REDACTED]", out)
        finally:
            os.unlink(path)

    def test_no_redact_mac_address_flag_preserves_mac(self) -> None:
        path = _write_tempfile("mac=00:11:22:33:44:55\n")
        try:
            code, out, _err = run_cli("--no-redact-mac-address", path)
            self.assertEqual(code, 0)
            self.assertIn("00:11:22:33:44:55", out)
        finally:
            os.unlink(path)

    def test_custom_pattern_flag(self) -> None:
        path = _write_tempfile("employee EMP-123456\n")
        try:
            code, out, _err = run_cli("--custom-pattern", "EMP-[0-9]{6}", path)
            self.assertEqual(code, 0)
            self.assertEqual(out.replace("\r\n", "\n"), "employee [REDACTED]\n")
        finally:
            os.unlink(path)

    def test_custom_pattern_named_value_group_preserves_context(self) -> None:
        path = _write_tempfile("tenant=fake-tenant-123\n")
        try:
            code, out, _err = run_cli(
                "--custom-pattern",
                r"tenant=(?P<value>[a-z0-9-]+)",
                path,
            )
            self.assertEqual(code, 0)
            self.assertEqual(out.replace("\r\n", "\n"), "tenant=[REDACTED]\n")
        finally:
            os.unlink(path)

    def test_custom_redaction_label_in_json_report(self) -> None:
        path = _write_tempfile("api_key=fake-api-key-value\n")
        try:
            code, _out, err = run_cli(
                "--redaction-label",
                "[REMOVED]",
                "--report",
                "--report-format",
                "json",
                path,
            )
            self.assertEqual(code, 0)
            data = json.loads(err)
            self.assertEqual(data["findings"][0]["replacement"], "[REMOVED]")
        finally:
            os.unlink(path)

    def test_config_custom_pattern_flags_change_redaction_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            config_path = Path(tmp_dir) / ".shareclean.toml"
            config_path.write_text(
                "\n".join(
                    [
                        "custom_patterns = [",
                        "  { name = 'CaseCode', pattern = 'EMP-[0-9]{6}', flags = 'ignorecase' },",
                        "  { name = 'LineCode', pattern = '^LINE-[0-9]{4}', flags = 'm' },",
                        "  { name = 'BlockCode', pattern = 'BLK_START.*BLK_END', flags = 'dotall' },",
                        "]",
                    ]
                ),
                encoding="utf-8",
            )
            input_path = Path(tmp_dir) / "input.txt"
            input_path.write_text(
                "user emp-123456\nLINE-9876\nBLK_START\nfake-a\nfake-b\nBLK_END\n",
                encoding="utf-8",
            )
            code, out, _err = run_cli("--config", str(config_path), str(input_path))
            self.assertEqual(code, 0)
            self.assertEqual(
                out.replace("\r\n", "\n"),
                "user [REDACTED]\n[REDACTED]\n[REDACTED]\n",
            )

    def test_cli_custom_pattern_inline_flags_change_redaction_behavior(self) -> None:
        cases = [
            ("ignorecase", r"(?i)EMP-[0-9]{6}", "user emp-123456\n", "user [REDACTED]\n"),
            (
                "multiline",
                r"(?m)^LINE-[0-9]{4}",
                "head\nLINE-9876\ntail\n",
                "head\n[REDACTED]\ntail\n",
            ),
            (
                "dotall",
                r"(?s)BLK_START.*BLK_END",
                "BLK_START\nfake-a\nBLK_END\n",
                "[REDACTED]\n",
            ),
        ]
        for label, pattern, content, expected in cases:
            with self.subTest(flag=label):
                path = _write_tempfile(content)
                try:
                    code, out, _err = run_cli("--custom-pattern", pattern, path)
                    self.assertEqual(code, 0)
                    self.assertEqual(out.replace("\r\n", "\n"), expected)
                finally:
                    os.unlink(path)

    def test_config_invalid_custom_pattern_flag_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            config_path = Path(tmp_dir) / ".shareclean.toml"
            config_path.write_text(
                "custom_patterns = [{ name = 'Bad', pattern = 'EMP-[0-9]{6}', flags = 'bogus' }]\n",
                encoding="utf-8",
            )
            input_path = Path(tmp_dir) / "input.txt"
            input_path.write_text("user emp-123456\n", encoding="utf-8")
            code, out, err = run_cli("--config", str(config_path), str(input_path))
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("unknown custom pattern flag: bogus", err)


class TestJsonReport(unittest.TestCase):
    def test_json_report_uses_v1_schema_and_safe_source(self) -> None:
        path = _write_tempfile("password=fake-secret-value\n")
        try:
            code, _out, err = run_cli("--report", "--report-format", "json", path)
            self.assertEqual(code, 0)
            data = json.loads(err)
            self.assertEqual(data["schema_version"], "1.0")
            self.assertEqual(data["source"], "file")
            self.assertEqual(data["summary"]["findings"], 1)
            self.assertEqual(data["findings"][0]["rule_id"], "SC001")
            self.assertIn("location", data["findings"][0])
            self.assertNotIn(os.path.basename(path), err)
            self.assertNotIn("fake-secret-value", err)
        finally:
            os.unlink(path)

    def test_json_report_can_include_explain_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            config_path = Path(tmp_dir) / ".shareclean.toml"
            config_path.write_text(
                "\n".join(
                    [
                        "custom_patterns = [",
                        "  { name = 'Tenant ID', pattern = 'tenant=(?P<value>[a-z0-9-]+)', category = 'credential', severity = 'critical', description = 'Internal tenant identifiers should not be shared.' },",
                        "]",
                    ]
                ),
                encoding="utf-8",
            )
            input_path = Path(tmp_dir) / "input.txt"
            input_path.write_text("tenant=fake-tenant-123\n", encoding="utf-8")
            code, out, err = run_cli(
                "--config",
                str(config_path),
                "--report",
                "--report-format",
                "json",
                "--explain",
                str(input_path),
            )
            self.assertEqual(code, 0)
            self.assertIn("tenant=[REDACTED]", out)
            data = json.loads(err)
            explain = data["findings"][0]["explain"]
            self.assertEqual(explain["rule_id"], "CUSTOM001")
            self.assertEqual(explain["rule_name"], "Tenant ID")
            self.assertEqual(explain["source"], "custom")
            self.assertEqual(
                explain["reason"],
                "Internal tenant identifiers should not be shared.",
            )


class TestCheckMode(unittest.TestCase):
    def test_default_check_exits_1_for_any_finding(self) -> None:
        path = _write_tempfile("email=user@example.com\n")
        try:
            code, out, err = run_cli("--check", path)
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("check-failing", err)
        finally:
            os.unlink(path)

    def test_fail_on_severity_high_ignores_medium_email(self) -> None:
        path = _write_tempfile("email=user@example.com\n")
        try:
            code, out, _err = run_cli("--check", "--fail-on", "severity:high", path)
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
        finally:
            os.unlink(path)

    def test_fail_on_category_token_fails_for_bearer(self) -> None:
        path = _write_tempfile("Authorization: Bearer fake-token\n")
        try:
            code, _out, _err = run_cli("--check", "--fail-on", "category:token", path)
            self.assertEqual(code, 1)
        finally:
            os.unlink(path)

    def test_fail_on_generic_sensitive_key_rule(self) -> None:
        path = _write_tempfile("REDIS_PASSWORD=redispass\n")
        try:
            code, _out, _err = run_cli("--check", "--fail-on", "rule:SC019", path)
            self.assertEqual(code, 1)
        finally:
            os.unlink(path)

    def test_fail_on_generic_url_userinfo_rule(self) -> None:
        path = _write_tempfile("https://user:password@host/path\n")
        try:
            code, _out, _err = run_cli("--check", "--fail-on", "rule:SC020", path)
            self.assertEqual(code, 1)
        finally:
            os.unlink(path)

    def test_fail_on_basic_auth_rule(self) -> None:
        path = _write_tempfile("Authorization: Basic ZGVtbzpzZWNyZXQ=\n")
        try:
            code, _out, _err = run_cli("--check", "--fail-on", "rule:SC021", path)
            self.assertEqual(code, 1)
        finally:
            os.unlink(path)

    def test_ignore_for_check_does_not_disable_redaction_decision_only(self) -> None:
        path = _write_tempfile("email=user@example.com\n")
        try:
            code, _out, _err = run_cli(
                "--check",
                "--ignore-for-check",
                "category:pii_email",
                path,
            )
            self.assertEqual(code, 0)
        finally:
            os.unlink(path)

    def test_invalid_selector_exits_2(self) -> None:
        path = _write_tempfile("password=fake\n")
        try:
            code, _out, err = run_cli("--check", "--fail-on", "category:nope", path)
            self.assertEqual(code, 2)
            self.assertIn("Unknown category", err)
        finally:
            os.unlink(path)

    def test_fail_on_custom_rule_selector(self) -> None:
        path = _write_tempfile("employee EMP-123456\n")
        try:
            code, _out, _err = run_cli(
                "--check",
                "--custom-pattern",
                "EMP-[0-9]{6}",
                "--fail-on",
                "rule:CUSTOM001",
                path,
            )
            self.assertEqual(code, 1)
        finally:
            os.unlink(path)

    def test_selector_flags_require_check(self) -> None:
        path = _write_tempfile("password=fake\n")
        try:
            code, _out, err = run_cli("--fail-on", "severity:high", path)
            self.assertEqual(code, 2)
            self.assertIn("require --check", err)
        finally:
            os.unlink(path)

    def test_multiple_fail_on_selectors_with_whitespace_and_casing(self) -> None:
        path = _write_tempfile(
            "email=user@example.com\nREDIS_PASSWORD=redispass\n"
        )
        try:
            code, out, _err = run_cli(
                "--check",
                "--fail-on",
                "  RuLe : sc019 ,  Category : TOKEN ,  SEVERITY : Critical  ",
                path,
            )
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
        finally:
            os.unlink(path)

    def test_multiple_ignore_for_check_selectors_with_whitespace_and_casing(self) -> None:
        path = _write_tempfile(
            "email=user@example.com\n"
            "REDIS_PASSWORD=redispass\n"
            "Authorization: Bearer fake-token\n"
        )
        try:
            code, out, _err = run_cli(
                "--check",
                "--ignore-for-check",
                " , Category : PII_EMAIL ,  RULE : sc019 , ",
                path,
            )
            self.assertEqual(code, 1)
            self.assertEqual(out, "")

            code, out, _err = run_cli(
                "--check",
                "--ignore-for-check",
                " Category : PII_EMAIL ,  RULE : sc019 ,  Severity : High ",
                path,
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, "")
        finally:
            os.unlink(path)

    def test_malformed_selector_errors_stay_user_friendly(self) -> None:
        path = _write_tempfile("password=fake\n")
        cases = [
            ("--fail-on", "severity", "Invalid selector 'severity'; expected kind:value."),
            ("--fail-on", "foo:bar", "Unknown selector kind: foo"),
            ("--fail-on", "rule:SC999", "Unknown rule selector: SC999"),
            ("--fail-on", "severity:urgent", "Unknown severity selector: urgent"),
            (
                "--ignore-for-check",
                "rule:SC001, badentry",
                "Invalid selector 'badentry'; expected kind:value.",
            ),
        ]
        try:
            for flag, selector, expected_error in cases:
                with self.subTest(flag=flag, selector=selector):
                    code, out, err = run_cli("--check", flag, selector, path)
                    self.assertEqual(code, 2)
                    self.assertEqual(out, "")
                    self.assertIn(expected_error, err)
        finally:
            os.unlink(path)


class TestConfigShow(unittest.TestCase):
    def test_explicit_pyproject_without_shareclean_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "pyproject.toml"
            path.write_text("[project]\nname = 'demo'\n", encoding="utf-8")
            code, out, err = run_cli("config", "show", "--config", str(path))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, f"Config error in {path}: missing [tool.shareclean] table\n")

    def test_config_show_reads_no_input_and_requires_no_file(self) -> None:
        code, out, err = run_cli("config", "show", stdin_text="password=fake\n")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["redact_email"])
        self.assertTrue(data["redact_private_ip"])
        self.assertTrue(data["redact_phone"])
        self.assertTrue(data["redact_mac_address"])
        self.assertEqual(data["profile"], "default")
        self.assertEqual(err, "")


if __name__ == "__main__":
    unittest.main()
