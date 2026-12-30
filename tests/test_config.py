"""Configuration tests for ShareClean."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from shareclean.config import ConfigError, load_config


class TestConfigDiscovery(unittest.TestCase):
    def test_missing_config_uses_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = load_config(environ={}, start=Path(tmp))
        self.assertTrue(config.redact_email)
        self.assertTrue(config.redact_private_ip)
        self.assertTrue(config.redact_phone)
        self.assertTrue(config.redact_mac_address)
        self.assertEqual(config.profile, "default")

    def test_nearest_config_wins_without_parent_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            child = root / "child"
            child.mkdir()
            (root / ".shareclean.toml").write_text(
                "redact_phone = false\n",
                encoding="utf-8",
            )
            (child / ".shareclean.toml").write_text(
                "redact_email = false\n",
                encoding="utf-8",
            )
            config = load_config(environ={}, start=child)
        self.assertFalse(config.redact_email)
        self.assertTrue(config.redact_private_ip)
        self.assertTrue(config.redact_phone)

    def test_pyproject_counts_only_with_tool_shareclean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "pyproject.toml"
            path.write_text("[project]\nname = 'demo'\n", encoding="utf-8")
            config = load_config(environ={}, start=Path(tmp))
        self.assertEqual(config.profile, "default")

    def test_both_config_files_in_same_directory_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".shareclean.toml").write_text("redact_email = true\n", encoding="utf-8")
            (root / "pyproject.toml").write_text(
                "[tool.shareclean]\nredact_email = false\n",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError) as ctx:
                load_config(environ={}, start=root)
        self.assertIn(".shareclean.toml", str(ctx.exception))
        self.assertIn("pyproject.toml", str(ctx.exception))

    def test_malformed_toml_error_mentions_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".shareclean.toml"
            path.write_text("redact_email = \n", encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(environ={}, start=Path(tmp))
        self.assertIn(str(path.resolve()), str(ctx.exception))


class TestExplicitConfig(unittest.TestCase):
    def test_missing_file_does_not_fall_back_to_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / ".shareclean.toml").write_text("redact_email = false\n", encoding="utf-8")
            path = root / "missing.toml"
            with self.assertRaises(ConfigError) as ctx:
                load_config(config_path=str(path), environ={}, start=root)
        self.assertEqual(str(ctx.exception), f"Config error: config file not found: {path}")

    def test_unreadable_file_reports_the_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / ".shareclean.toml"
            path.touch()
            with (
                patch.object(Path, "open", side_effect=PermissionError),
                self.assertRaises(ConfigError) as ctx,
            ):
                load_config(config_path=str(path), environ={})
        self.assertEqual(str(ctx.exception), f"Config error in {path}: cannot read file")

    def test_pyproject_requires_a_shareclean_table(self) -> None:
        cases = [
            ("[project]\nname = 'demo'\n", "missing [tool.shareclean] table"),
            ("[tool.other]\n", "missing [tool.shareclean] table"),
            ("[tool]\nshareclean = true\n", "[tool.shareclean] must be a table"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp).resolve() / "pyproject.toml"
            for content, reason in cases:
                with self.subTest(content=content):
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaises(ConfigError) as ctx:
                        load_config(config_path=str(path), environ={})
                    self.assertEqual(str(ctx.exception), f"Config error in {path}: {reason}")

    def test_malformed_toml_reports_the_path_and_parse_error(self) -> None:
        cases = [
            (".shareclean.toml", "redact_email = \n"),
            ("pyproject.toml", "[tool.shareclean]\nredact_email = \n"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in cases:
                with self.subTest(name=name):
                    path = Path(tmp).resolve() / name
                    path.write_text(content, encoding="utf-8")
                    with self.assertRaises(ConfigError) as ctx:
                        load_config(config_path=str(path), environ={})
                    self.assertIn(f"Config error in {path}:", str(ctx.exception))
                    self.assertIn("Invalid value", str(ctx.exception))


class TestProfilesAndPrecedence(unittest.TestCase):
    def test_profile_overlays_base_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".shareclean.toml"
            path.write_text(
                "\n".join([
                    "redact_email = false",
                    "redact_private_ip = false",
                    "profile = 'ci'",
                    "",
                    "[profiles.ci]",
                    "redact_private_ip = true",
                    "fail_on = ['severity:high']",
                ]),
                encoding="utf-8",
            )
            config = load_config(environ={}, start=Path(tmp))
        self.assertFalse(config.redact_email)
        self.assertTrue(config.redact_private_ip)
        self.assertEqual(config.fail_on, ["severity:high"])

    def test_unknown_profile_exits_as_config_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".shareclean.toml"
            path.write_text("profile = 'ci'\n", encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_config(environ={}, start=Path(tmp))

    def test_cli_profile_overrides_environment_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".shareclean.toml"
            path.write_text(
                "\n".join([
                    "[profiles.ci]",
                    "redact_private_ip = true",
                    "",
                    "[profiles.support]",
                    "redact_private_ip = false",
                ]),
                encoding="utf-8",
            )
            config = load_config(
                cli_profile="support",
                environ={"SHARECLEAN_PROFILE": "ci"},
                start=Path(tmp),
            )
        self.assertEqual(config.profile, "support")
        self.assertFalse(config.redact_private_ip)

    def test_cli_values_override_environment_and_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".shareclean.toml"
            path.write_text(
                "[profiles.ci]\nredact_private_ip = true\n",
                encoding="utf-8",
            )
            config = load_config(
                cli_profile="ci",
                cli_values={"redact_private_ip": False},
                environ={"SHARECLEAN_REDACT_PRIVATE_IP": "true"},
                start=Path(tmp),
            )
        self.assertFalse(config.redact_private_ip)


class TestEnvironmentParsing(unittest.TestCase):
    def test_explicit_empty_environment_ignores_process_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(
                os.environ,
                {
                    "SHARECLEAN_REDACT_EMAIL": "false",
                    "SHARECLEAN_REDACT_PRIVATE_IP": "true",
                },
            ):
                config = load_config(environ={}, start=Path(tmp))
        self.assertTrue(config.redact_email)
        self.assertTrue(config.redact_private_ip)
        self.assertTrue(config.redact_phone)
        self.assertTrue(config.redact_mac_address)

    def test_boolean_environment_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = load_config(
                environ={
                    "SHARECLEAN_REDACT_EMAIL": "off",
                    "SHARECLEAN_REDACT_PRIVATE_IP": "yes",
                    "SHARECLEAN_REDACT_PHONE": "true",
                    "SHARECLEAN_REDACT_MAC_ADDRESS": "on",
                },
                start=Path(tmp),
            )
        self.assertFalse(config.redact_email)
        self.assertTrue(config.redact_private_ip)
        self.assertTrue(config.redact_phone)
        self.assertTrue(config.redact_mac_address)

    def test_invalid_boolean_environment_value_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ConfigError):
                load_config(
                    environ={"SHARECLEAN_REDACT_EMAIL": "sometimes"},
                    start=Path(tmp),
                )

    def test_selector_environment_variables(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = load_config(
                environ={
                    "SHARECLEAN_FAIL_ON": "severity:high",
                    "SHARECLEAN_IGNORE_FOR_CHECK": "category:pii_email",
                },
                start=Path(tmp),
            )
        self.assertEqual(config.fail_on, ["severity:high"])
        self.assertEqual(config.ignore_for_check, ["category:pii_email"])


class TestCustomPatternsConfig(unittest.TestCase):
    def test_custom_patterns_load_from_project_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".shareclean.toml"
            path.write_text(
                "\n".join([
                    "custom_patterns = [",
                    "  { name = 'Employee ID', pattern = 'EMP-[0-9]{6}', category = 'credential', severity = 'high', description = 'Internal employee identifier' },",
                    "  { name = 'Tenant', pattern = 'tenant=(?P<value>[a-z0-9-]+)', replacement = '[TENANT]', category = 'credential', severity = 'critical' },",
                    "]",
                ]),
                encoding="utf-8",
            )
            config = load_config(environ={}, start=Path(tmp))
        self.assertEqual(len(config.custom_patterns or []), 2)
        self.assertEqual(config.custom_patterns[0]["name"], "Employee ID")
        self.assertEqual(config.custom_patterns[0]["category"], "credential")
        self.assertEqual(config.custom_patterns[0]["severity"], "high")
        self.assertEqual(
            config.custom_patterns[0]["description"],
            "Internal employee identifier",
        )

    def test_invalid_custom_pattern_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ".shareclean.toml"
            path.write_text(
                "custom_patterns = [{ name = 'Bad', pattern = '[' }]\n",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError) as ctx:
                load_config(environ={}, start=Path(tmp))
        self.assertIn("custom_patterns[1].pattern is invalid", str(ctx.exception))

    def test_invalid_custom_pattern_category_or_severity_errors(self) -> None:
        cases = [
            ("category", "nope", "custom_patterns[1].category"),
            ("severity", "urgent", "custom_patterns[1].severity"),
        ]
        for key, value, expected in cases:
            with self.subTest(key=key):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / ".shareclean.toml"
                    path.write_text(
                        "custom_patterns = [{{ name = 'Bad', pattern = 'EMP-[0-9]{{6}}', "
                        "{key} = '{value}' }}]\n".format(key=key, value=value),
                        encoding="utf-8",
                    )
                    with self.assertRaises(ConfigError) as ctx:
                        load_config(environ={}, start=Path(tmp))
                self.assertIn(expected, str(ctx.exception))

    def test_custom_pattern_valid_flags_load(self) -> None:
        cases = [
            "i",
            "ignorecase",
            "ignore_case",
            "m",
            "multiline",
            "s",
            "dotall",
            "ignorecase, m, dotall",
        ]
        for flag_value in cases:
            with self.subTest(flags=flag_value):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / ".shareclean.toml"
                    path.write_text(
                        f"custom_patterns = [{{ name = 'Code', pattern = 'EMP-[0-9]{{6}}', flags = '{flag_value}' }}]\n",
                        encoding="utf-8",
                    )
                    config = load_config(environ={}, start=Path(tmp))
                self.assertEqual(config.custom_patterns[0]["flags"], flag_value)

    def test_invalid_custom_pattern_flags_error(self) -> None:
        cases = [
            ("flags = 'x'", "unknown custom pattern flag: x"),
            ("flags = 'i, bogus'", "unknown custom pattern flag: bogus"),
            ("flags = 123", "custom pattern flags must be a string"),
        ]
        for flag_field, expected in cases:
            with self.subTest(flag_field=flag_field):
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / ".shareclean.toml"
                    path.write_text(
                        f"custom_patterns = [{{ name = 'Bad', pattern = 'EMP-[0-9]{{6}}', {flag_field} }}]\n",
                        encoding="utf-8",
                    )
                    with self.assertRaises(ConfigError) as ctx:
                        load_config(environ={}, start=Path(tmp))
                self.assertIn(expected, str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
