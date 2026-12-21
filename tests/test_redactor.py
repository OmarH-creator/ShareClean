"""Redactor tests for ShareClean."""

from __future__ import annotations

import re
from pathlib import Path
import unittest

from shareclean.detectors import Rule, get_rules
from shareclean.redactor import sanitize

FIXTURE_DIR = Path(__file__).parent / "fixtures"


class TestSanitizeBasics(unittest.TestCase):
    def test_empty_input(self) -> None:
        result = sanitize("", get_rules())
        self.assertEqual(result.cleaned_text, "")
        self.assertEqual(result.findings, [])

    def test_line_endings_are_preserved(self) -> None:
        text = "safe\r\npassword=fake-pass\r\n"
        result = sanitize(text, get_rules())
        self.assertIn("\r\n", result.cleaned_text)
        self.assertEqual(result.cleaned_text, "safe\r\npassword=[REDACTED]\r\n")

    def test_sample_log_matches_expected_cleaned_output(self) -> None:
        sample = (FIXTURE_DIR / "sample_log.txt").read_text(encoding="utf-8")
        expected = (FIXTURE_DIR / "expected_cleaned_log.txt").read_text(
            encoding="utf-8",
        )
        result = sanitize(sample, get_rules())
        self.assertEqual(result.cleaned_text, expected)
        self.assertEqual(result.replacement_count, 6)

    def test_bare_key_value_redaction_is_idempotent(self) -> None:
        first = sanitize("password=abc", get_rules())
        second = sanitize(first.cleaned_text, get_rules())
        self.assertEqual(first.cleaned_text, "password=[REDACTED]")
        self.assertEqual([finding.rule_id for finding in first.findings], ["SC001"])
        self.assertEqual(second.cleaned_text, first.cleaned_text)
        self.assertEqual(second.findings, [])

        first = sanitize("REDIS_PASSWORD=abc", get_rules())
        second = sanitize(first.cleaned_text, get_rules())
        self.assertEqual(first.cleaned_text, "REDIS_PASSWORD=[REDACTED]")
        self.assertEqual([finding.rule_id for finding in first.findings], ["SC019"])
        self.assertEqual(second.cleaned_text, first.cleaned_text)
        self.assertEqual(second.findings, [])

        rules = get_rules(redaction_label="<SECRET>")
        first = sanitize("REDIS_PASSWORD=abc", rules)
        second = sanitize(first.cleaned_text, rules)
        self.assertEqual(first.cleaned_text, "REDIS_PASSWORD=<SECRET>")
        self.assertEqual([finding.rule_id for finding in first.findings], ["SC019"])
        self.assertEqual(second.cleaned_text, first.cleaned_text)
        self.assertEqual(second.findings, [])

    def test_url_userinfo_redaction_is_idempotent(self) -> None:
        cases = [
            (
                "postgresql://admin:fake-pass@db.example.com:5432/mydb",
                "postgresql://admin:[REDACTED]@db.example.com:5432/mydb",
                "SC004",
                get_rules(),
                "[REDACTED]",
            ),
            (
                "https://user:password@host/path",
                "https://user:[REDACTED]@host/path",
                "SC020",
                get_rules(),
                "[REDACTED]",
            ),
            (
                "https://user:password@host/path",
                "https://user:<SECRET>@host/path",
                "SC020",
                get_rules(redaction_label="<SECRET>"),
                "<SECRET>",
            ),
        ]
        for original, expected_cleaned, expected_rule_id, rules, redaction_label in cases:
            with self.subTest(original=original, redaction_label=redaction_label):
                first = sanitize(original, rules)
                second = sanitize(first.cleaned_text, rules)
                self.assertEqual(first.cleaned_text, expected_cleaned)
                self.assertEqual([finding.rule_id for finding in first.findings], [expected_rule_id])
                self.assertEqual(second.cleaned_text, first.cleaned_text)
                self.assertEqual(second.findings, [])

    def test_basic_auth_redaction_is_idempotent(self) -> None:
        cases = [
            (
                'curl -H "Authorization: Basic ZGVtbzpzZWNyZXQ=" https://example.com',
                'curl -H "Authorization: Basic [REDACTED]" https://example.com',
                get_rules(),
                "[REDACTED]",
                ["SC021"],
            ),
            (
                "curl -H 'Authorization: Basic ZGVtbzpzZWNyZXQ=' https://example.com",
                "curl -H 'Authorization: Basic [REDACTED]' https://example.com",
                get_rules(),
                "[REDACTED]",
                ["SC021"],
            ),
            (
                "Authorization: BASIC ZGVtbzpzZWNyZXQ=",
                "Authorization: BASIC [REDACTED]",
                get_rules(),
                "[REDACTED]",
                ["SC021"],
            ),
            (
                "Authorization: Basic",
                "Authorization: Basic",
                get_rules(),
                "[REDACTED]",
                [],
            ),
            (
                "Authorization: Basic ZGVtbzpzZWNyZXQ=",
                "Authorization: Basic <SECRET>",
                get_rules(redaction_label="<SECRET>"),
                "<SECRET>",
                ["SC021"],
            ),
            (
                "Authorization: Basic ZGVtbzpzZWNyZXQ=)",
                "Authorization: Basic [REDACTED])",
                get_rules(),
                "[REDACTED]",
                ["SC021"],
            ),
            (
                "Authorization: Basic ZGVtbzpzZWNyZXQ=>",
                "Authorization: Basic [REDACTED]>",
                get_rules(),
                "[REDACTED]",
                ["SC021"],
            ),
        ]
        for original, expected_cleaned, rules, redaction_label, expected_rule_ids in cases:
            with self.subTest(original=original, redaction_label=redaction_label):
                first = sanitize(original, rules)
                second = sanitize(first.cleaned_text, rules)
                self.assertEqual(first.cleaned_text, expected_cleaned)
                self.assertEqual(
                    [finding.rule_id for finding in first.findings],
                    expected_rule_ids,
                )
                self.assertEqual(second.cleaned_text, first.cleaned_text)
                self.assertEqual(second.findings, [])

    def test_contextual_builtin_rules_are_idempotent(self) -> None:
        cases = [
            ("password=abc", "password={label}"),
            ("password=abc&def", "password={label}"),
            ("REDIS_PASSWORD=abc&def", "REDIS_PASSWORD={label}"),
            ('password="abc"', 'password="{label}"'),
            ("password=[secret]", "password={label}"),
            ("password=real{label}still-secret", "password={label}"),
            ("REDIS_PASSWORD=abc", "REDIS_PASSWORD={label}"),
            (
                'curl -H "Authorization: Bearer fake-token" https://api.example.com',
                'curl -H "Authorization: Bearer {label}" https://api.example.com',
            ),
            ("Authorization: Bearer fake-token", "Authorization: Bearer {label}"),
            (
                "Authorization: Basic ZGVtbzpzZWNyZXQ=",
                "Authorization: Basic {label}",
            ),
            (
                'curl "https://example.com/path?token=fake-token" done',
                'curl "https://example.com/path?token={label}" done',
            ),
            (
                "https://example.com/?token=abc&safe=1",
                "https://example.com/?token={label}&safe=1",
            ),
            (
                "https://example.com/path?token=fake-token",
                "https://example.com/path?token={label}",
            ),
            (
                'curl -H "Cookie: sessionid=fake-session" https://api.example.com',
                'curl -H "Cookie: sessionid={label}" https://api.example.com',
            ),
            ("Cookie: sessionid=fake-session", "Cookie: sessionid={label}"),
            ("--token fake-token", "--token {label}"),
            ("--token fake-token)", "--token {label})"),
            ("--token fake-token]", "--token {label}]"),
            ("--token fake-token}", "--token {label}}"),
            ("--token fake-token, next", "--token {label}, next"),
            ("--token fake-token; next", "--token {label}; next"),
            ("--token fake-token>", "--token {label}>"),
            ("<password>fake-secret</password>", "<password>{label}</password>"),
            (
                "postgresql://user:password@host/db",
                "postgresql://user:{label}@host/db",
            ),
            ("https://user:password@host/path", "https://user:{label}@host/path"),
        ]
        for redaction_label in ("[REDACTED]", "<SECRET>"):
            rules = get_rules(redaction_label=redaction_label)
            for original, expected_template in cases:
                original_text = original.replace("{label}", redaction_label)
                with self.subTest(original=original, redaction_label=redaction_label):
                    expected_cleaned = expected_template.replace(
                        "{label}",
                        redaction_label,
                    )
                    first = sanitize(original_text, rules)
                    second = sanitize(first.cleaned_text, rules)
                    self.assertEqual(first.cleaned_text, expected_cleaned)
                    self.assertGreater(len(first.findings), 0)
                    self.assertEqual(second.cleaned_text, first.cleaned_text)
                    self.assertEqual(second.findings, [])


class TestFindingMetadata(unittest.TestCase):
    def test_key_value_finding_metadata(self) -> None:
        result = sanitize("password=fake-secret-value", get_rules())
        self.assertEqual(len(result.findings), 1)
        finding = result.findings[0]
        self.assertEqual(finding.rule_id, "SC001")
        self.assertEqual(finding.category, "credential")
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.location.start.line, 1)
        self.assertEqual(finding.location.start.column, 10)
        self.assertEqual(finding.location.end.column, 27)
        self.assertEqual(finding.replacement, "[REDACTED]")

    def test_connection_string_finding_metadata(self) -> None:
        text = "postgresql://fakeuser:fake-pass@db.example.com/mydb"
        result = sanitize(text, get_rules())
        finding = result.findings[0]
        self.assertEqual(finding.rule_id, "SC004")
        self.assertEqual(finding.category, "connection_string")
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.replacement, "[REDACTED]")

    def test_findings_never_store_original_value(self) -> None:
        secret = "fake-super-secret-value"
        result = sanitize(f"password={secret}", get_rules())
        for finding in result.findings:
            self.assertNotIn(secret, repr(finding))


class TestLocationConventions(unittest.TestCase):
    def test_locations_are_one_based_and_end_exclusive(self) -> None:
        result = sanitize("xx password=fake", get_rules())
        finding = result.findings[0]
        self.assertEqual(finding.location.start.line, 1)
        self.assertEqual(finding.location.start.column, 13)
        self.assertEqual(finding.location.end.column, 17)

    def test_unicode_locations_count_code_points(self) -> None:
        for prefix, line, start, end in [
            ("café 🌱 ", 1, 17, 21),
            ("東京\r\ne\u0301 🌱 ", 2, 15, 19),
        ]:
            with self.subTest(prefix=prefix):
                result = sanitize(prefix + "password=fake", get_rules())
                self.assertEqual(len(result.findings), 1)
                location = result.findings[0].location
                self.assertEqual((location.start.line, location.start.column), (line, start))
                self.assertEqual((location.end.line, location.end.column), (line, end))

    def test_crlf_counts_as_one_newline_for_locations(self) -> None:
        result = sanitize("safe\r\npassword=fake", get_rules())
        finding = result.findings[0]
        self.assertEqual(finding.location.start.line, 2)
        self.assertEqual(finding.location.start.column, 10)
        self.assertEqual(finding.location.end.line, 2)
        self.assertEqual(finding.location.end.column, 14)

    def test_crlf_boundary_locations_follow_normalized_lines(self) -> None:
        rule = Rule(
            rule_id="CUSTOM999",
            name="CR marker",
            category="custom",
            severity="high",
            pattern=re.compile(r"\r"),
            replacement="[R]",
            specificity=1,
        )
        result = sanitize("safe\r\nnext", [rule])
        finding = result.findings[0]
        self.assertEqual(finding.location.start.line, 1)
        self.assertEqual(finding.location.start.column, 5)
        self.assertEqual(finding.location.end.line, 2)
        self.assertEqual(finding.location.end.column, 1)


class TestOverlapHandling(unittest.TestCase):
    def test_bearer_jwt_overlap_uses_bearer_rule(self) -> None:
        jwt = "eyFAKEHEADER1234.eyFAKEPAYLOAD5678.fakeSIGNATURE90"
        result = sanitize(f"Authorization: Bearer {jwt}", get_rules())
        self.assertEqual(result.cleaned_text, "Authorization: Bearer [REDACTED]")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "SC002")

    def test_jwt_inside_token_value_uses_more_specific_jwt_rule(self) -> None:
        jwt = "eyFAKEHEADER1234.eyFAKEPAYLOAD5678.fakeSIGNATURE90"
        result = sanitize(f"token={jwt}", get_rules())
        self.assertEqual(result.cleaned_text, "token=[JWT REDACTED]")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "SC003")

    def test_connection_string_password_beats_key_value_overlap(self) -> None:
        text = "secret=postgresql://fakeuser:fake-pass@db.example.com/app"
        result = sanitize(text, get_rules())
        self.assertEqual(
            result.cleaned_text,
            "secret=postgresql://fakeuser:[REDACTED]@db.example.com/app",
        )
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "SC004")

    def test_equal_severity_overlap_prefers_higher_specificity_regardless_of_rule_order(
        self,
    ) -> None:
        broad = Rule(
            rule_id="CUSTOM001",
            name="Broad fake token",
            category="custom",
            severity="high",
            pattern=re.compile(r"fake-[a-z0-9-]+"),
            replacement="[BROAD]",
            specificity=50,
        )
        specific = Rule(
            rule_id="CUSTOM002",
            name="Specific fake token",
            category="custom",
            severity="high",
            pattern=re.compile(r"fake-token-\d+"),
            replacement="[SPECIFIC]",
            specificity=55,
        )
        text = "value=fake-token-1234"
        for rules in ([broad, specific], [specific, broad]):
            with self.subTest(order=[rule.rule_id for rule in rules]):
                result = sanitize(text, rules)
                self.assertEqual(result.cleaned_text, "value=[SPECIFIC]")
                self.assertEqual(
                    [finding.rule_id for finding in result.findings],
                    ["CUSTOM002"],
                )

    def test_equal_severity_and_specificity_tie_breaks_by_span_start_and_rule_id(
        self,
    ) -> None:
        cases = [
            (
                "longer_span_wins",
                "prefix fake-token-1234 suffix",
                Rule(
                    rule_id="CUSTOM_SHORT",
                    name="Short overlap",
                    category="custom",
                    severity="high",
                    pattern=re.compile(r"fake-token-123"),
                    replacement="[SHORT]",
                    specificity=60,
                ),
                Rule(
                    rule_id="CUSTOM_LONG",
                    name="Long overlap",
                    category="custom",
                    severity="high",
                    pattern=re.compile(r"fake-token-1234"),
                    replacement="[LONG]",
                    specificity=60,
                ),
                "prefix [LONG] suffix",
                "CUSTOM_LONG",
            ),
            (
                "earlier_start_wins_on_equal_span_length",
                "prefix abcdef suffix",
                Rule(
                    rule_id="CUSTOM_LATER",
                    name="Later equal-length span",
                    category="custom",
                    severity="high",
                    pattern=re.compile(r"bcde"),
                    replacement="[LATER]",
                    specificity=60,
                ),
                Rule(
                    rule_id="CUSTOM_EARLIER",
                    name="Earlier equal-length span",
                    category="custom",
                    severity="high",
                    pattern=re.compile(r"abcd"),
                    replacement="[EARLIER]",
                    specificity=60,
                ),
                "prefix [EARLIER]ef suffix",
                "CUSTOM_EARLIER",
            ),
            (
                "lexicographic_rule_id_wins_on_exact_same_span",
                "prefix fake-same-span suffix",
                Rule(
                    rule_id="CUSTOM_B",
                    name="Second rule id",
                    category="custom",
                    severity="high",
                    pattern=re.compile(r"fake-same-span"),
                    replacement="[B]",
                    specificity=60,
                ),
                Rule(
                    rule_id="CUSTOM_A",
                    name="First rule id",
                    category="custom",
                    severity="high",
                    pattern=re.compile(r"fake-same-span"),
                    replacement="[A]",
                    specificity=60,
                ),
                "prefix [A] suffix",
                "CUSTOM_A",
            ),
        ]
        for label, text, first_rule, second_rule, expected_cleaned, expected_id in cases:
            for rules in ([first_rule, second_rule], [second_rule, first_rule]):
                with self.subTest(case=label, order=[rule.rule_id for rule in rules]):
                    result = sanitize(text, rules)
                    self.assertEqual(result.cleaned_text, expected_cleaned)
                    self.assertEqual(
                        [finding.rule_id for finding in result.findings],
                        [expected_id],
                    )

    def test_overlap_tie_resolution_is_deterministic_across_repeated_runs(self) -> None:
        rules = [
            Rule(
                rule_id="CUSTOM_Z",
                name="Same span Z",
                category="custom",
                severity="medium",
                pattern=re.compile(r"fake-tie-01"),
                replacement="[Z]",
                specificity=40,
            ),
            Rule(
                rule_id="CUSTOM_A",
                name="Same span A",
                category="custom",
                severity="medium",
                pattern=re.compile(r"fake-tie-01"),
                replacement="[A]",
                specificity=40,
            ),
            Rule(
                rule_id="CUSTOM_NEAR_B",
                name="Near span B",
                category="custom",
                severity="medium",
                pattern=re.compile(r"fake-tie-0"),
                replacement="[NEAR_B]",
                specificity=40,
            ),
            Rule(
                rule_id="CUSTOM_SHIFT_2",
                name="Shifted overlap 2",
                category="custom",
                severity="medium",
                pattern=re.compile(r"bcdef"),
                replacement="[SHIFT_2]",
                specificity=40,
            ),
            Rule(
                rule_id="CUSTOM_SHIFT_1",
                name="Shifted overlap 1",
                category="custom",
                severity="medium",
                pattern=re.compile(r"abcde"),
                replacement="[SHIFT_1]",
                specificity=40,
            ),
        ]
        text = "first=fake-tie-01 second=abcdef"
        baseline = sanitize(text, rules)
        self.assertEqual(baseline.cleaned_text, "first=[A] second=[SHIFT_1]f")
        self.assertEqual(
            [finding.rule_id for finding in baseline.findings],
            ["CUSTOM_A", "CUSTOM_SHIFT_1"],
        )

        for iteration in range(20):
            ordered_rules = rules if iteration % 2 == 0 else list(reversed(rules))
            result = sanitize(text, ordered_rules)
            self.assertEqual(result.cleaned_text, baseline.cleaned_text)
            self.assertEqual(result.findings, baseline.findings)


if __name__ == "__main__":
    unittest.main()
