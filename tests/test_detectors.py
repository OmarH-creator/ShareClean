"""Detector tests for ShareClean metadata."""

from __future__ import annotations

import unittest

from shareclean.detectors import add_custom_regex, custom_regex_rules, get_rules
from shareclean.redactor import sanitize


def _sanitize_with_rule(rule_id: str, text: str, **kwargs: object) -> str:
    rules = [rule for rule in get_rules(**kwargs) if rule.rule_id == rule_id]
    if not rules:
        raise KeyError(rule_id)
    return sanitize(text, rules).cleaned_text


class TestStableRuleMetadata(unittest.TestCase):
    def test_all_shipped_rules_have_stable_ids_categories_and_severity(self) -> None:
        rules = get_rules()
        metadata = {(rule.rule_id, rule.category, rule.severity) for rule in rules}
        self.assertIn(("SC001", "credential", "high"), metadata)
        self.assertIn(("SC002", "token", "high"), metadata)
        self.assertIn(("SC003", "token", "high"), metadata)
        self.assertIn(("SC004", "connection_string", "critical"), metadata)
        self.assertIn(("SC005", "pii_email", "medium"), metadata)
        self.assertIn(("SC006", "pii_path", "medium"), metadata)
        self.assertIn(("SC007", "internal_network", "medium"), metadata)
        self.assertIn(("SC008", "private_key", "critical"), metadata)
        self.assertIn(("SC009", "token", "high"), metadata)
        self.assertIn(("SC010", "token", "critical"), metadata)
        self.assertIn(("SC011", "credential", "high"), metadata)
        self.assertIn(("SC012", "token", "high"), metadata)
        self.assertIn(("SC013", "credential", "high"), metadata)
        self.assertIn(("SC014", "credential", "high"), metadata)
        self.assertIn(("SC015", "token", "critical"), metadata)
        self.assertIn(("SC016", "credential", "high"), metadata)
        self.assertIn(("SC017", "pii_phone", "medium"), metadata)
        self.assertIn(("SC018", "pii_hardware", "low"), metadata)
        self.assertIn(("SC019", "credential", "high"), metadata)
        self.assertIn(("SC020", "credential", "high"), metadata)
        self.assertIn(("SC021", "credential", "high"), metadata)

    def test_email_rule_can_be_disabled(self) -> None:
        ids = [rule.rule_id for rule in get_rules(redact_email=False)]
        self.assertNotIn("SC005", ids)

    def test_private_ip_rule_is_enabled_by_default(self) -> None:
        self.assertIn("SC007", [rule.rule_id for rule in get_rules()])
        self.assertNotIn(
            "SC007",
            [rule.rule_id for rule in get_rules(redact_private_ip=False)],
        )

    def test_phone_rule_is_enabled_by_default(self) -> None:
        self.assertIn("SC017", [rule.rule_id for rule in get_rules()])
        self.assertNotIn("SC017", [rule.rule_id for rule in get_rules(redact_phone=False)])

    def test_mac_address_rule_is_enabled_by_default(self) -> None:
        self.assertIn("SC018", [rule.rule_id for rule in get_rules()])
        self.assertNotIn(
            "SC018",
            [rule.rule_id for rule in get_rules(redact_mac_address=False)],
        )


class TestDetectorRedaction(unittest.TestCase):
    def test_key_value_secret_redacts_only_value(self) -> None:
        cases = {
            "password=fake-secret-value": "password=[REDACTED]",
            "password=abc&def": "password=[REDACTED]",
            "password=[secret]": "password=[REDACTED]",
        }
        for original, expected in cases.items():
            with self.subTest(original=original):
                self.assertEqual(_sanitize_with_rule("SC001", original), expected)

    def test_key_value_secret_redacts_real_value_containing_label(self) -> None:
        result = sanitize("password=real[REDACTED]still-secret", get_rules())
        self.assertEqual(result.cleaned_text, "password=[REDACTED]")
        self.assertEqual([finding.rule_id for finding in result.findings], ["SC001"])

    def test_generic_sensitive_key_fallback_handles_brackets_and_ampersands(self) -> None:
        cases = {
            "REDIS_PASSWORD=abc&def": "REDIS_PASSWORD=[REDACTED]",
            "REDIS_PASSWORD=[secret]": "REDIS_PASSWORD=[REDACTED]",
        }
        for original, expected in cases.items():
            with self.subTest(original=original):
                self.assertEqual(_sanitize_with_rule("SC019", original), expected)

    def test_key_value_custom_label(self) -> None:
        self.assertEqual(
            _sanitize_with_rule(
                "SC001",
                "api_key=fake-api-key",
                redaction_label="[HIDDEN]",
            ),
            "api_key=[HIDDEN]",
        )

    def test_json_key_value_preserves_quotes(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC001", '{"password":"fake-json-password"}'),
            '{"password":"[REDACTED]"}',
        )

    def test_toml_key_value_preserves_quotes(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC001", 'client_secret="fake-toml-secret"'),
            'client_secret="[REDACTED]"',
        )

    def test_db_password_key_preserves_quotes(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC001", 'db_password="Sup3r$ecret!"'),
            'db_password="[REDACTED]"',
        )

    def test_json_cookie_key_redacts_whole_cookie_value(self) -> None:
        result = sanitize('{"cookie": "session=abcdef123456"}', get_rules())
        self.assertEqual(result.cleaned_text, '{"cookie": "[REDACTED]"}')
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "SC001")

    def test_generic_sensitive_key_fallback_redacts_env_values(self) -> None:
        text = "\n".join(
            [
                "TWILIO_AUTH_TOKEN=abcdef123456789abcdef123456789ab",
                "REDIS_PASSWORD=redispass",
            ]
        )
        result = sanitize(text, get_rules())
        self.assertEqual(
            result.cleaned_text,
            "\n".join(
                [
                    "TWILIO_AUTH_TOKEN=[REDACTED]",
                    "REDIS_PASSWORD=[REDACTED]",
                ]
            ),
        )
        self.assertEqual(
            [finding.rule_id for finding in result.findings],
            ["SC019", "SC019"],
        )

    def test_generic_sensitive_key_fallback_redacts_common_formats(self) -> None:
        cases = {
            "redis.password = redispass": "redis.password = [REDACTED]",
            '"redisPassword": "redispass"': '"redisPassword": "[REDACTED]"',
            '"authToken": "abcdef"': '"authToken": "[REDACTED]"',
            "redis_password: redispass": "redis_password: [REDACTED]",
            'redis_password="redispass"': 'redis_password="[REDACTED]"',
        }
        for original, expected in cases.items():
            with self.subTest(original=original):
                self.assertEqual(_sanitize_with_rule("SC019", original), expected)

    def test_yaml_key_value_redacts_bare_value(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC001", "refresh_token: fake-yaml-token"),
            "refresh_token: [REDACTED]",
        )

    def test_url_query_secret_preserves_tail(self) -> None:
        self.assertEqual(
            _sanitize_with_rule(
                "SC011",
                "https://example.com/?token=abc&safe=1",
            ),
            "https://example.com/?token=[REDACTED]&safe=1",
        )

    def test_bearer_token_preserves_prefix(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC002", "Authorization: Bearer fake-token"),
            "Authorization: Bearer [REDACTED]",
        )

    def test_basic_auth_redacted(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC021", "Authorization: Basic ZGVtbzpzZWNyZXQ="),
            "Authorization: Basic [REDACTED]",
        )

    def test_jwt_like_token_redacted(self) -> None:
        token = "eyFAKEHEADER1234.eyFAKEPAYLOAD5678.fakeSIGNATURE90"
        self.assertEqual(_sanitize_with_rule("SC003", token), "[JWT REDACTED]")

    def test_connection_string_password_redacted(self) -> None:
        text = "postgresql://admin:fake-pass@db.example.com:5432/mydb"
        self.assertEqual(
            _sanitize_with_rule("SC004", text),
            "postgresql://admin:[REDACTED]@db.example.com:5432/mydb",
        )

    def test_smtp_connection_string_password_redacted(self) -> None:
        text = "smtp://mailer:fake-smtp-pass@smtp.example.com:587"
        self.assertEqual(
            _sanitize_with_rule("SC004", text),
            "smtp://mailer:[REDACTED]@smtp.example.com:587",
        )

    def test_jdbc_connection_string_password_redacted(self) -> None:
        text = "jdbc:mysql://admin:fake-jdbc-pass@db.example.com/app"
        self.assertEqual(
            _sanitize_with_rule("SC004", text),
            "jdbc:mysql://admin:[REDACTED]@db.example.com/app",
        )

    def test_generic_url_userinfo_password_redacted(self) -> None:
        text = "https://user:password@host/path"
        self.assertEqual(
            _sanitize_with_rule("SC020", text),
            "https://user:[REDACTED]@host/path",
        )

    def test_email_redacted(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC005", "user@example.com"),
            "[EMAIL REDACTED]",
        )

    def test_windows_user_path_redacts_username(self) -> None:
        text = r"C:\Users\FakeUser\Desktop\project"
        self.assertEqual(
            _sanitize_with_rule("SC006", text),
            r"C:\Users\[USER]\Desktop\project",
        )

    def test_unix_user_path_redacts_username(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC006", "/home/fakeuser/project"),
            "/home/[USER]/project",
        )

    def test_wsl_user_path_redacts_username(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC006", "/mnt/c/Users/FakeUser/project"),
            "/mnt/c/Users/[USER]/project",
        )

    def test_user_path_redaction_is_idempotent(self) -> None:
        samples = [
            ("/home/fakeuser/project", "/home/[USER]/project"),
            ("/Users/fakeuser/project", "/Users/[USER]/project"),
            (r"C:\Users\FakeUser\Desktop\project", r"C:\Users\[USER]\Desktop\project"),
            ("/mnt/c/Users/FakeUser/project", "/mnt/c/Users/[USER]/project"),
        ]
        rules = get_rules()
        for raw, expected in samples:
            with self.subTest(raw=raw):
                first = sanitize(raw, rules)
                self.assertEqual(first.cleaned_text, expected)
                self.assertTrue(any(f.rule_id == "SC006" for f in first.findings))

                second = sanitize(first.cleaned_text, rules)
                self.assertEqual(second.cleaned_text, expected)
                self.assertEqual(second.findings, [])

    def test_user_path_near_placeholder_still_redacts(self) -> None:
        result = sanitize("/home/[USER]extra/project", get_rules())
        self.assertEqual(result.cleaned_text, "/home/[USER]/project")
        self.assertEqual([f.rule_id for f in result.findings], ["SC006"])

    def test_private_ip_redacted_when_enabled(self) -> None:
        self.assertEqual(
            _sanitize_with_rule(
                "SC007",
                "10.0.0.1",
                redact_private_ip=True,
            ),
            "[PRIVATE-IP]",
        )

    def test_private_ipv4_ranges_redacted_when_enabled(self) -> None:
        text = "192.168.1.25 10.0.0.42 172.16.15.90"
        self.assertEqual(
            _sanitize_with_rule("SC007", text, redact_private_ip=True),
            "[PRIVATE-IP] [PRIVATE-IP] [PRIVATE-IP]",
        )

    def test_private_ip_redacted_by_default(self) -> None:
        text = "192.168.1.25 10.0.0.42 172.16.15.90 fd12:3456:789a::1"
        result = sanitize(text, get_rules())
        self.assertEqual(
            result.cleaned_text,
            "[PRIVATE-IP] [PRIVATE-IP] [PRIVATE-IP] [PRIVATE-IP]",
        )
        self.assertEqual([finding.rule_id for finding in result.findings], ["SC007", "SC007", "SC007", "SC007"])

    def test_invalid_private_ip_is_not_redacted(self) -> None:
        self.assertEqual(
            _sanitize_with_rule(
                "SC007",
                "192.168.999.999",
                redact_private_ip=True,
            ),
            "192.168.999.999",
        )

    def test_private_ipv6_redacted_when_enabled(self) -> None:
        self.assertEqual(
            _sanitize_with_rule(
                "SC007",
                "fd12:3456:789a::1",
                redact_private_ip=True,
            ),
            "[PRIVATE-IP]",
        )

    def test_private_key_block_redacted(self) -> None:
        text = (
            "-----BEGIN PRIVATE KEY-----\n"
            "FAKEKEYDATAFORTESTINGONLY\n"
            "-----END PRIVATE KEY-----"
        )
        self.assertEqual(
            _sanitize_with_rule("SC008", text),
            "[PRIVATE-KEY REDACTED]",
        )

    def test_short_dotted_value_is_not_jwt(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC003", "short.dots.here"),
            "short.dots.here",
        )

    def test_unassigned_secret_keyword_is_not_redacted(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC001", "We need a new test token for this feature."),
            "We need a new test token for this feature.",
        )

    def test_ordinary_url_is_not_connection_string(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC004", "https://example.com/docs"),
            "https://example.com/docs",
        )

    def test_provider_token_redacted(self) -> None:
        token = "sk-proj-fakeOpenAIProjectToken000000000000"
        self.assertEqual(_sanitize_with_rule("SC009", token), "[REDACTED]")

    def test_openai_provider_token_consumes_padding(self) -> None:
        text = "OPENAI_API_KEY=sk-proj-fakeOpenAIProjectToken000000000000="
        self.assertEqual(_sanitize_with_rule("SC009", text), "OPENAI_API_KEY=[REDACTED]")

    def test_provider_specific_rule_wins_over_generic_key_fallback(self) -> None:
        text = "OPENAI_API_KEY=sk-proj-fakeOpenAIProjectToken000000000000="
        result = sanitize(text, get_rules())
        self.assertEqual(result.cleaned_text, "OPENAI_API_KEY=[REDACTED]")
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "SC009")

    def test_github_provider_token_redacted(self) -> None:
        token = "ghp_fakeGitHubToken000000000000000000"
        self.assertEqual(_sanitize_with_rule("SC009", token), "[REDACTED]")

    def test_webhook_url_redacted(self) -> None:
        url = "https://hooks.slack.com/services/T00000000/B00000000/fakeWebhookSecret"
        self.assertEqual(_sanitize_with_rule("SC010", url), "[WEBHOOK REDACTED]")

    def test_url_query_secret_redacts_only_value(self) -> None:
        url = "https://example.com/callback?token=fake-url-token&safe=1"
        self.assertEqual(
            _sanitize_with_rule("SC011", url),
            "https://example.com/callback?token=[REDACTED]&safe=1",
        )

    def test_cookie_secret_redacts_only_sensitive_cookie_value(self) -> None:
        header = "Cookie: sessionid=fake-session; theme=light; auth_token=fake-auth"
        self.assertEqual(
            _sanitize_with_rule("SC012", header),
            "Cookie: sessionid=[REDACTED]; theme=light; auth_token=[REDACTED]",
        )

    def test_cli_secret_argument_redacts_only_value(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC013", "--password fake-cli-password --verbose"),
            "--password [REDACTED] --verbose",
        )

    def test_cli_secret_argument_preserves_bare_punctuation_wrappers(self) -> None:
        cases = {
            "--token fake-token)": "--token [REDACTED])",
            "--token fake-token]": "--token [REDACTED]]",
            "--token fake-token}": "--token [REDACTED]}",
            "--token fake-token, next": "--token [REDACTED], next",
            "--token fake-token; next": "--token [REDACTED]; next",
            "--token fake-token>": "--token [REDACTED]>",
        }
        for original, expected in cases.items():
            with self.subTest(original=original):
                self.assertEqual(_sanitize_with_rule("SC013", original), expected)

    def test_common_ids_and_hashes_are_not_redacted(self) -> None:
        text = "\n".join(
            [
                "sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709",
                "sha256 e3b0c44298fc1c149afbf4c8996fb924",
                "uuid 123e4567-e89b-12d3-a456-426614174000",
                "commit abcdef1234567890abcdef1234567890abcdef12",
                "trace_id=abc123def456",
                "request_id: req-1234567890",
                "build_id=build-20260702-abc123",
                "commit=abcdef1234567890abcdef1234567890abcdef12",
                "image=registry.example.com/team/app:1.2.3",
                "digest=sha256:e3b0c44298fc1c149afbf4c8996fb924",
                "pod_name=shareclean-api-7f6dc8bbbd-mz9x2",
                "host docs.example.com",
                "url https://example.com/public/docs",
            ]
        )
        result = sanitize(text, get_rules(redact_private_ip=True))
        self.assertEqual(result.cleaned_text, text)
        self.assertEqual(result.findings, [])

    def test_xml_secret_element_preserves_tags(self) -> None:
        self.assertEqual(
            _sanitize_with_rule("SC014", "<password>fake-xml-password</password>"),
            "<password>[REDACTED]</password>",
        )

    def test_saml_assertion_block_redacted(self) -> None:
        text = "<saml:Assertion>fake-saml-assertion-payload</saml:Assertion>"
        self.assertEqual(_sanitize_with_rule("SC015", text), "[SAML REDACTED]")

    def test_saml_response_value_preserves_key(self) -> None:
        value = "ZmFrZS1zYW1sLXJlc3BvbnNlLXZhbHVlLWZvci10ZXN0aW5nLW9ubHk="
        self.assertEqual(
            _sanitize_with_rule("SC015", f"SAMLResponse={value}"),
            "SAMLResponse=[SAML REDACTED]",
        )

    def test_docker_login_password_redacted(self) -> None:
        text = "docker login registry.example.test -u fakeuser -p fake-docker-pass"
        self.assertEqual(
            _sanitize_with_rule("SC016", text),
            "docker login registry.example.test -u fakeuser -p [REDACTED]",
        )

    def test_kubectl_literal_secret_redacted(self) -> None:
        text = "kubectl create secret generic demo --from-literal=password=fake-kube-pass"
        self.assertEqual(
            _sanitize_with_rule("SC016", text),
            "kubectl create secret generic demo --from-literal=password=[REDACTED]",
        )

    def test_docker_login_preserves_shell_punctuation(self) -> None:
        samples = [
            ("docker login -p fake-docker-pass)", "docker login -p [REDACTED])"),
            ("docker login -p fake-docker-pass]", "docker login -p [REDACTED]]"),
            ("docker login -p fake-docker-pass}", "docker login -p [REDACTED]}"),
            ("docker login -p fake-docker-pass;", "docker login -p [REDACTED];"),
            ("docker login -p fake-docker-pass,", "docker login -p [REDACTED],"),
            ("docker login -p fake-docker-pass>", "docker login -p [REDACTED]>"),
        ]
        for raw, expected in samples:
            with self.subTest(raw=raw):
                self.assertEqual(_sanitize_with_rule("SC016", raw), expected)

    def test_kubectl_literal_preserves_shell_punctuation(self) -> None:
        text = "kubectl create secret generic demo --from-literal=password=fake-kube-pass)"
        self.assertEqual(
            _sanitize_with_rule("SC016", text),
            "kubectl create secret generic demo --from-literal=password=[REDACTED])",
        )

    def test_container_secret_redaction_is_idempotent(self) -> None:
        text = "docker login -p fake-docker-pass)"
        first = sanitize(text, get_rules())
        self.assertEqual(first.cleaned_text, "docker login -p [REDACTED])")
        second = sanitize(first.cleaned_text, get_rules())
        self.assertEqual(second.cleaned_text, first.cleaned_text)
        self.assertEqual(second.findings, [])

    def test_phone_number_redacted_when_enabled(self) -> None:
        self.assertEqual(
            _sanitize_with_rule(
                "SC017",
                "Call +1 555-010-1234 ext 99",
                redact_phone=True,
            ),
            "Call [PHONE REDACTED]",
        )

    def test_phone_number_redacted_by_default(self) -> None:
        text = "Call +1 555-010-1234"
        result = sanitize(text, get_rules())
        self.assertEqual(result.cleaned_text, "Call [PHONE REDACTED]")
        self.assertEqual([finding.rule_id for finding in result.findings], ["SC017"])

    def test_mac_address_redacted_when_enabled(self) -> None:
        self.assertEqual(
            _sanitize_with_rule(
                "SC018",
                "mac=00:11:22:33:44:55",
                redact_mac_address=True,
            ),
            "mac=[MAC REDACTED]",
        )


class TestCustomRegexRules(unittest.TestCase):
    def test_add_custom_regex_redacts_whole_match(self) -> None:
        rules = add_custom_regex([], r"EMP-\d{6}", name="Employee ID")
        result = sanitize("assignee EMP-123456", rules)
        self.assertEqual(result.cleaned_text, "assignee [REDACTED]")
        self.assertEqual(result.findings[0].rule_id, "CUSTOM001")
        self.assertEqual(result.findings[0].category, "custom")

    def test_add_custom_regex_redacts_named_value_group(self) -> None:
        rules = add_custom_regex([], r"(tenant=)(?P<value>[a-z0-9-]+)")
        result = sanitize("tenant=fake-tenant-123", rules)
        self.assertEqual(result.cleaned_text, "tenant=[REDACTED]")

    def test_add_custom_regex_supports_explain_metadata(self) -> None:
        rules = add_custom_regex(
            [],
            r"tenant=(?P<value>[a-z0-9-]+)",
            name="Tenant ID",
            category="credential",
            severity="critical",
            description="Internal tenant identifiers should not be shared.",
        )
        result = sanitize("tenant=fake-tenant-123", rules)
        finding = result.findings[0]
        self.assertEqual(finding.category, "credential")
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.explain["rule_name"], "Tenant ID")
        self.assertEqual(finding.explain["source"], "custom")
        self.assertEqual(
            finding.explain["reason"],
            "Internal tenant identifiers should not be shared.",
        )

    def test_add_custom_regex_rejects_invalid_category(self) -> None:
        with self.assertRaises(ValueError):
            add_custom_regex([], r"EMP-\d{6}", category="nope")

    def test_custom_regex_ignorecase_flag_changes_matching(self) -> None:
        text = "assignee emp-123456"
        default_rules = custom_regex_rules([{"pattern": r"EMP-[0-9]{6}"}])
        self.assertEqual(sanitize(text, default_rules).cleaned_text, text)

        for flag_value in ("i", "ignorecase", "ignore_case"):
            with self.subTest(flags=flag_value):
                rules = custom_regex_rules(
                    [{"pattern": r"EMP-[0-9]{6}", "flags": flag_value}]
                )
                result = sanitize(text, rules)
                self.assertEqual(result.cleaned_text, "assignee [REDACTED]")
                self.assertEqual(len(result.findings), 1)

    def test_custom_regex_multiline_flag_changes_matching(self) -> None:
        text = "header ok\nEMP-123456\nfooter ok"
        default_rules = custom_regex_rules([{"pattern": r"^EMP-[0-9]{6}$"}])
        self.assertEqual(sanitize(text, default_rules).cleaned_text, text)

        for flag_value in ("m", "multiline"):
            with self.subTest(flags=flag_value):
                rules = custom_regex_rules(
                    [{"pattern": r"^EMP-[0-9]{6}$", "flags": flag_value}]
                )
                result = sanitize(text, rules)
                self.assertEqual(
                    result.cleaned_text,
                    "header ok\n[REDACTED]\nfooter ok",
                )
                self.assertEqual(len(result.findings), 1)

    def test_custom_regex_dotall_flag_changes_matching(self) -> None:
        text = "BEGIN_CUSTOM\nfake-line-1\nfake-line-2\nEND_CUSTOM"
        default_rules = custom_regex_rules([{"pattern": r"BEGIN_CUSTOM.*END_CUSTOM"}])
        self.assertEqual(sanitize(text, default_rules).cleaned_text, text)

        for flag_value in ("s", "dotall"):
            with self.subTest(flags=flag_value):
                rules = custom_regex_rules(
                    [{"pattern": r"BEGIN_CUSTOM.*END_CUSTOM", "flags": flag_value}]
                )
                result = sanitize(text, rules)
                self.assertEqual(result.cleaned_text, "[REDACTED]")
                self.assertEqual(len(result.findings), 1)

    def test_custom_regex_combined_flags_apply_together(self) -> None:
        text = "prefix\nSTART:\nfake-payload\n:END\nsuffix"
        rules = custom_regex_rules(
            [{"pattern": r"^start:.*:end$", "flags": "ignorecase, multiline, dotall"}]
        )
        result = sanitize(text, rules)
        self.assertEqual(result.cleaned_text, "prefix\n[REDACTED]\nsuffix")
        self.assertEqual(len(result.findings), 1)


if __name__ == "__main__":
    unittest.main()
