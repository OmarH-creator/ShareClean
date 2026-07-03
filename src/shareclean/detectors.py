"""Detector rules for ShareClean.

Rules expose stable detector IDs, categories, severities, and replacement
labels. They never hold or return original matched values.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Callable

DEFAULT_REDACTION_LABEL = "[REDACTED]"

Severity = str
SpanGetter = Callable[[re.Match[str]], tuple[int, int]]
MatchValidator = Callable[[re.Match[str]], bool]

VALID_CATEGORIES = frozenset({
    "credential",
    "token",
    "connection_string",
    "pii_email",
    "pii_phone",
    "pii_path",
    "pii_hardware",
    "internal_network",
    "private_key",
    "custom",
})

VALID_SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {severity: index for index, severity in enumerate(VALID_SEVERITIES)}


def _hints(*values: str) -> tuple[str, ...]:
    return tuple(values)


_PEM_PRIVATE_KEY_HINTS = _hints("-----begin", "private key", "-----end")
_CONNECTION_STRING_HINTS = _hints("://")
_URL_USERINFO_HINTS = _hints("://")
_BEARER_TOKEN_HINTS = _hints("authorization", "bearer")
_BASIC_AUTH_HINTS = _hints("authorization")
_KEY_VALUE_SECRET_HINTS = _hints(
    "authorization",
    "bearer",
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "key",
    "url",
    "uri",
    "cookie",
    "jwt",
    "session",
    "auth",
    "db",
    "database",
    "redis",
    "mongo",
    "smtp",
    "openai",
    "anthropic",
    "github",
    "gitlab",
    "huggingface",
    "hf",
    "stripe",
    "slack",
    "discord",
    "telegram",
    "twilio",
    "sendgrid",
    "mailgun",
    "aws",
    "azure",
    "google",
    "firebase",
    "cloudflare",
    "digitalocean",
    "vercel",
    "netlify",
    "docker",
    "npm",
    "pypi",
    "terraform",
    "access",
    "client",
    "api",
    "shared",
    "private",
    "account",
)
_GENERIC_KEY_SECRET_HINTS = _hints(
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "auth",
    "access",
    "refresh",
    "api",
    "key",
    "client",
    "jwt",
    "private",
)
_PROVIDER_TOKEN_HINTS = _hints(
    "sk-proj-",
    "sk-ant-",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "hf_",
    "sk_live_",
    "sk_test_",
    "pk_live_",
    "pk_test_",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xapp-",
    "sg.",
    "key-",
    "akia",
    "asia",
    "aiza",
    "dop_v1_",
    "nfp_",
    "dckr_pat_",
    "npm_",
    "pypi-",
    ".atlasv1.",
)
_WEBHOOK_URL_HINTS = _hints(
    "hooks.slack.com/services/",
    "discord.com/api/webhooks/",
    "discordapp.com/api/webhooks/",
)
_URL_QUERY_SECRET_HINTS = _hints(
    "token=",
    "api-key=",
    "api_key=",
    "apikey=",
    "key=",
    "password=",
    "passwd=",
    "pwd=",
    "secret=",
    "access-token=",
    "access_token=",
    "refresh-token=",
    "refresh_token=",
    "auth=",
    "signature=",
    "sig=",
)
_COOKIE_SECRET_HINTS = _hints(
    "cookie",
    "set-cookie",
    "sessionid",
    "session-id",
    "session_id",
    "session",
    "sid",
    "auth-token",
    "auth_token",
    "jwt",
    "csrf-token",
    "csrf_token",
    "csrftoken",
    "remember-me",
    "remember_me",
)
_CLI_SECRET_ARG_HINTS = _hints(
    "--password",
    "--passwd",
    "--pwd",
    "--token",
    "--secret",
    "--api-key",
    "--apikey",
)
_CONTAINER_SECRET_HINTS = _hints(
    "docker login",
    "--from-literal=",
    "--docker-password",
    "tls.key",
    "ssh-privatekey",
    ".dockerconfigjson",
    "password:",
    "passwd:",
    "token:",
    "secret:",
    "api-key:",
    "api_key:",
    "apikey:",
    "client-secret:",
    "client_secret:",
    "clientsecret:",
    "docker-password",
)
_SAML_ASSERTION_HINTS = _hints("assertion", "samlresponse", "samlrequest")
_USER_PATH_HINTS = _hints("\\users\\", "/home/", "/users/", "/mnt/")
_PRIVATE_IP_HINTS = _hints("10.", "172.", "192.168.")
_EMAIL_HINTS = _hints("@")


@dataclass(frozen=True)
class Rule:
    """A single detection rule.

    ``pattern`` may match surrounding context, while ``redact_span`` identifies
    the exact character range to replace in the original input.
    """

    rule_id: str
    name: str
    category: str
    severity: Severity
    pattern: re.Pattern[str]
    replacement: str
    specificity: int
    redact_span: SpanGetter = lambda m: m.span()
    is_valid: MatchValidator = lambda m: True
    origin: str = "built-in"
    description: str | None = None
    prefilter_literals: tuple[str, ...] = ()

    def explain(self) -> dict[str, object]:
        """Return a safe explanation payload for reporting."""
        if self.description:
            reason = self.description
        elif self.origin == "custom":
            reason = f'Matches the custom regex rule "{self.name}".'
        else:
            reason = f"Matches the built-in {self.name.lower()} detector."
        return {
            "rule_id": self.rule_id,
            "rule_name": self.name,
            "source": self.origin,
            "detector_type": "regex",
            "category": self.category,
            "severity": self.severity,
            "reason": reason,
        }


def _group_span(name: str) -> SpanGetter:
    return lambda match: match.span(name)


def _first_group_span(*names: str) -> SpanGetter:
    def span(match: re.Match[str]) -> tuple[int, int]:
        for name in names:
            if match.group(name) is not None:
                return match.span(name)
        return match.span()

    return span


def _value_or_full_span(match: re.Match[str]) -> tuple[int, int]:
    if "value" in match.re.groupindex and match.group("value") is not None:
        return match.span("value")
    return match.span()


# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------

_CONTEXTUAL_VALUE_CHAR = r"[^\s,;#&}\]\"'()<>]"
_CONTEXTUAL_BARE_VALUE = (
    r"(?:<[^>]+>|(?:"
    rf"{_CONTEXTUAL_VALUE_CHAR}"
    rf"|\](?={_CONTEXTUAL_VALUE_CHAR})"
    rf"|\}}(?={_CONTEXTUAL_VALUE_CHAR})"
    rf"|\)(?={_CONTEXTUAL_VALUE_CHAR})"
    rf"|>(?={_CONTEXTUAL_VALUE_CHAR})"
    r")+)"
)

_PEM_PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

_CONNECTION_STRING_PATTERN = re.compile(
    r"(?P<scheme>postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|"
    r"redis(?:s)?|rediss|mssql|sqlserver|oracle|smtp(?:s)?|"
    r"jdbc:(?:postgresql|mysql|mariadb|sqlserver|oracle|redis))://"
    r"(?P<userinfo>[^:@/\s]*):"
    r"(?P<password>[^@\s]+)"
    r"@(?P<hostdb>[^\s,;]+)",
    re.IGNORECASE,
)

_BEARER_TOKEN_PATTERN = re.compile(
    rf"\bauthorization\s*[:=]\s*bearer\s+(?P<value>{_CONTEXTUAL_BARE_VALUE})",
    re.IGNORECASE,
)

_BASIC_AUTH_PATTERN = re.compile(
    rf"\bauthorization\s*[:=]\s*basic\s+(?P<value>{_CONTEXTUAL_BARE_VALUE})",
    re.IGNORECASE,
)

_SECRET_KEY_NAMES = (
    r"_?auth[_-]?token|authorization|bearer|password|passwd|pwd|secret|"
    r"db[_-]?password|database[_-]?password|"
    r"client[_-]?secret|api[_-]?key|apikey|token|access[_-]?token|"
    r"refresh[_-]?token|id[_-]?token|session[_-]?id|sessionid|"
    r"csrf[_-]?token|csrftoken|cookie|set[_-]?cookie|jwt|jwt[_-]?secret|"
    r"private[_-]?key|"
    r"private[_-]?key[_-]?id|account[_-]?key|shared[_-]?access[_-]?signature|"
    r"openai[_-]?api[_-]?key|anthropic[_-]?api[_-]?key|"
    r"github[_-]?token|gitlab[_-]?token|huggingface[_-]?token|"
    r"hf[_-]?token|stripe[_-]?(?:secret|publishable)?[_-]?key|"
    r"slack[_-]?token|discord[_-]?token|telegram[_-]?token|"
    r"twilio[_-]?(?:api[_-]?)?key|sendgrid[_-]?api[_-]?key|"
    r"mailgun[_-]?api[_-]?key|"
    r"aws[_-]?(?:access[_-]?key[_-]?id|secret[_-]?access[_-]?key|"
    r"session[_-]?token)|azure[_-]?(?:storage[_-]?key|sas[_-]?token)|"
    r"google[_-]?(?:api[_-]?key|application[_-]?credentials|"
    r"client[_-]?secret)|firebase[_-]?api[_-]?key|"
    r"cloudflare[_-]?api[_-]?token|digitalocean[_-]?token|"
    r"vercel[_-]?token|netlify[_-]?token|docker(?:hub)?[_-]?token|"
    r"npm[_-]?token|pypi[_-]?token|terraform(?:[_-]?cloud)?[_-]?token|"
    r"database[_-]?url|redis[_-]?url|mongo(?:db)?[_-]?(?:uri|url)|"
    r"smtp[_-]?(?:password|url)"
)

_KEY_VALUE_SECRET_PATTERN = re.compile(
    rf"(?im)(?P<prefix>(?<![\w-])(?P<key>[\"']?(?:{_SECRET_KEY_NAMES})[\"']?)"
    r"\s*[:=]\s*)"
    r"(?:"
    r"\"(?P<double_quoted_value>(?:\\.|[^\\\"\r\n])*)\""
    r"|'(?P<single_quoted_value>(?:\\.|[^\\'\r\n])*)'"
    rf"|(?P<bare_value>{_CONTEXTUAL_BARE_VALUE})"
    r")"
)

_GENERIC_SECRET_KEY_VALUE_PATTERN = re.compile(
    r"(?im)(?P<prefix>(?<![\w.-])"
    r"(?P<key>[\"']?[A-Za-z_][A-Za-z0-9_.-]*[\"']?)\s*[:=]\s*)"
    r"(?:"
    r"\"(?P<double_quoted_value>(?:\\.|[^\\\"\r\n])*)\""
    r"|'(?P<single_quoted_value>(?:\\.|[^\\'\r\n])*)'"
    rf"|(?P<bare_value>{_CONTEXTUAL_BARE_VALUE})"
    r")"
)

_XML_SECRET_ELEMENT_PATTERN = re.compile(
    rf"(?is)<(?P<tag>(?:[\w.-]+:)?(?:{_SECRET_KEY_NAMES}))\b[^>]*>"
    r"(?P<value>[\s\S]*?)"
    r"</(?P=tag)>"
)

_PROVIDER_TOKEN_PATTERN = re.compile(
    r"\b(?:"
    r"sk-proj-[A-Za-z0-9_-]{20,}={0,2}|"
    r"sk-ant-[A-Za-z0-9_-]{20,}={0,2}|"
    r"sk-[A-Za-z0-9]{20,}={0,2}|"
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"glpat-[A-Za-z0-9_-]{20,}|"
    r"hf_[A-Za-z0-9]{20,}|"
    r"[sp]k_(?:live|test)_[A-Za-z0-9]{16,}|"
    r"xox[bpa]-[A-Za-z0-9-]{10,}|"
    r"xapp-[A-Za-z0-9-]{10,}|"
    r"\d{6,}:[A-Za-z0-9_-]{20,}|"
    r"SK[0-9A-Fa-f]{32}|"
    r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|"
    r"key-[0-9A-Fa-f]{32}|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"AIza[A-Za-z0-9_-]{20,}|"
    r"dop_v1_[0-9A-Fa-f]{64}|"
    r"nfp_[A-Za-z0-9_-]{20,}|"
    r"dckr_pat_[A-Za-z0-9_=.-]{20,}|"
    r"npm_[A-Za-z0-9]{20,}|"
    r"pypi-[A-Za-z0-9_-]{20,}|"
    r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{20,}"
    r")(?=$|[\s,;}\]\"'])"
)

_WEBHOOK_URL_PATTERN = re.compile(
    r"https://(?:"
    r"hooks\.slack\.com/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+|"
    r"(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"
    r")",
    re.IGNORECASE,
)

_URL_QUERY_SECRET_PATTERN = re.compile(
    r"(?i)(?P<prefix>[?&](?:token|api[_-]?key|apikey|key|password|passwd|"
    r"pwd|secret|access[_-]?token|refresh[_-]?token|auth|signature|sig)="
    rf")(?P<value>{_CONTEXTUAL_BARE_VALUE})"
)

_URL_USERINFO_PASSWORD_PATTERN = re.compile(
    r"(?i)(?P<scheme>\b[a-z][a-z0-9+.-]*://)"
    r"(?P<userinfo>[^:@/\s?#]+)"
    r":(?P<password>[^@/\s?#]+)"
    r"@(?P<host>[^/\s?#]+)"
)

_COOKIE_SECRET_PATTERN = re.compile(
    r"(?im)(?P<prefix>(?:\b(?:Cookie|Set-Cookie)\s*:\s*|^|;\s*)"
    r"(?:sessionid|session[_-]?id|session|sid|auth[_-]?token|jwt|"
    r"csrf[_-]?token|csrftoken|remember[_-]?me)\s*=\s*)"
    rf"(?P<value>{_CONTEXTUAL_BARE_VALUE})"
)

_CLI_SECRET_ARG_PATTERN = re.compile(
    r"(?im)(?P<prefix>(?:^|\s)--(?:password|passwd|pwd|token|secret|"
    r"api[-_]?key|apikey)\b(?:=|\s+))"
    r"(?:"
    r"(?P<quote>[\"'])(?P<quoted_value>(?:\\.|[^\\\"'\r\n])*)(?P=quote)"
    rf"|(?P<bare_value>{_CONTEXTUAL_BARE_VALUE})"
    r")"
)

_CONTAINER_SECRET_PATTERN = re.compile(
    r"(?im)(?:"
    r"(?P<docker_prefix>\bdocker\s+login\b[^\r\n]*?(?:--password(?!-stdin)|-p)"
    r"(?:=|\s+))(?P<docker_value>[^\s\"']+)"
    r"|(?P<kubectl_literal_prefix>(?:^|\s)--from-literal=[A-Za-z0-9_.-]+=)"
    r"(?P<kubectl_literal_value>[^\s\"']+)"
    r"|(?P<kubectl_arg_prefix>\s--docker-password(?:=|\s+))"
    r"(?P<kubectl_arg_value>[^\s\"']+)"
    r"|(?P<kube_yaml_prefix>^(?:\s*)(?:tls\.key|ssh-privatekey|"
    r"\.dockerconfigjson|password|passwd|token|secret|api[_-]?key|"
    r"client[_-]?secret)\s*:\s*)"
    r"(?P<kube_yaml_value>[A-Za-z0-9+/=._-]{8,})"
    r")"
)

_PHONE_NUMBER_PATTERN = re.compile(
    r"(?x)"
    r"(?<![\w.])"
    r"(?:\+?\d{1,3}[\s.-]?)?"
    r"(?:\(\d{3}\)|\d{3})"
    r"[\s.-]\d{3}[\s.-]\d{4}"
    r"(?:\s*(?:x|ext\.?)\s*\d{2,6})?"
    r"(?![\w.])"
)

_MAC_ADDRESS_PATTERN = re.compile(
    r"\b(?:"
    r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"
    r"|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}"
    r")\b"
)

_SAML_ASSERTION_PATTERN = re.compile(
    r"(?is)<(?:[\w.-]+:)?Assertion\b[\s\S]*?</(?:[\w.-]+:)?Assertion>"
    r"|(?:\bSAML(?:Response|Request)\s*[:=]\s*)"
    r"(?P<value>[A-Za-z0-9+/=]{40,})"
)

_JWT_LIKE_PATTERN = re.compile(
    r"\b(?:[A-Za-z0-9_-]{10,}\.){2}[A-Za-z0-9_-]{10,}\b"
)

_EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

_WINDOWS_USER_PATH_PATTERN = re.compile(
    r"(?i)[A-Za-z]:\\Users\\(?P<user>[^\\\s]+)"
)

_UNIX_USER_PATH_PATTERN = re.compile(
    r"/(?:home|Users)/(?P<user>[^/\s]+)"
)

_WSL_USER_PATH_PATTERN = re.compile(
    r"(?i)/mnt/[a-z]/Users/(?P<user>[^/\s]+)"
)

_PRIVATE_IP_PATTERN = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)

_PRIVATE_IPV6_PATTERN = re.compile(
    r"\b(?=[0-9A-Fa-f:]*:)[0-9A-Fa-f:]{3,39}\b"
)


def _is_valid_private_ip(match: re.Match[str]) -> bool:
    try:
        address = ipaddress.ip_address(match.group(0))
    except ValueError:
        return False
    return address.is_private


_CONTEXTUAL_VALUE_TERMINATORS = frozenset(
    {
        " ",
        "\t",
        "\r",
        "\n",
        ",",
        ";",
        "#",
        "&",
        "}",
        "]",
        "\"",
        "'",
        ")",
        ">",
        "<",
        "@",
    }
)
_URL_USERINFO_PASSWORD_TERMINATORS = frozenset({"@"})


def _already_redacted_group_value(
    match: re.Match[str],
    group_name: str,
    replacement: str,
    terminators: frozenset[str],
) -> bool:
    group_value = match.group(group_name)
    if group_value is None or replacement == "":
        return False

    value_start = match.start(group_name)
    value_end = value_start + len(replacement)
    text = match.string
    if value_end > len(text) or text[value_start:value_end] != replacement:
        return False
    if value_end == len(text):
        return True
    return text[value_end] in terminators


def _already_redacted_any_group_value(
    match: re.Match[str],
    group_names: tuple[str, ...],
    replacement: str,
    terminators: frozenset[str] = _CONTEXTUAL_VALUE_TERMINATORS,
) -> bool:
    return any(
        group_name in match.re.groupindex
        and match.group(group_name) is not None
        and _already_redacted_group_value(match, group_name, replacement, terminators)
        for group_name in group_names
    )


def _already_redacted_secret_value(match: re.Match[str], replacement: str) -> bool:
    return _already_redacted_any_group_value(
        match,
        ("double_quoted_value", "single_quoted_value", "bare_value"),
        replacement,
    )


def _already_redacted_url_password(match: re.Match[str], replacement: str) -> bool:
    return _already_redacted_group_value(
        match,
        "password",
        replacement,
        _URL_USERINFO_PASSWORD_TERMINATORS,
    )


_COOKIE_SECRET_PAIR_PREFIX = re.compile(
    r"(?i)(?:sessionid|session[_-]?id|session|sid|auth[_-]?token|jwt|"
    r"csrf[_-]?token|csrftoken|remember[_-]?me)\s*=\s*"
)


def _already_redacted_cookie_header_value(
    match: re.Match[str],
    replacement: str,
) -> bool:
    if "bare_value" not in match.re.groupindex or match.group("bare_value") is None:
        return False

    key = match.group("key").strip("\"'").lower().replace("-", "_")
    if key not in {"cookie", "set_cookie"}:
        return False

    pair_prefix = _COOKIE_SECRET_PAIR_PREFIX.match(match.string, match.start("bare_value"))
    if pair_prefix is None:
        return False

    value_start = pair_prefix.end()
    value_end = value_start + len(replacement)
    text = match.string
    if value_end > len(text) or text[value_start:value_end] != replacement:
        return False
    if value_end == len(text):
        return True
    return text[value_end] in _CONTEXTUAL_VALUE_TERMINATORS


def _is_valid_key_value_secret(match: re.Match[str], replacement: str) -> bool:
    value = (
        match.group("double_quoted_value")
        or match.group("single_quoted_value")
        or match.group("bare_value")
        or ""
    )
    if value == "":
        return False
    if _already_redacted_secret_value(match, replacement):
        return False
    if _already_redacted_cookie_header_value(match, replacement):
        return False
    key = match.group("key").strip("\"'").lower().replace("-", "_")
    if key == "authorization" and value.lower() in {"basic", "bearer"}:
        return False
    return True


_GENERIC_SECRET_KEY_SINGLE_SEGMENTS = frozenset({
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
})

_GENERIC_SECRET_KEY_SEQUENCES = (
    ("auth", "token"),
    ("access", "token"),
    ("refresh", "token"),
    ("api", "key"),
    ("client", "secret"),
    ("jwt", "secret"),
    ("private", "key"),
)


def _key_segments(key: str) -> tuple[str, ...]:
    unquoted = key.strip("\"'")
    with_acronyms = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", unquoted)
    with_camel_case = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", with_acronyms)
    return tuple(
        segment
        for segment in re.split(r"[^A-Za-z0-9]+", with_camel_case.lower())
        if segment
    )


def _contains_sequence(segments: tuple[str, ...], sequence: tuple[str, ...]) -> bool:
    if len(sequence) > len(segments):
        return False
    return any(
        segments[index : index + len(sequence)] == sequence
        for index in range(0, len(segments) - len(sequence) + 1)
    )


def _is_valid_generic_key_secret(match: re.Match[str], replacement: str) -> bool:
    value = (
        match.group("double_quoted_value")
        or match.group("single_quoted_value")
        or match.group("bare_value")
        or ""
    )
    if value == "":
        return False
    if _already_redacted_secret_value(match, replacement):
        return False
    if _already_redacted_cookie_header_value(match, replacement):
        return False
    segments = _key_segments(match.group("key"))
    if any(segment in _GENERIC_SECRET_KEY_SINGLE_SEGMENTS for segment in segments):
        return True
    return any(
        _contains_sequence(segments, sequence)
        for sequence in _GENERIC_SECRET_KEY_SEQUENCES
    )


def _container_secret_span(match: re.Match[str]) -> tuple[int, int]:
    return _first_group_span(
        "docker_value",
        "kubectl_literal_value",
        "kubectl_arg_value",
        "kube_yaml_value",
    )(match)


def _private_key_rule() -> Rule:
    return Rule(
        rule_id="SC008",
        name="PEM private-key block",
        category="private_key",
        severity="critical",
        pattern=_PEM_PRIVATE_KEY_PATTERN,
        replacement="[PRIVATE-KEY REDACTED]",
        specificity=100,
        prefilter_literals=_PEM_PRIVATE_KEY_HINTS,
    )


def _connection_string_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return not _already_redacted_url_password(match, redaction_label)

    return Rule(
        rule_id="SC004",
        name="Connection-string password",
        category="connection_string",
        severity="critical",
        pattern=_CONNECTION_STRING_PATTERN,
        replacement=redaction_label,
        specificity=90,
        redact_span=_group_span("password"),
        is_valid=is_valid,
        prefilter_literals=_CONNECTION_STRING_HINTS,
    )


def _bearer_token_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return not _already_redacted_group_value(
            match,
            "value",
            redaction_label,
            _CONTEXTUAL_VALUE_TERMINATORS,
        )

    return Rule(
        rule_id="SC002",
        name="Bearer token",
        category="token",
        severity="high",
        pattern=_BEARER_TOKEN_PATTERN,
        replacement=redaction_label,
        specificity=80,
        redact_span=_group_span("value"),
        is_valid=is_valid,
        prefilter_literals=_BEARER_TOKEN_HINTS,
    )


def _basic_auth_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return not _already_redacted_group_value(
            match,
            "value",
            redaction_label,
            _CONTEXTUAL_VALUE_TERMINATORS,
        )

    return Rule(
        rule_id="SC021",
        name="HTTP Basic auth",
        category="credential",
        severity="high",
        pattern=_BASIC_AUTH_PATTERN,
        replacement=redaction_label,
        specificity=79,
        redact_span=_group_span("value"),
        is_valid=is_valid,
        prefilter_literals=_BASIC_AUTH_HINTS,
    )


def _jwt_like_rule() -> Rule:
    return Rule(
        rule_id="SC003",
        name="JWT-like token",
        category="token",
        severity="high",
        pattern=_JWT_LIKE_PATTERN,
        replacement="[JWT REDACTED]",
        specificity=70,
    )


def _key_value_secret_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return _is_valid_key_value_secret(match, redaction_label)

    return Rule(
        rule_id="SC001",
        name="Key-value secret",
        category="credential",
        severity="high",
        pattern=_KEY_VALUE_SECRET_PATTERN,
        replacement=redaction_label,
        specificity=60,
        redact_span=_first_group_span(
            "double_quoted_value",
            "single_quoted_value",
            "bare_value",
        ),
        is_valid=is_valid,
        prefilter_literals=_KEY_VALUE_SECRET_HINTS,
    )


def _url_userinfo_secret_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return not _already_redacted_url_password(match, redaction_label)

    return Rule(
        rule_id="SC020",
        name="URL userinfo password",
        category="credential",
        severity="high",
        pattern=_URL_USERINFO_PASSWORD_PATTERN,
        replacement=redaction_label,
        specificity=59,
        redact_span=_group_span("password"),
        is_valid=is_valid,
        prefilter_literals=_URL_USERINFO_HINTS,
    )


def _generic_key_secret_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return _is_valid_generic_key_secret(match, redaction_label)

    return Rule(
        rule_id="SC019",
        name="Generic sensitive key-value",
        category="credential",
        severity="high",
        pattern=_GENERIC_SECRET_KEY_VALUE_PATTERN,
        replacement=redaction_label,
        specificity=58,
        redact_span=_first_group_span(
            "double_quoted_value",
            "single_quoted_value",
            "bare_value",
        ),
        is_valid=is_valid,
        prefilter_literals=_GENERIC_KEY_SECRET_HINTS,
    )


def _provider_token_rule(redaction_label: str) -> Rule:
    return Rule(
        rule_id="SC009",
        name="Known provider API token",
        category="token",
        severity="high",
        pattern=_PROVIDER_TOKEN_PATTERN,
        replacement=redaction_label,
        specificity=85,
        prefilter_literals=_PROVIDER_TOKEN_HINTS,
    )


def _webhook_url_rule() -> Rule:
    return Rule(
        rule_id="SC010",
        name="Webhook URL",
        category="token",
        severity="critical",
        pattern=_WEBHOOK_URL_PATTERN,
        replacement="[WEBHOOK REDACTED]",
        specificity=95,
        prefilter_literals=_WEBHOOK_URL_HINTS,
    )


def _url_query_secret_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return not _already_redacted_group_value(
            match,
            "value",
            redaction_label,
            _CONTEXTUAL_VALUE_TERMINATORS,
        )

    return Rule(
        rule_id="SC011",
        name="URL query secret",
        category="credential",
        severity="high",
        pattern=_URL_QUERY_SECRET_PATTERN,
        replacement=redaction_label,
        specificity=75,
        redact_span=_group_span("value"),
        is_valid=is_valid,
        prefilter_literals=_URL_QUERY_SECRET_HINTS,
    )


def _cookie_secret_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return not _already_redacted_group_value(
            match,
            "value",
            redaction_label,
            _CONTEXTUAL_VALUE_TERMINATORS,
        )

    return Rule(
        rule_id="SC012",
        name="Cookie secret",
        category="token",
        severity="high",
        pattern=_COOKIE_SECRET_PATTERN,
        replacement=redaction_label,
        specificity=78,
        redact_span=_group_span("value"),
        is_valid=is_valid,
        prefilter_literals=_COOKIE_SECRET_HINTS,
    )


def _cli_secret_arg_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return not _already_redacted_any_group_value(
            match,
            ("quoted_value", "bare_value"),
            redaction_label,
        )

    return Rule(
        rule_id="SC013",
        name="CLI secret argument",
        category="credential",
        severity="high",
        pattern=_CLI_SECRET_ARG_PATTERN,
        replacement=redaction_label,
        specificity=65,
        redact_span=_first_group_span("quoted_value", "bare_value"),
        is_valid=is_valid,
        prefilter_literals=_CLI_SECRET_ARG_HINTS,
    )


def _xml_secret_element_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return not _already_redacted_group_value(
            match,
            "value",
            redaction_label,
            frozenset({"<"}),
        )

    return Rule(
        rule_id="SC014",
        name="XML secret element",
        category="credential",
        severity="high",
        pattern=_XML_SECRET_ELEMENT_PATTERN,
        replacement=redaction_label,
        specificity=68,
        redact_span=_group_span("value"),
        is_valid=is_valid,
        prefilter_literals=_KEY_VALUE_SECRET_HINTS,
    )


def _saml_assertion_rule() -> Rule:
    return Rule(
        rule_id="SC015",
        name="SAML assertion",
        category="token",
        severity="critical",
        pattern=_SAML_ASSERTION_PATTERN,
        replacement="[SAML REDACTED]",
        specificity=98,
        redact_span=_value_or_full_span,
        prefilter_literals=_SAML_ASSERTION_HINTS,
    )


def _container_secret_rule(redaction_label: str) -> Rule:
    def is_valid(match: re.Match[str]) -> bool:
        return not _already_redacted_any_group_value(
            match,
            (
                "docker_value",
                "kubectl_literal_value",
                "kubectl_arg_value",
                "kube_yaml_value",
            ),
            redaction_label,
        )

    return Rule(
        rule_id="SC016",
        name="Docker or Kubernetes secret",
        category="credential",
        severity="high",
        pattern=_CONTAINER_SECRET_PATTERN,
        replacement=redaction_label,
        specificity=72,
        redact_span=_container_secret_span,
        is_valid=is_valid,
        prefilter_literals=_CONTAINER_SECRET_HINTS,
    )


_PHONE_NUMBER = Rule(
    rule_id="SC017",
    name="Phone number",
    category="pii_phone",
    severity="medium",
    pattern=_PHONE_NUMBER_PATTERN,
    replacement="[PHONE REDACTED]",
    specificity=35,
)

_MAC_ADDRESS = Rule(
    rule_id="SC018",
    name="MAC address",
    category="pii_hardware",
    severity="low",
    pattern=_MAC_ADDRESS_PATTERN,
    replacement="[MAC REDACTED]",
    specificity=32,
)


_EMAIL = Rule(
    rule_id="SC005",
    name="Email address",
    category="pii_email",
    severity="medium",
    pattern=_EMAIL_PATTERN,
    replacement="[EMAIL REDACTED]",
    specificity=50,
    prefilter_literals=_EMAIL_HINTS,
)

_WINDOWS_USER_PATH = Rule(
    rule_id="SC006",
    name="Windows local user path",
    category="pii_path",
    severity="medium",
    pattern=_WINDOWS_USER_PATH_PATTERN,
    replacement="[USER]",
    specificity=40,
    redact_span=_group_span("user"),
    prefilter_literals=_USER_PATH_HINTS,
)

_UNIX_USER_PATH = Rule(
    rule_id="SC006",
    name="Unix local user path",
    category="pii_path",
    severity="medium",
    pattern=_UNIX_USER_PATH_PATTERN,
    replacement="[USER]",
    specificity=40,
    redact_span=_group_span("user"),
    prefilter_literals=_USER_PATH_HINTS,
)

_WSL_USER_PATH = Rule(
    rule_id="SC006",
    name="WSL local user path",
    category="pii_path",
    severity="medium",
    pattern=_WSL_USER_PATH_PATTERN,
    replacement="[USER]",
    specificity=40,
    redact_span=_group_span("user"),
    prefilter_literals=_USER_PATH_HINTS,
)

_PRIVATE_IP = Rule(
    rule_id="SC007",
    name="Private IP address",
    category="internal_network",
    severity="medium",
    pattern=_PRIVATE_IP_PATTERN,
    replacement="[PRIVATE-IP]",
    specificity=30,
    is_valid=_is_valid_private_ip,
    prefilter_literals=_PRIVATE_IP_HINTS,
)

_PRIVATE_IPV6 = Rule(
    rule_id="SC007",
    name="Private IPv6 address",
    category="internal_network",
    severity="medium",
    pattern=_PRIVATE_IPV6_PATTERN,
    replacement="[PRIVATE-IP]",
    specificity=30,
    is_valid=_is_valid_private_ip,
)


def _custom_regex_rule(
    *,
    rule_id: str,
    name: str,
    pattern: str,
    replacement: str,
    flags: int = 0,
    category: str = "custom",
    severity: Severity = "high",
    description: str | None = None,
) -> Rule:
    compiled = re.compile(pattern, flags)
    return Rule(
        rule_id=rule_id,
        name=name,
        category=category,
        severity=severity,
        pattern=compiled,
        replacement=replacement,
        specificity=55,
        redact_span=_value_or_full_span,
        origin="custom",
        description=description,
    )


def add_custom_regex(
    rules: list[Rule],
    pattern: str,
    *,
    name: str = "Custom regex",
    replacement: str = DEFAULT_REDACTION_LABEL,
    flags: int = 0,
    rule_id: str | None = None,
    category: str = "custom",
    severity: Severity = "high",
    description: str | None = None,
) -> list[Rule]:
    """Return *rules* plus a user-defined regex redaction rule.

    If the regex defines a named group called ``value``, ShareClean redacts only
    that group. Otherwise it redacts the whole match.
    """
    next_index = 1 + sum(rule.rule_id.startswith("CUSTOM") for rule in rules)
    custom_rule_id = rule_id or f"CUSTOM{next_index:03d}"
    if category not in VALID_CATEGORIES:
        raise ValueError(f"Unknown category: {category}")
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"Unknown severity: {severity}")
    return [
        *rules,
        _custom_regex_rule(
            rule_id=custom_rule_id,
            name=name,
            pattern=pattern,
            replacement=replacement,
            flags=flags,
            category=category,
            severity=severity,
            description=description,
        ),
    ]


def custom_regex_rules(
    custom_patterns: list[dict[str, str]] | None,
    *,
    redaction_label: str = DEFAULT_REDACTION_LABEL,
) -> list[Rule]:
    """Build custom regex rules from validated config dictionaries."""
    rules: list[Rule] = []
    for index, custom in enumerate(custom_patterns or [], 1):
        replacement = custom.get("replacement") or redaction_label
        rules = add_custom_regex(
            rules,
            custom["pattern"],
            name=custom.get("name") or f"Custom regex {index}",
            replacement=replacement,
            flags=_custom_flags(custom.get("flags", "")),
            rule_id=f"CUSTOM{index:03d}",
            category=custom.get("category", "custom"),
            severity=custom.get("severity", "high"),
            description=custom.get("description"),
        )
    return rules


def _custom_flags(value: str) -> int:
    flags = 0
    for item in value.split(","):
        normalized = item.strip().lower()
        if not normalized:
            continue
        if normalized in {"i", "ignorecase", "ignore_case"}:
            flags |= re.IGNORECASE
        elif normalized in {"m", "multiline"}:
            flags |= re.MULTILINE
        elif normalized in {"s", "dotall"}:
            flags |= re.DOTALL
    return flags


def get_rules(
    *,
    redact_email: bool = True,
    redact_private_ip: bool = False,
    redact_phone: bool = False,
    redact_mac_address: bool = False,
    redaction_label: str = DEFAULT_REDACTION_LABEL,
    custom_patterns: list[dict[str, str]] | None = None,
) -> list[Rule]:
    """Return the ordered list of active detector rules."""
    rules: list[Rule] = [
        _private_key_rule(),
        _saml_assertion_rule(),
        _connection_string_rule(redaction_label),
        _url_userinfo_secret_rule(redaction_label),
        _webhook_url_rule(),
        _provider_token_rule(redaction_label),
        _bearer_token_rule(redaction_label),
        _basic_auth_rule(redaction_label),
        _cookie_secret_rule(redaction_label),
        _url_query_secret_rule(redaction_label),
        _container_secret_rule(redaction_label),
        _jwt_like_rule(),
        _xml_secret_element_rule(redaction_label),
        _cli_secret_arg_rule(redaction_label),
        _key_value_secret_rule(redaction_label),
        _generic_key_secret_rule(redaction_label),
    ]

    if redact_email:
        rules.append(_EMAIL)

    if redact_phone:
        rules.append(_PHONE_NUMBER)

    rules.extend([_WINDOWS_USER_PATH, _UNIX_USER_PATH, _WSL_USER_PATH])

    if redact_private_ip:
        rules.extend([_PRIVATE_IP, _PRIVATE_IPV6])

    if redact_mac_address:
        rules.append(_MAC_ADDRESS)

    rules.extend(custom_regex_rules(custom_patterns, redaction_label=redaction_label))

    return rules
