# Detection Rules

ShareClean uses stable detector IDs. Rule IDs are part of the public automation contract for CI policies, reports, allowlists, and future SARIF output.

Do not renumber or casually repurpose existing IDs. Add a new ID when a detector behavior becomes meaningfully different.

## Rule Table

| Rule ID | Detector | Category | Severity | Enabled by default | Replacement |
|---|---|---|---|---:|---|
| `SC001` | Key-value secret | `credential` | `high` | Yes | Generic redaction label |
| `SC002` | Bearer token | `token` | `high` | Yes | Generic redaction label |
| `SC003` | JWT-like token | `token` | `high` | Yes | `[JWT REDACTED]` |
| `SC004` | Connection-string password | `connection_string` | `critical` | Yes | Generic redaction label |
| `SC005` | Email address | `pii_email` | `medium` | Yes | `[EMAIL REDACTED]` |
| `SC006` | Local user path | `pii_path` | `medium` | Yes | `[USER]` |
| `SC007` | Private IP address | `internal_network` | `medium` | Yes | `[PRIVATE-IP]` |
| `SC008` | PEM private-key block | `private_key` | `critical` | Yes | `[PRIVATE-KEY REDACTED]` |
| `SC009` | Known provider API token | `token` | `high` | Yes | Generic redaction label |
| `SC010` | Webhook URL | `token` | `critical` | Yes | `[WEBHOOK REDACTED]` |
| `SC011` | URL query secret | `credential` | `high` | Yes | Generic redaction label |
| `SC012` | Cookie secret | `token` | `high` | Yes | Generic redaction label |
| `SC013` | CLI secret argument | `credential` | `high` | Yes | Generic redaction label |
| `SC014` | XML secret element | `credential` | `high` | Yes | Generic redaction label |
| `SC015` | SAML assertion | `token` | `critical` | Yes | `[SAML REDACTED]` |
| `SC016` | Docker or Kubernetes secret | `credential` | `high` | Yes | Generic redaction label |
| `SC017` | Phone number | `pii_phone` | `medium` | Yes | `[PHONE REDACTED]` |
| `SC018` | MAC address | `pii_hardware` | `low` | Yes | `[MAC REDACTED]` |
| `SC019` | Generic sensitive key-value | `credential` | `high` | Yes | Generic redaction label |
| `SC020` | URL userinfo password | `credential` | `high` | Yes | Generic redaction label |
| `SC021` | HTTP Basic auth | `credential` | `high` | Yes | Generic redaction label |
| `CUSTOM###` | User custom regex | `custom` | `high` | Configured by user | Generic redaction label or configured replacement |

The generic redaction label defaults to `[REDACTED]` and can be changed with `--redaction-label TEXT` or config.

`SC001` recognizes curated JSON, YAML, TOML, INI, and environment-style secret assignments and redacts only the value span where possible. `SC019` is a fallback for assigned values whose key names contain secret-bearing segments such as `password`, `token`, `api_key`, or `client_secret`, including dotted and camelCase keys. `SC004` redacts only the credential component in supported database, cache, JDBC, and SMTP-style URLs, while `SC020` handles generic `scheme://user:password@host` URLs and `SC021` handles `Authorization: Basic ...` headers. `SC007` covers private IPv4 and IPv6 addresses and can be disabled with `--no-redact-private-ip` if needed.

Custom regex rules redact the whole match by default. If the regex defines a named capture group called `value`, ShareClean redacts only that group.

## Location Conventions

Findings report the exact redacted span where possible:

- Locations are 1-based.
- End positions are exclusive.
- Columns count Unicode code points.
- CRLF counts as one LF newline for location purposes.

## Overlap Handling

Detectors run against the original input. When detector spans overlap, ShareClean emits one finding:

1. Highest severity wins.
2. If severities match, the most specific detector wins.
3. Duplicate findings for the same character range are not emitted.

For example, a Bearer token that also looks like a JWT is reported as `SC002` because the Bearer detector is more context-specific.

## False Positives And False Negatives

ShareClean is pattern-based. It may redact values that are not sensitive and may miss secrets in unusual formats. When reporting issues, use fake examples and include whether the issue is:

- A false positive: ShareClean redacted something safe.
- A false negative: ShareClean missed something sensitive.
- A context-preservation issue: ShareClean redacted too much or too little.

Detection-changing bug reports should add or update a fake regression fixture under `tests/fixtures/`.
