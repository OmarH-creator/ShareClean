# Changelog

All notable changes to ShareClean will be documented in this file.

This project follows a simple release format inspired by Keep a Changelog and uses semantic versioning for public releases.

## Unreleased

## 0.3.13 - 2026-07-05

### Changed

- Made private IP, phone, and MAC redaction enabled by default across the CLI, library defaults, and browser demo.

## 0.3.12 - 2026-07-04

### Fixed

- Separated contextual value grammars so key-value secrets, URL query parameters, cookies, headers, and CLI flags preserve their own wrappers and terminators.
- Made bracketed key-value secrets and ampersand-containing values redact cleanly without leaving stale punctuation behind.
- Kept idempotency checks exact for already-redacted contextual values.

## 0.3.11 - 2026-07-04

### Fixed

- Redacted full key-value secrets even when the live value contains the active redaction label as a substring.
- Preserved punctuation wrappers around bare CLI secret arguments.
- Made browser demo placeholder checks require the exact configured label.

## 0.3.10 - 2026-07-04

### Fixed

- Preserved shell and structured-text wrappers around Bearer, URL query, cookie, and key-value secret redactions.
- Added built-in idempotency guards so re-running ShareClean on its own cleaned output does not create repeat findings for contextual secret rules.

## 0.3.9 - 2026-07-04

### Fixed

- Preserved wrapping quotes and punctuation around HTTP Basic auth headers while still redacting the credential value.

## 0.3.8 - 2026-07-04

### Added

- Added HTTP Basic auth redaction for `Authorization: Basic ...` headers and kept it idempotent on repeated runs.

## 0.3.7 - 2026-07-04

### Fixed

- Added generic URL userinfo redaction for `scheme://user:password@host` URLs and kept it idempotent on repeated runs.

## 0.3.6 - 2026-07-04

### Fixed

- Made bare key/value redaction idempotent so already-redacted output such as `password=[REDACTED]` is not expanded on a second pass.

## 0.3.5 - 2026-07-03

### Added

- Added optional explain-mode report payloads for built-in and custom regex findings, including safe rule metadata and human-readable reasons.
- Extended custom regex configuration with optional `category`, `severity`, and `description` metadata.

## 0.3.4 - 2026-07-03

### Changed

- Improved large-log redaction performance by caching line offsets, building sanitized output in one pass, using faster overlap resolution, and skipping impossible detector regex scans with conservative literal prefilters.

## 0.3.3 - 2026-07-03

### Security

- Reject output paths that resolve to the same filesystem target as the input file, preventing equivalent path spellings such as `input.txt` and `./input.txt` from modifying the input file in place.

## 0.3.2 - 2026-07-03

### Fixed

- Added a generic sensitive key-value fallback for contextual secret keys such as `TWILIO_AUTH_TOKEN` and `REDIS_PASSWORD`.

## 0.3.1 - 2026-07-02

### Fixed

- Consume optional provider-token padding so values like `OPENAI_API_KEY=...=` do not leave a trailing `=`.
- Detect `db_password` and `database_password` key-value assignments while preserving surrounding quotes.
- Redact JSON `cookie` values as a whole field instead of treating embedded cookie text as a header cookie.

### Changed

- Added short aliases `--private-ip` and `--phone` for opt-in private IP and phone redaction.

## 0.3.0 - 2026-07-02

### Added

- Dedicated provider-token detection for common API key and token prefixes across OpenAI, Anthropic, GitHub, GitLab, Hugging Face, Stripe, Slack, Telegram, SendGrid, AWS, Google, npm, PyPI, Docker Hub, Netlify, DigitalOcean, and Terraform Cloud.
- Dedicated redaction rules for Slack and Discord webhook URLs, sensitive URL query parameters, cookie values, CLI secret arguments, XML secret elements, SAML assertions, Docker login secrets, and Kubernetes secret values.
- Opt-in phone number and MAC address redaction.
- User-defined custom regex redaction patterns through config, CLI, and the public `add_custom_regex` helper.
- Regression fixtures for provider tokens, structured config secrets, URL query secrets, cookies, CLI arguments, SMTP connection strings, SAML, XML, cloud config values, and container secrets.

### Changed

- Key-value secret detection now preserves quotes for JSON, TOML, INI, YAML, and environment-style assignments where possible.
- Connection-string password redaction now covers additional database/cache schemes, JDBC-style URLs, and SMTP URLs.
- Private-IP redaction now covers private IPv6 addresses when private-IP redaction is enabled.
- Local path redaction now covers WSL-style `/mnt/<drive>/Users/<user>/` paths.

## 0.2.1 - 2026-07-02

### Fixed

- Preserve deterministic config loading when callers pass an explicit empty environment mapping.
- Avoid retaining regex match objects after detector span extraction.
- Avoid private-IP false positives for invalid IPv4 addresses.

### Changed

- Release workflow smoke tests now install the built wheel before artifact upload and use `pipx` for the TestPyPI installation check.
- Documented that configured check policies apply only in `--check` mode.

## 0.2.0 - 2026-07-02

### Added

- Stable `SC###` detector IDs, categories, severities, and 1-based location ranges.
- Versioned JSON report schema `1.0` with privacy-preserving `source` labels.
- `--fail-on` and `--ignore-for-check` selectors for CI check policies.
- Project config support for `pyproject.toml` and `.shareclean.toml`, including profiles and environment variable overrides.
- `shareclean config show` for inspecting effective non-sensitive configuration.
- PEM private-key block detection.
- Fake-secret fixture corpus with manifest-driven regression tests.
- GitHub Release workflow for TestPyPI and PyPI Trusted Publishing without long-lived API tokens.

### Changed

- Bumped package and CLI version to `0.2.0`.
- `pipx install shareclean` is now the intended install path after PyPI publication.
- Reports no longer include filenames or full input paths by default.
- Overlapping detections now emit one finding by severity and detector specificity.
- `--no-email` is now a deprecated alias for `--no-redact-email`.

### Verified

- PyPI and TestPyPI package-name preflight returned 404 for `shareclean` on 2026-07-02, so the planned public package name appeared available before release workflow implementation.

## 0.1.1 - 2026-07-01

### Added

- `--redaction-label TEXT` for customizing the generic `[REDACTED]` label used by passwords, API keys, Bearer tokens, and connection string passwords.
- Interactive playground support for trying custom redaction labels in the browser demo.

## 0.1.0 - 2026-07-01

### Added

- Standard-library-only `shareclean` CLI.
- Redaction rules for key-value secrets, connection string passwords, Bearer tokens, JWT-like tokens, email addresses, local user paths, and opt-in private IP addresses.
- Human-readable and JSON reports that exclude original secret values.
- `--check`, `--output`, `--report`, `--report-format`, `--no-email`, and `--redact-private-ip` CLI options.
- Unit, integration, fixture-based, and property-style tests.
- Cross-platform line-ending preservation for file, stdin, and stdout workflows.
- GitHub-ready documentation, CI, security policy, and contribution guide.
