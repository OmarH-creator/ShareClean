# ShareClean Marketing Kit

Use this when sharing ShareClean on GitHub, social platforms, newsletters, or developer communities.

## Positioning

ShareClean is a local-first Python CLI that sanitizes logs, stack traces, config snippets, and terminal output before developers paste them into GitHub issues, support tickets, Slack, or AI tools.

Core message:

- Local-first: no network calls, no telemetry, no accounts.
- Practical: install with `pipx install shareclean`.
- Safer sharing: redacts secrets, tokens, emails, local paths, connection-string passwords, cookies, and opt-in private IPs or phone numbers.
- CI-friendly: `--check`, JSON reports, config profiles, and rule selectors.
- Extensible: custom regex patterns for project-specific sensitive values.

## One-Liners

- Clean logs before you paste them anywhere.
- A local-first CLI for safer log sharing.
- Redact secrets from logs, stack traces, and config snippets before sharing.
- Like a preflight check for copy-pasting debug output.

## Short Description

ShareClean is a local-first Python CLI for sanitizing logs, stack traces, config snippets, and terminal output before sharing. It redacts common secrets and personal data while keeping useful debugging context intact, and it never sends your text anywhere.

## Launch Post

I built ShareClean, a local-first Python CLI for cleaning logs before sharing them.

It redacts secrets, tokens, emails, local paths, cookies, connection-string passwords, and opt-in private IPs or phone numbers. It also supports CI check mode, JSON reports, config profiles, and custom regex patterns.

Install:

```bash
pipx install shareclean
```

Use:

```bash
shareclean app.log --report
shareclean app.log --check --fail-on severity:high
```

GitHub: https://github.com/OmarH-creator/ShareClean
Demo: https://omarh-creator.github.io/ShareClean/
PyPI: https://pypi.org/project/shareclean/

## Hacker News / Show HN

Title:

```text
Show HN: ShareClean - local-first CLI for sanitizing logs before sharing
```

First comment:

```text
I built ShareClean because I kept seeing logs and stack traces pasted into issues and chats with accidental secrets, local paths, emails, or internal IPs.

It is a small Python CLI that runs locally, makes no network calls, and redacts the risky parts while preserving enough context to debug. It supports common tokens and provider keys, structured key-value secrets, connection strings, cookies, private keys, CI check mode, JSON reports, config profiles, and custom regex patterns.

The browser playground is only a demo; the real tool is the CLI:

pipx install shareclean
shareclean app.log --report
shareclean app.log --check --fail-on severity:high

I would especially like feedback on false positives, missed secret formats, and whether the CI policy flow is useful.
```

## Product Hunt

Name:

```text
ShareClean
```

Tagline:

```text
Clean logs before you paste them anywhere
```

Description:

```text
ShareClean is a local-first Python CLI that redacts secrets and personal data from logs, stack traces, config snippets, and terminal output before you share them. It includes CI check mode, JSON reports, config profiles, custom regex rules, and a browser playground.
```

## LinkedIn

```text
I shipped ShareClean, a local-first Python CLI for sanitizing logs before sharing them in GitHub issues, support tickets, Slack, or AI tools.

It redacts common secrets and personal data while keeping debugging context intact:
- API keys and provider tokens
- Passwords and structured key-value secrets
- Cookies and connection-string passwords
- Emails and local paths
- Optional private IPs, phone numbers, and MAC addresses
- Custom regex patterns for team-specific secrets

It also has CI check mode and JSON reports for automation.

pipx install shareclean

GitHub: https://github.com/OmarH-creator/ShareClean
Demo: https://omarh-creator.github.io/ShareClean/
```

## X / Twitter

```text
I built ShareClean: a local-first Python CLI for cleaning logs before you paste them into issues, chats, tickets, or AI tools.

Redacts secrets, tokens, emails, paths, cookies, connection-string passwords, and custom regexes.

pipx install shareclean

https://github.com/OmarH-creator/ShareClean
```

## Reddit / Community Post

```text
I made a small open-source Python CLI called ShareClean for sanitizing logs before sharing them.

It runs locally, makes no network calls, and redacts common sensitive values while preserving useful debugging context. It supports provider tokens, generic secret key names, cookies, connection-string passwords, private keys, emails, local paths, optional private IPs/phone numbers/MACs, CI check mode, JSON reports, config profiles, and custom regex patterns.

I would appreciate feedback on missed secret formats and false positives.

GitHub: https://github.com/OmarH-creator/ShareClean
PyPI: https://pypi.org/project/shareclean/
Demo: https://omarh-creator.github.io/ShareClean/
```

## Outreach Targets

Start with communities where the problem is obvious:

- Python developers
- DevOps and platform engineering
- Security engineers
- Open-source maintainers
- Support engineers who ask users for logs
- AI tool users who paste stack traces into chat

Possible channels:

- GitHub README and topics
- PyPI project page
- Hacker News Show HN
- Product Hunt developer tools
- LinkedIn
- X / Twitter
- r/Python, r/commandline, r/devops, r/cybersecurity, only where self-promotion rules allow it
- Dev.to or Hashnode write-up

## Seven-Day Launch Plan

Day 1:

- Confirm README, demo, PyPI badge, release, and screenshots are current.
- Pin the GitHub repository on your profile.
- Add the project to your GitHub profile README if you have one.

Day 2:

- Post on LinkedIn and X with the short launch copy.
- Ask for feedback on false positives and missed secret formats, not just stars.

Day 3:

- Publish a short technical post: "I built a local-first CLI to clean logs before sharing them."
- Include before/after examples and explain why reports never include raw secrets.

Day 4:

- Submit to Show HN if you can stay around to answer comments.
- Keep the tone factual and technical.

Day 5:

- Share in one relevant community after reading its self-promotion rules.
- Tailor the post to that community's pain point.

Day 6:

- Open beginner-friendly issues for detector additions, docs improvements, and false-positive fixtures.
- Add labels like `good first issue`, `help wanted`, and `detection-rule`.

Day 7:

- Review feedback and ship a small follow-up release if there are obvious fixes.
- Post a short update with concrete changes from user feedback.

## Metrics To Watch

- GitHub stars and forks
- PyPI downloads
- Demo visits
- Issues opened for false positives or missing patterns
- README click-throughs to PyPI and the playground
- Which posts bring real feedback, not just impressions

## Repo Polish Checklist

- GitHub description is short and searchable.
- Topics include `python`, `cli`, `security-tools`, `privacy`, `redaction`, `secret-scanning`, `local-first`, and `log-sanitizer`.
- README answers "what is it?", "why should I trust it?", and "how do I try it?" in the first screen.
- Demo link works.
- PyPI badge works.
- Latest release is tagged.
- Security policy reflects supported versions.
- Issues have templates.
- There are a few small contribution opportunities.
