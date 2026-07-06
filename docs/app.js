const samples = {
  apiLog: `2026-07-01 INFO  Loading /home/fakeuser/app/config.yml
2026-07-01 DEBUG DATABASE_URL=postgresql://app:fake-db-password@db.example.com/shareclean
2026-07-01 DEBUG mirror=https://user:fake-mirror-pass@mirror.example.com/download
2026-07-01 DEBUG api_key=fake-api-key-12345
2026-07-01 INFO  Contact user@example.com for support
2026-07-01 DEBUG Authorization: Bearer fake-bearer-token-xyz
2026-07-01 DEBUG Authorization: Basic ZGVtbzpzZWNyZXQ=
2026-07-01 DEBUG Cookie: sessionid=fake-session; theme=light
2026-07-01 DEBUG callback=https://example.com/callback?token=fake-url-token&safe=1
2026-07-01 DEBUG Contact phone +1 415-555-0199
2026-07-01 DEBUG service_ip=192.168.1.20 mac=00:1A:2B:3C:4D:5E`,
  stackTrace: `Traceback (most recent call last):
  File "C:\\Users\\Omar\\projects\\demo\\app.py", line 42, in connect
    client_secret=not-a-real-client-secret
    db_password="fake-db-password!"
RuntimeError: failed login for admin@example.com
debug token=fake-reset-token-884422
redis://cache:fake-redis-password@localhost:6379/0`,
  envSnippet: `APP_ENV=development
PASSWORD=fake-password-for-demo
OPENAI_API_KEY=sk-proj-fakeOpenAIProjectToken000000000000=
REFRESH_TOKEN=fake-refresh-token-value
TWILIO_AUTH_TOKEN=abcdef123456789abcdef123456789ab
REDIS_PASSWORD=redispass
MYSQL_URL=mysql://root:fake-mysql-password@127.0.0.1:3306/app
CONTACT_EMAIL=security@example.dev
PRIVATE_HOST=10.0.4.8
PRIVATE_IPV6=fd00::1234`,
  ciOutput: `$ docker login registry.example.com --username ci --password fakeDockerPassword
$ kubectl create secret generic app --from-literal=api_key=fakeKubeToken123
build_url=https://ci.example.dev/jobs/99?signature=fake-build-signature
client_secret="not-a-real-client-secret"
NPM_TOKEN=npm_1234567890abcdefghijklmnop
worker_path=C:\\Users\\Omar\\projects\\demo\\worker.py`,
  xmlSaml: `<config>
  <databasePassword>fake-xml-db-password</databasePassword>
  <clientSecret>fake-client-secret</clientSecret>
  <saml:Assertion ID="demo">
    <saml:Subject>demo@example.com</saml:Subject>
    <saml:Attribute Name="token">fake-saml-token</saml:Attribute>
  </saml:Assertion>
  SAMLResponse=QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo1234567890abcdefghi
</config>`,
};

const rules = [
  {
    id: "SC010",
    category: "token",
    severity: "critical",
    pattern: /https:\/\/(?:hooks\.slack\.com\/services\/[A-Z0-9]+\/[A-Z0-9]+\/[A-Za-z0-9]+|(?:discord|discordapp)\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+)/gi,
    replacement: "[WEBHOOK REDACTED]",
  },
  {
    id: "SC015",
    category: "token",
    severity: "critical",
    pattern: /<(?:[\w.-]+:)?Assertion\b[\s\S]*?<\/(?:[\w.-]+:)?Assertion>/gi,
    replacement: "[SAML REDACTED]",
  },
  {
    id: "SC015",
    category: "token",
    severity: "critical",
    pattern: /(\bSAML(?:Response|Request)\s*[:=]\s*)([A-Za-z0-9+/=]{40,})/gi,
    replacement: (_match, captures) => `${captures[0]}[SAML REDACTED]`,
  },
  {
    id: "SC004",
    category: "connection_string",
    severity: "critical",
    pattern: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|rediss|mssql|sqlserver|oracle|smtp(?:s)?|jdbc:(?:postgresql|mysql|mariadb|sqlserver|oracle|redis)):\/\/[^:@/\s]*:)([^@\s]+)(@[^,\s]+)/gi,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[1]),
    replacement: (_match, captures) => `${captures[0]}${genericLabel()}${captures[2]}`,
  },
  {
    id: "SC020",
    category: "credential",
    severity: "high",
    pattern: /\b(([a-z][a-z0-9+.-]*:\/\/[^:@/\s?#]+:)([^@/\s?#]+)(@[^/\s?#]+))/gi,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[2]),
    replacement: (_match, captures) => `${captures[1]}${genericLabel()}${captures[3]}`,
  },
  {
    id: "SC009",
    category: "token",
    severity: "high",
    pattern: /\b(?:sk-proj-[A-Za-z0-9_-]{20,}={0,2}|sk-ant-[A-Za-z0-9_-]{20,}={0,2}|sk-[A-Za-z0-9]{20,}={0,2}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|[sp]k_(?:live|test)_[A-Za-z0-9]{16,}|xox[bpa]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|\d{6,}:[A-Za-z0-9_-]{20,}|SK[0-9A-Fa-f]{32}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|key-[0-9A-Fa-f]{32}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{20,}|dop_v1_[0-9A-Fa-f]{64}|nfp_[A-Za-z0-9_-]{20,}|dckr_pat_[A-Za-z0-9_=.-]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{20,})(?=$|[\s,;}\]"'])/g,
    replacement: () => genericLabel(),
  },
  {
    id: "SC002",
    category: "token",
    severity: "high",
    pattern: /(\bauthorization\s*[:=]\s*bearer\s+)(<[^>\r\n]+>|\[[^\]\r\n]+\]|[^\s,;#}\]"'()<>]+)/gi,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[1]),
    replacement: (_match, captures) => `${captures[0]}${genericLabel()}`,
  },
  {
    id: "SC021",
    category: "credential",
    severity: "high",
    pattern: /(\bauthorization\s*[:=]\s*basic\s+)(<[^>\r\n]+>|\[[^\]\r\n]+\]|[^\s,;#}\]"'()<>]+)/gi,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[1]),
    replacement: (_match, captures) => `${captures[0]}${genericLabel()}`,
  },
  {
    id: "SC012",
    category: "token",
    severity: "high",
    pattern: /((?:\b(?:Cookie|Set-Cookie)\s*:\s*|^|;\s*)(?:sessionid|session[_-]?id|session|sid|auth[_-]?token|jwt|csrf[_-]?token|csrftoken|remember[_-]?me)\s*=\s*)(<[^>\r\n]+>|\[[^\]\r\n]+\]|[^\s;,#}\]"'()<>]+)/gim,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[1]),
    replacement: (_match, captures) => `${captures[0]}${genericLabel()}`,
  },
  {
    id: "SC011",
    category: "credential",
    severity: "high",
    pattern: /([?&](?:token|api[_-]?key|apikey|key|password|passwd|pwd|secret|access[_-]?token|refresh[_-]?token|auth|signature|sig)=)(<[^>\r\n]+>|\[[^\]\r\n]+\]|[^\s&#,;}\]"'()<>]+)/gi,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[1]),
    replacement: (_match, captures) => `${captures[0]}${genericLabel()}`,
  },
  {
    id: "SC003",
    category: "token",
    severity: "high",
    pattern: /\b(?:[A-Za-z0-9_-]{10,}\.){2}[A-Za-z0-9_-]{10,}\b/g,
    replacement: "[JWT REDACTED]",
  },
  {
    id: "SC013",
    category: "credential",
    severity: "high",
    pattern: /((?:^|\s)--(?:password|passwd|pwd|token|secret|api[-_]?key|apikey)\b(?:=|\s+))(["']?)(<[^>\r\n]+>|\[[^\]\r\n]+\]|[^\s"')\]},;<>]+)+(\2)/gim,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[2]),
    replacement: (_match, captures) => `${captures[0]}${captures[1]}${genericLabel()}${captures[3]}`,
  },
  {
    id: "SC014",
    category: "credential",
    severity: "high",
    pattern: /(<(?:[\w.-]+:)?(?:databasePassword|clientSecret|apiKey|token|password|secret)\b[^>]*>)([\s\S]*?)(<\/(?:[\w.-]+:)?(?:databasePassword|clientSecret|apiKey|token|password|secret)>)/gi,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[1]),
    replacement: (_match, captures) => `${captures[0]}${genericLabel()}${captures[2]}`,
  },
  {
    id: "SC016",
    category: "credential",
    severity: "high",
    pattern: /(\bdocker\s+login\b[^\r\n]*?(?:--password(?!-stdin)|-p)(?:=|\s+))([^\s"']+)/gim,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[1]),
    replacement: (_match, captures) => `${captures[0]}${genericLabel()}`,
  },
  {
    id: "SC016",
    category: "credential",
    severity: "high",
    pattern: /((?:^|\s)--from-literal=[A-Za-z0-9_.-]+=)([^\s"']+)/gim,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[1]),
    replacement: (_match, captures) => `${captures[0]}${genericLabel()}`,
  },
  {
    id: "SC016",
    category: "credential",
    severity: "high",
    pattern: /(^\s*(?:tls\.key|ssh-privatekey|\.dockerconfigjson|password|passwd|token|secret|api[_-]?key|client[_-]?secret|docker-password)\s*:\s*)([A-Za-z0-9+/=._-]{8,})/gim,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[1]),
    replacement: (_match, captures) => `${captures[0]}${genericLabel()}`,
  },
  {
    id: "SC001",
    category: "credential",
    severity: "high",
    pattern: /(^|[^\w?&-])(["']?(?:_?auth[_-]?token|password|passwd|pwd|db[_-]?password|database[_-]?password|api[_-]?key|apikey|token|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?id|sessionid|csrf[_-]?token|csrftoken|cookie|set[_-]?cookie|jwt|jwt[_-]?secret|private[_-]?key|secret|client[_-]?secret|openai[_-]?api[_-]?key|anthropic[_-]?api[_-]?key|github[_-]?token|gitlab[_-]?token|huggingface[_-]?token|hf[_-]?token|stripe[_-]?(?:secret|publishable)?[_-]?key|slack[_-]?token|discord[_-]?token|telegram[_-]?token|twilio[_-]?(?:api[_-]?)?key|sendgrid[_-]?api[_-]?key|mailgun[_-]?api[_-]?key|aws[_-]?(?:access[_-]?key[_-]?id|secret[_-]?access[_-]?key|session[_-]?token)|azure[_-]?(?:storage[_-]?key|sas[_-]?token)|google[_-]?(?:api[_-]?key|application[_-]?credentials|client[_-]?secret)|firebase[_-]?api[_-]?key|cloudflare[_-]?api[_-]?token|digitalocean[_-]?token|vercel[_-]?token|netlify[_-]?token|docker(?:hub)?[_-]?token|npm[_-]?token|pypi[_-]?token|terraform(?:[_-]?cloud)?[_-]?token|database[_-]?url|redis[_-]?url|mongo(?:db)?[_-]?(?:uri|url)|smtp[_-]?(?:password|url))["']?\s*[:=]\s*)(["']?)(<[^>\r\n]+>|\[[^\]\r\n]+\]|[^\s,;#}\]"'()<>]+)+(\3)/gim,
    isValid: (_match, captures) => !isRedactionPlaceholderValue(captures[3]),
    replacement: (_match, captures) => `${captures[0]}${captures[1]}${captures[2]}${genericLabel()}${captures[4]}`,
  },
  {
    id: "SC019",
    category: "credential",
    severity: "high",
    pattern: new RegExp(
      String.raw`(^|[^\w.?&-])((["']?)([A-Za-z_][A-Za-z0-9_.-]*)\3\s*[:=]\s*)(?:"((?:\\.|[^\\"])*)"|'((?:\\.|[^\\'])*)'|(<[^>\r\n]+>|\[[^\]\r\n]+\]|[^\s,;#}\]"'()<>]+)+)`,
      "gim",
    ),
    isValid: (_match, captures) => {
      const value = captures[4] ?? captures[5] ?? captures[6] ?? "";
      return isGenericSensitiveKey(captures[3]) && !isRedactionPlaceholderValue(value);
    },
    replacement: (_match, captures) => {
      if (captures[4] !== undefined) {
        return `${captures[0]}${captures[1]}"${genericLabel()}"`;
      }
      if (captures[5] !== undefined) {
        return `${captures[0]}${captures[1]}'${genericLabel()}'`;
      }
      return `${captures[0]}${captures[1]}${genericLabel()}`;
    },
  },
  {
    id: "SC005",
    category: "pii_email",
    severity: "medium",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: "[EMAIL REDACTED]",
    optional: "email",
  },
  {
    id: "SC006",
    category: "pii_path",
    severity: "medium",
    pattern: /([A-Za-z]:\\Users\\)([^\\\s]+)/gi,
    replacement: (_match, captures) => `${captures[0]}[USER]`,
  },
  {
    id: "SC006",
    category: "pii_path",
    severity: "medium",
    pattern: /(\/(?:home|Users)\/)([^/\s]+)/g,
    replacement: (_match, captures) => `${captures[0]}[USER]`,
  },
  {
    id: "SC006",
    category: "pii_path",
    severity: "medium",
    pattern: /(\/mnt\/[a-z]\/Users\/)([^/\s]+)/gi,
    replacement: (_match, captures) => `${captures[0]}[USER]`,
  },
  {
    id: "SC007",
    category: "internal_network",
    severity: "medium",
    pattern: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
    replacement: "[PRIVATE-IP]",
    optional: "privateIp",
  },
  {
    id: "SC007",
    category: "internal_network",
    severity: "medium",
    pattern: /\b(?:::1|f[cd][0-9a-f]{2}(?::[0-9a-f]{0,4}){2,7}|fe80(?::[0-9a-f]{0,4}){2,7})\b/gi,
    replacement: "[PRIVATE-IP]",
    optional: "privateIp",
  },
  {
    id: "SC017",
    category: "pii_phone",
    severity: "medium",
    pattern: /(^|[^\w.])((?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?:\s*(?:x|ext\.?)\s*\d{2,6})?)(?![\w.])/g,
    replacement: (_match, captures) => `${captures[0]}[PHONE REDACTED]`,
    optional: "phone",
  },
  {
    id: "SC018",
    category: "pii_hardware",
    severity: "low",
    pattern: /\b(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})\b/g,
    replacement: "[MAC REDACTED]",
    optional: "mac",
  },
  {
    id: "SC008",
    category: "private_key",
    severity: "critical",
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: "[PRIVATE-KEY REDACTED]",
  },
];

const inputText = document.querySelector("#inputText");
const outputText = document.querySelector("#outputText");
const replacementCount = document.querySelector("#replacementCount");
const replacementSummary = document.querySelector("#replacementSummary");
const lineCount = document.querySelector("#lineCount");
const riskLabel = document.querySelector("#riskLabel");
const scoreBar = document.querySelector("#scoreBar");
const findingsList = document.querySelector("#findingsList");
const safetyStatus = document.querySelector("#safetyStatus");
const emailToggle = document.querySelector("#emailToggle");
const privateIpToggle = document.querySelector("#privateIpToggle");
const phoneToggle = document.querySelector("#phoneToggle");
const macToggle = document.querySelector("#macToggle");
const redactionLabel = document.querySelector("#redactionLabel");
const checkPolicy = document.querySelector("#checkPolicy");
const customPattern = document.querySelector("#customPattern");
const scenarioSelect = document.querySelector("#scenarioSelect");
const sampleButton = document.querySelector("#sampleButton");
const copyButton = document.querySelector("#copyButton");
const copyReportButton = document.querySelector("#copyReportButton");
const copyStatus = document.querySelector("#copyStatus");
const riskCount = document.querySelector("#riskCount");
const reportOutput = document.querySelector("#reportOutput");

let latestCleanedText = "";
let latestReportText = "";

function genericLabel() {
  return redactionLabel.value || "[REDACTED]";
}

function isRedactionPlaceholderValue(value) {
  if (!value) {
    return false;
  }
  const label = genericLabel();
  return value === label;
}

const genericSecretSingleSegments = new Set([
  "password",
  "passwd",
  "pwd",
  "secret",
  "token",
  "apikey",
]);

const genericSecretSequences = [
  ["auth", "token"],
  ["access", "token"],
  ["refresh", "token"],
  ["api", "key"],
  ["client", "secret"],
  ["jwt", "secret"],
  ["private", "key"],
];

function keySegments(key) {
  return key
    .replace(/^["']|["']$/g, "")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function containsSequence(segments, sequence) {
  if (sequence.length > segments.length) {
    return false;
  }
  for (let index = 0; index <= segments.length - sequence.length; index += 1) {
    if (sequence.every((segment, offset) => segments[index + offset] === segment)) {
      return true;
    }
  }
  return false;
}

function isGenericSensitiveKey(key) {
  const segments = keySegments(key);
  return (
    segments.some((segment) => genericSecretSingleSegments.has(segment)) ||
    genericSecretSequences.some((sequence) => containsSequence(segments, sequence))
  );
}

function lineNumberForOffset(text, offset) {
  let line = 1;
  for (let index = 0; index < offset; index += 1) {
    if (text[index] === "\n") {
      line += 1;
    }
  }
  return line;
}

function activeRules() {
  return [...rules, ...customRules()].filter((rule) => {
    if (rule.optional === "email") {
      return emailToggle.checked;
    }
    if (rule.optional === "privateIp") {
      return privateIpToggle.checked;
    }
    if (rule.optional === "phone") {
      return phoneToggle.checked;
    }
    if (rule.optional === "mac") {
      return macToggle.checked;
    }
    return true;
  });
}

function customRules() {
  const patternText = customPattern.value.trim();
  customPattern.setCustomValidity("");
  if (!patternText) {
    return [];
  }

  try {
    return [
      {
        id: "CUSTOM001",
        category: "custom",
        severity: "high",
        pattern: new RegExp(patternText, "g"),
        replacement: (match, _captures, args) => {
          const groups = args[args.length - 1];
          if (groups && typeof groups === "object" && groups.value) {
            return match.replace(groups.value, genericLabel());
          }
          return genericLabel();
        },
      },
    ];
  } catch (error) {
    customPattern.setCustomValidity(error.message);
    return [];
  }
}

function replacementFor(rule, match, captures, args) {
  if (typeof rule.replacement === "function") {
    return rule.replacement(match, captures, args);
  }
  return rule.replacement;
}

function sanitize(text) {
  const findings = [];
  let cleaned = text;

  for (const rule of activeRules()) {
    cleaned = cleaned.replace(rule.pattern, (...args) => {
      const hasGroups = typeof args[args.length - 1] === "object";
      const offset = args[args.length - (hasGroups ? 3 : 2)];
      const originalText = args[args.length - (hasGroups ? 2 : 1)];
      const captures = args.slice(1, args.length - (hasGroups ? 3 : 2));
      if (rule.isValid && !rule.isValid(args[0], captures)) {
        return args[0];
      }
      const replacement = replacementFor(rule, args[0], captures, args);

      findings.push({
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity || "medium",
        line: lineNumberForOffset(originalText, offset),
        replacement,
      });

      return replacement;
    });
  }

  return { cleaned, findings };
}

function escapeHtml(value) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function highlightedOutput(value) {
  let highlighted = escapeHtml(value);
  const labels = [
    genericLabel(),
    "[WEBHOOK REDACTED]",
    "[EMAIL REDACTED]",
    "[JWT REDACTED]",
    "[PRIVATE-KEY REDACTED]",
    "[SAML REDACTED]",
    "[PHONE REDACTED]",
    "[MAC REDACTED]",
    "[USER]",
    "[PRIVATE-IP]",
  ].filter(Boolean);

  for (const label of labels.sort((a, b) => b.length - a.length)) {
    const escapedLabel = escapeHtml(label);
    const pattern = new RegExp(escapeRegExp(escapedLabel), "g");
    highlighted = highlighted.replace(pattern, '<span class="redaction">$&</span>');
  }

  return highlighted;
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function renderFindings(findings) {
  findingsList.replaceChildren();

  if (findings.length === 0) {
    const empty = document.createElement("li");
    const title = document.createElement("strong");
    const detail = document.createElement("span");
    title.textContent = "No findings";
    detail.textContent = "Try a sample or paste fake log text.";
    empty.append(title, detail);
    findingsList.append(empty);
    safetyStatus.textContent = "No sensitive patterns found.";
    return;
  }

  safetyStatus.textContent = `${findings.length} finding(s), original values not stored.`;

  for (const finding of findings) {
    const item = document.createElement("li");
    const title = document.createElement("strong");
    const detail = document.createElement("span");
    title.textContent = finding.category;
    detail.textContent = `${finding.ruleId} ${finding.severity} on line ${finding.line}`;
    item.append(title, detail);
    findingsList.append(item);
  }
}

function selectorMatches(finding, selector) {
  if (selector === "none") {
    return false;
  }
  const [type, value] = selector.split(":");
  if (type === "severity") {
    const order = { low: 0, medium: 1, high: 2, critical: 3 };
    return order[finding.severity] >= order[value];
  }
  if (type === "category") {
    return finding.category === value;
  }
  if (type === "rule") {
    return finding.ruleId === value;
  }
  return false;
}

function failingFindings(findings) {
  return findings.filter((finding) => selectorMatches(finding, checkPolicy.value));
}

function riskText(count) {
  if (count === 0) {
    return "Clean";
  }
  if (count < 4) {
    return "Needs review";
  }
  return "High signal";
}

function reportText(findings) {
  const byCategory = findings.reduce((counts, finding) => {
    counts[finding.category] = (counts[finding.category] || 0) + 1;
    return counts;
  }, {});
  const lines = [
    "ShareClean Report",
    "Source: browser-playground",
    `Findings: ${findings.length}`,
    "",
  ];

  if (findings.length > 0) {
    lines.push("By category:");
    for (const category of Object.keys(byCategory).sort()) {
      lines.push(`  ${category}: ${byCategory[category]}`);
    }
    lines.push("", "Findings:");
  }

  for (const finding of findings) {
    lines.push(
      `  ${finding.ruleId} ${finding.category} ${finding.severity} line ${finding.line} -> ${finding.replacement}`,
    );
  }

  if (findings.length > 0) {
    lines.push("");
  }
  const failing = failingFindings(findings);
  if (checkPolicy.value !== "none") {
    lines.push(`Check policy: ${checkPolicy.value}`);
    lines.push(`Check result: ${failing.length > 0 ? "fail" : "pass"}`);
    lines.push("");
  }
  lines.push("NOTE: This report lists only safe metadata. Original sensitive values, snippets, filenames, paths, hashes, and masked previews are not displayed.");
  return lines.join("\n");
}

function updateStats(text, findings) {
  const count = findings.length;
  const risky = findings.filter((finding) => ["high", "critical"].includes(finding.severity)).length;
  const lines = text.length === 0 ? 0 : text.split("\n").length;
  const score = Math.min(100, count * 18);
  const failing = failingFindings(findings);

  replacementCount.textContent = String(count);
  replacementSummary.textContent = `${count} replacement(s)`;
  riskCount.textContent = String(risky);
  lineCount.textContent = String(lines);
  riskLabel.textContent = checkPolicy.value === "none"
    ? riskText(count)
    : failing.length > 0
      ? "Check would fail"
      : "Check would pass";
  scoreBar.style.width = `${score}%`;
}

function update() {
  const { cleaned, findings } = sanitize(inputText.value);
  latestCleanedText = cleaned;
  latestReportText = reportText(findings);
  outputText.innerHTML = highlightedOutput(cleaned);
  updateStats(inputText.value, findings);
  renderFindings(findings);
  reportOutput.textContent = latestReportText;
}

function loadSelectedSample() {
  inputText.value = samples[scenarioSelect.value];
  update();
  inputText.focus();
}

async function copyOutput() {
  try {
    await navigator.clipboard.writeText(latestCleanedText);
    copyStatus.textContent = "Copied sanitized output.";
  } catch (_error) {
    copyStatus.textContent = "Copy unavailable in this browser.";
  }
  window.setTimeout(() => {
    copyStatus.textContent = "";
  }, 2200);
}

async function copyReport() {
  try {
    await navigator.clipboard.writeText(latestReportText);
    copyStatus.textContent = "Copied safe report.";
  } catch (_error) {
    copyStatus.textContent = "Copy unavailable in this browser.";
  }
  window.setTimeout(() => {
    copyStatus.textContent = "";
  }, 2200);
}

inputText.value = samples.apiLog;
inputText.addEventListener("input", update);
emailToggle.addEventListener("change", update);
privateIpToggle.addEventListener("change", update);
phoneToggle.addEventListener("change", update);
macToggle.addEventListener("change", update);
redactionLabel.addEventListener("input", update);
checkPolicy.addEventListener("change", update);
customPattern.addEventListener("input", update);
scenarioSelect.addEventListener("change", loadSelectedSample);
sampleButton.addEventListener("click", loadSelectedSample);
copyButton.addEventListener("click", copyOutput);
copyReportButton.addEventListener("click", copyReport);

update();
