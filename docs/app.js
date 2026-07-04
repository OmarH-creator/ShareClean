const samples = {
  default: `2026-07-05 DEBUG Connecting to database...

DATABASE_URL=postgresql://app:fake-db-password@db.example.com/shareclean
Authorization: Bearer fake-bearer-token
Cookie: sessionid=fake-session-value
callback=https://example.com/callback?token=fake-url-token&safe=1
user=omar@example.com
host=192.168.1.25`,
  apiLog: `GET /v1/projects 401
Authorization: Bearer fake-api-token
user=omar@example.com
host=10.20.30.40`,
  stackTrace: `ConnectionError: could not connect to postgresql://app:fake-password@db.internal:5432/app
File "/home/omar/projects/app/database.py", line 42
Contact support at omar@example.com`,
  envFile: `OPENAI_API_KEY=fake-openai-key
DATABASE_URL=postgresql://app:fake-db-password@db.example.com/app
REDIS_PASSWORD=fake-redis-password`,
  curlCommand: `curl https://api.example.com/v1/projects \
  -H "Authorization: Bearer fake-bearer-token" \
  -H "Cookie: sessionid=fake-session-value" \
  --data '{"password":"fake-password"}'`,
  kubernetesYaml: `apiVersion: v1
kind: Secret
metadata:
  name: app-secret
stringData:
  password: fake-password
  api_key: fake-api-key`,
  dockerCommand: `docker login registry.example.test -u fakeuser -p fake-docker-password`,
  urlWithToken: `https://example.com/callback?token=fake-url-token&safe=1`,
};

const BRACKETED_VALUE = String.raw`\[[^\]\r\n]+\]`;
const ANGLE_VALUE = String.raw`<[^>\r\n]+>`;
const HEADER_VALUE_TEXT = String.raw`[^\s,;#}\]"'()<>]+`;
const HEADER_VALUE = String.raw`(?:${BRACKETED_VALUE}|${ANGLE_VALUE}|${HEADER_VALUE_TEXT})+`;
const QUERY_VALUE_TEXT = String.raw`[^\s&#,;}\]"'()<>]+`;
const QUERY_VALUE = String.raw`(?:${BRACKETED_VALUE}|${ANGLE_VALUE}|${QUERY_VALUE_TEXT})+`;
const COOKIE_VALUE_TEXT = String.raw`[^\s;,#}\]"'()<>]+`;
const COOKIE_VALUE = String.raw`(?:${BRACKETED_VALUE}|${ANGLE_VALUE}|${COOKIE_VALUE_TEXT})+`;
const KEY_VALUE_TEXT = String.raw`[^\s,;#}\[\]"'()<>]+`;
const KEY_VALUE_VALUE = String.raw`(?:${BRACKETED_VALUE}|${ANGLE_VALUE}|${KEY_VALUE_TEXT})+`;
const CLI_VALUE = String.raw`(?:${BRACKETED_VALUE}|${ANGLE_VALUE}|[^\s\"')\]},;<>]+)+`;

const SECRET_KEY_NAMES = [
  String.raw`_?auth[_-]?token`,
  String.raw`password`,
  String.raw`passwd`,
  String.raw`pwd`,
  String.raw`db[_-]?password`,
  String.raw`database[_-]?password`,
  String.raw`api[_-]?key`,
  String.raw`apikey`,
  String.raw`token`,
  String.raw`access[_-]?token`,
  String.raw`refresh[_-]?token`,
  String.raw`id[_-]?token`,
  String.raw`session[_-]?id`,
  String.raw`sessionid`,
  String.raw`csrf[_-]?token`,
  String.raw`csrftoken`,
  String.raw`cookie`,
  String.raw`set[_-]?cookie`,
  String.raw`jwt`,
  String.raw`private[_-]?key`,
  String.raw`secret`,
  String.raw`client[_-]?secret`,
  String.raw`openai[_-]?api[_-]?key`,
  String.raw`redis[_-]?password`,
  String.raw`database[_-]?url`,
  String.raw`redis[_-]?url`,
  String.raw`mongo(?:db)?[_-]?(?:uri|url)`,
  String.raw`smtp[_-]?(?:password|url)`,
].join("|");

const GENERIC_KEY_SINGLE_SEGMENTS = new Set([
  "password",
  "passwd",
  "pwd",
  "secret",
  "token",
  "apikey",
]);

const GENERIC_KEY_SEQUENCES = [
  ["auth", "token"],
  ["access", "token"],
  ["refresh", "token"],
  ["api", "key"],
  ["client", "secret"],
  ["jwt", "secret"],
  ["private", "key"],
];

const BUILT_IN_REDACTION_LABELS = [
  "[WEBHOOK REDACTED]",
  "[JWT REDACTED]",
  "[EMAIL REDACTED]",
  "[PRIVATE-KEY REDACTED]",
  "[PHONE REDACTED]",
  "[MAC REDACTED]",
  "[PRIVATE-IP]",
  "[USER]",
  "[SAML REDACTED]",
];

const severityRank = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

const rules = [
  {
    id: "SC010",
    name: "Webhook URL",
    category: "token",
    severity: "critical",
    specificity: 95,
    pattern: new RegExp(
      String.raw`https:\/\/(?:hooks\.slack\.com\/services\/[A-Z0-9]+\/[A-Z0-9]+\/[A-Za-z0-9]+|(?:discord|discordapp)\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+)`,
      "gi",
    ),
    span: fullSpan,
    replacement: "[WEBHOOK REDACTED]",
  },
  {
    id: "SC004",
    name: "Connection-string password",
    category: "connection_string",
    severity: "critical",
    specificity: 90,
    pattern: new RegExp(
      String.raw`\b(?<scheme>(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis(?:s)?|rediss|mssql|sqlserver|oracle|smtp(?:s)?|jdbc:(?:postgresql|mysql|mariadb|sqlserver|oracle|redis)):\/\/)(?<userinfo>[^:@/\s]*:)(?<password>[^@\s]+)(?<suffix>@[^,\s]+)`,
      "gi",
    ),
    span: groupSpan("password"),
    replacement: genericReplacement,
    isValid: (match) => !isRedactionPlaceholderValue(groupValue(match, "password")),
  },
  {
    id: "SC020",
    name: "URL userinfo password",
    category: "credential",
    severity: "high",
    specificity: 59,
    pattern: new RegExp(
      String.raw`\b(?<scheme>[a-z][a-z0-9+.-]*:\/\/)(?<userinfo>[^:@/\s?#]+:)(?<password>[^@/\s?#]+)(?<suffix>@[^/\s?#]+)`,
      "gi",
    ),
    span: groupSpan("password"),
    replacement: genericReplacement,
    isValid: (match) => !isRedactionPlaceholderValue(groupValue(match, "password")),
  },
  {
    id: "SC009",
    name: "Known provider API token",
    category: "token",
    severity: "high",
    specificity: 85,
    pattern: new RegExp(
      String.raw`\b(?:sk-proj-[A-Za-z0-9_-]{20,}={0,2}|sk-ant-[A-Za-z0-9_-]{20,}={0,2}|sk-[A-Za-z0-9]{20,}={0,2}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|[sp]k_(?:live|test)_[A-Za-z0-9]{16,}|xox[bpa]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|\d{6,}:[A-Za-z0-9_-]{20,}|SK[0-9A-Fa-f]{32}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|key-[0-9A-Fa-f]{32}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{20,}|dop_v1_[0-9A-Fa-f]{64}|nfp_[A-Za-z0-9_-]{20,}|dckr_pat_[A-Za-z0-9_=.-]{20,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{20,})(?=$|[\s,;}\]"'])`,
      "g",
    ),
    span: fullSpan,
    replacement: genericReplacement,
  },
  {
    id: "SC002",
    name: "Bearer token",
    category: "token",
    severity: "high",
    specificity: 80,
    pattern: new RegExp(
      String.raw`\bauthorization\s*[:=]\s*bearer\s+(?<token>${HEADER_VALUE})`,
      "gi",
    ),
    span: groupSpan("token"),
    replacement: genericReplacement,
    isValid: (match) => !isRedactionPlaceholderValue(groupValue(match, "token")),
  },
  {
    id: "SC021",
    name: "HTTP Basic auth",
    category: "credential",
    severity: "high",
    specificity: 79,
    pattern: new RegExp(
      String.raw`\bauthorization\s*[:=]\s*basic\s+(?<value>${HEADER_VALUE})`,
      "gi",
    ),
    span: groupSpan("value"),
    replacement: genericReplacement,
    isValid: (match) => !isRedactionPlaceholderValue(groupValue(match, "value")),
  },
  {
    id: "SC012",
    name: "Session cookie",
    category: "token",
    severity: "high",
    specificity: 78,
    pattern: new RegExp(
      String.raw`(?<prefix>(?:\b(?:Cookie|Set-Cookie)\s*:\s*|^|;\s*)(?:sessionid|session[_-]?id|session|sid|auth[_-]?token|jwt|csrf[_-]?token|csrftoken|remember[_-]?me)\s*=\s*)(?<value>${COOKIE_VALUE})`,
      "gim",
    ),
    span: groupSpan("value"),
    replacement: genericReplacement,
    isValid: (match) => !isRedactionPlaceholderValue(groupValue(match, "value")),
  },
  {
    id: "SC011",
    name: "URL query secret",
    category: "credential",
    severity: "high",
    specificity: 75,
    pattern: new RegExp(
      String.raw`(?<prefix>[?&](?:token|api[_-]?key|apikey|key|password|passwd|pwd|secret|access[_-]?token|refresh[_-]?token|auth|signature|sig)=)(?<value>${QUERY_VALUE})`,
      "gi",
    ),
    span: groupSpan("value"),
    replacement: genericReplacement,
    isValid: (match) => !isRedactionPlaceholderValue(groupValue(match, "value")),
  },
  {
    id: "SC016",
    name: "Docker or Kubernetes secret",
    category: "credential",
    severity: "high",
    specificity: 72,
    pattern: new RegExp(
      String.raw`(?:(?<dockerPrefix>\bdocker\s+login\b[^\r\n]*?(?:--password(?!-stdin)|-p)(?:=|\s+))(?<dockerValue>[^\s"']+)|(?<literalPrefix>(?:^|\s)--from-literal=[A-Za-z0-9_.-]+=)(?<literalValue>[^\s"']+)|(?<dockerPasswordPrefix>\s--docker-password(?:=|\s+))(?<dockerPasswordValue>[^\s"']+)|(?<yamlPrefix>^(?:\s*)(?:tls\.key|ssh-privatekey|\.dockerconfigjson|password|passwd|token|secret|api[_-]?key|client[_-]?secret)\s*:\s*)(?<yamlValue>[A-Za-z0-9+/=._-]{8,}))`,
      "gim",
    ),
    span: groupSpan("dockerValue", "literalValue", "dockerPasswordValue", "yamlValue"),
    replacement: genericReplacement,
    isValid: (match) =>
      !isRedactionPlaceholderValue(
        groupValue(match, "dockerValue") ||
          groupValue(match, "literalValue") ||
          groupValue(match, "dockerPasswordValue") ||
          groupValue(match, "yamlValue"),
      ),
  },
  {
    id: "SC003",
    name: "JWT-like token",
    category: "token",
    severity: "high",
    specificity: 70,
    pattern: /\b(?:[A-Za-z0-9_-]{10,}\.){2}[A-Za-z0-9_-]{10,}\b/g,
    span: fullSpan,
    replacement: "[JWT REDACTED]",
  },
  {
    id: "SC013",
    name: "CLI secret argument",
    category: "credential",
    severity: "high",
    specificity: 65,
    pattern: new RegExp(
      String.raw`(?<prefix>(?:^|\s)--(?:password|passwd|pwd|token|secret|api[-_]?key|apikey)\b(?:=|\s+))(?:["'](?<quotedValue>(?:\\.|[^\\\"\r\n])*)["']|(?<value>${CLI_VALUE}))`,
      "gim",
    ),
    span: groupSpan("quotedValue", "value"),
    replacement: genericReplacement,
    isValid: (match) => {
      const value = groupValue(match, "quotedValue") || groupValue(match, "value");
      return !isRedactionPlaceholderValue(value);
    },
  },
  {
    id: "SC001",
    name: "Key-value secret",
    category: "credential",
    severity: "high",
    specificity: 60,
    pattern: new RegExp(
      String.raw`(?<prefix>(?<![\w?&-])(?<key>["']?(?:${SECRET_KEY_NAMES})["']?)\s*[:=]\s*)(?:"(?<doubleQuotedValue>(?:\\.|[^\\\"\r\n])*)"|'(?<singleQuotedValue>(?:\\.|[^\\'\r\n])*)'|(?<value>${KEY_VALUE_VALUE}))`,
      "gim",
    ),
    span: groupSpan("doubleQuotedValue", "singleQuotedValue", "value"),
    replacement: genericReplacement,
    isValid: (match) => {
      const value =
        groupValue(match, "doubleQuotedValue") ||
        groupValue(match, "singleQuotedValue") ||
        groupValue(match, "value") ||
        "";
      return value !== "" && !isRedactionPlaceholderValue(value);
    },
  },
  {
    id: "SC019",
    name: "Generic sensitive key-value",
    category: "credential",
    severity: "high",
    specificity: 58,
    pattern: new RegExp(
      String.raw`(?<prefix>(?<![\w.?&-])(?<key>["']?[A-Za-z_][A-Za-z0-9_.-]*["']?)\s*[:=]\s*)(?:"(?<doubleQuotedValue>(?:\\.|[^\\\"\r\n])*)"|'(?<singleQuotedValue>(?:\\.|[^\\'\r\n])*)'|(?<value>${KEY_VALUE_VALUE}))`,
      "gim",
    ),
    span: groupSpan("doubleQuotedValue", "singleQuotedValue", "value"),
    replacement: genericReplacement,
    isValid: (match) => {
      const value =
        groupValue(match, "doubleQuotedValue") ||
        groupValue(match, "singleQuotedValue") ||
        groupValue(match, "value") ||
        "";
      return isGenericSensitiveKey(groupValue(match, "key")) && value !== "" && !isRedactionPlaceholderValue(value);
    },
  },
  {
    id: "SC005",
    name: "Email address",
    category: "pii_email",
    severity: "medium",
    specificity: 50,
    optional: "email",
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    span: fullSpan,
    replacement: "[EMAIL REDACTED]",
  },
  {
    id: "SC006",
    name: "Local user path",
    category: "pii_path",
    severity: "medium",
    specificity: 40,
    pattern: /(?<prefix>[A-Za-z]:\\Users\\)(?<user>[^\\\s]+)/gi,
    span: groupSpan("user"),
    replacement: "[USER]",
  },
  {
    id: "SC006",
    name: "Local user path",
    category: "pii_path",
    severity: "medium",
    specificity: 40,
    pattern: /(?<prefix>\/(?:home|Users)\/)(?<user>[^/\s]+)/g,
    span: groupSpan("user"),
    replacement: "[USER]",
  },
  {
    id: "SC006",
    name: "Local user path",
    category: "pii_path",
    severity: "medium",
    specificity: 40,
    pattern: /(?<prefix>\/mnt\/[a-z]\/Users\/)(?<user>[^/\s]+)/gi,
    span: groupSpan("user"),
    replacement: "[USER]",
  },
  {
    id: "SC007",
    name: "Private IP address",
    category: "internal_network",
    severity: "medium",
    specificity: 30,
    optional: "privateIp",
    pattern: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g,
    span: fullSpan,
    replacement: "[PRIVATE-IP]",
  },
  {
    id: "SC017",
    name: "Phone number",
    category: "pii_phone",
    severity: "medium",
    specificity: 35,
    optional: "phone",
    pattern: /(?<![\w.])(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?:\s*(?:x|ext\.?)\s*\d{2,6})?(?![\w.])/g,
    span: fullSpan,
    replacement: "[PHONE REDACTED]",
  },
  {
    id: "SC018",
    name: "MAC address",
    category: "pii_hardware",
    severity: "low",
    specificity: 32,
    optional: "mac",
    pattern: /\b(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})\b/g,
    span: fullSpan,
    replacement: "[MAC REDACTED]",
  },
  {
    id: "SC008",
    name: "PEM private-key block",
    category: "private_key",
    severity: "critical",
    specificity: 100,
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    span: fullSpan,
    replacement: "[PRIVATE-KEY REDACTED]",
  },
];

const inputText = document.querySelector("#inputText");
const outputText = document.querySelector("#outputText");
const riskyValueCount = document.querySelector("#riskyValueCount");
const findingSummary = document.querySelector("#findingSummary");
const findingsList = document.querySelector("#findingsList");
const emailToggle = document.querySelector("#emailToggle");
const privateIpToggle = document.querySelector("#privateIpToggle");
const phoneToggle = document.querySelector("#phoneToggle");
const macToggle = document.querySelector("#macToggle");
const redactionLabel = document.querySelector("#redactionLabel");
const loadSampleButton = document.querySelector("#loadSampleButton");
const clearButton = document.querySelector("#clearButton");
const copyButton = document.querySelector("#copyButton");
const copyStatus = document.querySelector("#copyStatus");
const copyInstallButton = document.querySelector("#copyInstallButton");
const installCopyStatus = document.querySelector("#installCopyStatus");
const installCommand = document.querySelector("#installCommand");
const scenarioButtons = document.querySelectorAll("[data-scenario]");

let latestCleanedText = "";
let latestFindings = [];
let currentScenario = "default";
let renderTimer = 0;

function genericLabel() {
  return redactionLabel.value || "[REDACTED]";
}

function isRedactionPlaceholderValue(value) {
  if (!value) {
    return false;
  }
  return value === genericLabel() || BUILT_IN_REDACTION_LABELS.includes(value);
}

function isGenericSensitiveKey(key) {
  if (!key) {
    return false;
  }

  const segments = keySegments(key);
  return (
    segments.some((segment) => GENERIC_KEY_SINGLE_SEGMENTS.has(segment)) ||
    GENERIC_KEY_SEQUENCES.some((sequence) => containsSequence(segments, sequence))
  );
}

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

function escapeHtml(value) {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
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

function fullSpan(match) {
  return [match.index, match.index + match[0].length];
}

function groupValue(match, groupName) {
  return match.groups && groupName in match.groups ? match.groups[groupName] : undefined;
}

function groupSpan(...groupNames) {
  return (match) => {
    for (const name of groupNames) {
      const value = groupValue(match, name);
      if (value === undefined || value === "") {
        continue;
      }
      const index = match[0].indexOf(value);
      if (index >= 0) {
        return [match.index + index, match.index + index + value.length];
      }
    }
    return [match.index, match.index + match[0].length];
  };
}

function genericReplacement() {
  return genericLabel();
}

function collectCandidates(text) {
  const candidates = [];

  for (const rule of activeRules()) {
    for (const match of text.matchAll(rule.pattern)) {
      if (rule.isValid && !rule.isValid(match)) {
        continue;
      }

      const span = rule.span(match);
      if (!span) {
        continue;
      }

      const [start, end] = span;
      if (start >= end) {
        continue;
      }

      candidates.push({
        rule,
        start,
        end,
      });
    }
  }

  return candidates;
}

function activeRules() {
  return rules.filter((rule) => {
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

function overlaps(left, right) {
  return left.start < right.end && right.start < left.end;
}

function binarySearchInsertIndex(items, start) {
  let low = 0;
  let high = items.length;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (items[mid].start <= start) {
      low = mid + 1;
    } else {
      high = mid;
    }
  }
  return low;
}

function resolveOverlaps(candidates) {
  const ranked = [...candidates].sort((left, right) => {
    const severityDiff = severityRank[right.rule.severity] - severityRank[left.rule.severity];
    if (severityDiff !== 0) {
      return severityDiff;
    }

    const specificityDiff = right.rule.specificity - left.rule.specificity;
    if (specificityDiff !== 0) {
      return specificityDiff;
    }

    const spanDiff = (right.end - right.start) - (left.end - left.start);
    if (spanDiff !== 0) {
      return spanDiff;
    }

    if (left.start !== right.start) {
      return left.start - right.start;
    }
    if (left.end !== right.end) {
      return left.end - right.end;
    }
    return left.rule.id.localeCompare(right.rule.id);
  });

  const selected = [];

  for (const candidate of ranked) {
    const index = binarySearchInsertIndex(selected, candidate.start);
    const predecessor = index > 0 ? selected[index - 1] : null;
    const successor = index < selected.length ? selected[index] : null;

    if (predecessor && overlaps(candidate, predecessor)) {
      continue;
    }
    if (successor && overlaps(candidate, successor)) {
      continue;
    }

    selected.splice(index, 0, candidate);
  }

  return selected;
}

function sanitize(text) {
  const candidates = resolveOverlaps(collectCandidates(text));
  const findings = [];

  if (candidates.length === 0) {
    return {
      cleanedText: text,
      findings,
    };
  }

  const pieces = [];
  let cursor = 0;

  for (const candidate of candidates) {
    const replacement = typeof candidate.rule.replacement === "function"
      ? candidate.rule.replacement()
      : candidate.rule.replacement;

    findings.push({
      ruleId: candidate.rule.id,
      name: candidate.rule.name,
      category: candidate.rule.category,
      line: lineNumberForOffset(text, candidate.start),
      replacement,
    });

    pieces.push(text.slice(cursor, candidate.start));
    pieces.push(replacement);
    cursor = candidate.end;
  }

  pieces.push(text.slice(cursor));

  return {
    cleanedText: pieces.join(""),
    findings,
  };
}

function categoryLabel(category) {
  switch (category) {
    case "connection_string":
    case "credential":
      return "Credential";
    case "token":
      return "Token";
    case "pii_email":
    case "pii_phone":
    case "pii_path":
    case "pii_hardware":
    case "internal_network":
      return "Privacy";
    case "private_key":
      return "Secret";
    default:
      return "Other";
  }
}

function highlightedOutput(value) {
  let highlighted = escapeHtml(value);
  const labels = [...new Set([
    genericLabel(),
    ...BUILT_IN_REDACTION_LABELS,
  ].filter(Boolean))].sort((left, right) => right.length - left.length);

  for (const label of labels) {
    const escapedLabel = escapeHtml(label);
    const pattern = new RegExp(escapeRegExp(escapedLabel), "g");
    highlighted = highlighted.replace(pattern, `<span class="redaction">$&</span>`);
  }

  return highlighted;
}

function renderFindings(findings) {
  findingsList.replaceChildren();

  if (findings.length === 0) {
    const empty = document.createElement("li");
    const kind = document.createElement("span");
    const name = document.createElement("strong");
    const meta = document.createElement("span");

    kind.className = "finding-kind";
    kind.textContent = "Nothing risky";
    name.textContent = "No findings";
    meta.className = "finding-meta";
    meta.textContent = "Try a sample or paste fake log text.";

    empty.append(kind, name, meta);
    findingsList.append(empty);
    findingSummary.textContent = "No risky values found.";
    return;
  }

  findingSummary.textContent = `${findings.length} finding${findings.length === 1 ? "" : "s"}, original values not stored.`;

  for (const finding of findings) {
    const item = document.createElement("li");
    const kind = document.createElement("span");
    const name = document.createElement("strong");
    const meta = document.createElement("span");

    kind.className = "finding-kind";
    kind.textContent = categoryLabel(finding.category);
    name.textContent = finding.name;
    meta.className = "finding-meta";
    meta.textContent = `${finding.ruleId} \u00b7 line ${finding.line}`;

    item.append(kind, name, meta);
    findingsList.append(item);
  }
}

function render() {
  const { cleanedText, findings } = sanitize(inputText.value);
  latestCleanedText = cleanedText;
  latestFindings = findings;
  outputText.innerHTML = highlightedOutput(cleanedText);
  riskyValueCount.textContent = `${findings.length} risky value${findings.length === 1 ? "" : "s"} cleaned`;
  renderFindings(findings);
}

function scheduleRender() {
  window.clearTimeout(renderTimer);
  renderTimer = window.setTimeout(() => {
    renderTimer = 0;
    render();
  }, 120);
}

function flushRender() {
  if (renderTimer !== 0) {
    window.clearTimeout(renderTimer);
    renderTimer = 0;
  }
  render();
}

function setActiveScenario(scenario) {
  for (const button of scenarioButtons) {
    const isActive = button.dataset.scenario === scenario;
    button.classList.toggle("is-active", isActive);
    button.setAttribute("aria-pressed", String(isActive));
  }
}

function loadScenario(scenario, { focusInput = true } = {}) {
  const sample = samples[scenario] || samples.default;
  currentScenario = samples[scenario] ? scenario : "default";
  inputText.value = sample;
  setActiveScenario(currentScenario);
  render();
  if (focusInput) {
    inputText.focus({ preventScroll: true });
  }
}

function clearInput() {
  inputText.value = "";
  render();
  inputText.focus({ preventScroll: true });
}

async function writeTextToClipboard(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return true;
  }

  const helper = document.createElement("textarea");
  helper.value = text;
  helper.setAttribute("readonly", "");
  helper.style.position = "fixed";
  helper.style.top = "-9999px";
  helper.style.opacity = "0";
  document.body.append(helper);
  helper.focus();
  helper.select();

  const copied = document.execCommand("copy");
  helper.remove();
  return copied;
}

async function copyText(text, statusElement, successMessage) {
  try {
    const copied = await writeTextToClipboard(text);
    if (!copied) {
      throw new Error("Copy failed");
    }
    statusElement.textContent = successMessage;
  } catch (_error) {
    statusElement.textContent = "Copy unavailable in this browser.";
  }

  window.setTimeout(() => {
    statusElement.textContent = "";
  }, 2200);
}

function wireScenarioButtons() {
  for (const button of scenarioButtons) {
    button.addEventListener("click", () => {
      loadScenario(button.dataset.scenario || "default");
    });
  }
}

inputText.addEventListener("input", scheduleRender);
redactionLabel.addEventListener("input", scheduleRender);
emailToggle.addEventListener("change", render);
privateIpToggle.addEventListener("change", render);
phoneToggle.addEventListener("change", render);
macToggle.addEventListener("change", render);
loadSampleButton.addEventListener("click", () => {
  loadScenario(currentScenario || "default");
});
clearButton.addEventListener("click", clearInput);
copyButton.addEventListener("click", () => {
  flushRender();
  copyText(latestCleanedText, copyStatus, "Copied cleaned output.");
});
copyInstallButton.addEventListener("click", () => {
  copyText(installCommand.textContent || "", installCopyStatus, "Copied install command.");
});

wireScenarioButtons();
loadScenario("default", { focusInput: false });
