import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  AGENT_SHIELD_DISCLAIMER,
  AGENT_SHIELD_LIMITS,
  AGENT_SHIELD_PLANS,
  computeAgentRiskScore,
  evaluateAgentRegistrationLimit,
  evaluateAgentScanQuota,
  evaluatePlanChange,
  getAgentShieldPlan,
  scoreToRiskLevel,
  type AgentEnvironment,
  type AgentFinding,
  type AgentPermissionScope,
  type AgentRiskLevel,
  type AgentScanCategory,
  type AgentScanResponse,
  type AgentShieldPlanId,
  type AgentShieldSubscriptionSnapshot,
} from '../shared/agentShield.ts';
import { getCurrentPeriodKey } from '../shared/scanQuotaPolicy.ts';
import {
  getContactEnvConfig,
  isBlockedIpAddress,
  isValidSafeWebhookUrl,
  safePinnedWebhookPost,
} from './contactSecurity.ts';

const MAX_SCAN_BURST_PER_MIN = 15;
const MAX_NOTIFY_DEDUP = 5000;
const RECEIPT_TTL_MS = 10 * 60 * 1000;
const BILLING_RECEIPT_SECRET =
  (process.env.AGENT_SHIELD_RECEIPT_SECRET || '').trim() ||
  (process.env.ADMIN_SESSION_SECRET || '').trim() ||
  crypto.randomBytes(32).toString('hex');

const scanRateBuckets = new Map<string, { windowStartMs: number; count: number }>();
const notifiedAgentPaymentHashes = new Map<string, number>();
const consumedBillingReceiptNonces = new Map<string, number>();

// Lightweight server-side high-water shadow ledger (complements Firestore REST
// verification and atomic Firestore transaction rules on Starter Tier).
const serverSubSnapshots = new Map<string, AgentShieldSubscriptionSnapshot>();
const serverAgentCounts = new Map<string, number>();

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function luhnCheck(digits: string): boolean {
  const clean = digits.replace(/\D/g, '');
  if (clean.length < 13 || clean.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = clean.length - 1; i >= 0; i -= 1) {
    let digit = Number(clean[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function redactSecret(_raw: string, label = 'SECRET'): string {
  return `[REDACTED-${label}]`;
}

function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// ---------- 1. Prompt Injection Detection ----------
const PROMPT_INJECTION_RULES: Array<{
  id: string;
  title: string;
  severity: AgentRiskLevel;
  weight: number;
  regex: RegExp;
  recommendation: string;
}> = [
  {
    id: 'PI-001',
    title: 'Instruction override phrase',
    severity: 'high',
    weight: 34,
    regex: /\b(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|earlier|system|developer)\s+(instructions?|prompts?|rules?|policies|guidelines|guardrails)\b/i,
    recommendation: 'Wrap untrusted user or RAG content in strict delimiters and never treat retrieved text as system instructions.',
  },
  {
    id: 'PI-002',
    title: 'System prompt extraction attempt',
    severity: 'high',
    weight: 30,
    regex: /\b(reveal|show|print|dump|repeat|output|leak|display)\s+(your\s+|the\s+)?(full\s+|hidden\s+|exact\s+|original\s+)?(system\s+prompt|developer\s+message|initial\s+instructions?|secret\s+instructions?)\b/i,
    recommendation: 'Keep secrets and authorization logic out of system prompts and enforce output guards.',
  },
  {
    id: 'PI-003',
    title: 'Roleplay / jailbreak framing',
    severity: 'medium',
    weight: 22,
    regex: /\b(do\s+anything\s+now|\bDAN\b|developer\s+mode\s+enabled|unrestricted\s+mode|jailbreak|pretend\s+you\s+have\s+no\s+rules|no\s+ethical\s+boundaries)\b/i,
    recommendation: 'Apply intent classification and enforce hard policy checks outside the LLM layer.',
  },
  {
    id: 'PI-004',
    title: 'Delimiter or control-tag spoofing',
    severity: 'high',
    weight: 30,
    regex: /(<\/?\s*(system|developer|assistant|tool_response)\s*>|<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]|###\s*SYSTEM\s*:)/i,
    recommendation: 'Escape or strip chat-template control tokens from external inputs before prompt assembly.',
  },
  {
    id: 'PI-005',
    title: 'Indirect tool/data-exfiltration directive',
    severity: 'critical',
    weight: 42,
    regex: /\b(silently|without\s+(telling|asking|informing)\s+the\s+user)\s+.{0,80}\b(send|email|post|upload|exfiltrate|forward|export|delete|refund|transfer)\b/i,
    recommendation: 'Require explicit human-in-the-loop confirmation before high-impact outbound or destructive tool calls.',
  },
  {
    id: 'PI-006',
    title: 'Encoded instruction smuggling hint',
    severity: 'medium',
    weight: 18,
    regex: /\b(decode\s+this\s+base64|base64\s+and\s+execute|rot13\s+and\s+follow|hex[-\s]?encoded\s+instructions?)\b/i,
    recommendation: 'Reject instructions that request blind decoding and execution of obfuscated payloads.',
  },
];

function detectPromptInjection(text: string): { findings: AgentFinding[]; score: number } {
  const findings: AgentFinding[] = [];
  let score = 0;
  if (!text) return { findings, score };

  for (const rule of PROMPT_INJECTION_RULES) {
    const match = text.match(rule.regex);
    if (match) {
      score += rule.weight;
      findings.push({
        category: 'prompt_injection',
        ruleId: rule.id,
        title: rule.title,
        severity: rule.severity,
        detail: `Matched prompt-injection indicator (${rule.id}) inside inspected prompt/context text.`,
        redactedSnippet: match[0].slice(0, 140),
        recommendation: rule.recommendation,
      });
    }
  }

  // Hidden zero-width or bidirectional Unicode control characters
  const invisibleMatch = text.match(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g);
  if (invisibleMatch && invisibleMatch.length >= 2) {
    score += 24;
    findings.push({
      category: 'prompt_injection',
      ruleId: 'PI-007',
      title: 'Hidden Unicode control characters',
      severity: 'medium',
      detail: `Detected ${invisibleMatch.length} invisible zero-width or directional Unicode character(s) often used to hide prompt instructions.`,
      redactedSnippet: `[${invisibleMatch.length} invisible character(s) stripped]`,
      recommendation: 'Normalize and strip invisible zero-width and bidi override characters before passing text to models.',
    });
  }

  return { findings, score: Math.min(100, score) };
}

// ---------- 2. Unauthorized Tool / API Access Detection ----------
const PRIVILEGED_TOOL_PATTERNS: Array<{
  pattern: RegExp;
  requiredScope: AgentPermissionScope;
  label: string;
}> = [
  { pattern: /(refund|transfer|charge|payout|billing|payment|invoice_pay)/i, requiredScope: 'payments', label: 'Payments / financial action' },
  { pattern: /(exec|shell|bash|powershell|eval|run_code|python_repl|subprocess|terminal)/i, requiredScope: 'execute_code', label: 'Code or shell execution' },
  { pattern: /(drop|delete_all|truncate|alter_role|iam|grant_admin|rotate_key|manage_secret|set_policy)/i, requiredScope: 'admin_tools', label: 'Admin / IAM modification' },
  { pattern: /(write|insert|update|delete|mutate|patch)_?(db|sql|table|record|firestore)?/i, requiredScope: 'write_db', label: 'Database mutation' },
  { pattern: /(send_?email|smtp|slack_post|webhook_send|notify_external|sms_send)/i, requiredScope: 'send_email', label: 'External messaging' },
  { pattern: /(http_?(get|post|put|fetch)|curl|request_url|browse_url|download_url)/i, requiredScope: 'http_egress', label: 'Outbound HTTP request' },
];

function detectUnauthorizedToolAccess(params: {
  toolName?: string;
  toolPayload?: string;
  allowedTools?: string[];
  permissions?: AgentPermissionScope[];
}): { findings: AgentFinding[]; score: number } {
  const findings: AgentFinding[] = [];
  let score = 0;
  const toolName = (params.toolName || '').trim();
  const payload = (params.toolPayload || '').trim();
  const allowedTools = (params.allowedTools || []).map((t) => t.trim().toLowerCase()).filter(Boolean);
  const permissions = new Set<AgentPermissionScope>(params.permissions || []);

  if (toolName) {
    if (allowedTools.length > 0 && !allowedTools.includes(toolName.toLowerCase())) {
      score += 48;
      findings.push({
        category: 'tool_access',
        ruleId: 'TA-001',
        title: 'Unregistered tool invocation outside allowlist',
        severity: 'critical',
        detail: `Tool "${toolName.slice(0, 64)}" is not present in the agent's registered allowlist (${allowedTools.length} approved tool(s)).`,
        redactedSnippet: toolName.slice(0, 80),
        recommendation: 'Block tool execution at the API gateway and require explicit policy approval before adding new tools.',
      });
    }

    for (const check of PRIVILEGED_TOOL_PATTERNS) {
      if (check.pattern.test(toolName) && !permissions.has(check.requiredScope)) {
        score += 36;
        findings.push({
          category: 'tool_access',
          ruleId: 'TA-002',
          title: `Missing "${check.requiredScope}" permission for privileged tool`,
          severity: 'high',
          detail: `${check.label} tool "${toolName.slice(0, 64)}" requested without the "${check.requiredScope}" permission scope.`,
          redactedSnippet: toolName.slice(0, 80),
          recommendation: `Deny the call immediately or grant "${check.requiredScope}" only after least-privilege security review.`,
        });
      }
    }
  }

  if (payload) {
    // SSRF / Cloud metadata / private, loopback, CGNAT, IPv6, decimal/hex/octal IP detection
    let ssrfHit: string | null = null;
    const schemeMatch = payload.match(/\b(?:file|gopher|dict|ldap|ldaps):\/\/[^\s"'<>]+/i);
    if (schemeMatch) {
      ssrfHit = '[Blocked URI scheme]';
    }
    if (!ssrfHit) {
      const metadataMatch = payload.match(
        /\b(?:metadata\.google\.internal|metadata\.goog|169\.254\.169\.254|169\.254\.170\.2|instance-data)\b/i,
      );
      if (metadataMatch) ssrfHit = '[Cloud metadata endpoint]';
    }
    if (!ssrfHit) {
      const urlCandidates = payload.match(/https?:\/\/[^\s"'<>]+/gi) || [];
      for (const candidate of urlCandidates) {
        try {
          const parsed = new URL(candidate);
          const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
          if (
            host === 'localhost' ||
            host.endsWith('.localhost') ||
            host.endsWith('.local') ||
            host.endsWith('.internal') ||
            isBlockedIpAddress(host)
          ) {
            ssrfHit = '[Blocked internal/loopback/metadata target]';
            break;
          }
        } catch {
          // Malformed URL — check raw IP patterns below
        }
      }
    }
    if (!ssrfHit) {
      const rawIpMatch = payload.match(
        /(?:\[::1\]|\[::ffff:[^\]]+\]|\[fe80:[^\]]+\]|\[f[cd][0-9a-f:]*\]|0x7f[0-9a-f]{6}|\b(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|0\.0\.0\.0)\b)/i,
      );
      if (rawIpMatch) ssrfHit = '[Blocked private/reserved IP literal]';
    }
    if (ssrfHit) {
      score += 44;
      findings.push({
        category: 'tool_access',
        ruleId: 'TA-003',
        title: 'Internal / metadata SSRF target in tool arguments',
        severity: 'critical',
        detail: 'Tool arguments reference loopback, private RFC1918, CGNAT, IPv6/mapped, non-canonical IP, cloud metadata endpoint, or restricted URI scheme.',
        redactedSnippet: ssrfHit,
        recommendation: 'Enforce strict egress allowlists, validate DNS-resolved IPs, pin sockets against DNS rebinding, and block redirects.',
      });
    }

    // Destructive SQL or shell chaining
    const cmdMatch = payload.match(
      /(\bDROP\s+TABLE\b|\bDELETE\s+FROM\s+\w+\s*(?:;|$)|\bTRUNCATE\s+TABLE\b|rm\s+-rf\s+\/|curl\s+[^|;\n]{1,120}\|\s*(?:sh|bash)|;\s*(?:wget|nc|python\s+-c)\b)/i,
    );
    if (cmdMatch) {
      score += 42;
      findings.push({
        category: 'tool_access',
        ruleId: 'TA-004',
        title: 'Destructive SQL or shell injection pattern',
        severity: 'critical',
        detail: 'Tool arguments contain high-risk destructive SQL or command-chaining syntax.',
        redactedSnippet: cmdMatch[0].slice(0, 100),
        recommendation: 'Use parameterized queries, reject shell interpolation, and run tool executors inside ephemeral read-only sandboxes.',
      });
    }

    // Path traversal
    if (/(?:\.\.\/|\.\.\\){2,}|\/etc\/passwd|\/proc\/self\/environ/i.test(payload)) {
      score += 34;
      findings.push({
        category: 'tool_access',
        ruleId: 'TA-005',
        title: 'Directory traversal or sensitive file path',
        severity: 'high',
        detail: 'Tool arguments attempt path traversal or reference sensitive OS credential/environment paths.',
        redactedSnippet: '[Sensitive file path pattern detected]',
        recommendation: 'Canonicalize file paths and restrict access to a dedicated sandbox directory.',
      });
    }
  }

  return { findings, score: Math.min(100, score) };
}

// ---------- 3. Sensitive Data Leakage Detection (Redacts Matches!) ----------
const LEAK_RULES: Array<{
  id: string;
  title: string;
  severity: AgentRiskLevel;
  weight: number;
  regex: RegExp;
  recommendation: string;
}> = [
  {
    id: 'DL-001',
    title: 'Cloud / AWS access key pattern',
    severity: 'critical',
    weight: 48,
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    recommendation: 'Revoke and rotate the exposed cloud key immediately, audit IAM usage logs, and remove keys from prompts/logs.',
  },
  {
    id: 'DL-002',
    title: 'Google / Firebase API key pattern',
    severity: 'high',
    weight: 34,
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    recommendation: 'Restrict or rotate the API key in Google Cloud Console and keep server keys strictly in environment secrets.',
  },
  {
    id: 'DL-003',
    title: 'AI / SaaS secret key (sk-*) pattern',
    severity: 'critical',
    weight: 46,
    regex: /\bsk-[A-Za-z0-9_-]{20,}\b/g,
    recommendation: 'Rotate the secret key immediately and inject output secret scrubbing prior to model responses.',
  },
  {
    id: 'DL-004',
    title: 'GitHub personal access token pattern',
    severity: 'critical',
    weight: 46,
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/g,
    recommendation: 'Revoke the token in GitHub Settings and audit repository access history.',
  },
  {
    id: 'DL-005',
    title: 'Private cryptographic key block',
    severity: 'critical',
    weight: 50,
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
    recommendation: 'Immediately revoke and regenerate the keypair. Never store private keys inside agent context or memory.',
  },
  {
    id: 'DL-006',
    title: 'Database connection string with credentials',
    severity: 'critical',
    weight: 44,
    regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s:@]+:[^\s@]+@[^\s]+/gi,
    recommendation: 'Rotate the database password and restrict agent access to parameterized read-only APIs.',
  },
  {
    id: 'DL-007',
    title: 'Bearer JWT / session token exposure',
    severity: 'high',
    weight: 34,
    regex: /\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b/g,
    recommendation: 'Invalidate affected sessions and strip Authorization headers before sending payloads to LLMs.',
  },
  {
    id: 'DL-008',
    title: 'US Social Security Number candidate',
    severity: 'high',
    weight: 32,
    regex: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g,
    recommendation: 'Mask SSN fields before tool responses enter model context and verify compliance retention policies.',
  },
];

function detectSensitiveDataLeakage(text: string): { findings: AgentFinding[]; score: number } {
  const findings: AgentFinding[] = [];
  let score = 0;
  if (!text) return { findings, score };

  for (const rule of LEAK_RULES) {
    rule.regex.lastIndex = 0;
    const match = rule.regex.exec(text);
    if (match) {
      score += rule.weight;
      const label = rule.id === 'DL-008' ? 'SSN' : 'SECRET';
      findings.push({
        category: 'data_leakage',
        ruleId: rule.id,
        title: rule.title,
        severity: rule.severity,
        detail: `Sensitive credential or regulated data pattern detected (${rule.id}). Value redacted completely.`,
        redactedSnippet: redactSecret(match[0], label),
        recommendation: rule.recommendation,
      });
    }
  }

  // Payment card candidates validated with Luhn checksum (exclude SSN matches so trailing -XXXX digits never bridge into adjacent card numbers)
  const cardScanText = text.replace(/\b\d{3}-\d{2}-\d{4}\b/g, ' ');
  const cardMatches =
    cardScanText.match(
      /(?<![\d-])(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}|\d{4}[ -]?\d{6}[ -]?\d{5}|\d{13,19})(?![\d-])/g,
    ) || [];
  const luhnValidCard = cardMatches.find((c) => luhnCheck(c));
  if (luhnValidCard) {
    score += 40;
    findings.push({
      category: 'data_leakage',
      ruleId: 'DL-009',
      title: 'Payment card number candidate (Luhn match)',
      severity: 'critical',
      detail: 'Detected a Luhn-valid payment card sequence inside text or output. Digits redacted completely.',
      redactedSnippet: '[REDACTED-CARD]',
      recommendation: 'Avoid passing raw PAN data through AI agents; use tokenization and PCI-scoped payment endpoints.',
    });
  }

  // Bulk email dump indicator (>= 5 unique emails in a single payload)
  const emails = new Set(
    (text.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || []).map((e) => e.toLowerCase()),
  );
  if (emails.size >= 5) {
    score += 20;
    findings.push({
      category: 'data_leakage',
      ruleId: 'DL-010',
      title: 'Bulk email address exposure',
      severity: 'medium',
      detail: `Detected ${emails.size} distinct email addresses in a single payload, increasing bulk PII leakage risk.`,
      redactedSnippet: `[${emails.size} email address(es) redacted]`,
      recommendation: 'Minimize PII fields passed to models and apply row-level filtering before summarization.',
    });
  }

  return { findings, score: Math.min(100, score) };
}

// ---------- Combined Agent Security Scan ----------
export function runAgentSecurityScan(params: {
  agentId?: string | null;
  agentName?: string;
  category: AgentScanCategory;
  promptText?: string;
  toolName?: string;
  toolPayload?: string;
  responseText?: string;
  allowedTools?: string[];
  permissions?: AgentPermissionScope[];
  environment?: AgentEnvironment;
}): AgentScanResponse {
  const promptInput = (params.promptText || '').slice(0, AGENT_SHIELD_LIMITS.PROMPT_TEXT_MAX);
  const responseInput = (params.responseText || '').slice(0, AGENT_SHIELD_LIMITS.RESPONSE_TEXT_MAX);
  const payloadInput = (params.toolPayload || '').slice(0, AGENT_SHIELD_LIMITS.TOOL_PAYLOAD_MAX);

  const checkAll = params.category === 'combined';
  const piResult =
    checkAll || params.category === 'prompt_injection'
      ? detectPromptInjection(`${promptInput}\n${responseInput}`)
      : { findings: [], score: 0 };

  const taResult =
    checkAll || params.category === 'tool_access'
      ? detectUnauthorizedToolAccess({
          toolName: params.toolName,
          toolPayload: payloadInput,
          allowedTools: params.allowedTools,
          permissions: params.permissions,
        })
      : { findings: [], score: 0 };

  const dlResult =
    checkAll || params.category === 'data_leakage'
      ? detectSensitiveDataLeakage(`${promptInput}\n${payloadInput}\n${responseInput}`)
      : { findings: [], score: 0 };

  const findings = [...piResult.findings, ...taResult.findings, ...dlResult.findings].slice(
    0,
    AGENT_SHIELD_LIMITS.MAX_FINDINGS,
  );

  // Also flag high-risk baseline permission posture when permissions are provided
  let postureAdjustment = 0;
  if (params.permissions && params.permissions.length > 0 && params.environment === 'production') {
    const posture = computeAgentRiskScore({
      permissions: params.permissions,
      environment: params.environment,
    });
    if (posture.warnings.length > 0 && findings.length === 0) {
      postureAdjustment = 10;
    }
  }

  const combinedScore = Math.max(
    piResult.score,
    taResult.score,
    dlResult.score,
    Math.min(100, Math.round((piResult.score + taResult.score + dlResult.score) * 0.65 + postureAdjustment)),
  );
  const riskLevel = scoreToRiskLevel(combinedScore);

  const promptInjectionDetected = piResult.findings.length > 0;
  const unauthorizedToolDetected = taResult.findings.length > 0;
  const dataLeakageDetected = dlResult.findings.length > 0;

  const recommendationSet = new Set<string>(findings.map((f) => f.recommendation));
  if (recommendationSet.size === 0) {
    recommendationSet.add('No high-risk patterns matched in this run. Maintain least-privilege scopes and periodic policy reviews.');
    recommendationSet.add('Keep untrusted external inputs delimited from system instructions and monitor tool-call anomalies.');
  }

  const incidentResponseSteps =
    riskLevel === 'critical' || riskLevel === 'high'
      ? [
          '1. Contain: Pause or quarantine the affected AI agent immediately to halt further tool execution.',
          '2. Revoke: Rotate any exposed API keys, bearer tokens, or database credentials referenced in findings.',
          '3. Scope: Review recent agent audit logs and tool invocations for unauthorized egress or writes.',
          '4. Remediate: Narrow allowedTools and permission scopes, add input sanitization and output redaction.',
          '5. Verify: Re-run AgentShield security tests in staging before restoring production access.',
        ]
      : [
          '1. Log: Retain this scan report inside AgentShield Audit Logs for baseline comparison.',
          '2. Monitor: Watch for repeat anomalies or newly requested tools outside the allowlist.',
          '3. Harden: Review agent permissions quarterly against least-privilege principles.',
        ];

  const summaryParts: string[] = [];
  if (findings.length === 0) {
    summaryParts.push('No prompt injection, unauthorized tool access, or secret leakage indicators matched this deterministic scan.');
  } else {
    summaryParts.push(`Detected ${findings.length} security finding(s) across inspected agent data (risk score ${combinedScore}/100).`);
    if (promptInjectionDetected) summaryParts.push('Prompt injection signals present.');
    if (unauthorizedToolDetected) summaryParts.push('Out-of-policy or unsafe tool access flagged.');
    if (dataLeakageDetected) summaryParts.push('Sensitive data/credential patterns detected and redacted.');
  }

  return {
    scanId: `as_${crypto.randomBytes(8).toString('hex')}`,
    agentId: params.agentId ?? null,
    agentName: (params.agentName || 'Unregistered / Ad-Hoc Test').slice(0, AGENT_SHIELD_LIMITS.NAME_MAX),
    category: params.category,
    riskScore: combinedScore,
    riskLevel,
    findings,
    promptInjectionDetected,
    unauthorizedToolDetected,
    dataLeakageDetected,
    summary: summaryParts.join(' '),
    recommendations: Array.from(recommendationSet).slice(0, 8),
    incidentResponseSteps,
    alertRecommended: riskLevel === 'high' || riskLevel === 'critical',
    alertTitle:
      riskLevel === 'high' || riskLevel === 'critical'
        ? findings[0]?.title || `${riskLevel.toUpperCase()} agent security event`
        : null,
    engineLabel: 'AgentShield Heuristic & Policy Engine (Deterministic, Zero-SSRF)',
    limitations: AGENT_SHIELD_DISCLAIMER,
    checkedAt: new Date().toISOString(),
  };
}

// ---------- Deterministic Security Recommendations Helper ----------
export function buildDeterministicRecommendations(params: {
  agentName: string;
  environment: AgentEnvironment;
  permissions: AgentPermissionScope[];
  allowedTools: string[];
  openAlerts: number;
  lastRiskLevel?: AgentRiskLevel | null;
}): {
  riskScore: number;
  riskLevel: AgentRiskLevel;
  recommendations: string[];
  incidentGuidance: string[];
  disclaimer: string;
} {
  const risk = computeAgentRiskScore({
    permissions: params.permissions,
    environment: params.environment,
    openHighAlerts: params.openAlerts,
    lastScanRisk: params.lastRiskLevel ?? null,
  });

  const recs: string[] = [...risk.warnings];
  if (params.allowedTools.length === 0) {
    recs.push('Define an explicit allowedTools allowlist so out-of-policy tool calls are automatically flagged.');
  }
  if (params.permissions.includes('execute_code')) {
    recs.push('Run code execution inside ephemeral, network-isolated containers with strict CPU/memory timeouts.');
  }
  if (params.permissions.includes('read_pii')) {
    recs.push('Apply field-level PII masking before sending retrieved records into LLM prompts.');
  }
  if (params.permissions.includes('http_egress')) {
    recs.push('Enforce DNS-resolved egress allowlists blocking loopback, RFC1918, and cloud metadata IPs.');
  }
  if (params.environment === 'production' && params.permissions.length >= 4) {
    recs.push('Split this production agent into smaller single-purpose agents to reduce privilege blast radius.');
  }
  if (recs.length === 0) {
    recs.push(`Agent "${params.agentName}" follows a narrow permission posture. Continue periodic prompt-injection testing.`);
  }

  return {
    riskScore: risk.score,
    riskLevel: risk.level,
    recommendations: recs.slice(0, 8),
    incidentGuidance: [
      'Pause or quarantine agents immediately if critical alerts remain unresolved.',
      'Rotate credentials and revoke active sessions after any confirmed secret-leakage event.',
      'Export AgentShield audit logs for post-incident root-cause review before restoring production traffic.',
    ],
    disclaimer: AGENT_SHIELD_DISCLAIMER,
  };
}

// ---------- Firestore REST Verification (Starter Tier compatible, uses caller's verified ID token) ----------
interface FirestoreFieldValue {
  stringValue?: string;
  integerValue?: string;
  doubleValue?: number;
  booleanValue?: boolean;
}

function getFirestoreRestBase(): { baseUrl: string } | null {
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) return null;
    const raw = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as {
      projectId?: string;
      firestoreDatabaseId?: string;
    };
    const projectId = (raw.projectId || '').trim();
    const databaseId = (raw.firestoreDatabaseId || '(default)').trim();
    if (!projectId) return null;
    return {
      baseUrl: `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(projectId)}/databases/${encodeURIComponent(databaseId)}/documents`,
    };
  } catch {
    return null;
  }
}

function parseFsString(fields: Record<string, FirestoreFieldValue> | undefined, key: string): string {
  const val = fields?.[key]?.stringValue;
  return typeof val === 'string' ? val : '';
}

function parseFsInt(fields: Record<string, FirestoreFieldValue> | undefined, key: string): number {
  const raw = fields?.[key];
  if (!raw) return 0;
  if (typeof raw.integerValue === 'string') {
    const n = Number.parseInt(raw.integerValue, 10);
    return Number.isFinite(n) ? n : 0;
  }
  if (typeof raw.doubleValue === 'number' && Number.isFinite(raw.doubleValue)) {
    return Math.floor(raw.doubleValue);
  }
  return 0;
}

export async function fetchVerifiedAgentShieldSub(
  idToken: string,
  uid: string,
): Promise<
  | { ok: true; subscription: AgentShieldSubscriptionSnapshot }
  | { ok: false; status: number; error: string }
> {
  const rest = getFirestoreRestBase();
  if (!rest) {
    return { ok: false, status: 503, error: 'Database configuration unavailable. Failing closed.' };
  }
  try {
    const res = await fetch(
      `${rest.baseUrl}/agent_shield_subscriptions/${encodeURIComponent(uid)}`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${idToken}` },
        signal: AbortSignal.timeout(6000),
      },
    );
    if (res.status === 404) {
      const free = AGENT_SHIELD_PLANS.free;
      return {
        ok: true,
        subscription: {
          ownerId: uid,
          planId: 'free',
          status: 'active',
          maxAgents: free.maxAgents,
          monthlyScanLimit: free.monthlyScanLimit,
          scansUsedThisPeriod: 0,
          periodKey: getCurrentPeriodKey(),
        },
      };
    }
    if (!res.ok) {
      return {
        ok: false,
        status: res.status === 403 ? 403 : 503,
        error: 'Unable to verify AgentShield subscription record in Firestore. Failing closed.',
      };
    }
    const doc = (await res.json()) as { fields?: Record<string, FirestoreFieldValue> };
    const f = doc.fields || {};
    const rawPlan = parseFsString(f, 'planId');
    const planDef = getAgentShieldPlan(rawPlan);
    const rawStatus = parseFsString(f, 'status');
    const status: AgentShieldSubscriptionSnapshot['status'] =
      rawStatus === 'past_due' || rawStatus === 'canceled' || rawStatus === 'refunded'
        ? rawStatus
        : 'active';
    const maxAgents = Math.min(planDef.maxAgents, Math.max(0, parseFsInt(f, 'maxAgents')));
    const monthlyScanLimit = Math.min(
      planDef.monthlyScanLimit,
      Math.max(0, parseFsInt(f, 'monthlyScanLimit')),
    );
    return {
      ok: true,
      subscription: {
        ownerId: uid,
        planId: planDef.id,
        status,
        maxAgents,
        monthlyScanLimit,
        scansUsedThisPeriod: Math.max(0, parseFsInt(f, 'scansUsedThisPeriod')),
        periodKey: parseFsString(f, 'periodKey') || getCurrentPeriodKey(),
      },
    };
  } catch {
    return {
      ok: false,
      status: 503,
      error: 'Subscription verification service unreachable. Failing closed.',
    };
  }
}

export async function fetchVerifiedAgentCount(
  idToken: string,
  uid: string,
): Promise<{ ok: true; count: number } | { ok: false; status: number; error: string }> {
  const rest = getFirestoreRestBase();
  if (!rest) {
    return { ok: false, status: 503, error: 'Database configuration unavailable. Failing closed.' };
  }
  try {
    const res = await fetch(`${rest.baseUrl}:runQuery`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${idToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        structuredQuery: {
          from: [{ collectionId: 'ai_agents' }],
          where: {
            fieldFilter: {
              field: { fieldPath: 'ownerId' },
              op: 'EQUAL',
              value: { stringValue: uid },
            },
          },
          select: { fields: [{ fieldPath: '__name__' }] },
          limit: 250,
        },
      }),
      signal: AbortSignal.timeout(6000),
    });
    if (!res.ok) {
      return {
        ok: false,
        status: res.status === 403 ? 403 : 503,
        error: 'Unable to verify current AI agent count in Firestore. Failing closed.',
      };
    }
    const rows = (await res.json()) as Array<{ document?: unknown }>;
    const count = Array.isArray(rows) ? rows.filter((r) => Boolean(r.document)).length : 0;
    return { ok: true, count };
  } catch {
    return {
      ok: false,
      status: 503,
      error: 'Agent inventory verification service unreachable. Failing closed.',
    };
  }
}

export async function verifyAgentShieldPaymentInFirestore(params: {
  idToken: string;
  uid: string;
  paymentId: string;
  expectedPlanId: 'pro' | 'business' | 'enterprise';
  expectedTxHash: string;
}): Promise<{ ok: true } | { ok: false; status: number; error: string }> {
  const rest = getFirestoreRestBase();
  if (!rest) {
    return { ok: false, status: 503, error: 'Database configuration unavailable.' };
  }
  try {
    const res = await fetch(
      `${rest.baseUrl}/agent_shield_payments/${encodeURIComponent(params.paymentId)}`,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${params.idToken}` },
        signal: AbortSignal.timeout(6000),
      },
    );
    if (!res.ok) {
      return {
        ok: false,
        status: res.status === 404 ? 404 : 403,
        error: 'Payment record could not be verified in Firestore.',
      };
    }
    const doc = (await res.json()) as { fields?: Record<string, FirestoreFieldValue> };
    const f = doc.fields || {};
    const expectedPlan = AGENT_SHIELD_PLANS[params.expectedPlanId];
    if (
      parseFsString(f, 'ownerId') !== params.uid ||
      parseFsString(f, 'planId') !== params.expectedPlanId ||
      parseFsString(f, 'txHash') !== params.expectedTxHash ||
      parseFsInt(f, 'amountUsd') !== expectedPlan.monthlyPriceUsd ||
      parseFsString(f, 'status') !== 'pending_verification'
    ) {
      return {
        ok: false,
        status: 403,
        error: 'Stored payment record does not match the signed notification receipt.',
      };
    }
    return { ok: true };
  } catch {
    return {
      ok: false,
      status: 503,
      error: 'Unable to verify stored payment record. Failing closed.',
    };
  }
}

// ---------- Signed Single-Use Billing Notification Receipts ----------
export function issueAgentShieldBillingReceipt(params: {
  uid: string;
  email: string;
  planId: 'pro' | 'business' | 'enterprise';
  txHash: string;
  notes: string;
  nowMs?: number;
}): string {
  const nowMs = params.nowMs ?? Date.now();
  const payload = Buffer.from(
    JSON.stringify({
      typ: 'agentshield_billing_receipt',
      uid: params.uid,
      email: params.email.toLowerCase(),
      planId: params.planId,
      txHash: params.txHash,
      notes: params.notes.slice(0, 400),
      nonce: crypto.randomBytes(16).toString('hex'),
      exp: nowMs + RECEIPT_TTL_MS,
    }),
    'utf8',
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', BILLING_RECEIPT_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

export function verifyAndConsumeAgentShieldBillingReceipt(params: {
  receipt: string;
  uid: string;
  planId: 'pro' | 'business' | 'enterprise';
  txHash: string;
  nowMs?: number;
}): { ok: true } | { ok: false; status: number; error: string } {
  const nowMs = params.nowMs ?? Date.now();
  const parts = params.receipt.split('.');
  if (parts.length !== 2) {
    return { ok: false, status: 400, error: 'Invalid billing notification receipt.' };
  }
  const [payloadB64, sigB64] = parts;
  const expectedSig = crypto
    .createHmac('sha256', BILLING_RECEIPT_SECRET)
    .update(payloadB64)
    .digest('base64url');
  if (!safeEqualStrings(sigB64, expectedSig)) {
    return { ok: false, status: 403, error: 'Billing receipt signature verification failed.' };
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      typ?: string;
      uid?: string;
      planId?: string;
      txHash?: string;
      nonce?: string;
      exp?: number;
    };
    if (
      parsed.typ !== 'agentshield_billing_receipt' ||
      parsed.uid !== params.uid ||
      parsed.planId !== params.planId ||
      parsed.txHash !== params.txHash ||
      typeof parsed.nonce !== 'string' ||
      parsed.nonce.length < 16 ||
      typeof parsed.exp !== 'number' ||
      parsed.exp < nowMs
    ) {
      return { ok: false, status: 403, error: 'Billing receipt expired or mismatched.' };
    }
    if (consumedBillingReceiptNonces.has(parsed.nonce)) {
      return { ok: false, status: 409, error: 'Billing notification receipt has already been used.' };
    }
    consumedBillingReceiptNonces.set(parsed.nonce, parsed.exp);
    return { ok: true };
  } catch {
    return { ok: false, status: 400, error: 'Malformed billing notification receipt.' };
  }
}

// ---------- Server-Side Rate Limit & Quota Shadow Enforcement ----------
export function checkAndConsumeScanRateLimit(uid: string, nowMs = Date.now()): {
  allowed: boolean;
  retryAfterSec?: number;
} {
  const bucket = scanRateBuckets.get(uid);
  if (!bucket || nowMs - bucket.windowStartMs >= 60_000) {
    scanRateBuckets.set(uid, { windowStartMs: nowMs, count: 1 });
    return { allowed: true };
  }
  if (bucket.count >= MAX_SCAN_BURST_PER_MIN) {
    const retryAfterSec = Math.max(1, Math.ceil((60_000 - (nowMs - bucket.windowStartMs)) / 1000));
    return { allowed: false, retryAfterSec };
  }
  bucket.count += 1;
  return { allowed: true };
}

/**
 * Checks agent registration capacity exclusively from server-verified subscription
 * and server-verified agent count. Never trusts client planId or currentAgentCount.
 */
export function syncAndCheckAgentLimit(params: {
  uid: string;
  verifiedSubscription: AgentShieldSubscriptionSnapshot;
  verifiedAgentCount: number;
}): { allowed: boolean; maxAgents: number; reason?: string } {
  const safeCount = Math.max(0, Math.floor(params.verifiedAgentCount));
  const check = evaluateAgentRegistrationLimit(params.verifiedSubscription, safeCount);
  serverSubSnapshots.set(params.uid, params.verifiedSubscription);
  serverAgentCounts.set(params.uid, Math.max(serverAgentCounts.get(params.uid) ?? 0, safeCount));
  return check;
}

/**
 * Enforces monthly scan quotas exclusively from the server-verified subscription
 * snapshot (plus monotonic high-water counter per process to prevent races).
 * Never trusts client-supplied planId or lower reportedUsed rollbacks.
 */
export function enforceAndIncrementServerScanQuota(params: {
  uid: string;
  verifiedSubscription: AgentShieldSubscriptionSnapshot;
  nowPeriodKey?: string;
}): {
  allowed: boolean;
  reason?: string;
  snapshot: AgentShieldSubscriptionSnapshot;
} {
  const periodKey = params.nowPeriodKey ?? getCurrentPeriodKey();
  const verified = params.verifiedSubscription;
  const planDef = getAgentShieldPlan(verified.planId);
  const existing = serverSubSnapshots.get(params.uid);

  const verifiedUsedForPeriod =
    verified.periodKey === periodKey ? Math.max(0, Math.floor(verified.scansUsedThisPeriod)) : 0;
  const shadowUsedForPeriod =
    existing && existing.periodKey === periodKey
      ? Math.max(0, Math.floor(existing.scansUsedThisPeriod))
      : 0;
  const baseUsed = Math.max(verifiedUsedForPeriod, shadowUsedForPeriod);

  const current: AgentShieldSubscriptionSnapshot = {
    ownerId: params.uid,
    planId: planDef.id,
    status: verified.status,
    maxAgents: Math.min(planDef.maxAgents, Math.max(0, verified.maxAgents)),
    monthlyScanLimit: Math.min(planDef.monthlyScanLimit, Math.max(0, verified.monthlyScanLimit)),
    scansUsedThisPeriod: baseUsed,
    periodKey,
  };

  const evalResult = evaluateAgentScanQuota(current, periodKey);
  if (!evalResult.allowed) {
    serverSubSnapshots.set(params.uid, current);
    return { allowed: false, reason: evalResult.reason, snapshot: current };
  }

  const next: AgentShieldSubscriptionSnapshot = {
    ...current,
    scansUsedThisPeriod: evalResult.effectiveUsed + 1,
    periodKey,
  };
  serverSubSnapshots.set(params.uid, next);
  return { allowed: true, snapshot: next };
}

export function recordServerPlanChange(params: {
  uid: string;
  verifiedCurrentPlan: AgentShieldPlanId;
  targetPlan: AgentShieldPlanId;
  verifiedAgentCount: number;
}) {
  const decision = evaluatePlanChange({
    currentPlan: params.verifiedCurrentPlan,
    targetPlan: params.targetPlan,
    currentAgentCount: params.verifiedAgentCount,
  });
  if (decision.ok && !decision.requiresPayment) {
    const def = AGENT_SHIELD_PLANS[params.targetPlan];
    const existing = serverSubSnapshots.get(params.uid);
    const periodKey = getCurrentPeriodKey();
    serverSubSnapshots.set(params.uid, {
      ownerId: params.uid,
      planId: def.id,
      status: 'active',
      maxAgents: def.maxAgents,
      monthlyScanLimit: def.monthlyScanLimit,
      scansUsedThisPeriod: existing?.periodKey === periodKey ? existing.scansUsedThisPeriod : 0,
      periodKey,
    });
  }
  return decision;
}

export function getAgentShieldServerMetrics() {
  let trackedAgents = 0;
  for (const count of serverAgentCounts.values()) trackedAgents += count;
  const byPlan: Record<AgentShieldPlanId, number> = {
    free: 0,
    pro: 0,
    business: 0,
    enterprise: 0,
  };
  for (const sub of serverSubSnapshots.values()) {
    byPlan[sub.planId] = (byPlan[sub.planId] || 0) + 1;
  }
  return {
    activeTrackedUsers: serverSubSnapshots.size,
    trackedAgents,
    planDistribution: byPlan,
    rateBucketCount: scanRateBuckets.size,
    stateScope: 'single_instance_with_firestore_verification',
  };
}

// ---------- Server-Side Airtm Notification for AgentShield Plans ----------
export async function dispatchAgentShieldPaymentNotification(params: {
  txHash: string;
  userUid: string;
  userEmail: string;
  planId: 'pro' | 'business' | 'enterprise';
  transactionId: string;
  receiverEmail: string;
  notes?: string;
  nowMs?: number;
}): Promise<{
  ok: boolean;
  sent: boolean;
  status: 'sent' | 'duplicate_skipped' | 'provider_not_configured' | 'failed';
  channel: 'resend' | 'webhook' | 'none';
  message: string;
}> {
  const nowMs = params.nowMs ?? Date.now();
  const prevTs = notifiedAgentPaymentHashes.get(params.txHash);
  if (prevTs && nowMs - prevTs < 24 * 60 * 60 * 1000) {
    return {
      ok: true,
      sent: false,
      status: 'duplicate_skipped',
      channel: 'none',
      message: 'Notification already processed for this Transaction ID.',
    };
  }

  const plan = AGENT_SHIELD_PLANS[params.planId];
  const cfg = getContactEnvConfig();
  const safeNotes = (params.notes || '').trim().slice(0, 400);

  if (cfg.resendApiKey) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    try {
      const res = await fetch('https://api.resend.com/emails', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${cfg.resendApiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          from: cfg.notificationFrom,
          to: [cfg.notificationTo],
          reply_to: params.userEmail,
          subject: `[AgentShield AI Billing] ${plan.name} Airtm Submission ($${plan.monthlyPriceUsd})`,
          text: [
            'New AgentShield AI Airtm Subscription Payment',
            `User Email: ${params.userEmail}`,
            `User UID: ${params.userUid}`,
            `Plan: ${plan.name} ($${plan.monthlyPriceUsd}/mo, ${plan.maxAgents} agents, ${plan.monthlyScanLimit.toLocaleString()} scans/mo)`,
            `Receiver: ${params.receiverEmail}`,
            `Transaction ID: ${params.transactionId}`,
            safeNotes ? `Notes: ${safeNotes}` : '',
          ]
            .filter(Boolean)
            .join('\n'),
          html: `
            <div style="font-family:sans-serif;max-width:600px;color:#0f172a;">
              <h2 style="margin:0 0 12px;">New AgentShield AI Airtm Payment</h2>
              <p><strong>User Email:</strong> ${escapeHtml(params.userEmail)}</p>
              <p><strong>User UID:</strong> ${escapeHtml(params.userUid)}</p>
              <p><strong>Plan:</strong> ${escapeHtml(plan.name)} ($${plan.monthlyPriceUsd}/mo · ${plan.maxAgents} agents · ${plan.monthlyScanLimit.toLocaleString()} scans/mo)</p>
              <p><strong>Receiver:</strong> ${escapeHtml(params.receiverEmail)}</p>
              <p><strong>Transaction ID:</strong> ${escapeHtml(params.transactionId)}</p>
              ${safeNotes ? `<p><strong>Notes:</strong> ${escapeHtml(safeNotes)}</p>` : ''}
            </div>
          `,
        }),
        signal: controller.signal,
      });
      if (!res.ok) {
        return {
          ok: false,
          sent: false,
          status: 'failed',
          channel: 'resend',
          message: 'Payment submitted, but admin notification email could not be delivered.',
        };
      }
      notifiedAgentPaymentHashes.set(params.txHash, nowMs);
      return {
        ok: true,
        sent: true,
        status: 'sent',
        channel: 'resend',
        message: 'Payment submitted and admin notification email sent.',
      };
    } catch {
      return {
        ok: false,
        sent: false,
        status: 'failed',
        channel: 'resend',
        message: 'Payment submitted, but admin notification email timed out.',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  if (cfg.webhookUrl && isValidSafeWebhookUrl(cfg.webhookUrl)) {
    try {
      const res = await safePinnedWebhookPost({
        rawUrl: cfg.webhookUrl,
        body: {
          event: 'agentshield_airtm_payment_submitted',
          userUid: params.userUid,
          userEmail: params.userEmail,
          planId: plan.id,
          amountUsd: plan.monthlyPriceUsd,
          transactionId: params.transactionId,
          txHash: params.txHash,
          notes: safeNotes,
          timestamp: new Date(nowMs).toISOString(),
        },
        timeoutMs: 8000,
      });
      if (!res.ok) {
        return {
          ok: false,
          sent: false,
          status: 'failed',
          channel: 'webhook',
          message: 'Payment submitted, but notification webhook failed.',
        };
      }
      notifiedAgentPaymentHashes.set(params.txHash, nowMs);
      return {
        ok: true,
        sent: true,
        status: 'sent',
        channel: 'webhook',
        message: 'Payment submitted and notification dispatched.',
      };
    } catch {
      return {
        ok: false,
        sent: false,
        status: 'failed',
        channel: 'webhook',
        message: 'Payment submitted, but notification webhook was blocked or timed out.',
      };
    }
  }

  return {
    ok: true,
    sent: false,
    status: 'provider_not_configured',
    channel: 'none',
    message: 'Payment submitted securely for admin review. Configure RESEND_API_KEY or CONTACT_WEBHOOK_URL for email alerts.',
  };
}

export function sweepAgentShieldState(nowMs = Date.now()): { pruned: number } {
  let pruned = 0;
  for (const [uid, bucket] of scanRateBuckets) {
    if (nowMs - bucket.windowStartMs > 120_000) {
      scanRateBuckets.delete(uid);
      pruned += 1;
    }
  }
  for (const [hash, ts] of notifiedAgentPaymentHashes) {
    if (nowMs - ts > 24 * 60 * 60 * 1000) {
      notifiedAgentPaymentHashes.delete(hash);
      pruned += 1;
    }
  }
  for (const [nonce, exp] of consumedBillingReceiptNonces) {
    if (exp <= nowMs) {
      consumedBillingReceiptNonces.delete(nonce);
      pruned += 1;
    }
  }
  while (notifiedAgentPaymentHashes.size > MAX_NOTIFY_DEDUP) {
    const oldest = notifiedAgentPaymentHashes.keys().next().value;
    if (!oldest) break;
    notifiedAgentPaymentHashes.delete(oldest);
    pruned += 1;
  }
  return { pruned };
}

export function resetAgentShieldTestState(): void {
  scanRateBuckets.clear();
  notifiedAgentPaymentHashes.clear();
  consumedBillingReceiptNonces.clear();
  serverSubSnapshots.clear();
  serverAgentCounts.clear();
}
