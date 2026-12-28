export type WebGuardPlanId = 'free' | 'starter' | 'professional' | 'enterprise';

export type WebGuardBillingCycle = 'monthly' | 'yearly';

export type WebGuardSubscriptionStatus =
  | 'active'
  | 'trial_exhausted'
  | 'past_due'
  | 'canceled'
  | 'refunded';

export type WebGuardPaymentStatus =
  | 'pending_verification'
  | 'approved'
  | 'rejected'
  | 'refunded';

export type WebGuardVerdict = 'BLOCKED BY WAF (403)' | 'PASSED (200)';

export type WebGuardSeverity = 'critical' | 'high' | 'medium' | 'low';

export const WEBGUARD_YEARLY_DISCOUNT_RATIO = 0.2;

export const WEBGUARD_META = {
  id: 'webguard-ai',
  name: 'WebGuard AI',
  shortName: 'WebGuard AI',
  category: 'Web Application Protection',
  tagline:
    'Next-Gen AI Web Application Firewall (WAF), Malicious Request Defense & Intelligent Bot Mitigation.',
  description:
    'Built for website owners, SaaS founders, e-commerce businesses, and agencies seeking automated protection against OWASP Top 10 web attacks, SQLi/XSS payloads, DDoS spikes, and malicious scraper/credential-stuffing bots.',
  targetAudience: 'Websites · E-Commerce · SaaS APIs · Agencies · Edge WAF',
  disclaimer:
    'HTTP request inspection, OWASP Top 10 rule evaluation, bot traffic mitigation modeling, and domain onboarding config generation run deterministically inside this sandbox. Live DNS proxy routing, anycast DDoS scrubbing, and edge SSL provisioning apply once a domain points to your production WebGuard edge cluster.',
} as const;

export interface WebGuardPlanDefinition {
  id: WebGuardPlanId;
  name: string;
  target: string;
  monthlyPriceUsd: number;
  yearlyMonthlyPriceUsd: number;
  yearlyTotalUsd: number;
  maxDomains: number; // -1 = unlimited
  monthlyRequestLimit: number; // -1 = unlimited
  maxSeats: number; // -1 = unlimited
  isOneTimeTrial: boolean;
  mostPopular?: boolean;
  features: string[];
  limitations: string[];
  ctaLabel: string;
  secondaryCtaLabel?: string;
}

export const WEBGUARD_PLAN_ORDER: readonly WebGuardPlanId[] = [
  'free',
  'starter',
  'professional',
  'enterprise',
];

export const WEBGUARD_PLANS: Record<WebGuardPlanId, WebGuardPlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free',
    target: 'Solo founders protecting a single website or app',
    monthlyPriceUsd: 0,
    yearlyMonthlyPriceUsd: 0,
    yearlyTotalUsd: 0,
    maxDomains: 1,
    monthlyRequestLimit: 50000,
    maxSeats: 1,
    isOneTimeTrial: true,
    features: [
      'Core OWASP Top 10 WAF protection (SQLi & XSS blocking)',
      'Basic bot detection',
      'Live attack log viewer',
      'Interactive WAF sandbox',
    ],
    limitations: [
      'Standard rate limiting only',
      'No custom WAF rules',
      '24-hour log retention',
    ],
    ctaLabel: 'Start Free',
  },
  starter: {
    id: 'starter',
    name: 'Starter',
    target: 'Growing e-commerce stores & small SaaS apps',
    monthlyPriceUsd: 25,
    yearlyMonthlyPriceUsd: 20,
    yearlyTotalUsd: 240,
    maxDomains: 3,
    monthlyRequestLimit: 1000000,
    maxSeats: 2,
    isOneTimeTrial: false,
    features: [
      'Everything in Free',
      'Advanced Bot Traffic Analysis (scraper & brute-force blocking)',
      'Custom IP whitelist/blacklist & Geo-blocking',
      'Automated DDoS mitigation',
      '30-day audit logs',
      'Email support',
    ],
    limitations: ['Standard global edge nodes', 'No custom regex WAF rules'],
    ctaLabel: 'Subscribe Now',
  },
  professional: {
    id: 'professional',
    name: 'Professional',
    target: 'Production web apps, high-volume APIs & agencies',
    monthlyPriceUsd: 69,
    yearlyMonthlyPriceUsd: 55,
    yearlyTotalUsd: 660,
    maxDomains: 15,
    monthlyRequestLimit: 10000000,
    maxSeats: 10,
    isOneTimeTrial: false,
    mostPopular: true,
    features: [
      'Everything in Starter',
      'AI Behavioral Anomaly Detection (zero-day payload blocking)',
      'Custom WAF rule builder & API endpoint rate limiting',
      'Real-time Slack/Webhook & email attack alerts',
      '90-day forensic logs',
      'Priority chat & email support',
    ],
    limitations: ['Shared edge infrastructure (no dedicated static WAF IPs)'],
    ctaLabel: 'Subscribe Now',
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    target: 'Regulated enterprises needing dedicated clusters & SLAs',
    monthlyPriceUsd: 249,
    yearlyMonthlyPriceUsd: 199,
    yearlyTotalUsd: 2388,
    maxDomains: -1,
    monthlyRequestLimit: -1,
    maxSeats: -1,
    isOneTimeTrial: false,
    features: [
      'Everything in Professional',
      'Dedicated WAF edge cluster & static anycast IPs',
      'Custom PCI-DSS / SOC2 / ISO 27001 compliance reporting',
      'SIEM integration & automated virtual patching',
      '99.99% Uptime SLA & 24/7 dedicated security engineer',
    ],
    limitations: [],
    ctaLabel: 'Subscribe Now',
    secondaryCtaLabel: 'Contact Sales',
  },
};

export const WEBGUARD_AUDIT_EVENTS = [
  'webguard_request_inspected',
  'webguard_domain_onboarded',
  'webguard_domain_removed',
  'webguard_ip_banned',
  'webguard_ip_whitelisted',
  'webguard_rule_toggled',
  'webguard_free_trial_claimed',
  'webguard_payment_submitted',
  'webguard_payment_approved',
  'webguard_payment_rejected',
  'webguard_payment_refunded',
  'webguard_subscription_updated',
] as const;

export type WebGuardAuditEventType = (typeof WEBGUARD_AUDIT_EVENTS)[number];

export interface WebGuardAuditLogEntry {
  id: string;
  ownerId: string;
  actorEmail: string;
  eventType: WebGuardAuditEventType;
  targetResource: string;
  details: string;
  createdAtIso: string;
}

export function getWebGuardAmountUsd(
  planId: Exclude<WebGuardPlanId, 'free'>,
  billingCycle: WebGuardBillingCycle,
): number {
  const plan = WEBGUARD_PLANS[planId];
  return billingCycle === 'yearly' ? plan.yearlyTotalUsd : plan.monthlyPriceUsd;
}

export function formatWebGuardLimit(value: number, singular: string, plural: string): string {
  if (value < 0) return `Unlimited ${plural}`;
  return `${value.toLocaleString()} ${value === 1 ? singular : plural}`;
}

export function formatRequestVolume(value: number): string {
  if (value < 0) return 'Unlimited';
  if (value >= 1_000_000) {
    const m = value / 1_000_000;
    return `${Number.isInteger(m) ? m : m.toFixed(1)}M`;
  }
  if (value >= 1_000) {
    return `${Math.round(value / 1_000)}K`;
  }
  return String(value);
}

// ---------- Domain Validation & Onboarding Snippets ----------

const DOMAIN_PATTERN = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;

export function normalizeDomainInput(raw: string): string {
  return (raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '')
    .replace(/\.$/, '');
}

export function isValidDomainName(raw: string): boolean {
  const clean = normalizeDomainInput(raw);
  if (!clean || clean.length > 253) return false;
  if (
    clean === 'localhost' ||
    clean.endsWith('.local') ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)
  ) {
    return false;
  }
  return DOMAIN_PATTERN.test(clean);
}

export interface WebGuardIntegrationSnippets {
  domain: string;
  cnameTarget: string;
  verificationRecord: string;
  dnsCname: string;
  nginxConfig: string;
  cloudflareSnippet: string;
}

export function buildWafIntegrationSnippets(rawDomain: string): WebGuardIntegrationSnippets {
  const domain = isValidDomainName(rawDomain)
    ? normalizeDomainInput(rawDomain)
    : 'app.example.com';
  const slug = domain.replace(/[^a-z0-9-]/g, '-');
  const cnameTarget = `${slug}.edge.webguard.cyberguard.ai`;
  const verificationRecord = `wg-verify-${slug.slice(0, 18)}`;

  const dnsCname = `Type: CNAME
Name: ${domain}
Target: ${cnameTarget}
Proxy / TTL: Auto (300s)

Type: TXT
Name: _webguard.${domain}
Value: "${verificationRecord}"`;

  const nginxConfig = `server {
  listen 443 ssl http2;
  server_name ${domain};

  # Forward origin requests via WebGuard AI Reverse Proxy
  location / {
    proxy_pass https://origin-${slug}.internal:8443;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-WebGuard-Domain "${domain}";
    proxy_set_header X-WebGuard-Verify "${verificationRecord}";
  }
}`;

  const cloudflareSnippet = `export default {
  async fetch(request) {
    const url = new URL(request.url);
    url.hostname = "${cnameTarget}";
    const headers = new Headers(request.headers);
    headers.set("X-WebGuard-Host", "${domain}");
    headers.set("X-WebGuard-Origin-Token", "wg-edge-token-set-in-secret-store");
    return fetch(new Request(url.toString(), {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
    }));
  },
};`;

  return {
    domain,
    cnameTarget,
    verificationRecord,
    dnsCname,
    nginxConfig,
    cloudflareSnippet,
  };
}

// ---------- Mitigation Rule Controls ----------

export interface WebGuardMitigationRules {
  jsChallenge: boolean;
  rateLimiting: boolean;
  geoBlocking: boolean;
  blockedCountries: string[];
  bannedIps: string[];
  whitelistedIps: string[];
}

export function createDefaultWebGuardRules(): WebGuardMitigationRules {
  return {
    jsChallenge: true,
    rateLimiting: true,
    geoBlocking: false,
    blockedCountries: ['RU', 'KP', 'IR'],
    bannedIps: ['185.220.101.42'],
    whitelistedIps: ['203.0.113.10'],
  };
}

// ---------- Live HTTP WAF Inspector ----------

export interface WebGuardHttpRequestInput {
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  queryOrHeaders: string;
  body: string;
  sourceIp: string;
  geoCountry: string;
  userAgent?: string;
}

export interface WebGuardInspectionResult {
  verdict: WebGuardVerdict;
  statusCode: 200 | 403;
  owaspRule: string;
  attackVector: string;
  severity: WebGuardSeverity;
  latencyMs: number;
  attackerIp: string;
  geoCountry: string;
  geoLabel: string;
  geoCoords: [number, number];
  matchedSignature: string | null;
  explanation: string;
  inspectedAtIso: string;
}

export const WEBGUARD_GEO_LOCATIONS: Record<
  string,
  { label: string; coords: [number, number] }
> = {
  US: { label: 'United States', coords: [-98.57, 39.82] },
  DE: { label: 'Germany', coords: [10.45, 51.16] },
  GB: { label: 'United Kingdom', coords: [-3.43, 55.37] },
  CN: { label: 'China', coords: [104.19, 35.86] },
  RU: { label: 'Russia', coords: [60.6, 56.83] },
  NL: { label: 'Netherlands', coords: [5.29, 52.13] },
  BR: { label: 'Brazil', coords: [-51.92, -14.23] },
  SG: { label: 'Singapore', coords: [103.82, 1.35] },
  KP: { label: 'North Korea', coords: [127.51, 40.33] },
  IR: { label: 'Iran', coords: [53.68, 32.42] },
  IN: { label: 'India', coords: [78.96, 20.59] },
};

interface WafSignature {
  owaspRule: string;
  attackVector: string;
  severity: WebGuardSeverity;
  pattern: RegExp;
  label: string;
  explanation: string;
}

const WAF_SIGNATURES: readonly WafSignature[] = [
  {
    owaspRule: 'OWASP A03:2021 — SQL Injection (CRS-942100)',
    attackVector: 'SQL Injection',
    severity: 'critical',
    label: 'SQLi tautology / query manipulation',
    pattern:
      /(?:'\s*or\s+['"]?\d+['"]?\s*=\s*['"]?\d+|'\s*or\s+1\s*=\s*1|\bunion\s+(?:all\s+)?select\b|;\s*drop\s+table\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|--\s*$|\bor\s+true\b)/i,
    explanation:
      'Detected SQL syntax override or tautology injection designed to bypass authentication or exfiltrate database rows.',
  },
  {
    owaspRule: 'OWASP A03:2021 — Cross-Site Scripting (CRS-941100)',
    attackVector: 'Cross-Site Scripting (XSS)',
    severity: 'high',
    label: 'HTML / JavaScript payload injection',
    pattern:
      /(?:<\s*script\b|javascript\s*:|on(?:error|load|click|mouseover|focus)\s*=|<\s*(?:svg|img|iframe)\b[^>]*on\w+=|document\.cookie)/i,
    explanation:
      'Detected active client-side script execution payload capable of stealing session tokens or hijacking browser views.',
  },
  {
    owaspRule: 'OWASP A01:2021 — Path Traversal / LFI (CRS-930100)',
    attackVector: 'Path Traversal',
    severity: 'critical',
    label: 'Directory escape / sensitive file probe',
    pattern:
      /(?:\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\\|\/etc\/passwd|\/etc\/shadow|boot\.ini|win\.ini|\/proc\/self\/environ)/i,
    explanation:
      'Blocked relative directory escape sequence attempting to read protected server filesystem files.',
  },
  {
    owaspRule: 'OWASP A03:2021 — OS Command Injection (CRS-932100)',
    attackVector: 'Command Injection',
    severity: 'critical',
    label: 'Shell metacharacter / command chaining',
    pattern: /(?:;\s*(?:cat|ls|id|whoami|curl|wget|nc)\b|\|\s*(?:sh|bash|whoami|id)\b|\$\([^)]+\)|`[^`]+`)/i,
    explanation:
      'Detected shell metacharacter chaining attempting arbitrary remote command execution on the origin server.',
  },
  {
    owaspRule: 'OWASP A10:2021 — SSRF Protection (CRS-934100)',
    attackVector: 'SSRF Probe',
    severity: 'high',
    label: 'Internal metadata / loopback target',
    pattern: /(?:169\.254\.169\.254|metadata\.google\.internal|https?:\/\/(?:127\.0\.0\.1|localhost|0\.0\.0\.0)\b)/i,
    explanation:
      'Blocked request referencing cloud metadata or internal loopback addresses to prevent server-side request forgery.',
  },
  {
    owaspRule: 'OWASP A07:2021 — Malicious Scanner / Bot UA (CRS-913100)',
    attackVector: 'Credential Stuffing / Scanner Bot',
    severity: 'medium',
    label: 'Automated offensive scanner signature',
    pattern: /\b(?:sqlmap|nikto|hydra|dirbuster|masscan|acunetix|nuclei|python-urllib\/bot)\b/i,
    explanation:
      'Identified automated exploitation or vulnerability scanner signature in request headers or User-Agent.',
  },
];

function safeDecode(input: string): string {
  try {
    return decodeURIComponent(input.replace(/\+/g, ' '));
  } catch {
    return input;
  }
}

export function inspectHttpRequestWithWaf(
  req: WebGuardHttpRequestInput,
  rules: WebGuardMitigationRules = createDefaultWebGuardRules(),
): WebGuardInspectionResult {
  const start =
    typeof performance !== 'undefined' && typeof performance.now === 'function'
      ? performance.now()
      : Date.now();

  const sourceIp = (req.sourceIp || '198.51.100.24').trim().slice(0, 64);
  const geoCode = (req.geoCountry || 'US').toUpperCase();
  const geo = WEBGUARD_GEO_LOCATIONS[geoCode] || WEBGUARD_GEO_LOCATIONS.US;
  const combinedRaw = [
    req.method,
    req.path || '/',
    req.queryOrHeaders || '',
    req.body || '',
    req.userAgent || '',
  ]
    .join('\n')
    .slice(0, 12000);
  const combinedDecoded = safeDecode(combinedRaw);

  const isWhitelisted = rules.whitelistedIps.includes(sourceIp);
  const isBanned = rules.bannedIps.includes(sourceIp);
  const isGeoBlocked =
    rules.geoBlocking &&
    rules.blockedCountries.map((c) => c.toUpperCase()).includes(geoCode);

  const finish = (
    payload: Omit<
      WebGuardInspectionResult,
      'latencyMs' | 'attackerIp' | 'geoCountry' | 'geoLabel' | 'geoCoords' | 'inspectedAtIso'
    >,
  ): WebGuardInspectionResult => {
    const elapsed =
      (typeof performance !== 'undefined' && typeof performance.now === 'function'
        ? performance.now()
        : Date.now()) - start;
    return {
      ...payload,
      latencyMs: Math.max(1.2, Number((elapsed + 3.4).toFixed(1))),
      attackerIp: sourceIp,
      geoCountry: geoCode,
      geoLabel: geo.label,
      geoCoords: geo.coords,
      inspectedAtIso: new Date().toISOString(),
    };
  };

  if (isWhitelisted) {
    return finish({
      verdict: 'PASSED (200)',
      statusCode: 200,
      owaspRule: 'Allowlist Override (IP Trusted)',
      attackVector: 'Trusted Traffic',
      severity: 'low',
      matchedSignature: null,
      explanation: `IP ${sourceIp} is explicitly whitelisted and bypassed WAF blocking rules.`,
    });
  }

  if (isBanned) {
    return finish({
      verdict: 'BLOCKED BY WAF (403)',
      statusCode: 403,
      owaspRule: 'Custom IP Blacklist Rule (WAF-IP-DENY)',
      attackVector: 'Banned IP Access',
      severity: 'high',
      matchedSignature: sourceIp,
      explanation: `Source IP ${sourceIp} is present on your active IP blocklist and was dropped at the edge.`,
    });
  }

  if (isGeoBlocked) {
    return finish({
      verdict: 'BLOCKED BY WAF (403)',
      statusCode: 403,
      owaspRule: `Geo-Blocking Policy (GEO-${geoCode})`,
      attackVector: 'Geo-Blocked Region',
      severity: 'medium',
      matchedSignature: geoCode,
      explanation: `Traffic originating from ${geo.label} (${geoCode}) is blocked by your active Geo-Blocking toggle.`,
    });
  }

  for (const sig of WAF_SIGNATURES) {
    if (sig.pattern.test(combinedRaw) || sig.pattern.test(combinedDecoded)) {
      return finish({
        verdict: 'BLOCKED BY WAF (403)',
        statusCode: 403,
        owaspRule: sig.owaspRule,
        attackVector: sig.attackVector,
        severity: sig.severity,
        matchedSignature: sig.label,
        explanation: sig.explanation,
      });
    }
  }

  return finish({
    verdict: 'PASSED (200)',
    statusCode: 200,
    owaspRule: 'None — Clean Request',
    attackVector: 'Legitimate Traffic',
    severity: 'low',
    matchedSignature: null,
    explanation:
      'No OWASP Top 10 injection, path traversal, SSRF, or offensive bot signatures detected. Forwarded to origin.',
  });
}

// ---------- Sandbox Preset HTTP Requests ----------

export interface WebGuardHttpPreset {
  id: string;
  label: string;
  tone: 'danger' | 'safe';
  request: WebGuardHttpRequestInput;
}

export const WEBGUARD_HTTP_PRESETS: readonly WebGuardHttpPreset[] = [
  {
    id: 'sqli',
    label: "SQL Injection (' OR 1=1--)",
    tone: 'danger',
    request: {
      method: 'POST',
      path: '/api/v1/auth/login',
      queryOrHeaders: 'Content-Type: application/json\nUser-Agent: Mozilla/5.0',
      body: `{"email":"admin@store.io' OR 1=1--","password":"x"}`,
      sourceIp: '185.220.101.42',
      geoCountry: 'RU',
    },
  },
  {
    id: 'xss',
    label: 'Cross-Site Scripting (<script>alert(1)</script>)',
    tone: 'danger',
    request: {
      method: 'GET',
      path: '/search',
      queryOrHeaders: 'q=<script>alert(1)</script>&sort=asc',
      body: '',
      sourceIp: '91.198.174.192',
      geoCountry: 'NL',
    },
  },
  {
    id: 'traversal',
    label: 'Path Traversal (../../etc/passwd)',
    tone: 'danger',
    request: {
      method: 'GET',
      path: '/static/assets/../../../../etc/passwd',
      queryOrHeaders: 'Accept: text/plain\nUser-Agent: curl/8.4.0',
      body: '',
      sourceIp: '103.21.244.18',
      geoCountry: 'CN',
    },
  },
  {
    id: 'safe_checkout',
    label: 'Legitimate Checkout POST Request',
    tone: 'safe',
    request: {
      method: 'POST',
      path: '/api/v1/checkout/orders',
      queryOrHeaders: 'Content-Type: application/json\nUser-Agent: Mozilla/5.0 Chrome/131',
      body: '{"cartId":"cart_98a21","currency":"USD","items":2,"coupon":"SPRING10"}',
      sourceIp: '198.51.100.24',
      geoCountry: 'US',
    },
  },
];

// ---------- Bot Traffic Analysis Series ----------

export interface WebGuardTrafficPoint {
  time: string;
  humanUsers: number;
  goodBots: number;
  maliciousBots: number;
}

const BASE_TRAFFIC: readonly WebGuardTrafficPoint[] = [
  { time: '00:00', humanUsers: 420, goodBots: 95, maliciousBots: 280 },
  { time: '03:00', humanUsers: 310, goodBots: 110, maliciousBots: 340 },
  { time: '06:00', humanUsers: 560, goodBots: 130, maliciousBots: 260 },
  { time: '09:00', humanUsers: 1180, goodBots: 165, maliciousBots: 410 },
  { time: '12:00', humanUsers: 1520, goodBots: 190, maliciousBots: 520 },
  { time: '15:00', humanUsers: 1410, goodBots: 175, maliciousBots: 470 },
  { time: '18:00', humanUsers: 1290, goodBots: 150, maliciousBots: 390 },
  { time: '21:00', humanUsers: 880, goodBots: 120, maliciousBots: 310 },
];

export function buildBotTrafficSeries(rules: WebGuardMitigationRules): {
  points: WebGuardTrafficPoint[];
  mitigationRatePct: number;
  totalHumans: number;
  totalGoodBots: number;
  totalMaliciousRaw: number;
  totalMaliciousBlocked: number;
} {
  let factor = 1;
  if (rules.jsChallenge) factor *= 0.48;
  if (rules.rateLimiting) factor *= 0.56;
  if (rules.geoBlocking) factor *= 0.68;

  const points = BASE_TRAFFIC.map((pt) => ({
    time: pt.time,
    humanUsers: pt.humanUsers,
    goodBots: pt.goodBots,
    maliciousBots: Math.max(12, Math.round(pt.maliciousBots * factor)),
  }));

  const totalHumans = BASE_TRAFFIC.reduce((s, p) => s + p.humanUsers, 0);
  const totalGoodBots = BASE_TRAFFIC.reduce((s, p) => s + p.goodBots, 0);
  const totalMaliciousRaw = BASE_TRAFFIC.reduce((s, p) => s + p.maliciousBots, 0);
  const totalMaliciousRemaining = points.reduce((s, p) => s + p.maliciousBots, 0);
  const totalMaliciousBlocked = Math.max(0, totalMaliciousRaw - totalMaliciousRemaining);
  const mitigationRatePct = Math.round((totalMaliciousBlocked / totalMaliciousRaw) * 100);

  return {
    points,
    mitigationRatePct,
    totalHumans,
    totalGoodBots,
    totalMaliciousRaw,
    totalMaliciousBlocked,
  };
}

// ---------- Live Attack Feed Seed ----------

export interface WebGuardAttackEvent {
  id: string;
  ip: string;
  geoCountry: string;
  geoLabel: string;
  coords: [number, number];
  vector: string;
  owaspRule: string;
  endpoint: string;
  severity: WebGuardSeverity;
  verdict: WebGuardVerdict;
  timeLabel: string;
}

export const WEBGUARD_SEED_ATTACK_FEED: readonly WebGuardAttackEvent[] = [
  {
    id: 'wg-evt-1',
    ip: '185.220.101.42',
    geoCountry: 'RU',
    geoLabel: 'Russia',
    coords: [60.6, 56.83],
    vector: 'SQL Injection',
    owaspRule: 'CRS-942100',
    endpoint: '/api/v1/auth/login',
    severity: 'critical',
    verdict: 'BLOCKED BY WAF (403)',
    timeLabel: '2s ago',
  },
  {
    id: 'wg-evt-2',
    ip: '91.198.174.192',
    geoCountry: 'NL',
    geoLabel: 'Netherlands',
    coords: [5.29, 52.13],
    vector: 'Cross-Site Scripting (XSS)',
    owaspRule: 'CRS-941100',
    endpoint: '/search?q=<script>',
    severity: 'high',
    verdict: 'BLOCKED BY WAF (403)',
    timeLabel: '11s ago',
  },
  {
    id: 'wg-evt-3',
    ip: '103.21.244.18',
    geoCountry: 'CN',
    geoLabel: 'China',
    coords: [104.19, 35.86],
    vector: 'Path Traversal',
    owaspRule: 'CRS-930100',
    endpoint: '/static/../../etc/passwd',
    severity: 'critical',
    verdict: 'BLOCKED BY WAF (403)',
    timeLabel: '28s ago',
  },
  {
    id: 'wg-evt-4',
    ip: '177.54.142.88',
    geoCountry: 'BR',
    geoLabel: 'Brazil',
    coords: [-51.92, -14.23],
    vector: 'Credential Stuffing Bot',
    owaspRule: 'CRS-913100',
    endpoint: '/oauth/token',
    severity: 'medium',
    verdict: 'BLOCKED BY WAF (403)',
    timeLabel: '46s ago',
  },
  {
    id: 'wg-evt-5',
    ip: '45.148.10.211',
    geoCountry: 'DE',
    geoLabel: 'Germany',
    coords: [10.45, 51.16],
    vector: 'SSRF Probe',
    owaspRule: 'CRS-934100',
    endpoint: '/api/webhooks/preview',
    severity: 'high',
    verdict: 'BLOCKED BY WAF (403)',
    timeLabel: '1m ago',
  },
  {
    id: 'wg-evt-6',
    ip: '104.28.195.14',
    geoCountry: 'SG',
    geoLabel: 'Singapore',
    coords: [103.82, 1.35],
    vector: 'API Scraper Burst',
    owaspRule: 'BOT-RATE-LIMIT',
    endpoint: '/api/v2/catalog',
    severity: 'medium',
    verdict: 'BLOCKED BY WAF (403)',
    timeLabel: '2m ago',
  },
];
