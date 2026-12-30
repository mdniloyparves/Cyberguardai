export type BotBlockerPlanId = 'free' | 'starter' | 'professional' | 'enterprise';

export type BotBlockerBillingCycle = 'monthly' | 'yearly';

export type BotBlockerSubscriptionStatus =
  | 'active'
  | 'trial_exhausted'
  | 'past_due'
  | 'canceled'
  | 'refunded';

export type BotBlockerPaymentStatus =
  | 'pending_verification'
  | 'approved'
  | 'rejected'
  | 'refunded';

export type BotBlockerBotType =
  | 'Credential Stuffing'
  | 'Scraper Bot'
  | 'Carding Bot'
  | 'DDoS Flood'
  | 'Headless Browser';

export type BotBlockerAction = 'Blocked' | 'Challenged' | 'Rate-Limited';

export const BOTBLOCKER_YEARLY_DISCOUNT_RATIO = 0.2;

export const BOTBLOCKER_META = {
  id: 'botblocker-ai',
  name: 'BotBlocker AI',
  shortName: 'BotBlocker AI',
  category: 'AI Bot Mitigation & Traffic Defense',
  tagline:
    'Stop credential stuffing, scraper bots, checkout carding, and DDoS floods in real time without slowing down real users.',
  description:
    'Protect logins, payment checkouts, and APIs with behavioral AI fingerprinting, automated JS challenges, adaptive rate limiting, and a 1-click JavaScript integration snippet.',
  targetAudience: 'E-Commerce · Fintech · SaaS Logins · APIs · Enterprises',
  disclaimer:
    'Live bot traffic graphs, attack simulations (e.g., 5,000 Credential Stuffing requests), IP blocking actions, and JavaScript sensor snippet generation run deterministically inside this interactive sandbox. Real edge filtering starts once your site embeds the snippet and routes traffic through your production CyberGuard edge key.',
} as const;

export interface BotBlockerPlanDefinition {
  id: BotBlockerPlanId;
  name: string;
  target: string;
  monthlyPriceUsd: number;
  yearlyMonthlyPriceUsd: number;
  yearlyTotalUsd: number;
  monthlyRequestLimit: number; // -1 = unlimited
  maxDomains: number; // -1 = unlimited
  isOneTimeTrial: boolean;
  mostPopular?: boolean;
  features: string[];
  ctaLabel: string;
  secondaryCtaLabel?: string;
}

export const BOTBLOCKER_PLAN_ORDER: readonly BotBlockerPlanId[] = [
  'free',
  'starter',
  'professional',
  'enterprise',
];

export const BOTBLOCKER_PLANS: Record<BotBlockerPlanId, BotBlockerPlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free',
    target: 'Personal sites & early projects',
    monthlyPriceUsd: 0,
    yearlyMonthlyPriceUsd: 0,
    yearlyTotalUsd: 0,
    monthlyRequestLimit: 1000,
    maxDomains: 1,
    isOneTimeTrial: true,
    features: [
      'Up to 1,000 requests/month',
      '1 Protected Domain',
      'Basic Bad-Bot & Scraper Blocking',
      'Community Support',
    ],
    ctaLabel: 'Start Free',
  },
  starter: {
    id: 'starter',
    name: 'Starter',
    target: 'Growing storefronts & login portals',
    monthlyPriceUsd: 29,
    yearlyMonthlyPriceUsd: 23,
    yearlyTotalUsd: 276,
    monthlyRequestLimit: 250000,
    maxDomains: 3,
    isOneTimeTrial: false,
    features: [
      'Up to 250,000 requests/month',
      'Up to 3 Protected Domains',
      'Login & Credential Stuffing Protection',
      'Real-time Threat Logs (7-day retention)',
      'Email Support',
    ],
    ctaLabel: 'Subscribe',
  },
  professional: {
    id: 'professional',
    name: 'Professional',
    target: 'High-traffic SaaS, checkout & API teams',
    monthlyPriceUsd: 99,
    yearlyMonthlyPriceUsd: 79,
    yearlyTotalUsd: 948,
    monthlyRequestLimit: 2000000,
    maxDomains: 15,
    isOneTimeTrial: false,
    mostPopular: true,
    features: [
      'Up to 2,000,000 requests/month',
      'Up to 15 Protected Domains',
      'AI Behavioral Fingerprinting & Payment Shield',
      'Custom Firewall Rules & Webhook Alerts',
      'Priority 24/7 Support',
    ],
    ctaLabel: 'Subscribe',
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    target: 'Global brands needing dedicated edge SLAs',
    monthlyPriceUsd: 299,
    yearlyMonthlyPriceUsd: 239,
    yearlyTotalUsd: 2868,
    monthlyRequestLimit: -1,
    maxDomains: -1,
    isOneTimeTrial: false,
    features: [
      'Unlimited Requests & Domains',
      'Dedicated Edge DDoS & Zero-Day Bot Mitigation',
      'Custom API Rate-Limiting & SIEM Integration',
      'Dedicated Security Engineer & SLA',
    ],
    ctaLabel: 'Subscribe',
    secondaryCtaLabel: 'Contact Sales',
  },
};

export const BOTBLOCKER_AUDIT_EVENTS = [
  'botblocker_rule_toggled',
  'botblocker_custom_rule_saved',
  'botblocker_custom_rule_deleted',
  'botblocker_webhook_saved',
  'botblocker_webhook_dispatched',
  'botblocker_api_key_generated',
  'botblocker_api_key_revoked',
  'botblocker_attack_simulated',
  'botblocker_report_exported',
  'botblocker_free_trial_claimed',
  'botblocker_payment_submitted',
  'botblocker_payment_approved',
  'botblocker_payment_rejected',
  'botblocker_payment_refunded',
  'botblocker_subscription_updated',
] as const;

export type BotBlockerAuditEventType = (typeof BOTBLOCKER_AUDIT_EVENTS)[number];

export interface BotBlockerAuditLogEntry {
  id: string;
  ownerId: string;
  actorEmail: string;
  eventType: BotBlockerAuditEventType;
  targetResource: string;
  details: string;
  createdAtIso: string;
}

export function getBotBlockerAmountUsd(
  planId: Exclude<BotBlockerPlanId, 'free'>,
  billingCycle: BotBlockerBillingCycle,
): number {
  const plan = BOTBLOCKER_PLANS[planId];
  return billingCycle === 'yearly' ? plan.yearlyTotalUsd : plan.monthlyPriceUsd;
}

export function formatBotBlockerRequestLimit(limit: number): string {
  if (limit < 0) return 'Unlimited requests/mo';
  if (limit >= 1_000_000) return `${limit / 1_000_000}M requests/mo`;
  return `${limit.toLocaleString()} requests/mo`;
}

export function formatBotBlockerDomainLimit(maxDomains: number): string {
  if (maxDomains < 0) return 'Unlimited domains';
  return `${maxDomains} ${maxDomains === 1 ? 'domain' : 'domains'}`;
}

// ---------- AI Behavioral Rules Engine ----------

export interface BotBlockerRules {
  credentialStuffingShield: boolean;
  paymentCardingShield: boolean;
  antiScrapingLimiter: boolean;
  headlessFingerprintDetection: boolean;
}

export function createDefaultBotBlockerRules(): BotBlockerRules {
  return {
    credentialStuffingShield: true,
    paymentCardingShield: true,
    antiScrapingLimiter: true,
    headlessFingerprintDetection: true,
  };
}

export interface BotBlockerRuleMeta {
  key: keyof BotBlockerRules;
  title: string;
  description: string;
  protectsAgainst: BotBlockerBotType;
}

export const BOTBLOCKER_RULE_CATALOG: readonly BotBlockerRuleMeta[] = [
  {
    key: 'credentialStuffingShield',
    title: 'Login & Credential Stuffing Shield',
    description:
      'Blocks automated password-spraying and leaked-credential replay spikes targeting /login and /oauth endpoints.',
    protectsAgainst: 'Credential Stuffing',
  },
  {
    key: 'paymentCardingShield',
    title: 'Payment Gateway & Checkout Carding Protection',
    description:
      'Detects BIN cycling, rapid card-testing bursts, and headless checkout scripts before processor fees trigger.',
    protectsAgainst: 'Carding Bot',
  },
  {
    key: 'antiScrapingLimiter',
    title: 'Anti-Scraping & API Rate Limiter',
    description:
      'Throttles aggressive price scrapers, catalog harvesters, and high-velocity JSON API crawlers.',
    protectsAgainst: 'Scraper Bot',
  },
  {
    key: 'headlessFingerprintDetection',
    title: 'Headless Browser & Fingerprint Detection',
    description:
      'Flags Puppeteer, Playwright, Selenium WebDriver, and spoofed TLS/JA3 signatures in milliseconds.',
    protectsAgainst: 'Headless Browser',
  },
];

// ---------- Threat Intelligence & IP Blocking Feed ----------

export interface BotBlockerThreatRow {
  id: string;
  ip: string;
  countryCode: string;
  countryFlag: string;
  countryName: string;
  botType: BotBlockerBotType;
  threatScore: number; // 0-100
  action: BotBlockerAction;
  endpoint: string;
  requestsBlocked: number;
  timeLabel: string;
}

export const BOTBLOCKER_SEED_THREATS: readonly BotBlockerThreatRow[] = [
  {
    id: 'bb-ip-1',
    ip: '185.220.101.47',
    countryCode: 'DE',
    countryFlag: '🇩🇪',
    countryName: 'Germany',
    botType: 'Credential Stuffing',
    threatScore: 96,
    action: 'Blocked',
    endpoint: '/api/v1/auth/login',
    requestsBlocked: 1420,
    timeLabel: '12s ago',
  },
  {
    id: 'bb-ip-2',
    ip: '45.142.212.61',
    countryCode: 'RU',
    countryFlag: '🇷🇺',
    countryName: 'Russia',
    botType: 'Carding Bot',
    threatScore: 94,
    action: 'Blocked',
    endpoint: '/checkout/charge',
    requestsBlocked: 618,
    timeLabel: '38s ago',
  },
  {
    id: 'bb-ip-3',
    ip: '103.21.244.88',
    countryCode: 'CN',
    countryFlag: '🇨🇳',
    countryName: 'China',
    botType: 'Scraper Bot',
    threatScore: 78,
    action: 'Rate-Limited',
    endpoint: '/api/catalog/products',
    requestsBlocked: 2340,
    timeLabel: '1m ago',
  },
  {
    id: 'bb-ip-4',
    ip: '91.198.174.19',
    countryCode: 'NL',
    countryFlag: '🇳🇱',
    countryName: 'Netherlands',
    botType: 'Headless Browser',
    threatScore: 84,
    action: 'Challenged',
    endpoint: '/account/signup',
    requestsBlocked: 392,
    timeLabel: '2m ago',
  },
  {
    id: 'bb-ip-5',
    ip: '179.43.175.114',
    countryCode: 'BR',
    countryFlag: '🇧🇷',
    countryName: 'Brazil',
    botType: 'DDoS Flood',
    threatScore: 98,
    action: 'Blocked',
    endpoint: '/search',
    requestsBlocked: 8450,
    timeLabel: '4m ago',
  },
  {
    id: 'bb-ip-6',
    ip: '198.54.117.203',
    countryCode: 'US',
    countryFlag: '🇺🇸',
    countryName: 'United States',
    botType: 'Scraper Bot',
    threatScore: 71,
    action: 'Challenged',
    endpoint: '/pricing',
    requestsBlocked: 510,
    timeLabel: '6m ago',
  },
];

// ---------- Live Bot Traffic Series ----------

export interface BotBlockerTrafficPoint {
  time: string;
  human: number;
  credentialStuffing: number;
  scrapers: number;
  carding: number;
  ddos: number;
  totalBots: number;
}

export function createInitialTrafficSeries(): BotBlockerTrafficPoint[] {
  const base = [
    { time: '00:00', human: 320, credentialStuffing: 45, scrapers: 88, carding: 12, ddos: 18 },
    { time: '04:00', human: 240, credentialStuffing: 62, scrapers: 112, carding: 18, ddos: 24 },
    { time: '08:00', human: 690, credentialStuffing: 84, scrapers: 134, carding: 22, ddos: 30 },
    { time: '12:00', human: 1120, credentialStuffing: 118, scrapers: 168, carding: 35, ddos: 42 },
    { time: '16:00', human: 1240, credentialStuffing: 96, scrapers: 152, carding: 28, ddos: 36 },
    { time: '20:00', human: 910, credentialStuffing: 74, scrapers: 119, carding: 19, ddos: 26 },
  ];
  return base.map((p) => ({
    ...p,
    totalBots: p.credentialStuffing + p.scrapers + p.carding + p.ddos,
  }));
}

export interface BotAttackPreset {
  id: string;
  label: string;
  botType: BotBlockerBotType;
  requestCount: number;
  endpoint: string;
  ip: string;
  countryCode: string;
  countryFlag: string;
  countryName: string;
  threatScore: number;
  requiredRule: keyof BotBlockerRules;
}

export const BOTBLOCKER_ATTACK_PRESETS: readonly BotAttackPreset[] = [
  {
    id: 'cred_5k',
    label: 'Simulate Bot Attack (5,000 Credential Stuffing)',
    botType: 'Credential Stuffing',
    requestCount: 5000,
    endpoint: '/api/v1/auth/login',
    ip: '194.26.135.82',
    countryCode: 'NL',
    countryFlag: '🇳🇱',
    countryName: 'Netherlands',
    threatScore: 97,
    requiredRule: 'credentialStuffingShield',
  },
  {
    id: 'carding_1200',
    label: 'Checkout Carding Burst (1,200 req)',
    botType: 'Carding Bot',
    requestCount: 1200,
    endpoint: '/checkout/charge',
    ip: '45.155.205.33',
    countryCode: 'RU',
    countryFlag: '🇷🇺',
    countryName: 'Russia',
    threatScore: 95,
    requiredRule: 'paymentCardingShield',
  },
  {
    id: 'scraper_3500',
    label: 'Price Scraper Swarm (3,500 req)',
    botType: 'Scraper Bot',
    requestCount: 3500,
    endpoint: '/api/catalog/products',
    ip: '103.85.24.119',
    countryCode: 'SG',
    countryFlag: '🇸🇬',
    countryName: 'Singapore',
    threatScore: 81,
    requiredRule: 'antiScrapingLimiter',
  },
  {
    id: 'ddos_10k',
    label: 'Layer-7 DDoS Spike (10,000 req)',
    botType: 'DDoS Flood',
    requestCount: 10000,
    endpoint: '/api/v1/search',
    ip: '179.43.133.241',
    countryCode: 'BR',
    countryFlag: '🇧🇷',
    countryName: 'Brazil',
    threatScore: 99,
    requiredRule: 'headlessFingerprintDetection',
  },
];

export function evaluateSimulatedAttack(
  preset: BotAttackPreset,
  rules: BotBlockerRules,
): {
  blockedCount: number;
  challengedCount: number;
  rateLimitedCount: number;
  passedCount: number;
  primaryAction: BotBlockerAction;
  effectiveScore: number;
} {
  const ruleActive = rules[preset.requiredRule];
  const activeRuleCount = Object.values(rules).filter(Boolean).length;

  if (ruleActive) {
    const blockedPct = preset.botType === 'Scraper Bot' ? 0.62 : 0.91;
    const challengedPct = preset.botType === 'Scraper Bot' ? 0.24 : 0.06;
    const rateLimitedPct = preset.botType === 'Scraper Bot' ? 0.13 : 0.025;
    const blockedCount = Math.round(preset.requestCount * blockedPct);
    const challengedCount = Math.round(preset.requestCount * challengedPct);
    const rateLimitedCount = Math.round(preset.requestCount * rateLimitedPct);
    const passedCount = Math.max(0, preset.requestCount - blockedCount - challengedCount - rateLimitedCount);
    return {
      blockedCount,
      challengedCount,
      rateLimitedCount,
      passedCount,
      primaryAction: preset.botType === 'Scraper Bot' ? 'Rate-Limited' : 'Blocked',
      effectiveScore: preset.threatScore,
    };
  }

  // Fallback partial mitigation if rule is toggled off
  const partialRatio = Math.max(0.08, activeRuleCount * 0.14);
  const challengedCount = Math.round(preset.requestCount * partialRatio);
  const rateLimitedCount = Math.round(preset.requestCount * 0.08);
  const blockedCount = 0;
  const passedCount = Math.max(0, preset.requestCount - challengedCount - rateLimitedCount);
  return {
    blockedCount,
    challengedCount,
    rateLimitedCount,
    passedCount,
    primaryAction: 'Challenged',
    effectiveScore: Math.max(35, preset.threatScore - 18),
  };
}

// ---------- Integration Snippet & Key Prefix Helpers ----------

export function generateBotBlockerKeyPrefix(rawKey: string): string {
  const clean = (rawKey || '').trim();
  if (clean.length <= 16) return `${clean.slice(0, 8)}...`;
  return `${clean.slice(0, 12)}...${clean.slice(-4)}`;
}

export function buildBotBlockerSnippet(apiKey: string, domain = 'app.example.com'): string {
  const cleanKey = (apiKey || 'bb-live-demo-key').trim();
  const cleanDomain = (domain || 'app.example.com').trim().replace(/^https?:\/\//, '');
  return `<!-- CyberGuard AI · BotBlocker AI Edge Sensor -->
<script
  src="https://edge.cyberguard.ai/botblocker/v2/sensor.js"
  data-site-key="${cleanKey}"
  data-domain="${cleanDomain}"
  data-mode="enforce"
  async
></script>`;
}

export function buildBotBlockerApiKeyValue(): string {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let rand = '';
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const buf = new Uint8Array(20);
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length; i += 1) {
      rand += alphabet[buf[i] % alphabet.length];
    }
  } else {
    for (let i = 0; i < 20; i += 1) {
      rand += alphabet[Math.floor(Math.random() * alphabet.length)];
    }
  }
  return `bb-live-${rand}`;
}

// ---------- Report Export (CSV / PDF Shared Contract) ----------

export interface BotBlockerReportInput {
  planLabel: string;
  generatedAtIso: string;
  totalInspected: number;
  totalBlocked: number;
  avgThreatScore: number;
  rules: BotBlockerRules;
  traffic: readonly BotBlockerTrafficPoint[];
  threats: readonly BotBlockerThreatRow[];
}

function safeCsvCell(value: unknown): string {
  const raw = String(value ?? '');
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function buildBotBlockerCsv(input: BotBlockerReportInput): string {
  const activeRules = Object.values(input.rules).filter(Boolean).length;
  const blockedPct = ((input.totalBlocked / Math.max(1, input.totalInspected)) * 100).toFixed(1);

  const lines: string[] = [
    ['BotBlocker AI Threat Intelligence & Traffic Report', input.planLabel, input.generatedAtIso]
      .map(safeCsvCell)
      .join(','),
    '',
    ['Metric', 'Value'].map(safeCsvCell).join(','),
    ['Total Requests Inspected', input.totalInspected].map(safeCsvCell).join(','),
    ['Malicious Bots Blocked', `${input.totalBlocked} (${blockedPct}%)`].map(safeCsvCell).join(','),
    ['Active AI Behavioral Rules', `${activeRules} / ${BOTBLOCKER_RULE_CATALOG.length}`]
      .map(safeCsvCell)
      .join(','),
    ['Average Threat Score', `${input.avgThreatScore} / 100`].map(safeCsvCell).join(','),
    '',
    ['Traffic Statistics'].map(safeCsvCell).join(','),
    [
      'Time',
      'Human Traffic',
      'Credential Stuffing',
      'Scraper Bots',
      'Carding Bots',
      'DDoS Flood',
      'Total Bots',
    ]
      .map(safeCsvCell)
      .join(','),
    ...input.traffic.map((pt) =>
      [
        pt.time,
        pt.human,
        pt.credentialStuffing,
        pt.scrapers,
        pt.carding,
        pt.ddos,
        pt.totalBots,
      ]
        .map(safeCsvCell)
        .join(','),
    ),
    '',
    ['Threat Intelligence & IP Blocking Log'].map(safeCsvCell).join(','),
    [
      'IP Address',
      'Country',
      'Country Code',
      'Bot Type',
      'Threat Score',
      'Action Taken',
      'Endpoint',
      'Requests Blocked',
      'Seen',
    ]
      .map(safeCsvCell)
      .join(','),
    ...input.threats.map((row) =>
      [
        row.ip,
        row.countryName,
        row.countryCode,
        row.botType,
        row.threatScore,
        row.action,
        row.endpoint,
        row.requestsBlocked,
        row.timeLabel,
      ]
        .map(safeCsvCell)
        .join(','),
    ),
  ];

  return lines.join('\n');
}

// ---------- Custom IP Rate-Limiting & User-Agent Rules Engine ----------

export const BOTBLOCKER_MAX_CUSTOM_RULES = 25;

export type BotBlockerCustomRuleType = 'ip_rate_limit' | 'user_agent_block';
export type BotBlockerCustomRuleAction = 'Block' | 'Challenge' | 'Rate-Limit';
export type BotBlockerUserAgentOperator = 'contains' | 'wildcard' | 'starts_with' | 'equals';

export interface BotBlockerCustomRule {
  id: string;
  name: string;
  type: BotBlockerCustomRuleType;
  enabled: boolean;
  action: BotBlockerCustomRuleAction;
  pathPattern: string;
  // IP rate-limit fields
  ipPattern?: string;
  threshold?: number;
  windowSeconds?: number;
  // User-Agent block fields
  uaOperator?: BotBlockerUserAgentOperator;
  uaPattern?: string;
  caseInsensitive?: boolean;
  expression: string;
  createdAtIso: string;
}

export interface BotBlockerCustomRuleDraft {
  id?: string;
  name: string;
  type: BotBlockerCustomRuleType;
  enabled: boolean;
  action: BotBlockerCustomRuleAction;
  pathPattern: string;
  ipPattern: string;
  threshold: number;
  windowSeconds: number;
  uaOperator: BotBlockerUserAgentOperator;
  uaPattern: string;
  caseInsensitive: boolean;
}

export interface BotBlockerRuleTestSample {
  ip: string;
  path: string;
  userAgent: string;
  requestsInWindow: number;
}

export interface BotBlockerRuleTestResult {
  matched: boolean;
  action: 'Allow' | BotBlockerCustomRuleAction;
  reason: string;
}

export const BOTBLOCKER_WINDOW_OPTIONS: readonly { label: string; seconds: number }[] = [
  { label: '10 seconds', seconds: 10 },
  { label: '30 seconds', seconds: 30 },
  { label: '60 seconds (1m)', seconds: 60 },
  { label: '300 seconds (5m)', seconds: 300 },
  { label: '3600 seconds (1h)', seconds: 3600 },
];

export const BOTBLOCKER_UA_OPERATORS: readonly {
  value: BotBlockerUserAgentOperator;
  label: string;
  hint: string;
}[] = [
  { value: 'contains', label: 'contains', hint: 'Matches substring anywhere in User-Agent' },
  { value: 'wildcard', label: 'wildcard', hint: 'Supports * and ? globs (e.g., HeadlessChrome/*)' },
  { value: 'starts_with', label: 'starts_with', hint: 'Matches User-Agent prefix (e.g., curl/)' },
  { value: 'equals', label: 'equals', hint: 'Exact User-Agent string match' },
];

function parseIpv4ToInt(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

export function isValidIpOrCidrOrWildcard(raw: string): boolean {
  const pattern = raw.trim().toLowerCase();
  if (!pattern) return false;
  if (pattern === 'any' || pattern === '*') return true;

  if (pattern.includes('/')) {
    const pieces = pattern.split('/');
    if (pieces.length !== 2) return false;
    const [ipPart, maskPart] = pieces;
    if (parseIpv4ToInt(ipPart) === null) return false;
    if (!/^\d{1,2}$/.test(maskPart)) return false;
    const mask = Number(maskPart);
    return mask >= 0 && mask <= 32;
  }

  if (pattern.includes('*')) {
    const octets = pattern.split('.');
    if (octets.length < 2 || octets.length > 4) return false;
    let sawWildcard = false;
    for (const o of octets) {
      if (o === '*') {
        sawWildcard = true;
      } else if (sawWildcard) {
        return false;
      } else if (!/^\d{1,3}$/.test(o) || Number(o) > 255) {
        return false;
      }
    }
    return sawWildcard;
  }

  return parseIpv4ToInt(pattern) !== null;
}

export function ipMatchesPattern(ip: string, patternRaw: string): boolean {
  const pattern = patternRaw.trim().toLowerCase();
  const cleanIp = ip.trim();
  if (!pattern || pattern === 'any' || pattern === '*') return true;

  const ipInt = parseIpv4ToInt(cleanIp);
  if (ipInt === null) return false;

  if (pattern.includes('/')) {
    const [baseStr, prefixStr] = pattern.split('/');
    const baseInt = parseIpv4ToInt(baseStr);
    const prefix = Number(prefixStr);
    if (baseInt === null || Number.isNaN(prefix) || prefix < 0 || prefix > 32) return false;
    if (prefix === 0) return true;
    const mask = (0xffffffff << (32 - prefix)) >>> 0;
    return (ipInt & mask) === (baseInt & mask);
  }

  if (pattern.includes('*')) {
    const ipOctets = cleanIp.split('.');
    const patOctets = pattern.split('.');
    for (let i = 0; i < patOctets.length; i += 1) {
      if (patOctets[i] === '*') return true;
      if (ipOctets[i] !== patOctets[i]) return false;
    }
    return ipOctets.length === patOctets.length;
  }

  return ipInt === parseIpv4ToInt(pattern);
}

/**
 * Linear-time iterative glob matcher supporting '*' and '?'.
 * Avoids RegExp construction so user expressions cannot trigger ReDoS.
 */
export function matchGlobSafe(text: string, pattern: string, caseInsensitive = true): boolean {
  const s = caseInsensitive ? text.toLowerCase() : text;
  const p = caseInsensitive ? pattern.toLowerCase() : pattern;
  let si = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (si < s.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === s[si])) {
      si += 1;
      pi += 1;
    } else if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = si;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      si = matchIdx;
    } else {
      return false;
    }
  }

  while (pi < p.length && p[pi] === '*') pi += 1;
  return pi === p.length;
}

export function pathMatchesPattern(requestPath: string, pathPatternRaw: string): boolean {
  const cleanPattern = (pathPatternRaw || '*').trim() || '*';
  const cleanPath = (requestPath || '/').trim() || '/';
  if (cleanPattern === '*') return true;
  return matchGlobSafe(cleanPath, cleanPattern, true);
}

function escapeQuoted(val: string): string {
  return val.replace(/\\/g, '').replace(/"/g, "'").trim();
}

export function buildCustomRuleExpression(draft: {
  type: BotBlockerCustomRuleType;
  action: BotBlockerCustomRuleAction;
  pathPattern: string;
  ipPattern?: string;
  threshold?: number;
  windowSeconds?: number;
  uaOperator?: BotBlockerUserAgentOperator;
  uaPattern?: string;
  caseInsensitive?: boolean;
}): string {
  const path = escapeQuoted(draft.pathPattern || '*') || '*';
  if (draft.type === 'ip_rate_limit') {
    const ip = (draft.ipPattern || '0.0.0.0/0').trim() || '0.0.0.0/0';
    const windowSec = Math.max(1, Math.min(86400, Math.round(draft.windowSeconds || 60)));
    const threshold = Math.max(1, Math.min(100000, Math.round(draft.threshold || 100)));
    return `ip.src in ${ip} and http.path eq "${path}" and rate(${windowSec}s) > ${threshold} -> ${draft.action}`;
  }
  const op = draft.uaOperator || 'contains';
  const ua = escapeQuoted(draft.uaPattern || '');
  const flag = draft.caseInsensitive === false ? ' [case-sensitive]' : '';
  return `http.user_agent ${op} "${ua}"${flag} and http.path eq "${path}" -> ${draft.action}`;
}

export function parseCustomRuleExpression(raw: string):
  | { ok: true; draft: Omit<BotBlockerCustomRuleDraft, 'id' | 'name' | 'enabled'> }
  | { ok: false; error: string } {
  const text = raw.trim();
  if (!text) {
    return { ok: false, error: 'Enter a rule expression to validate.' };
  }
  if (text.length > 360) {
    return { ok: false, error: 'Expression must be 360 characters or fewer.' };
  }

  // IP rate-limiting syntax:
  // ip.src in <ip/cidr/wildcard> and http.path eq "<path>" and rate(<N>s) > <M> -> <Action>
  const ipMatch = text.match(
    /^ip\.src\s+in\s+([^\s]+)\s+and\s+http\.path\s+eq\s+"([^"]+)"\s+and\s+rate\((\d+)s\)\s*>\s*(\d+)\s*->\s*(Block|Challenge|Rate-Limit)$/i,
  );
  if (ipMatch) {
    const [, ipPattern, pathPattern, winStr, threshStr, actionRaw] = ipMatch;
    if (!isValidIpOrCidrOrWildcard(ipPattern)) {
      return {
        ok: false,
        error: `Invalid IP, CIDR, or wildcard pattern "${ipPattern}". Examples: 0.0.0.0/0, 194.26.135.0/24, 185.220.*`,
      };
    }
    const windowSeconds = Number(winStr);
    const threshold = Number(threshStr);
    if (!Number.isInteger(windowSeconds) || windowSeconds < 1 || windowSeconds > 86400) {
      return { ok: false, error: 'Rate window must be between 1s and 86400s.' };
    }
    if (!Number.isInteger(threshold) || threshold < 1 || threshold > 100000) {
      return { ok: false, error: 'Rate threshold must be between 1 and 100,000 requests.' };
    }
    const action = normalizeRuleAction(actionRaw);
    return {
      ok: true,
      draft: {
        type: 'ip_rate_limit',
        action,
        pathPattern: pathPattern.trim() || '*',
        ipPattern: ipPattern.trim(),
        threshold,
        windowSeconds,
        uaOperator: 'contains',
        uaPattern: '',
        caseInsensitive: true,
      },
    };
  }

  // User-Agent blocking syntax:
  // http.user_agent <contains|wildcard|starts_with|equals> "<pattern>" [case-sensitive]? and http.path eq "<path>" -> <Action>
  const uaMatch = text.match(
    /^http\.user_agent\s+(contains|wildcard|starts_with|equals)\s+"([^"]+)"(\s+\[case-sensitive\])?\s+and\s+http\.path\s+eq\s+"([^"]+)"\s*->\s*(Block|Challenge|Rate-Limit)$/i,
  );
  if (uaMatch) {
    const [, opRaw, uaPattern, caseFlag, pathPattern, actionRaw] = uaMatch;
    if (!uaPattern.trim() || uaPattern.trim().length > 140) {
      return { ok: false, error: 'User-Agent pattern must be 1–140 characters.' };
    }
    const uaOperator = opRaw.toLowerCase() as BotBlockerUserAgentOperator;
    return {
      ok: true,
      draft: {
        type: 'user_agent_block',
        action: normalizeRuleAction(actionRaw),
        pathPattern: pathPattern.trim() || '*',
        ipPattern: '0.0.0.0/0',
        threshold: 100,
        windowSeconds: 60,
        uaOperator,
        uaPattern: uaPattern.trim(),
        caseInsensitive: !caseFlag,
      },
    };
  }

  return {
    ok: false,
    error:
      'Unrecognized syntax. Use: ip.src in 0.0.0.0/0 and http.path eq "/api/*" and rate(60s) > 100 -> Rate-Limit  OR  http.user_agent contains "python-requests" and http.path eq "*" -> Block',
  };
}

function normalizeRuleAction(raw: string): BotBlockerCustomRuleAction {
  const lower = raw.trim().toLowerCase();
  if (lower === 'challenge') return 'Challenge';
  if (lower === 'rate-limit') return 'Rate-Limit';
  return 'Block';
}

export function validateAndBuildCustomRule(draft: BotBlockerCustomRuleDraft):
  | { ok: true; rule: BotBlockerCustomRule }
  | { ok: false; error: string } {
  const name = draft.name.trim().slice(0, 80);
  if (!name) {
    return { ok: false, error: 'Rule name is required.' };
  }
  const pathPattern = escapeQuoted(draft.pathPattern || '*').slice(0, 120) || '*';
  if (!pathPattern.startsWith('/') && pathPattern !== '*') {
    return { ok: false, error: 'Target path must be "*" or start with "/" (e.g., /api/*).' };
  }

  if (draft.type === 'ip_rate_limit') {
    const ipPattern = draft.ipPattern.trim() || '0.0.0.0/0';
    if (!isValidIpOrCidrOrWildcard(ipPattern)) {
      return {
        ok: false,
        error: 'Enter a valid IPv4 address, CIDR block (e.g., 194.26.135.0/24), wildcard (e.g., 185.220.*), or any.',
      };
    }
    const threshold = Math.round(Number(draft.threshold));
    if (!Number.isFinite(threshold) || threshold < 1 || threshold > 100000) {
      return { ok: false, error: 'Max requests threshold must be between 1 and 100,000.' };
    }
    const windowSeconds = Math.round(Number(draft.windowSeconds));
    if (!Number.isFinite(windowSeconds) || windowSeconds < 1 || windowSeconds > 86400) {
      return { ok: false, error: 'Time window must be between 1 and 86,400 seconds.' };
    }
    const expression = buildCustomRuleExpression({
      type: 'ip_rate_limit',
      action: draft.action,
      pathPattern,
      ipPattern,
      threshold,
      windowSeconds,
    });
    return {
      ok: true,
      rule: {
        id: draft.id || `cr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        name,
        type: 'ip_rate_limit',
        enabled: draft.enabled,
        action: draft.action,
        pathPattern,
        ipPattern,
        threshold,
        windowSeconds,
        expression,
        createdAtIso: new Date().toISOString(),
      },
    };
  }

  const uaPattern = escapeQuoted(draft.uaPattern).slice(0, 140);
  if (!uaPattern) {
    return { ok: false, error: 'User-Agent pattern is required.' };
  }
  const expression = buildCustomRuleExpression({
    type: 'user_agent_block',
    action: draft.action,
    pathPattern,
    uaOperator: draft.uaOperator,
    uaPattern,
    caseInsensitive: draft.caseInsensitive,
  });
  return {
    ok: true,
    rule: {
      id: draft.id || `cr-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      name,
      type: 'user_agent_block',
      enabled: draft.enabled,
      action: draft.action,
      pathPattern,
      uaOperator: draft.uaOperator,
      uaPattern,
      caseInsensitive: draft.caseInsensitive,
      expression,
      createdAtIso: new Date().toISOString(),
    },
  };
}

export function testCustomRule(
  rule: Pick<
    BotBlockerCustomRule,
    | 'type'
    | 'action'
    | 'pathPattern'
    | 'ipPattern'
    | 'threshold'
    | 'windowSeconds'
    | 'uaOperator'
    | 'uaPattern'
    | 'caseInsensitive'
  >,
  sample: BotBlockerRuleTestSample,
): BotBlockerRuleTestResult {
  if (!pathMatchesPattern(sample.path, rule.pathPattern)) {
    return {
      matched: false,
      action: 'Allow',
      reason: `Request path "${sample.path}" did not match target "${rule.pathPattern}".`,
    };
  }

  if (rule.type === 'ip_rate_limit') {
    const ipPattern = rule.ipPattern || '0.0.0.0/0';
    if (!ipMatchesPattern(sample.ip, ipPattern)) {
      return {
        matched: false,
        action: 'Allow',
        reason: `Client IP ${sample.ip} is outside ${ipPattern}.`,
      };
    }
    const threshold = rule.threshold ?? 100;
    const windowSec = rule.windowSeconds ?? 60;
    if (sample.requestsInWindow > threshold) {
      return {
        matched: true,
        action: rule.action,
        reason: `IP ${sample.ip} sent ${sample.requestsInWindow} req / ${windowSec}s, exceeding limit of ${threshold}.`,
      };
    }
    return {
      matched: false,
      action: 'Allow',
      reason: `IP ${sample.ip} sent ${sample.requestsInWindow} req / ${windowSec}s (within ${threshold} limit).`,
    };
  }

  const ua = sample.userAgent || '';
  const pattern = rule.uaPattern || '';
  const op = rule.uaOperator || 'contains';
  const ci = rule.caseInsensitive !== false;
  const hay = ci ? ua.toLowerCase() : ua;
  const needle = ci ? pattern.toLowerCase() : pattern;

  let matched = false;
  if (op === 'contains') matched = Boolean(needle) && hay.includes(needle);
  else if (op === 'starts_with') matched = Boolean(needle) && hay.startsWith(needle);
  else if (op === 'equals') matched = Boolean(needle) && hay === needle;
  else if (op === 'wildcard') matched = Boolean(needle) && matchGlobSafe(ua, pattern, ci);

  return matched
    ? {
        matched: true,
        action: rule.action,
        reason: `User-Agent matched ${op} "${pattern}"${ci ? ' (case-insensitive)' : ''}.`,
      }
    : {
        matched: false,
        action: 'Allow',
        reason: `User-Agent did not match ${op} "${pattern}".`,
      };
}

export const BOTBLOCKER_CUSTOM_RULE_TEMPLATES: readonly BotBlockerCustomRuleDraft[] = [
  {
    name: 'Login IP Burst Cap',
    type: 'ip_rate_limit',
    enabled: true,
    action: 'Rate-Limit',
    pathPattern: '/api/v1/auth/login',
    ipPattern: '0.0.0.0/0',
    threshold: 60,
    windowSeconds: 60,
    uaOperator: 'contains',
    uaPattern: '',
    caseInsensitive: true,
  },
  {
    name: 'High-Risk Subnet Throttle',
    type: 'ip_rate_limit',
    enabled: true,
    action: 'Block',
    pathPattern: '/api/*',
    ipPattern: '194.26.135.0/24',
    threshold: 25,
    windowSeconds: 30,
    uaOperator: 'contains',
    uaPattern: '',
    caseInsensitive: true,
  },
  {
    name: 'Block Headless Chrome',
    type: 'user_agent_block',
    enabled: true,
    action: 'Block',
    pathPattern: '*',
    ipPattern: '0.0.0.0/0',
    threshold: 100,
    windowSeconds: 60,
    uaOperator: 'wildcard',
    uaPattern: '*HeadlessChrome*',
    caseInsensitive: true,
  },
  {
    name: 'Challenge Python Scrapers',
    type: 'user_agent_block',
    enabled: true,
    action: 'Challenge',
    pathPattern: '/api/*',
    ipPattern: '0.0.0.0/0',
    threshold: 100,
    windowSeconds: 60,
    uaOperator: 'contains',
    uaPattern: 'python-requests',
    caseInsensitive: true,
  },
];

export function createSeedCustomRules(): BotBlockerCustomRule[] {
  return [
    {
      id: 'cr-seed-login-cap',
      name: 'Login IP Burst Cap',
      type: 'ip_rate_limit',
      enabled: true,
      action: 'Rate-Limit',
      pathPattern: '/api/v1/auth/login',
      ipPattern: '0.0.0.0/0',
      threshold: 60,
      windowSeconds: 60,
      expression:
        'ip.src in 0.0.0.0/0 and http.path eq "/api/v1/auth/login" and rate(60s) > 60 -> Rate-Limit',
      createdAtIso: '2026-12-29T08:00:00.000Z',
    },
    {
      id: 'cr-seed-python-ua',
      name: 'Block Python Scraper UAs',
      type: 'user_agent_block',
      enabled: true,
      action: 'Block',
      pathPattern: '/api/*',
      uaOperator: 'contains',
      uaPattern: 'python-requests',
      caseInsensitive: true,
      expression: 'http.user_agent contains "python-requests" and http.path eq "/api/*" -> Block',
      createdAtIso: '2026-12-29T08:00:00.000Z',
    },
  ];
}

// ---------- Slack & Discord Automated Alert Webhooks ----------

export type BotBlockerWebhookProvider = 'slack' | 'discord';

export type BotBlockerWebhookAlertType =
  | 'attack_spike_detected'
  | 'ip_auto_blocked'
  | 'custom_rule_triggered'
  | 'rule_config_changed';

export interface BotBlockerWebhookEventMeta {
  id: BotBlockerWebhookAlertType;
  label: string;
  description: string;
}

export const BOTBLOCKER_WEBHOOK_EVENTS: readonly BotBlockerWebhookEventMeta[] = [
  {
    id: 'attack_spike_detected',
    label: 'Attack Spike Detected',
    description: 'High-volume credential stuffing, carding, scraper, or DDoS bursts.',
  },
  {
    id: 'ip_auto_blocked',
    label: 'IP Auto-Blocked',
    description: 'When a source IP crosses the threat score threshold and is blocked.',
  },
  {
    id: 'custom_rule_triggered',
    label: 'Custom Rule Triggered',
    description: 'Matches against custom IP rate-limiting or User-Agent expressions.',
  },
  {
    id: 'rule_config_changed',
    label: 'Rule Configuration Changed',
    description: 'Audit notification when mitigation shields or custom rules are updated.',
  },
];

export const BOTBLOCKER_WEBHOOK_EVENT_IDS: readonly BotBlockerWebhookAlertType[] =
  BOTBLOCKER_WEBHOOK_EVENTS.map((e) => e.id);

export type BotBlockerWebhookDigestInterval = 'realtime' | '15m' | 'hourly' | 'daily';

export const BOTBLOCKER_DIGEST_INTERVAL_OPTIONS: readonly {
  value: BotBlockerWebhookDigestInterval;
  label: string;
  description: string;
}[] = [
  { value: 'realtime', label: 'Real-time', description: 'Dispatch each matching alert immediately.' },
  { value: '15m', label: '15-min Digest', description: 'Batch incidents into a summary every 15 minutes.' },
  { value: 'hourly', label: 'Hourly Digest', description: 'Consolidate incidents into one hourly report.' },
  { value: 'daily', label: 'Daily Digest', description: 'Send a single daily incident summary.' },
];

export interface BotBlockerWebhookConfig {
  enabled: boolean;
  provider: BotBlockerWebhookProvider;
  url: string;
  channelLabel: string;
  minThreatScore: number; // 50-100
  autoDispatch: boolean;
  events: BotBlockerWebhookAlertType[];
  mentionTag: 'none' | 'here' | 'channel';
  maxAlertsPerHour?: number; // 1-120
  digestInterval?: BotBlockerWebhookDigestInterval;
  dedupeWindowMinutes?: number; // 0, 1, 5, 15, 60
  quietHoursEnabled?: boolean;
  quietHoursStart?: string; // HH:MM
  quietHoursEnd?: string; // HH:MM
}

export function createDefaultBotBlockerWebhookConfig(): BotBlockerWebhookConfig {
  return {
    enabled: false,
    provider: 'slack',
    url: '',
    channelLabel: '#soc-bot-alerts',
    minThreatScore: 80,
    autoDispatch: true,
    events: ['attack_spike_detected', 'ip_auto_blocked'],
    mentionTag: 'here',
    maxAlertsPerHour: 12,
    digestInterval: 'realtime',
    dedupeWindowMinutes: 5,
    quietHoursEnabled: false,
    quietHoursStart: '22:00',
    quietHoursEnd: '07:00',
  };
}

export function isWithinQuietHours(
  timeHHMM: string,
  startHHMM = '22:00',
  endHHMM = '07:00',
): boolean {
  const toMin = (v: string) => {
    const [h, m] = v.split(':').map((p) => Number.parseInt(p, 10));
    if (Number.isNaN(h) || Number.isNaN(m)) return -1;
    return Math.max(0, Math.min(23, h)) * 60 + Math.max(0, Math.min(59, m));
  };
  const now = toMin(timeHHMM);
  const start = toMin(startHHMM);
  const end = toMin(endHHMM);
  if (now < 0 || start < 0 || end < 0 || start === end) return false;
  return start < end ? now >= start && now < end : now >= start || now < end;
}

export function evaluateWebhookDispatchPolicy(params: {
  config: BotBlockerWebhookConfig;
  sentLastHourCount: number;
  currentHHMM?: string;
  isTest?: boolean;
  isManualDigestFlush?: boolean;
}): { decision: 'send_now' | 'queue_digest' | 'rate_limited' | 'suppressed_quiet_hours'; reason: string } {
  const { config, sentLastHourCount, isTest, isManualDigestFlush } = params;
  if (isTest || isManualDigestFlush) {
    return { decision: 'send_now', reason: 'Manual test/flush bypasses caps and digest batching.' };
  }

  const nowDate = new Date();
  const hhmm =
    params.currentHHMM ||
    `${String(nowDate.getHours()).padStart(2, '0')}:${String(nowDate.getMinutes()).padStart(2, '0')}`;
  if (config.quietHoursEnabled && isWithinQuietHours(hhmm, config.quietHoursStart, config.quietHoursEnd)) {
    return {
      decision: 'suppressed_quiet_hours',
      reason: `Held during quiet hours (${config.quietHoursStart || '22:00'}–${config.quietHoursEnd || '07:00'}).`,
    };
  }

  const cap = Math.max(1, Math.min(120, Math.round(config.maxAlertsPerHour ?? 12)));
  if (sentLastHourCount >= cap) {
    return {
      decision: 'rate_limited',
      reason: `Hourly frequency cap reached (${sentLastHourCount}/${cap} alerts sent this hour).`,
    };
  }

  const interval = config.digestInterval || 'realtime';
  if (interval !== 'realtime') {
    const label =
      BOTBLOCKER_DIGEST_INTERVAL_OPTIONS.find((o) => o.value === interval)?.label || interval;
    return {
      decision: 'queue_digest',
      reason: `Queued for next ${label} batch.`,
    };
  }

  return { decision: 'send_now', reason: 'Ready for immediate delivery.' };
}

export interface BotBlockerAlertMessageInput {
  eventType: BotBlockerWebhookAlertType;
  severity: 'critical' | 'high' | 'medium';
  title: string;
  summary: string;
  ip?: string;
  endpoint?: string;
  botType?: string;
  threatScore?: number;
  requestsBlocked?: number;
  channelLabel?: string;
  mentionTag?: 'none' | 'here' | 'channel';
  isTest?: boolean;
  timestampIso?: string;
}

export function buildBotBlockerSlackPayload(
  input: BotBlockerAlertMessageInput,
): Record<string, unknown> {
  const ts = input.timestampIso || new Date().toISOString();
  const sevLabel = input.isTest ? 'TEST' : input.severity.toUpperCase();
  const color =
    input.isTest ? '#06B6D4' : input.severity === 'critical' ? '#EF4444' : input.severity === 'high' ? '#F59E0B' : '#06B6D4';
  const mention =
    input.mentionTag === 'channel'
      ? '<!channel> '
      : input.mentionTag === 'here'
        ? '<!here> '
        : '';

  const fields: Array<{ type: string; text: string }> = [
    { type: 'mrkdwn', text: `*Event:*\n\`${input.eventType}\`` },
    { type: 'mrkdwn', text: `*Severity:*\n${sevLabel}` },
  ];
  if (input.botType) fields.push({ type: 'mrkdwn', text: `*Bot Type:*\n${input.botType.slice(0, 60)}` });
  if (input.ip) fields.push({ type: 'mrkdwn', text: `*Source IP:*\n\`${input.ip.slice(0, 45)}\`` });
  if (input.endpoint) fields.push({ type: 'mrkdwn', text: `*Endpoint:*\n\`${input.endpoint.slice(0, 80)}\`` });
  if (typeof input.threatScore === 'number') {
    fields.push({ type: 'mrkdwn', text: `*Threat Score:*\n${input.threatScore} / 100` });
  }
  if (typeof input.requestsBlocked === 'number') {
    fields.push({
      type: 'mrkdwn',
      text: `*Requests Mitigated:*\n${input.requestsBlocked.toLocaleString()}`,
    });
  }

  return {
    text: `${mention}[BotBlocker AI · ${sevLabel}] ${input.title.slice(0, 140)}`,
    attachments: [
      {
        color,
        fallback: `[${sevLabel}] ${input.title} — ${input.summary}`,
        blocks: [
          {
            type: 'header',
            text: {
              type: 'plain_text',
              text: `BotBlocker AI · ${sevLabel}: ${input.title.slice(0, 110)}`,
              emoji: false,
            },
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `${mention}${input.summary.slice(0, 600)}`,
            },
          },
          {
            type: 'section',
            fields: fields.slice(0, 8),
          },
          {
            type: 'context',
            elements: [
              {
                type: 'mrkdwn',
                text: `CyberGuard AI · BotBlocker Edge Shield${input.channelLabel ? ` | ${input.channelLabel.slice(0, 60)}` : ''} | ${ts}`,
              },
            ],
          },
        ],
      },
    ],
  };
}

export function buildBotBlockerDiscordPayload(
  input: BotBlockerAlertMessageInput,
): Record<string, unknown> {
  const ts = input.timestampIso || new Date().toISOString();
  const sevLabel = input.isTest ? 'TEST' : input.severity.toUpperCase();
  const color =
    input.isTest ? 0x06b6d4 : input.severity === 'critical' ? 0xef4444 : input.severity === 'high' ? 0xf59e0b : 0x06b6d4;
  const content =
    input.mentionTag === 'channel'
      ? '@everyone'
      : input.mentionTag === 'here'
        ? '@here'
        : undefined;

  const fields: Array<{ name: string; value: string; inline: boolean }> = [
    { name: 'Event', value: `\`${input.eventType}\``, inline: true },
    { name: 'Severity', value: sevLabel, inline: true },
  ];
  if (input.botType) fields.push({ name: 'Bot Type', value: input.botType.slice(0, 60), inline: true });
  if (input.ip) fields.push({ name: 'Source IP', value: `\`${input.ip.slice(0, 45)}\``, inline: true });
  if (input.endpoint) fields.push({ name: 'Endpoint', value: `\`${input.endpoint.slice(0, 80)}\``, inline: true });
  if (typeof input.threatScore === 'number') {
    fields.push({ name: 'Threat Score', value: `${input.threatScore} / 100`, inline: true });
  }
  if (typeof input.requestsBlocked === 'number') {
    fields.push({
      name: 'Requests Mitigated',
      value: input.requestsBlocked.toLocaleString(),
      inline: true,
    });
  }

  return {
    ...(content ? { content } : {}),
    username: 'BotBlocker AI Alerts',
    allowed_mentions: {
      parse: input.mentionTag === 'none' || !input.mentionTag ? [] : ['everyone'],
    },
    embeds: [
      {
        title: `[${sevLabel}] ${input.title.slice(0, 180)}`,
        description: input.summary.slice(0, 900),
        color,
        fields,
        footer: {
          text: `CyberGuard AI · BotBlocker Edge Shield${input.channelLabel ? ` · ${input.channelLabel.slice(0, 50)}` : ''}`,
        },
        timestamp: ts,
      },
    ],
  };
}


