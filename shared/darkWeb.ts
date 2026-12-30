export type DarkWebPlanId = 'free' | 'starter' | 'professional' | 'enterprise';

export type DarkWebBillingCycle = 'monthly' | 'yearly';

export type DarkWebSubscriptionStatus =
  | 'active'
  | 'trial_exhausted'
  | 'past_due'
  | 'canceled'
  | 'refunded';

export type DarkWebPaymentStatus =
  | 'pending_verification'
  | 'approved'
  | 'rejected'
  | 'refunded';

export type DarkWebSeverity = 'Critical' | 'High' | 'Medium';

export type DarkWebBreachStatus = 'Password Reset Required' | 'Resolved';

export type DarkWebWatchItemType = 'domain' | 'email' | 'keyword';

export const DARKWEB_YEARLY_DISCOUNT_RATIO = 0.2;

export const DARKWEB_META = {
  id: 'darkweb-watchdog',
  name: 'DarkWeb Watchdog',
  shortName: 'DarkWeb Watchdog',
  category: 'Dark Web Monitoring & Breach Intelligence',
  tagline:
    'Detect leaked employee credentials, stealer logs, exposed API keys, and brand mentions across underground forums and Telegram channels before attackers strike.',
  description:
    'Scan any corporate domain or email address across stealer logs, paste sites, and combo lists. Monitor VIP executives 24/7 with masked credential previews, risk scoring, and instant Email, Webhook, and Telegram alerts.',
  targetAudience: 'CISOs · SOC Teams · Fintech · SaaS · Executives',
  disclaimer:
    'Breach scans, exposure risk gauges, masked credential previews, and watchlist alerts run deterministically inside this interactive sandbox. Production continuous monitoring activates once your verified subscription links your corporate domain or alert channels.',
} as const;

export interface DarkWebPlanDefinition {
  id: DarkWebPlanId;
  name: string;
  target: string;
  monthlyPriceUsd: number;
  yearlyMonthlyPriceUsd: number;
  yearlyTotalUsd: number;
  maxDomains: number; // -1 = unlimited
  maxEmails: number; // -1 = unlimited
  oneTimeChecksLimit?: number;
  isOneTimeTrial: boolean;
  mostPopular?: boolean;
  features: string[];
  ctaLabel: string;
  secondaryCtaLabel?: string;
}

export const DARKWEB_PLAN_ORDER: readonly DarkWebPlanId[] = [
  'free',
  'starter',
  'professional',
  'enterprise',
];

export const DARKWEB_PLANS: Record<DarkWebPlanId, DarkWebPlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free',
    target: 'One-time exposure check for individuals',
    monthlyPriceUsd: 0,
    yearlyMonthlyPriceUsd: 0,
    yearlyTotalUsd: 0,
    maxDomains: 0,
    maxEmails: 1,
    oneTimeChecksLimit: 3,
    isOneTimeTrial: true,
    features: [
      'Up to 3 One-Time Email Breach Checks',
      'Basic Breach Summary (Source & Date)',
      '1 Monitored Email Address',
      'Community Support',
    ],
    ctaLabel: 'Start Free',
  },
  starter: {
    id: 'starter',
    name: 'Starter',
    target: 'Small teams protecting core corporate email',
    monthlyPriceUsd: 20,
    yearlyMonthlyPriceUsd: 16,
    yearlyTotalUsd: 192,
    maxDomains: 1,
    maxEmails: 25,
    isOneTimeTrial: false,
    features: [
      '1 Monitored Domain + Up to 25 Employee Emails',
      'Weekly Dark Web Scans & Email Alerts',
      'Masked Password & Stealer Log Detection',
      '30-Day Breach History',
      'Email Support',
    ],
    ctaLabel: 'Subscribe',
  },
  professional: {
    id: 'professional',
    name: 'Professional',
    target: 'Growing businesses & security operations teams',
    monthlyPriceUsd: 79,
    yearlyMonthlyPriceUsd: 63,
    yearlyTotalUsd: 756,
    maxDomains: 5,
    maxEmails: -1,
    isOneTimeTrial: false,
    mostPopular: true,
    features: [
      'Up to 5 Monitored Domains + Unlimited Employees',
      'Real-Time 24/7 Dark Web & Telegram Channel Monitoring',
      'Leaked API Key, Token & VIP Executive Watchlist',
      'Instant Webhook, Slack & Telegram Alerts',
      'Priority 24/7 Support',
    ],
    ctaLabel: 'Subscribe',
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    target: 'Global organizations needing raw forensics & SLA',
    monthlyPriceUsd: 199,
    yearlyMonthlyPriceUsd: 159,
    yearlyTotalUsd: 1908,
    maxDomains: -1,
    maxEmails: -1,
    isOneTimeTrial: false,
    features: [
      'Unlimited Domains, Brands & Subsidiary Monitoring',
      'Raw Stealer Log Forensics & Takedown Assistance',
      'SIEM / SOAR API Integration',
      'Dedicated Threat Intelligence Analyst & SLA',
    ],
    ctaLabel: 'Subscribe',
    secondaryCtaLabel: 'Contact Sales',
  },
};

export const DARKWEB_AUDIT_EVENTS = [
  'darkweb_scan_executed',
  'darkweb_breach_resolved',
  'darkweb_watchlist_updated',
  'darkweb_free_trial_claimed',
  'darkweb_payment_submitted',
  'darkweb_payment_approved',
  'darkweb_payment_rejected',
  'darkweb_payment_refunded',
  'darkweb_subscription_updated',
] as const;

export type DarkWebAuditEventType = (typeof DARKWEB_AUDIT_EVENTS)[number];

export interface DarkWebAuditLogEntry {
  id: string;
  ownerId: string;
  actorEmail: string;
  eventType: DarkWebAuditEventType;
  targetResource: string;
  details: string;
  createdAtIso: string;
}

export function getDarkWebAmountUsd(
  planId: Exclude<DarkWebPlanId, 'free'>,
  billingCycle: DarkWebBillingCycle,
): number {
  const plan = DARKWEB_PLANS[planId];
  return billingCycle === 'yearly' ? plan.yearlyTotalUsd : plan.monthlyPriceUsd;
}

export function formatDarkWebDomainLimit(maxDomains: number): string {
  if (maxDomains < 0) return 'Unlimited domains';
  if (maxDomains === 0) return 'Email checks only';
  return `${maxDomains} ${maxDomains === 1 ? 'domain' : 'domains'}`;
}

export function formatDarkWebEmailLimit(maxEmails: number): string {
  if (maxEmails < 0) return 'Unlimited emails';
  return `Up to ${maxEmails} ${maxEmails === 1 ? 'email' : 'emails'}`;
}

// ---------- Breach Intelligence & Deterministic Scanner ----------

export interface DarkWebBreachRecord {
  id: string;
  source: string;
  forumChannel: string;
  employeeEmail: string;
  maskedSecret: string;
  exposedDataTypes: string[];
  discoveredDate: string;
  severity: DarkWebSeverity;
  status: DarkWebBreachStatus;
  remediationHint: string;
}

export interface DarkWebScanSummary {
  target: string;
  targetType: 'domain' | 'email';
  riskScore: number; // 0-100
  riskLabel: 'Critical' | 'High' | 'Moderate' | 'Low';
  totalCompromisedAccounts: number;
  leakedPasswords: number;
  exposedApiKeys: number;
  piiCardLeaks: number;
  breaches: DarkWebBreachRecord[];
  remediationSteps: string[];
  scannedAtIso: string;
}

export interface DarkWebWatchItem {
  id: string;
  type: DarkWebWatchItemType;
  value: string;
  addedAtIso: string;
  lastCheckedLabel: string;
  hitsCount: number;
}

export interface DarkWebAlertChannels {
  emailAlerts: boolean;
  webhookAlerts: boolean;
  telegramAlerts: boolean;
}

export function createDefaultDarkWebAlertChannels(): DarkWebAlertChannels {
  return {
    emailAlerts: true,
    webhookAlerts: true,
    telegramAlerts: false,
  };
}

export function createSeedWatchlist(): DarkWebWatchItem[] {
  return [
    {
      id: 'dw-watch-domain',
      type: 'domain',
      value: 'acme-corp.io',
      addedAtIso: '2026-12-20T09:00:00.000Z',
      lastCheckedLabel: '4m ago',
      hitsCount: 6,
    },
    {
      id: 'dw-watch-exec',
      type: 'email',
      value: 'cfo@acme-corp.io',
      addedAtIso: '2026-12-22T14:30:00.000Z',
      lastCheckedLabel: '2m ago',
      hitsCount: 2,
    },
    {
      id: 'dw-watch-brand',
      type: 'keyword',
      value: 'AcmePay API Key',
      addedAtIso: '2026-12-26T11:15:00.000Z',
      lastCheckedLabel: '1m ago',
      hitsCount: 1,
    },
  ];
}

export function maskSecretPreview(raw: string): string {
  const clean = (raw || '').trim();
  if (clean.length <= 4) return '****';
  const start = clean.slice(0, 2);
  const end = clean.slice(-2);
  const stars = '*'.repeat(Math.min(8, Math.max(4, clean.length - 4)));
  return `${start}${stars}${end}`;
}

function hashSeed(input: string): number {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return Math.abs(hash >>> 0);
}

export function normalizeDarkWebTarget(raw: string): {
  ok: true;
  target: string;
  targetType: 'domain' | 'email';
} | { ok: false; error: string } {
  const clean = (raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0];

  if (!clean) {
    return { ok: false, error: 'Enter a corporate domain (e.g., acme-corp.io) or email address.' };
  }
  if (clean.length > 180) {
    return { ok: false, error: 'Target must be 180 characters or fewer.' };
  }

  if (clean.includes('@')) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(clean)) {
      return { ok: false, error: 'Enter a valid email address (e.g., security@acme-corp.io).' };
    }
    return { ok: true, target: clean, targetType: 'email' };
  }

  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(clean)) {
    return { ok: false, error: 'Enter a valid domain name (e.g., acme-corp.io) or email address.' };
  }
  return { ok: true, target: clean, targetType: 'domain' };
}

export function runDarkWebScan(rawTarget: string): DarkWebScanSummary {
  const normalized = normalizeDarkWebTarget(rawTarget);
  const target = normalized.ok ? normalized.target : 'acme-corp.io';
  const targetType = normalized.ok ? normalized.targetType : 'domain';
  const domain = targetType === 'email' ? target.split('@')[1] : target;
  const seed = hashSeed(target);

  const employees =
    targetType === 'email'
      ? [target]
      : [
          `alex.mercer@${domain}`,
          `cfo@${domain}`,
          `devops-ci@${domain}`,
          `maria.chen@${domain}`,
          `billing@${domain}`,
          `support-admin@${domain}`,
        ];

  const isDemoDomain = domain === 'acme-corp.io';
  const catalog: Array<Omit<DarkWebBreachRecord, 'id' | 'employeeEmail'>> = [
    {
      source: 'RedLine Stealer Log',
      forumChannel: 't.me/redline_cloud_logs',
      maskedSecret: 'pa****24',
      exposedDataTypes: ['Plaintext Password', 'Session Cookie', 'Autofill Token'],
      discoveredDate: '2026-12-27',
      severity: 'Critical',
      status: 'Password Reset Required',
      remediationHint: 'Revoke all active SSO sessions and force an immediate password reset + MFA re-enrollment.',
    },
    {
      source: 'ComboList 2026',
      forumChannel: 'BreachForums Mirror #14',
      maskedSecret: 'ac****9!',
      exposedDataTypes: ['Password Hash', 'Corporate Email', 'Phone'],
      discoveredDate: '2026-12-21',
      severity: 'High',
      status: 'Password Reset Required',
      remediationHint: 'Rotate password across all linked SaaS accounts and check login logs for impossible travel.',
    },
    {
      source: 'PasteSite Secret Leak',
      forumChannel: 'Public Raw Paste Dump',
      maskedSecret: 'sk****f8',
      exposedDataTypes: ['Exposed API Key', 'Webhook Secret', 'Env Config'],
      discoveredDate: '2026-12-18',
      severity: 'Critical',
      status: 'Password Reset Required',
      remediationHint: 'Immediately revoke the leaked API key in your cloud console and audit recent API usage.',
    },
    {
      source: 'Raccoon Stealer Dump',
      forumChannel: 'DarkNet Market Archive',
      maskedSecret: 'su****19',
      exposedDataTypes: ['Session Cookie', 'Plaintext Password', 'Browser History'],
      discoveredDate: '2026-12-11',
      severity: 'High',
      status: 'Resolved',
      remediationHint: 'Re-image the affected endpoint and verify endpoint detection telemetry is clean.',
    },
    {
      source: 'Carding BIN Forum Dump',
      forumChannel: 'XSS Underground Thread',
      maskedSecret: '41****04',
      exposedDataTypes: ['Credit Card Last 4', 'Billing PII', 'Phone'],
      discoveredDate: '2026-12-03',
      severity: 'Medium',
      status: 'Password Reset Required',
      remediationHint: 'Freeze exposed corporate virtual cards and reissue billing tokens with spend limits.',
    },
    {
      source: 'LummaC2 Telemetry Log',
      forumChannel: 't.me/lumma_fresh_daily',
      maskedSecret: 'ad****77',
      exposedDataTypes: ['Password Hash', 'VPN Config', 'Device Fingerprint'],
      discoveredDate: '2026-11-28',
      severity: 'Medium',
      status: 'Resolved',
      remediationHint: 'Rotate VPN client certificates and enforce hardware-backed passkeys for admin access.',
    },
  ];

  const count = isDemoDomain ? 6 : Math.min(6, targetType === 'email' ? 3 : 3 + (seed % 4));
  const breaches: DarkWebBreachRecord[] = catalog.slice(0, count).map((item, idx) => ({
    id: `dw-${seed.toString(36)}-${idx + 1}`,
    ...item,
    employeeEmail: employees[idx % employees.length],
  }));

  const criticalCount = breaches.filter((b) => b.severity === 'Critical').length;
  const unresolvedCount = breaches.filter((b) => b.status === 'Password Reset Required').length;
  const leakedPasswords = breaches.filter((b) =>
    b.exposedDataTypes.some((t) => t.toLowerCase().includes('password')),
  ).length;
  const exposedApiKeys = breaches.filter((b) =>
    b.exposedDataTypes.some((t) => t.toLowerCase().includes('api key') || t.toLowerCase().includes('secret')),
  ).length;
  const piiCardLeaks = breaches.filter((b) =>
    b.exposedDataTypes.some((t) => t.toLowerCase().includes('card') || t.toLowerCase().includes('pii') || t.toLowerCase().includes('phone')),
  ).length;

  const baseScore = isDemoDomain ? 84 : Math.min(96, Math.max(38, 34 + criticalCount * 18 + unresolvedCount * 7 + (seed % 9)));
  const riskLabel: DarkWebScanSummary['riskLabel'] =
    baseScore >= 80 ? 'Critical' : baseScore >= 60 ? 'High' : baseScore >= 40 ? 'Moderate' : 'Low';

  const remediationSteps = [
    'Force immediate password resets and revoke active OAuth/SSO refresh tokens for all Critical accounts.',
    'Rotate exposed API keys, CI/CD tokens, and webhook signing secrets immediately.',
    'Enable FIDO2 / hardware passkeys for executive and DevOps accounts to neutralize stealer logs.',
    'Scan affected corporate endpoints for RedLine, LummaC2, or Raccoon infostealer malware.',
    'Add this domain and VIP executive emails to the 24/7 Continuous Watchlist below.',
  ];

  return {
    target,
    targetType,
    riskScore: baseScore,
    riskLabel,
    totalCompromisedAccounts: isDemoDomain ? 14 : Math.max(breaches.length, breaches.length + (seed % 5)),
    leakedPasswords: isDemoDomain ? 9 : leakedPasswords,
    exposedApiKeys: isDemoDomain ? 3 : exposedApiKeys,
    piiCardLeaks: isDemoDomain ? 4 : piiCardLeaks,
    breaches,
    remediationSteps,
    scannedAtIso: new Date().toISOString(),
  };
}

// ---------- WHOIS & Domain Intelligence ----------

export type DomainRiskSignalSeverity = 'critical' | 'warning' | 'good';

export interface DarkWebDomainRiskSignal {
  label: string;
  severity: DomainRiskSignalSeverity;
}

export interface DarkWebDomainIntel {
  domain: string;
  source: 'live_rdap' | 'sandbox_preview';
  registrar: string;
  registryStatus: string[];
  createdDate: string | null;
  updatedDate: string | null;
  expiresDate: string | null;
  daysUntilExpiry: number | null;
  domainAgeDays: number | null;
  dnssec: 'signed' | 'unsigned' | 'unknown';
  nameservers: string[];
  mxHosts: string[];
  spfStatus: 'present' | 'missing' | 'unknown';
  dmarcStatus: 'present' | 'missing' | 'unknown';
  abuseContact: string | null;
  registrantCountry: string | null;
  riskSignals: DarkWebDomainRiskSignal[];
  checkedAtIso: string;
}

export function extractDomainFromDarkWebTarget(rawTarget: string): string | null {
  const normalized = normalizeDarkWebTarget(rawTarget);
  if (!normalized.ok) return null;
  return normalized.targetType === 'email'
    ? normalized.target.split('@')[1]
    : normalized.target;
}

export function isBlockedInternalHostname(hostname: string): boolean {
  const host = (hostname || '').trim().toLowerCase().replace(/\.$/, '');
  if (!host || host.length > 253) return true;
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.home.arpa') ||
    host.endsWith('.lan')
  ) {
    return true;
  }
  // Reject raw IPv4 or IPv6 literals
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    return true;
  }
  // Require strict public-style FQDN with alphabetic TLD of length >= 2
  const parts = host.split('.');
  if (parts.length < 2) return true;
  const tld = parts[parts.length - 1];
  if (!/^[a-z]{2,24}$/.test(tld)) return true;
  return !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
    host,
  );
}

export function computeDaysBetween(fromMs: number, isoDate: string | null): number | null {
  if (!isoDate) return null;
  const ts = Date.parse(isoDate);
  if (!Number.isFinite(ts)) return null;
  return Math.round((ts - fromMs) / 86_400_000);
}

export function formatDomainAgeLabel(days: number | null): string {
  if (days === null || !Number.isFinite(days) || days < 0) return 'Unknown';
  if (days < 30) return `${days}d`;
  if (days < 365) return `${Math.floor(days / 30)} mo`;
  const years = Math.floor(days / 365);
  const months = Math.floor((days % 365) / 30);
  return months > 0 ? `${years}y ${months}m` : `${years}y`;
}

export function computeDomainRiskSignals(input: {
  daysUntilExpiry: number | null;
  domainAgeDays: number | null;
  dnssec: DarkWebDomainIntel['dnssec'];
  registryStatus: string[];
  spfStatus: DarkWebDomainIntel['spfStatus'];
  dmarcStatus: DarkWebDomainIntel['dmarcStatus'];
}): DarkWebDomainRiskSignal[] {
  const signals: DarkWebDomainRiskSignal[] = [];

  if (input.daysUntilExpiry !== null) {
    if (input.daysUntilExpiry <= 14) {
      signals.push({
        label: input.daysUntilExpiry < 0 ? 'Domain Expired' : `Expires in ${input.daysUntilExpiry}d`,
        severity: 'critical',
      });
    } else if (input.daysUntilExpiry <= 45) {
      signals.push({
        label: `Renewal Due (${input.daysUntilExpiry}d)`,
        severity: 'warning',
      });
    } else {
      signals.push({ label: 'Registration Healthy', severity: 'good' });
    }
  }

  if (input.domainAgeDays !== null && input.domainAgeDays < 90) {
    signals.push({ label: 'Newly Registered (<90d)', severity: 'warning' });
  }

  const hasTransferLock = input.registryStatus.some((s) =>
    s.toLowerCase().replace(/\s+/g, '').includes('transferprohibited'),
  );
  if (hasTransferLock) {
    signals.push({ label: 'Transfer Lock Active', severity: 'good' });
  } else if (input.registryStatus.length > 0) {
    signals.push({ label: 'No Transfer Lock', severity: 'warning' });
  }

  if (input.dnssec === 'signed') {
    signals.push({ label: 'DNSSEC Signed', severity: 'good' });
  } else if (input.dnssec === 'unsigned') {
    signals.push({ label: 'DNSSEC Unsigned', severity: 'warning' });
  }

  if (input.spfStatus === 'present' && input.dmarcStatus === 'present') {
    signals.push({ label: 'SPF & DMARC Configured', severity: 'good' });
  } else if (input.spfStatus === 'missing' || input.dmarcStatus === 'missing') {
    const missing = [
      input.spfStatus === 'missing' ? 'SPF' : null,
      input.dmarcStatus === 'missing' ? 'DMARC' : null,
    ].filter(Boolean);
    signals.push({ label: `Missing ${missing.join(' & ')}`, severity: 'warning' });
  }

  return signals;
}

export function buildSampleDomainIntel(rawTarget: string): DarkWebDomainIntel {
  const domain = extractDomainFromDarkWebTarget(rawTarget) ?? 'acme-corp.io';
  const seed = hashSeed(`whois:${domain}`);
  const now = Date.now();

  const registrars = [
    'Cloudflare Registrar, Inc.',
    'MarkMonitor Inc.',
    'Namecheap, Inc.',
    'GoDaddy.com, LLC',
    'Amazon Registrar, Inc.',
  ];
  const countries = ['US', 'GB', 'DE', 'CA', 'SG'];
  const registrar = domain === 'acme-corp.io' ? 'Cloudflare Registrar, Inc.' : registrars[seed % registrars.length];
  const registrantCountry = domain === 'acme-corp.io' ? 'US' : countries[seed % countries.length];

  const ageDays = domain === 'acme-corp.io' ? 1862 : 180 + (seed % 2600);
  const expiresInDays = domain === 'acme-corp.io' ? 214 : 25 + (seed % 420);
  const updatedAgoDays = 14 + (seed % 120);

  const createdDate = new Date(now - ageDays * 86_400_000).toISOString().slice(0, 10);
  const updatedDate = new Date(now - updatedAgoDays * 86_400_000).toISOString().slice(0, 10);
  const expiresDate = new Date(now + expiresInDays * 86_400_000).toISOString().slice(0, 10);

  const dnssec: DarkWebDomainIntel['dnssec'] =
    domain === 'acme-corp.io' ? 'signed' : seed % 3 === 0 ? 'unsigned' : 'signed';
  const spfStatus: DarkWebDomainIntel['spfStatus'] =
    domain === 'acme-corp.io' ? 'present' : seed % 4 === 0 ? 'missing' : 'present';
  const dmarcStatus: DarkWebDomainIntel['dmarcStatus'] =
    domain === 'acme-corp.io' ? 'present' : seed % 3 === 1 ? 'missing' : 'present';

  const registryStatus =
    domain === 'acme-corp.io'
      ? ['clientTransferProhibited', 'clientDeleteProhibited', 'clientUpdateProhibited']
      : seed % 5 === 0
        ? ['ok']
        : ['clientTransferProhibited', 'clientDeleteProhibited'];

  const nsBase = domain.split('.')[0].slice(0, 12);
  const nameservers =
    domain === 'acme-corp.io'
      ? ['ns1.cloudflare.com', 'ns2.cloudflare.com']
      : [`ns1.${nsBase}-dns.net`, `ns2.${nsBase}-dns.net`];

  const mxHosts =
    domain === 'acme-corp.io'
      ? ['aspmx.l.google.com', 'alt1.aspmx.l.google.com']
      : [`mail.${domain}`, `mx2.${domain}`];

  const abuseDomain = registrar.toLowerCase().includes('cloudflare')
    ? 'cloudflare.com'
    : registrar.toLowerCase().includes('markmonitor')
      ? 'markmonitor.com'
      : registrar.toLowerCase().includes('namecheap')
        ? 'namecheap.com'
        : registrar.toLowerCase().includes('godaddy')
          ? 'godaddy.com'
          : 'registrar.amazon.com';

  const riskSignals = computeDomainRiskSignals({
    daysUntilExpiry: expiresInDays,
    domainAgeDays: ageDays,
    dnssec,
    registryStatus,
    spfStatus,
    dmarcStatus,
  });

  return {
    domain,
    source: 'sandbox_preview',
    registrar,
    registryStatus,
    createdDate,
    updatedDate,
    expiresDate,
    daysUntilExpiry: expiresInDays,
    domainAgeDays: ageDays,
    dnssec,
    nameservers,
    mxHosts,
    spfStatus,
    dmarcStatus,
    abuseContact: `abuse@${abuseDomain}`,
    registrantCountry,
    riskSignals,
    checkedAtIso: new Date(now).toISOString(),
  };
}

// ---------- 30-Day Breach Trend & Credential Leak Volume ----------

export interface DarkWebTrendPoint {
  dateIso: string;
  label: string;
  credentialLeaks: number;
  breachEvents: number;
  apiKeyLeaks: number;
  severityPeak: 'Critical' | 'High' | 'Medium' | 'None';
}

const MONTH_SHORT = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

function formatShortDate(isoDate: string): string {
  const parts = isoDate.split('-');
  if (parts.length !== 3) return isoDate;
  const monthIdx = Number(parts[1]) - 1;
  const day = Number(parts[2]);
  if (!Number.isInteger(monthIdx) || monthIdx < 0 || monthIdx > 11 || !Number.isInteger(day)) {
    return isoDate;
  }
  return `${MONTH_SHORT[monthIdx]} ${day}`;
}

export function buildDarkWeb30DayTrend(summary: DarkWebScanSummary): DarkWebTrendPoint[] {
  const seed = hashSeed(`trend:${summary.target}`);
  const anchorMs = Date.parse(summary.scannedAtIso);
  const endMs = Number.isFinite(anchorMs) ? anchorMs : Date.now();

  const severityRank: Record<DarkWebTrendPoint['severityPeak'], number> = {
    None: 0,
    Medium: 1,
    High: 2,
    Critical: 3,
  };

  // Index real discovered breaches by date so peaks align with the Breach Timeline table
  const breachByDate = new Map<
    string,
    { count: number; apiKeys: number; peak: DarkWebTrendPoint['severityPeak'] }
  >();
  for (const b of summary.breaches) {
    const existing = breachByDate.get(b.discoveredDate) ?? {
      count: 0,
      apiKeys: 0,
      peak: 'None' as const,
    };
    const isApi = b.exposedDataTypes.some(
      (t) => t.toLowerCase().includes('api key') || t.toLowerCase().includes('secret'),
    );
    breachByDate.set(b.discoveredDate, {
      count: existing.count + 1,
      apiKeys: existing.apiKeys + (isApi ? 1 : 0),
      peak: severityRank[b.severity] > severityRank[existing.peak] ? b.severity : existing.peak,
    });
  }

  const points: DarkWebTrendPoint[] = [];
  const scaleFactor = Math.max(0.75, Math.min(1.6, summary.riskScore / 70));

  for (let i = 29; i >= 0; i -= 1) {
    const dayDate = new Date(endMs - i * 86_400_000);
    const dateIso = dayDate.toISOString().slice(0, 10);
    const daySeed = hashSeed(`${seed}:${dateIso}`);
    const match = breachByDate.get(dateIso);

    // Subtle organic baseline wave + slightly elevated recent activity
    const recencyBoost = (30 - i) / 30;
    const wave = Math.round(((daySeed % 4) + Math.sin((30 - i) * 0.55) * 1.4 + recencyBoost * 1.5) * scaleFactor);
    const baseCreds = Math.max(0, wave);

    const breachEvents = match ? match.count : daySeed % 11 === 0 ? 1 : 0;
    const spikeCreds = match
      ? match.peak === 'Critical'
        ? 9 + (daySeed % 5)
        : match.peak === 'High'
          ? 6 + (daySeed % 4)
          : 4 + (daySeed % 3)
      : breachEvents > 0
        ? 3 + (daySeed % 2)
        : 0;

    const apiKeyLeaks = match
      ? match.apiKeys + (match.peak === 'Critical' && daySeed % 2 === 0 ? 1 : 0)
      : daySeed % 17 === 0
        ? 1
        : 0;

    const severityPeak: DarkWebTrendPoint['severityPeak'] = match
      ? match.peak
      : breachEvents > 0
        ? 'Medium'
        : 'None';

    points.push({
      dateIso,
      label: formatShortDate(dateIso),
      credentialLeaks: Math.max(0, baseCreds + spikeCreds),
      breachEvents,
      apiKeyLeaks,
      severityPeak,
    });
  }

  return points;
}


