export type PhishGuardPlanId = 'free' | 'starter' | 'professional' | 'enterprise';

export type PhishGuardBillingCycle = 'monthly' | 'yearly';

export type PhishGuardSubscriptionStatus =
  | 'active'
  | 'trial_exhausted'
  | 'past_due'
  | 'canceled'
  | 'refunded';

export type PhishGuardPaymentStatus =
  | 'pending_verification'
  | 'approved'
  | 'rejected'
  | 'refunded';

export type PhishGuardVerdict = 'Safe' | 'Suspicious' | 'Malicious';

export type PhishGuardSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const PHISHGUARD_YEARLY_DISCOUNT_RATIO = 0.2;

export const PHISHGUARD_META = {
  id: 'phishguard-ai',
  name: 'PhishGuard AI',
  shortName: 'PhishGuard AI',
  category: 'Phishing, Spoofing & Deepfake Scam Defense',
  tagline: 'AI-Powered Phishing, Malicious Link, Email Spoofing & Deepfake Scam Defense.',
  description:
    'Built for businesses, remote teams, agencies, and individuals defending against phishing emails, fake login links, domain spoofing, lookalike typo-squats, and AI-generated executive impersonation scams.',
  targetAudience: 'Businesses · Remote teams · Agencies · Security-conscious individuals',
  disclaimer:
    'Signed-in URL scans enrich static heuristics with live VirusTotal and Google Safe Browsing APIs whenever configured on the server; email forensics and AI triage use Gemini when configured. Demo sandbox, lookalike domain watch, and media metadata checks run deterministic analysis without fetching untrusted targets or executing payloads.',
} as const;

export interface PhishGuardPlanDefinition {
  id: PhishGuardPlanId;
  name: string;
  target: string;
  monthlyPriceUsd: number;
  yearlyMonthlyPriceUsd: number;
  yearlyTotalUsd: number;
  monthlyScanLimit: number; // -1 = unlimited
  maxBrandDomains: number; // -1 = unlimited
  maxSeats: number; // -1 = unlimited
  isOneTimeTrial: boolean;
  mostPopular?: boolean;
  features: string[];
  limitations: string[];
  ctaLabel: string;
  secondaryCtaLabel?: string;
}

export const PHISHGUARD_PLAN_ORDER: readonly PhishGuardPlanId[] = [
  'free',
  'starter',
  'professional',
  'enterprise',
];

export const PHISHGUARD_PLANS: Record<PhishGuardPlanId, PhishGuardPlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free',
    target: 'Individuals & teams evaluating real-time phishing triage',
    monthlyPriceUsd: 0,
    yearlyMonthlyPriceUsd: 0,
    yearlyTotalUsd: 0,
    monthlyScanLimit: 15,
    maxBrandDomains: 0,
    maxSeats: 1,
    isOneTimeTrial: true,
    features: [
      'Real-time malicious link check',
      'Basic AI phishing text analysis',
      'Threat verdict badge (Safe/Malicious)',
    ],
    limitations: [
      'No bulk email header forensics',
      'No brand lookalike domain monitoring',
      'No API access',
    ],
    ctaLabel: 'Start Free',
  },
  starter: {
    id: 'starter',
    name: 'Starter',
    target: 'Small teams protecting mailboxes & primary brand domains',
    monthlyPriceUsd: 15,
    yearlyMonthlyPriceUsd: 12,
    yearlyTotalUsd: 144,
    monthlyScanLimit: 300,
    maxBrandDomains: 1,
    maxSeats: 3,
    isOneTimeTrial: false,
    features: [
      'Everything in Free',
      'Deep Email Header (SPF/DKIM/DMARC) analysis',
      'Automated weekly lookalike domain alerts',
      'Downloadable threat reports',
      'Email support',
    ],
    limitations: ['Manual scans only (no automated webhook/API integration)'],
    ctaLabel: 'Subscribe Now',
  },
  professional: {
    id: 'professional',
    name: 'Professional',
    target: 'Growing businesses, remote teams & multi-brand agencies',
    monthlyPriceUsd: 39,
    yearlyMonthlyPriceUsd: 31,
    yearlyTotalUsd: 372,
    monthlyScanLimit: -1,
    maxBrandDomains: 5,
    maxSeats: 15,
    isOneTimeTrial: false,
    mostPopular: true,
    features: [
      'Everything in Starter',
      '24/7 Real-time Brand Impersonation & Phishing Domain Radar',
      'AI Deepfake scam media verification',
      'REST API & Webhook integration for internal tools',
      'Priority chat & email support',
    ],
    limitations: ['Standard cloud processing queue (no custom SIEM connector)'],
    ctaLabel: 'Subscribe Now',
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    target: 'Organizations requiring automated takedowns, SIEM & simulations',
    monthlyPriceUsd: 149,
    yearlyMonthlyPriceUsd: 119,
    yearlyTotalUsd: 1428,
    monthlyScanLimit: -1,
    maxBrandDomains: -1,
    maxSeats: -1,
    isOneTimeTrial: false,
    features: [
      'Everything in Professional',
      'Automated takedown request generator for fake phishing sites',
      'SIEM/SOAR & Slack/Teams real-time alert integration',
      'Custom employee phishing simulation campaigns',
      '24/7 dedicated security analyst & SLA guarantee',
    ],
    limitations: [],
    ctaLabel: 'Subscribe Now',
    secondaryCtaLabel: 'Contact Sales',
  },
};

export const PHISHGUARD_AUDIT_EVENTS = [
  'phishguard_url_scanned',
  'phishguard_email_analyzed',
  'phishguard_domain_watched',
  'phishguard_domain_removed',
  'phishguard_media_checked',
  'phishguard_free_trial_claimed',
  'phishguard_payment_submitted',
  'phishguard_payment_approved',
  'phishguard_payment_rejected',
  'phishguard_payment_refunded',
  'phishguard_subscription_updated',
] as const;

export type PhishGuardAuditEventType = (typeof PHISHGUARD_AUDIT_EVENTS)[number];

export interface PhishGuardAuditLogEntry {
  id: string;
  ownerId: string;
  actorEmail: string;
  eventType: PhishGuardAuditEventType;
  targetResource: string;
  details: string;
  createdAtIso: string;
}

export function getPhishGuardAmountUsd(
  planId: Exclude<PhishGuardPlanId, 'free'>,
  billingCycle: PhishGuardBillingCycle,
): number {
  const plan = PHISHGUARD_PLANS[planId];
  return billingCycle === 'yearly' ? plan.yearlyTotalUsd : plan.monthlyPriceUsd;
}

export function formatPhishGuardLimit(value: number, singular: string, plural: string): string {
  if (value < 0) return `Unlimited ${plural}`;
  if (value === 0) return `None`;
  return `${value.toLocaleString()} ${value === 1 ? singular : plural}`;
}

export function mapRiskLevelToVerdict(
  riskLevel: string | undefined | null,
): PhishGuardVerdict {
  const lower = (riskLevel || '').toLowerCase();
  if (lower === 'critical' || lower === 'malicious') return 'Malicious';
  if (lower === 'high' || lower === 'medium' || lower === 'suspicious') return 'Suspicious';
  return 'Safe';
}

// ---------- URL & Domain Phishing Heuristic Analyzer ----------

export interface PhishGuardFinding {
  label: string;
  detail: string;
  severity: PhishGuardSeverity;
}

export interface PhishGuardUrlResult {
  submittedUrl: string;
  hostname: string;
  protocol: string;
  syntaxValid: boolean;
  verdict: PhishGuardVerdict;
  riskScore: number; // 0 (safe) to 100 (critical malicious)
  sslStatus: 'HTTPS Present' | 'Insecure HTTP' | 'Non-Standard Scheme' | 'Invalid';
  lookalikeTarget: string | null;
  domainAgeSignal: 'Likely Established' | 'Suspicious Pattern' | 'Unknown (Live WHOIS Not Attached)';
  findings: PhishGuardFinding[];
  recommendations: string[];
  threatIntelSummary?: string;
  virusTotalVerdict?: string;
  safeBrowsingVerdict?: string;
  engineLabel: string;
  scannedAtIso: string;
}

const KNOWN_IMPERSONATED_BRANDS = [
  'microsoft',
  'google',
  'apple',
  'paypal',
  'amazon',
  'stripe',
  'github',
  'slack',
  'docusign',
  'dropbox',
  'okta',
  'netflix',
  'coinbase',
  'binance',
  'chase',
  'wellsfargo',
  'meta',
  'linkedin',
  'airtm',
];

const SUSPICIOUS_TLDS = [
  '.zip',
  '.xyz',
  '.top',
  '.click',
  '.gq',
  '.tk',
  '.ml',
  '.ga',
  '.cf',
  '.work',
  '.support',
  '.country',
  '.rest',
  '.kim',
];

const PHISHING_PATH_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'account-update',
  'password',
  'reset',
  'webscr',
  'banking',
  'secure-check',
  'suspend',
  'wallet',
  'invoice',
  'oauth',
  'auth-confirm',
  'mfa-reset',
];

function normalizeHomoglyphs(input: string): string {
  return input
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/@/g, 'a')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

export function analyzePhishGuardUrl(rawInput: string): PhishGuardUrlResult {
  const trimmed = rawInput.trim().slice(0, 2048);
  const nowIso = new Date().toISOString();

  if (!trimmed) {
    return {
      submittedUrl: '',
      hostname: '',
      protocol: '',
      syntaxValid: false,
      verdict: 'Suspicious',
      riskScore: 40,
      sslStatus: 'Invalid',
      lookalikeTarget: null,
      domainAgeSignal: 'Unknown (Live WHOIS Not Attached)',
      findings: [
        {
          label: 'Empty URL submitted',
          detail: 'Paste a full link or domain name to inspect.',
          severity: 'medium',
        },
      ],
      recommendations: ['Enter an HTTP/HTTPS URL such as https://example.com.'],
      engineLabel: 'PhishGuard Static Lexical Engine',
      scannedAtIso: nowIso,
    };
  }

  let candidate = trimmed;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL | null = null;
  try {
    parsed = new URL(candidate);
  } catch {
    parsed = null;
  }

  if (!parsed || !parsed.hostname) {
    return {
      submittedUrl: trimmed,
      hostname: '',
      protocol: '',
      syntaxValid: false,
      verdict: 'Suspicious',
      riskScore: 55,
      sslStatus: 'Invalid',
      lookalikeTarget: null,
      domainAgeSignal: 'Suspicious Pattern',
      findings: [
        {
          label: 'Malformed URL syntax',
          detail: 'The submitted string could not be parsed as a valid web address.',
          severity: 'medium',
        },
      ],
      recommendations: ['Treat malformed or obfuscated links with caution and verify via official channels.'],
      engineLabel: 'PhishGuard Static Lexical Engine',
      scannedAtIso: nowIso,
    };
  }

  const findings: PhishGuardFinding[] = [];
  let score = 4;
  const hostname = parsed.hostname.toLowerCase();
  const fullLower = parsed.href.toLowerCase();
  const protocol = parsed.protocol.toLowerCase();
  let lookalikeTarget: string | null = null;

  let sslStatus: PhishGuardUrlResult['sslStatus'] = 'HTTPS Present';
  if (protocol === 'http:') {
    sslStatus = 'Insecure HTTP';
    score += 22;
    findings.push({
      label: 'Missing TLS / HTTPS Encryption',
      detail: 'Plain HTTP transmits credentials and cookies without transport encryption.',
      severity: 'medium',
    });
  } else if (protocol !== 'https:') {
    sslStatus = 'Non-Standard Scheme';
    score += 55;
    findings.push({
      label: `Dangerous URI Scheme (${protocol})`,
      detail: 'Non-HTTP(S) schemes can trigger script execution or unintended local protocol handlers.',
      severity: 'critical',
    });
  }

  if (parsed.username || parsed.password || trimmed.includes('@')) {
    score += 38;
    findings.push({
      label: 'Credential Trick (@) in URL Authority',
      detail: 'Userinfo before "@" disguises the true destination hostname from casual inspection.',
      severity: 'critical',
    });
  }

  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.startsWith('[')) {
    score += 35;
    findings.push({
      label: 'Raw IP Address Host',
      detail: 'Legitimate login portals almost never use bare IPv4/IPv6 literals.',
      severity: 'high',
    });
  }

  if (hostname.includes('xn--')) {
    score += 32;
    findings.push({
      label: 'Punycode / IDN Homograph Encoding',
      detail: 'Internationalized domain names (xn--) can visually mimic trusted ASCII letters.',
      severity: 'high',
    });
  }

  const tldHit = SUSPICIOUS_TLDS.find((tld) => hostname.endsWith(tld));
  if (tldHit) {
    score += 24;
    findings.push({
      label: `High-Risk TLD (${tldHit})`,
      detail: 'This top-level domain is frequently abused for disposable phishing infrastructure.',
      severity: 'high',
    });
  }

  const parts = hostname.split('.').filter(Boolean);
  if (parts.length >= 4) {
    score += 18;
    findings.push({
      label: 'Excessive Subdomain Nesting',
      detail: `Hostname contains ${parts.length} labels, a common tactic to hide the registrable domain.`,
      severity: 'medium',
    });
  }

  const normalizedHost = normalizeHomoglyphs(hostname);
  const normalizedHostI = normalizedHost.replace(/l/g, 'i');
  const registrableRoot = parts.slice(-2).join('.');
  for (const brand of KNOWN_IMPERSONATED_BRANDS) {
    const exactLegit =
      registrableRoot === `${brand}.com` ||
      registrableRoot === `${brand}.org` ||
      registrableRoot === `${brand}.net` ||
      registrableRoot === `${brand}.io`;
    const brandI = brand.replace(/l/g, 'i');
    if (
      !exactLegit &&
      (hostname.includes(brand) || normalizedHost.includes(brand) || normalizedHostI.includes(brandI))
    ) {
      lookalikeTarget = brand;
      score += !hostname.includes(brand) ? 36 : 26;
      findings.push({
        label: `Lookalike Brand Impersonation (${brand})`,
        detail: `Hostname "${hostname}" references "${brand}" outside its official primary domain.`,
        severity: !hostname.includes(brand) ? 'critical' : 'high',
      });
      break;
    }
  }

  const matchedKeywords = PHISHING_PATH_KEYWORDS.filter(
    (kw) => parsed!.pathname.toLowerCase().includes(kw) || hostname.includes(kw),
  );
  if (matchedKeywords.length > 0) {
    score += Math.min(28, matchedKeywords.length * 10);
    findings.push({
      label: `Credential-Harvesting Keywords (${matchedKeywords.slice(0, 3).join(', ')})`,
      detail: 'URL combines authentication or urgent account keywords often seen on fake login kits.',
      severity: matchedKeywords.length >= 2 ? 'high' : 'medium',
    });
  }

  if (parsed.search.toLowerCase().includes('redirect=') || parsed.search.toLowerCase().includes('next=http')) {
    score += 15;
    findings.push({
      label: 'Open Redirect Parameter Pattern',
      detail: 'Query string contains an external redirect parameter used to bounce victims through trusted sites.',
      severity: 'medium',
    });
  }

  const clampedScore = Math.max(0, Math.min(100, score));
  const verdict: PhishGuardVerdict =
    clampedScore >= 65 ? 'Malicious' : clampedScore >= 28 ? 'Suspicious' : 'Safe';

  if (findings.length === 0) {
    findings.push({
      label: 'No Static Phishing Patterns Matched',
      detail: 'HTTPS syntax is clean with no lookalike brand spoofing, raw IP, or credential-lure keywords.',
      severity: 'info',
    });
  }

  const recommendations =
    verdict === 'Malicious'
      ? [
          'Do not open this link or enter credentials, MFA codes, or payment details.',
          'Block the domain at your secure web gateway / DNS filter and report it to IT Security.',
          'If anyone clicked the link, reset affected passwords and revoke active sessions immediately.',
        ]
      : verdict === 'Suspicious'
        ? [
            'Verify the sender and navigate manually to the official domain using a bookmark.',
            'Run a live VirusTotal & Google Safe Browsing lookup before sharing with teammates.',
          ]
        : [
            'Continue verifying unexpected sign-in prompts even when static checks appear clean.',
            'Pair static checks with real-time VirusTotal & Google Safe Browsing reputation feeds.',
          ];

  const domainAgeSignal: PhishGuardUrlResult['domainAgeSignal'] =
    lookalikeTarget || tldHit
      ? 'Suspicious Pattern'
      : verdict === 'Safe'
        ? 'Likely Established'
        : 'Unknown (Live WHOIS Not Attached)';

  return {
    submittedUrl: parsed.href,
    hostname,
    protocol,
    syntaxValid: true,
    verdict,
    riskScore: clampedScore,
    sslStatus,
    lookalikeTarget,
    domainAgeSignal,
    findings,
    recommendations,
    engineLabel: 'PhishGuard Static Lexical Engine',
    scannedAtIso: nowIso,
  };
}

// ---------- AI Email & Raw Header (SPF/DKIM/DMARC) Analyzer ----------

export interface EmailAuthCheck {
  protocol: 'SPF' | 'DKIM' | 'DMARC';
  status: 'pass' | 'fail' | 'softfail' | 'none' | 'unknown';
  detail: string;
}

export interface PhishGuardEmailResult {
  verdict: PhishGuardVerdict;
  riskScore: number;
  summary: string;
  declaredFrom: string | null;
  replyTo: string | null;
  returnPath: string | null;
  spoofingDetected: boolean;
  authChecks: EmailAuthCheck[];
  extractedLinks: Array<{ url: string; verdict: PhishGuardVerdict; riskScore: number }>;
  indicators: PhishGuardFinding[];
  recommendations: string[];
  engineLabel: string;
  scannedAtIso: string;
}

const URGENCY_PATTERNS: Array<{ label: string; pattern: RegExp; weight: number; severity: PhishGuardSeverity; detail: string }> = [
  {
    label: 'Account Suspension / Urgent Threat',
    pattern: /\b(account.{0,20}(suspend|lock|deactivat|clos|terminat)|within\s+\d+\s*(hour|hr|minute|min)|final\s+notice|immediate\s+action)\b/i,
    weight: 22,
    severity: 'high',
    detail: 'Creates artificial urgency to rush victims past normal verification checks.',
  },
  {
    label: 'Credential / MFA Harvesting Lure',
    pattern: /\b(verify\s+your\s+(account|password|identity|login)|reset\s+your\s+password|confirm\s+your\s+mfa|one-?time\s+code|sign\s+in\s+below)\b/i,
    weight: 24,
    severity: 'high',
    detail: 'Directly solicits credentials, sign-in actions, or multi-factor verification tokens.',
  },
  {
    label: 'Financial / Wire Transfer Pressure',
    pattern: /\b(wire\s+transfer|gift\s+card|overdue\s+invoice|payroll\s+update|bank\s+details|crypto\s+wallet|confidential\s+payment)\b/i,
    weight: 26,
    severity: 'critical',
    detail: 'Matches Business Email Compromise (BEC) invoice diversion or executive wire-fraud language.',
  },
  {
    label: 'Generic Impersonal Greeting',
    pattern: /\b(dear\s+(customer|user|valued\s+member|account\s+holder|employee))\b/i,
    weight: 10,
    severity: 'low',
    detail: 'Mass-phishing messages frequently avoid addressing recipients by name.',
  },
];

function extractEmailDomain(headerVal: string | null): string | null {
  if (!headerVal) return null;
  const match = headerVal.match(/@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
  return match ? match[1].toLowerCase() : null;
}

function extractHeaderValue(raw: string, headerName: string): string | null {
  const re = new RegExp(`^${headerName}:\\s*(.+)$`, 'im');
  const match = raw.match(re);
  return match ? match[1].trim().slice(0, 300) : null;
}

export function analyzePhishGuardEmail(params: {
  rawHeaders?: string;
  bodyText: string;
  sender?: string;
  subject?: string;
}): PhishGuardEmailResult {
  const headers = params.rawHeaders || '';
  const body = params.bodyText || '';
  const combined = `${headers}\n${params.subject || ''}\n${body}`;

  const declaredFrom = extractHeaderValue(headers, 'From') || params.sender?.trim() || null;
  const replyTo = extractHeaderValue(headers, 'Reply-To');
  const returnPath = extractHeaderValue(headers, 'Return-Path');
  const authResults = extractHeaderValue(headers, 'Authentication-Results') || '';
  const receivedSpf = extractHeaderValue(headers, 'Received-SPF') || '';

  const indicators: PhishGuardFinding[] = [];
  let score = 5;

  // SPF check
  const spfMatch =
    receivedSpf.match(/\b(pass|fail|softfail|neutral|none)\b/i) ||
    authResults.match(/spf=(pass|fail|softfail|neutral|none)/i);
  const spfStatus = (spfMatch?.[1]?.toLowerCase() || (headers.trim() ? 'none' : 'unknown')) as EmailAuthCheck['status'];
  if (spfStatus === 'fail' || spfStatus === 'softfail') {
    score += spfStatus === 'fail' ? 28 : 16;
    indicators.push({
      label: `SPF ${spfStatus.toUpperCase()}`,
      detail: 'Sending mail server is not authorized by the declared sender domain SPF record.',
      severity: spfStatus === 'fail' ? 'critical' : 'high',
    });
  }

  // DKIM check
  const dkimMatch = authResults.match(/dkim=(pass|fail|none)/i);
  const dkimStatus = (
    dkimMatch?.[1]?.toLowerCase() ||
    (/DKIM-Signature:/i.test(headers) ? 'pass' : headers.trim() ? 'none' : 'unknown')
  ) as EmailAuthCheck['status'];
  if (dkimStatus === 'fail') {
    score += 24;
    indicators.push({
      label: 'DKIM Signature Failure',
      detail: 'Cryptographic message signature failed validation, suggesting tampering or spoofing.',
      severity: 'critical',
    });
  }

  // DMARC check
  const dmarcMatch = authResults.match(/dmarc=(pass|fail|none)/i);
  const dmarcStatus = (dmarcMatch?.[1]?.toLowerCase() || (headers.trim() ? 'none' : 'unknown')) as EmailAuthCheck['status'];
  if (dmarcStatus === 'fail') {
    score += 26;
    indicators.push({
      label: 'DMARC Alignment Failure',
      detail: 'Message failed DMARC policy alignment between header From domain and authenticated source.',
      severity: 'critical',
    });
  }

  // Domain mismatch spoofing
  const fromDomain = extractEmailDomain(declaredFrom);
  const replyDomain = extractEmailDomain(replyTo);
  const returnDomain = extractEmailDomain(returnPath);
  let spoofingDetected = spfStatus === 'fail' || dkimStatus === 'fail' || dmarcStatus === 'fail';

  if (fromDomain && replyDomain && fromDomain !== replyDomain) {
    spoofingDetected = true;
    score += 25;
    indicators.push({
      label: 'Reply-To Domain Mismatch',
      detail: `From domain (${fromDomain}) differs from Reply-To domain (${replyDomain}). Replies go to an attacker-controlled mailbox.`,
      severity: 'high',
    });
  }

  if (fromDomain && returnDomain && !returnDomain.endsWith(fromDomain) && !fromDomain.endsWith(returnDomain)) {
    spoofingDetected = true;
    score += 18;
    indicators.push({
      label: 'Return-Path Domain Mismatch',
      detail: `Bounce address domain (${returnDomain}) does not align with declared sender (${fromDomain}).`,
      severity: 'medium',
    });
  }

  // Social engineering urgency
  for (const rule of URGENCY_PATTERNS) {
    if (rule.pattern.test(combined)) {
      score += rule.weight;
      indicators.push({
        label: rule.label,
        detail: rule.detail,
        severity: rule.severity,
      });
    }
  }

  // Extract links and scan each
  const urlMatches = Array.from(new Set(combined.match(/https?:\/\/[^\s"'<>()]+/gi) || [])).slice(0, 8);
  const extractedLinks = urlMatches.map((url) => {
    const res = analyzePhishGuardUrl(url);
    return { url: res.submittedUrl, verdict: res.verdict, riskScore: res.riskScore };
  });

  const worstLinkScore = extractedLinks.reduce((max, l) => Math.max(max, l.riskScore), 0);
  if (worstLinkScore >= 65) {
    score += 25;
    indicators.push({
      label: 'Malicious Embedded Payload Link',
      detail: 'At least one embedded URL triggered critical phishing/lookalike link rules.',
      severity: 'critical',
    });
  } else if (worstLinkScore >= 28) {
    score += 12;
    indicators.push({
      label: 'Suspicious Embedded Link',
      detail: 'Message contains a link exhibiting suspicious TLD, redirect, or keyword anomalies.',
      severity: 'medium',
    });
  }

  const clampedScore = Math.max(0, Math.min(100, score));
  const verdict: PhishGuardVerdict =
    clampedScore >= 60 ? 'Malicious' : clampedScore >= 28 ? 'Suspicious' : 'Safe';

  if (indicators.length === 0) {
    indicators.push({
      label: 'No Spoofing or Urgency Signals Matched',
      detail: 'Paste raw SMTP headers (Authentication-Results / Received-SPF) for full cryptographic validation.',
      severity: 'info',
    });
  }

  const authChecks: EmailAuthCheck[] = [
    {
      protocol: 'SPF',
      status: spfStatus,
      detail:
        spfStatus === 'unknown'
          ? 'Include raw headers to evaluate SPF.'
          : spfStatus === 'none'
            ? 'No Received-SPF or spf= result found in pasted headers.'
            : `Detected spf=${spfStatus} in message headers.`,
    },
    {
      protocol: 'DKIM',
      status: dkimStatus,
      detail:
        dkimStatus === 'unknown'
          ? 'Include raw headers to evaluate DKIM.'
          : dkimStatus === 'none'
            ? 'No DKIM-Signature or dkim= result found in pasted headers.'
            : `Detected dkim=${dkimStatus} in message headers.`,
    },
    {
      protocol: 'DMARC',
      status: dmarcStatus,
      detail:
        dmarcStatus === 'unknown'
          ? 'Include raw headers to evaluate DMARC.'
          : dmarcStatus === 'none'
            ? 'No dmarc= alignment result found in pasted headers.'
            : `Detected dmarc=${dmarcStatus} in message headers.`,
    },
  ];

  const summary =
    verdict === 'Malicious'
      ? 'High-confidence phishing or spoofing indicators detected. Quarantine this message and do not click links or authorize requests.'
      : verdict === 'Suspicious'
        ? 'Suspicious social engineering or header anomalies detected. Confirm sender identity out-of-band before responding.'
        : 'Low static phishing risk observed. Always verify sensitive payment or login requests independently.';

  const recommendations =
    verdict === 'Malicious'
      ? [
          'Quarantine the message and block the Reply-To/sending IP in your email gateway.',
          'Do not download attachments, follow embedded links, or reply to this thread.',
          'Notify potential internal targets and check mailbox audit logs for similar senders.',
        ]
      : [
          'Confirm financial or credential requests using a known phone number or internal chat.',
          'Inspect raw SMTP headers whenever external senders claim urgent IT or billing issues.',
        ];

  return {
    verdict,
    riskScore: clampedScore,
    summary,
    declaredFrom,
    replyTo,
    returnPath,
    spoofingDetected,
    authChecks,
    extractedLinks,
    indicators,
    recommendations,
    engineLabel: 'PhishGuard Header Forensics & Static Triage',
    scannedAtIso: new Date().toISOString(),
  };
}

// ---------- Brand Impersonation & Lookalike Domain Watch ----------

export interface LookalikeDomainCandidate {
  domain: string;
  technique: string;
  riskLevel: 'Critical' | 'High' | 'Medium';
  riskScore: number;
  status: 'Flagged Pattern' | 'Monitoring' | 'Takedown Drafted';
  recommendedAction: string;
}

export function normalizeBrandDomain(raw: string): string | null {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .split('/')[0]
    .split(':')[0]
    .replace(/^www\./, '');
  if (!/^[a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,}$/.test(cleaned)) {
    return null;
  }
  return cleaned;
}

export function generateLookalikeDomains(primaryDomainRaw: string): LookalikeDomainCandidate[] {
  const domain = normalizeBrandDomain(primaryDomainRaw);
  if (!domain) return [];

  const firstDot = domain.indexOf('.');
  const brand = domain.slice(0, firstDot);
  const tld = domain.slice(firstDot); // e.g. ".com"

  const candidates: LookalikeDomainCandidate[] = [];
  const push = (
    d: string,
    technique: string,
    riskLevel: LookalikeDomainCandidate['riskLevel'],
    riskScore: number,
    recommendedAction: string,
  ) => {
    if (d !== domain && !candidates.some((c) => c.domain === d)) {
      candidates.push({
        domain: d,
        technique,
        riskLevel,
        riskScore,
        status: riskLevel === 'Critical' ? 'Flagged Pattern' : 'Monitoring',
        recommendedAction,
      });
    }
  };

  // Homoglyph substitution
  const homo = brand
    .replace(/o/g, '0')
    .replace(/l/g, '1')
    .replace(/i/g, '1')
    .replace(/e/g, '3');
  if (homo !== brand) {
    push(
      `${homo}${tld}`,
      'Homoglyph Character Swap',
      'Critical',
      94,
      'Register defensively or submit registrar abuse notice if active.',
    );
    push(
      `${homo}-login${tld}`,
      'Homoglyph + Login Lure',
      'Critical',
      97,
      'Generate takedown request and block at DNS/email gateway.',
    );
  }

  // Hyphenated phishing lures
  push(
    `${brand}-login${tld}`,
    'Credential Portal Lure',
    'Critical',
    92,
    'Add to high-priority DNS blocklist and monitor MX records.',
  );
  push(
    `${brand}-security.net`,
    'Impersonation Sub-Brand (.net)',
    'High',
    82,
    'Monitor SSL certificate transparency logs for issuance spikes.',
  );
  push(
    `verify-${brand}.com`,
    'Action Prefix Spoof',
    'High',
    84,
    'Alert employees to ignore external verification links.',
  );
  push(
    `${brand}-billing.xyz`,
    'High-Risk TLD Invoice Lure',
    'High',
    79,
    'Flag inbound emails referencing this domain for DMARC quarantine.',
  );

  // Character transposition / omission
  if (brand.length >= 4) {
    const omitted = brand.slice(0, 2) + brand.slice(3);
    push(
      `${omitted}${tld}`,
      'Missing Character Typosquat',
      'Medium',
      68,
      'Monitor WHOIS registration status weekly.',
    );
    const swapped = brand.slice(0, 1) + brand[2] + brand[1] + brand.slice(3);
    push(
      `${swapped}${tld}`,
      'Adjacent Key Transposition',
      'Medium',
      64,
      'Evaluate defensive registration cost vs. brand risk.',
    );
  }

  return candidates.sort((a, b) => b.riskScore - a.riskScore);
}

export function buildPhishGuardTakedownNotice(params: {
  primaryDomain: string;
  lookalikeDomain: string;
  reporterEmail: string;
}): string {
  const date = new Date().toISOString().slice(0, 10);
  return [
    `Subject: Urgent Phishing / Brand Impersonation Takedown Request — ${params.lookalikeDomain}`,
    `Date: ${date}`,
    `Reporter: ${params.reporterEmail || 'security@your-company.com'}`,
    '',
    'To the Domain Registrar Abuse & Trust/Safety Team,',
    '',
    `We are reporting the lookalike domain "${params.lookalikeDomain}" for suspected impersonation and phishing targeting users of our legitimate domain "${params.primaryDomain}".`,
    '',
    'Requested Actions:',
    '1. Review DNS, hosting content, and active SSL certificates associated with this domain.',
    '2. Suspend resolution / phishing landing pages if unauthorized brand impersonation is confirmed.',
    '3. Confirm receipt and provide a case tracking reference number.',
    '',
    'Generated by CyberGuard AI — PhishGuard AI Brand Impersonation Watch.',
  ].join('\n');
}

// ---------- Deepfake & Voice/Media Scam Metadata Check ----------

export interface PhishGuardMediaCheckResult {
  targetLabel: string;
  inputType: 'file_metadata' | 'url';
  verdict: PhishGuardVerdict;
  riskScore: number;
  mediaKind: 'audio' | 'video' | 'image' | 'unknown';
  indicators: PhishGuardFinding[];
  recommendations: string[];
  disclaimer: string;
  scannedAtIso: string;
}

const DEEPFAKE_CUE_WORDS = [
  'deepfake',
  'voiceclone',
  'voice-clone',
  'cloned',
  'elevenlabs',
  'tts',
  'synthetic',
  'ai-gen',
  'ceo-urgent',
  'wire-urgent',
  'impersonation',
  'lip-sync',
  'faceswap',
];

export function analyzePhishGuardMedia(params: {
  filename?: string;
  mimeType?: string;
  fileSizeBytes?: number;
  mediaUrl?: string;
  contextNote?: string;
}): PhishGuardMediaCheckResult {
  const label = (params.filename || params.mediaUrl || 'media-sample').trim().slice(0, 240);
  const inputType = params.mediaUrl && !params.filename ? 'url' : 'file_metadata';
  const combined = `${label} ${params.contextNote || ''}`.toLowerCase();

  let mediaKind: PhishGuardMediaCheckResult['mediaKind'] = 'unknown';
  const mime = (params.mimeType || '').toLowerCase();
  if (mime.startsWith('audio/') || /\.(mp3|wav|m4a|ogg|aac|flac)$/i.test(label)) {
    mediaKind = 'audio';
  } else if (mime.startsWith('video/') || /\.(mp4|mov|webm|mkv|avi)$/i.test(label)) {
    mediaKind = 'video';
  } else if (mime.startsWith('image/') || /\.(jpg|jpeg|png|webp|gif)$/i.test(label)) {
    mediaKind = 'image';
  }

  const indicators: PhishGuardFinding[] = [];
  let score = 10;

  if (/\.(mp4|mp3|wav|jpg|png)\.(exe|bat|scr|zip|js|html)$/i.test(label)) {
    score += 65;
    indicators.push({
      label: 'Deceptive Double File Extension',
      detail: 'File masquerades as media while ending in an executable or script extension.',
      severity: 'critical',
    });
  }

  const matchedCues = DEEPFAKE_CUE_WORDS.filter((cue) => combined.includes(cue));
  if (matchedCues.length > 0) {
    score += Math.min(48, matchedCues.length * 18);
    indicators.push({
      label: `Synthetic Media / Scam Cues (${matchedCues.slice(0, 3).join(', ')})`,
      detail: 'Metadata or context references voice cloning, synthetic media, or urgent executive lures.',
      severity: matchedCues.length >= 2 ? 'high' : 'medium',
    });
  }

  if (/\b(ceo|cfo|founder|director|wire|urgent|secret|gift card|bank)\b/i.test(combined)) {
    score += 22;
    indicators.push({
      label: 'Executive Impersonation / Financial Context',
      detail: 'Voice or video requests demanding urgent, confidential financial action are a primary deepfake scam pattern.',
      severity: 'high',
    });
  }

  if (inputType === 'url' && params.mediaUrl) {
    const urlCheck = analyzePhishGuardUrl(params.mediaUrl);
    if (urlCheck.verdict !== 'Safe') {
      score += Math.round(urlCheck.riskScore * 0.45);
      indicators.push({
        label: `Host URL Risk (${urlCheck.verdict})`,
        detail: `Hosting link scored ${urlCheck.riskScore}/100 on PhishGuard URL heuristics.`,
        severity: urlCheck.verdict === 'Malicious' ? 'critical' : 'medium',
      });
    }
  }

  if (
    params.fileSizeBytes !== undefined &&
    mediaKind === 'audio' &&
    params.fileSizeBytes > 0 &&
    params.fileSizeBytes < 18000
  ) {
    score += 14;
    indicators.push({
      label: 'Unusually Short / Low-Bitrate Audio',
      detail: 'Very small voice clips often mask neural vocoder artifacts.',
      severity: 'low',
    });
  }

  const clampedScore = Math.max(0, Math.min(100, score));
  const verdict: PhishGuardVerdict =
    clampedScore >= 65 ? 'Malicious' : clampedScore >= 30 ? 'Suspicious' : 'Safe';

  if (indicators.length === 0) {
    indicators.push({
      label: 'No Suspicious Metadata Cues Found',
      detail: 'Filename, container format, and provided context did not trigger static impersonation heuristics.',
      severity: 'info',
    });
  }

  return {
    targetLabel: label,
    inputType,
    verdict,
    riskScore: clampedScore,
    mediaKind,
    indicators,
    recommendations: [
      'Always verify urgent executive audio/video requests with a callback to a pre-known phone number.',
      'Require dual-approval workflows for wire transfers, payroll changes, or credential resets.',
      'Do not rely on voice recognition or caller ID alone for high-value approvals.',
    ],
    disclaimer:
      'Advisory static metadata and context triage only. Definitive neural deepfake probability requires a benchmarked ML checkpoint attached on the server.',
    scannedAtIso: new Date().toISOString(),
  };
}

// ---------- Interactive Demo Sample Presets ----------

export const PHISHGUARD_DEMO_SAMPLES = {
  maliciousUrl: 'http://m1crosoft-account-verify.xyz/login?redirect=https://evil-portal.example',
  safeUrl: 'https://github.com/security',
  phishingHeaders: [
    'From: "IT Helpdesk" <support@acmecorp.com>',
    'Reply-To: urgent-reset@acmec0rp-login.xyz',
    'Return-Path: <mailer@bulk-sender.top>',
    'Received-SPF: fail (sender IP is not permitted for acmecorp.com)',
    'Authentication-Results: spf=fail dkim=fail dmarc=fail',
    'Subject: FINAL NOTICE: Account suspended within 2 hours',
  ].join('\n'),
  phishingBody:
    'Dear Customer, your Microsoft 365 password expires today. Verify your account within 2 hours or access will be permanently locked: http://m1crosoft-account-verify.xyz/login\n\nWire transfer confirmation invoice is also attached.',
  brandDomain: 'company.com',
  mediaUrl: 'https://urgent-exec-share.xyz/ceo-urgent-voiceclone.mp3',
  mediaContext: 'Urgent WhatsApp voice note from CEO asking to process a confidential wire transfer today.',
} as const;
