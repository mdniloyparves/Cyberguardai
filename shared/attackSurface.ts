export type AttackSurfacePlanId = 'free' | 'starter' | 'professional' | 'enterprise';

export type AttackSurfaceBillingCycle = 'monthly' | 'yearly';

export type AttackSurfaceSubscriptionStatus =
  | 'active'
  | 'trial_exhausted'
  | 'past_due'
  | 'canceled'
  | 'refunded';

export type AttackSurfacePaymentStatus =
  | 'pending_verification'
  | 'approved'
  | 'rejected'
  | 'refunded';

export type AttackSurfaceAssetType =
  | 'subdomain'
  | 'ip_address'
  | 'cloud_bucket'
  | 'ssl_certificate'
  | 'web_application';

export type AttackSurfaceAssetStatus =
  | 'active'
  | 'exposed'
  | 'expiring'
  | 'shadow_it';

export type AttackSurfaceSeverity = 'critical' | 'high' | 'medium' | 'low';

export const ATTACK_SURFACE_YEARLY_DISCOUNT_RATIO = 0.2;
export const ATTACK_SURFACE_DEMO_DOMAIN = 'acme-enterprise.io';

export const ATTACK_SURFACE_META = {
  id: 'attacksurface-ai',
  name: 'AttackSurface AI',
  shortName: 'AttackSurface AI',
  category: 'External Attack Surface Management (EASM)',
  tagline:
    'Continuously discover, monitor, and score every public-facing asset before attackers exploit it.',
  description:
    'Maps subdomains, public IPs, cloud storage buckets, SSL/TLS certificates, web applications, open ports, DNS misconfigurations, and shadow IT—complete with an AI Remediation Advisor.',
  targetAudience: 'Security Teams · CISOs · DevSecOps · MSPs · Enterprises',
  disclaimer:
    'Asset discovery, open port detection, DNS/SSL health checks, and AI Remediation Advisor guidance run deterministically in this safe sandbox without actively probing external hosts. Live automated continuous scanning runs against verified domains on a production AttackSurface cluster.',
} as const;

export const ASSET_TYPE_LABELS: Record<AttackSurfaceAssetType, string> = {
  subdomain: 'Subdomain',
  ip_address: 'IP Address',
  cloud_bucket: 'Cloud Bucket',
  ssl_certificate: 'SSL/TLS Cert',
  web_application: 'Web App',
};

export interface AttackSurfacePlanDefinition {
  id: AttackSurfacePlanId;
  name: string;
  target: string;
  monthlyPriceUsd: number;
  yearlyMonthlyPriceUsd: number;
  yearlyTotalUsd: number;
  isCustomPricing?: boolean;
  maxDomains: number; // -1 = unlimited
  scanCadence: string;
  isOneTimeTrial: boolean;
  mostPopular?: boolean;
  features: string[];
  ctaLabel: string;
}

export const ATTACK_SURFACE_PLAN_ORDER: readonly AttackSurfacePlanId[] = [
  'free',
  'starter',
  'professional',
  'enterprise',
];

export const ATTACK_SURFACE_PLANS: Record<AttackSurfacePlanId, AttackSurfacePlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free',
    target: 'Individuals mapping a single root domain',
    monthlyPriceUsd: 0,
    yearlyMonthlyPriceUsd: 0,
    yearlyTotalUsd: 0,
    maxDomains: 1,
    scanCadence: 'Weekly Scans',
    isOneTimeTrial: true,
    features: [
      '1 Root Domain',
      'Basic Subdomain Discovery',
      'Weekly Scans',
      'Community Support',
    ],
    ctaLabel: 'Start Free',
  },
  starter: {
    id: 'starter',
    name: 'Starter',
    target: 'Growing teams tracking exposed ports & services',
    monthlyPriceUsd: 49,
    yearlyMonthlyPriceUsd: 39,
    yearlyTotalUsd: 468,
    maxDomains: 5,
    scanCadence: 'Daily Automated Scans',
    isOneTimeTrial: false,
    features: [
      'Up to 5 Root Domains',
      'Open Port & Service Detection',
      'Daily Automated Scans',
      'Email Alerts',
    ],
    ctaLabel: 'Subscribe Now',
  },
  professional: {
    id: 'professional',
    name: 'Professional',
    target: 'Security teams needing continuous AI risk defense',
    monthlyPriceUsd: 149,
    yearlyMonthlyPriceUsd: 119,
    yearlyTotalUsd: 1428,
    maxDomains: 25,
    scanCadence: 'Real-Time Continuous',
    isOneTimeTrial: false,
    mostPopular: true,
    features: [
      'Up to 25 Root Domains',
      'Real-Time Continuous Monitoring',
      'AI Risk Assessment & Remediation Steps',
      'SSL/DNS Monitoring',
      'API Access',
    ],
    ctaLabel: 'Subscribe Now',
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    target: 'Global organizations requiring custom SIEM & SLAs',
    monthlyPriceUsd: 0,
    yearlyMonthlyPriceUsd: 0,
    yearlyTotalUsd: 0,
    isCustomPricing: true,
    maxDomains: -1,
    scanCadence: 'Dedicated Continuous',
    isOneTimeTrial: false,
    features: [
      'Unlimited Domains & Assets',
      'Custom Integrations (Slack, Jira, SIEM)',
      'Dedicated Security Engineer',
      'SLA & White-label Reporting',
    ],
    ctaLabel: 'Contact Sales',
  },
};

export const ATTACK_SURFACE_AUDIT_EVENTS = [
  'attacksurface_scan_completed',
  'attacksurface_report_exported',
  'attacksurface_free_trial_claimed',
  'attacksurface_payment_submitted',
  'attacksurface_payment_approved',
  'attacksurface_payment_rejected',
  'attacksurface_payment_refunded',
  'attacksurface_subscription_updated',
] as const;

export type AttackSurfaceAuditEventType = (typeof ATTACK_SURFACE_AUDIT_EVENTS)[number];

export interface AttackSurfaceAuditLogEntry {
  id: string;
  ownerId: string;
  actorEmail: string;
  eventType: AttackSurfaceAuditEventType;
  targetResource: string;
  details: string;
  createdAtIso: string;
}

export function getAttackSurfaceAmountUsd(
  planId: 'starter' | 'professional',
  billingCycle: AttackSurfaceBillingCycle,
): number {
  const plan = ATTACK_SURFACE_PLANS[planId];
  return billingCycle === 'yearly' ? plan.yearlyTotalUsd : plan.monthlyPriceUsd;
}

export function formatAttackSurfaceDomainLimit(maxDomains: number): string {
  if (maxDomains < 0) return 'Unlimited domains';
  return `${maxDomains} root ${maxDomains === 1 ? 'domain' : 'domains'}`;
}

// ---------- Domain Validation ----------

const ROOT_DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;

export function normalizeEasDomain(raw: string): string {
  return (raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '')
    .replace(/^www\./, '')
    .replace(/\.$/, '');
}

export function isValidEasDomain(raw: string): boolean {
  const clean = normalizeEasDomain(raw);
  if (!clean || clean.length > 253) return false;
  if (
    clean === 'localhost' ||
    clean.endsWith('.local') ||
    clean.endsWith('.internal') ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(clean)
  ) {
    return false;
  }
  return ROOT_DOMAIN_RE.test(clean);
}

// ---------- Deterministic Discovery Engine ----------

export interface RemediationAdvice {
  title: string;
  plainEnglish: string;
  impact: string;
  steps: string[];
  commandSnippet: string;
  effort: 'Low (< 15m)' | 'Medium (1–2h)' | 'High (Sprint)';
}

export interface DiscoveredAsset {
  id: string;
  name: string;
  type: AttackSurfaceAssetType;
  status: AttackSurfaceAssetStatus;
  riskLevel: AttackSurfaceSeverity;
  riskScore: number; // 0-100
  target: string;
  provider: string;
  openPorts: number[];
  software?: string;
  outdated?: boolean;
  sslDaysRemaining?: number;
  lastSeenIso: string;
  summary: string;
  remediation: RemediationAdvice;
}

export interface ExposedServiceRecord {
  id: string;
  assetName: string;
  hostIp: string;
  port: number;
  protocol: 'TCP' | 'UDP';
  service: string;
  version: string;
  outdated: boolean;
  severity: AttackSurfaceSeverity;
  cveNote: string;
  remediation: RemediationAdvice;
}

export interface DnsHealthCheck {
  id: string;
  record: string;
  category: 'SSL/TLS' | 'DNS' | 'Shadow IT';
  status: 'pass' | 'warning' | 'critical';
  detail: string;
  recommendation: string;
}

export interface SurfaceAlertItem {
  id: string;
  assetName: string;
  severity: AttackSurfaceSeverity;
  category: string;
  message: string;
  detectedAgo: string;
  assetId?: string;
}

export interface SurfaceTrendPoint {
  day: string;
  riskScore: number;
  exposures: number;
}

export interface AttackSurfaceScanResult {
  rootDomain: string;
  scannedAtIso: string;
  overallRiskScore: number; // 0-100
  riskGrade: 'Critical' | 'High' | 'Moderate' | 'Low';
  severityCounts: Record<AttackSurfaceSeverity, number>;
  categoryCounts: Record<AttackSurfaceAssetType, number>;
  assets: DiscoveredAsset[];
  services: ExposedServiceRecord[];
  dnsHealth: DnsHealthCheck[];
  alerts: SurfaceAlertItem[];
  trend: SurfaceTrendPoint[];
  shadowItCount: number;
  expiringCertsCount: number;
  outdatedServicesCount: number;
}

function seedHash(input: string): number {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return Math.abs(hash >>> 0);
}

function octet(seed: number, shift: number): number {
  return 12 + ((seed >> shift) % 210);
}

export function runAttackSurfaceScan(rawDomain: string): AttackSurfaceScanResult {
  const rootDomain = isValidEasDomain(rawDomain)
    ? normalizeEasDomain(rawDomain)
    : ATTACK_SURFACE_DEMO_DOMAIN;
  const h = seedHash(rootDomain);
  const slug = rootDomain.split('.')[0].replace(/[^a-z0-9-]/g, '') || 'org';
  const nowIso = new Date().toISOString();

  const ipEdge = `104.${octet(h, 2)}.${octet(h, 6)}.${10 + (h % 80)}`;
  const ipVpn = `198.51.${octet(h, 10)}.${20 + (h % 90)}`;
  const ipLegacy = `203.0.${10 + (h % 200)}.${30 + (h % 140)}`;
  const ipAdmin = `185.${octet(h, 14)}.${octet(h, 4)}.${40 + (h % 120)}`;
  const sslExpiringDays = 6 + (h % 11);
  const sslHealthyDays = 140 + (h % 160);
  const openRdpRisk = (h % 3) !== 1; // most demos show RDP 3389 exposed for clarity

  const assets: DiscoveredAsset[] = [
    {
      id: `as-${slug}-app`,
      name: `app.${rootDomain}`,
      type: 'web_application',
      status: 'active',
      riskLevel: 'low',
      riskScore: 18,
      target: ipEdge,
      provider: 'Cloudflare Edge',
      openPorts: [80, 443],
      software: 'Nginx 1.26.2 / TLS 1.3',
      outdated: false,
      sslDaysRemaining: sslHealthyDays,
      lastSeenIso: nowIso,
      summary: 'Primary customer web application behind managed edge proxy with HSTS enabled.',
      remediation: {
        title: 'Maintain HTTP-to-HTTPS HSTS Preloading',
        plainEnglish:
          'This production web application is properly protected with modern TLS 1.3. Keep HSTS preload headers active so browsers never downgrade to plaintext HTTP.',
        impact: 'Minimal residual exposure; prevents rare first-visit downgrade attempts.',
        steps: [
          'Verify Strict-Transport-Security includes max-age=31536000; includeSubDomains; preload.',
          'Confirm Content-Security-Policy restricts untrusted inline scripts.',
          'Schedule quarterly automated header compliance checks.',
        ],
        commandSnippet: `curl -sI https://app.${rootDomain} | grep -i strict-transport-security`,
        effort: 'Low (< 15m)',
      },
    },
    {
      id: `as-${slug}-rdp`,
      name: `remote-gw.${rootDomain}`,
      type: 'subdomain',
      status: 'exposed',
      riskLevel: openRdpRisk ? 'critical' : 'high',
      riskScore: openRdpRisk ? 94 : 82,
      target: ipAdmin,
      provider: 'AWS EC2 (us-east-1)',
      openPorts: openRdpRisk ? [22, 3389] : [22, 443],
      software: openRdpRisk ? 'Windows RDP / OpenSSH 8.2p1' : 'OpenSSH 8.2p1 (Legacy)',
      outdated: true,
      lastSeenIso: nowIso,
      summary: openRdpRisk
        ? 'Publicly reachable RDP (3389) and legacy OpenSSH (22) detected without VPN gating.'
        : 'Legacy OpenSSH daemon exposed directly to the public internet.',
      remediation: {
        title: openRdpRisk
          ? 'Close Public RDP Port 3389 & Restrict SSH'
          : 'Restrict Public SSH Access Behind Zero-Trust VPN',
        plainEnglish: openRdpRisk
          ? 'Anyone on the internet can reach the remote desktop login port (3389) on this server. Attackers continuously scan for open RDP ports to run brute-force attacks or deploy ransomware.'
          : 'Direct internet access to SSH increases credential-stuffing risk and exposes an outdated OpenSSH version.',
        impact: 'High likelihood of automated credential stuffing, ransomware intrusion, or lateral movement.',
        steps: [
          'Immediately remove 0.0.0.0/0 inbound rules on TCP port 3389 (and port 22 if unused publicly).',
          'Route administrator access through a WireGuard VPN, AWS SSM Session Manager, or Bastion host.',
          'Enforce MFA and upgrade OpenSSH to 9.8p1+ with key-only authentication.',
          'Enable login failure alerts and verify no unauthorized sessions appear in auth logs.',
        ],
        commandSnippet: `aws ec2 revoke-security-group-ingress --group-id sg-0abc1234 --protocol tcp --port 3389 --cidr 0.0.0.0/0`,
        effort: 'Low (< 15m)',
      },
    },
    {
      id: `as-${slug}-bucket`,
      name: `${slug}-backups-prod.s3.amazonaws.com`,
      type: 'cloud_bucket',
      status: 'exposed',
      riskLevel: 'critical',
      riskScore: 91,
      target: `s3://${slug}-backups-prod`,
      provider: 'AWS S3',
      openPorts: [443],
      lastSeenIso: nowIso,
      summary: 'Cloud storage bucket allows public anonymous listing (Block Public Access disabled).',
      remediation: {
        title: 'Block Public Access on Backup Storage Bucket',
        plainEnglish:
          'This cloud bucket is misconfigured so outsiders can see a list of files inside it—and potentially download sensitive backups, logs, or customer exports.',
        impact: 'Severe data breach exposure, regulatory penalties (GDPR/SOC2), and credential leaks.',
        steps: [
          'Turn on S3 Block Public Access at both bucket and account levels.',
          'Audit bucket ACLs and remove any Principal: "*" statements from the bucket policy.',
          'Enable server-side encryption (SSE-KMS) and access logging to detect prior downloads.',
          'Rotate any API keys or database credentials that may have existed in backup archives.',
        ],
        commandSnippet: `aws s3api put-public-access-block --bucket ${slug}-backups-prod --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`,
        effort: 'Low (< 15m)',
      },
    },
    {
      id: `as-${slug}-staging`,
      name: `staging-api.${rootDomain}`,
      type: 'web_application',
      status: 'shadow_it',
      riskLevel: 'high',
      riskScore: 76,
      target: ipLegacy,
      provider: 'DigitalOcean Droplet',
      openPorts: [80, 443, 8080],
      software: 'Apache Tomcat 9.0.65 (Outdated)',
      outdated: true,
      sslDaysRemaining: 42,
      lastSeenIso: nowIso,
      summary: 'Unmanaged shadow IT staging server running outdated Tomcat on port 8080 with debug headers.',
      remediation: {
        title: 'Decommission or Shield Shadow IT Staging API',
        plainEnglish:
          'A staging API server is running outside your main inventory on port 8080 using an outdated version of Apache Tomcat. Forgotten staging environments often hold weak test passwords or unpatched flaws.',
        impact: 'Attackers frequently pivot from forgotten staging servers into production databases.',
        steps: [
          'Confirm ownership with engineering and assign a security owner in your asset registry.',
          'Place the staging API behind IP allowlisting or SSO authentication immediately.',
          'Close port 8080 to public traffic and upgrade Apache Tomcat to 9.0.95+ (or 10.1.x).',
          'Strip Server / X-Powered-By version headers from HTTP responses.',
        ],
        commandSnippet: `sudo ufw deny 8080/tcp && sudo ufw reload`,
        effort: 'Medium (1–2h)',
      },
    },
    {
      id: `as-${slug}-ssl-api`,
      name: `*.api.${rootDomain}`,
      type: 'ssl_certificate',
      status: 'expiring',
      riskLevel: 'high',
      riskScore: 68,
      target: `TLS Cert · Expires in ${sslExpiringDays}d`,
      provider: "Let's Encrypt Authority",
      openPorts: [443],
      sslDaysRemaining: sslExpiringDays,
      lastSeenIso: nowIso,
      summary: `Wildcard SSL/TLS certificate expires in ${sslExpiringDays} days; auto-renewal hook failed.`,
      remediation: {
        title: `Renew Expiring Wildcard TLS Certificate (${sslExpiringDays} Days Left)`,
        plainEnglish: `The SSL certificate securing your API subdomains is about to expire in ${sslExpiringDays} days. When it expires, browsers and mobile apps will block connections with scary security warnings.`,
        impact: 'API downtime, broken integrations, and increased phishing risk from certificate errors.',
        steps: [
          'Check why the automated ACME/certbot DNS-01 renewal job failed.',
          'Trigger an immediate manual renewal and verify the full certificate chain is installed.',
          'Add expiry monitoring alerts at 30, 14, and 7 days before expiration.',
        ],
        commandSnippet: `sudo certbot renew --cert-name api.${rootDomain} --force-renewal`,
        effort: 'Low (< 15m)',
      },
    },
    {
      id: `as-${slug}-ip-vpn`,
      name: ipVpn,
      type: 'ip_address',
      status: 'active',
      riskLevel: 'medium',
      riskScore: 49,
      target: ipVpn,
      provider: 'Azure Front Door / Gateway',
      openPorts: [443, 8443],
      software: 'OpenSSL 3.0.7 (Patch Available)',
      outdated: true,
      lastSeenIso: nowIso,
      summary: 'Corporate gateway IP exposing management port 8443 with minor OpenSSL patch lag.',
      remediation: {
        title: 'Patch OpenSSL & Hide Gateway Port 8443',
        plainEnglish:
          'This gateway IP exposes an admin interface on port 8443 and is slightly behind on OpenSSL security updates.',
        impact: 'Medium risk of targeted exploitation against management portals.',
        steps: [
          'Apply the latest OS security patches to update OpenSSL to 3.0.15+.',
          'Restrict port 8443 to corporate egress IPs only.',
          'Verify MFA is enforced on the management login page.',
        ],
        commandSnippet: `sudo apt-get update && sudo apt-get install --only-upgrade openssl`,
        effort: 'Low (< 15m)',
      },
    },
    {
      id: `as-${slug}-portal`,
      name: `partners.${rootDomain}`,
      type: 'subdomain',
      status: 'shadow_it',
      riskLevel: 'medium',
      riskScore: 54,
      target: `dangling-cname -> ${slug}-old.herokuapp.com`,
      provider: 'Unclaimed PaaS Target',
      openPorts: [80, 443],
      lastSeenIso: nowIso,
      summary: 'Potential dangling CNAME record pointing to an inactive third-party app hostname.',
      remediation: {
        title: 'Remove Dangling CNAME to Prevent Subdomain Takeover',
        plainEnglish:
          'This subdomain still points to an old external app address that looks abandoned. An attacker could register that address and host a convincing fake login page under your real company domain.',
        impact: 'Brand impersonation, phishing credibility, and cookie/session theft.',
        steps: [
          'Verify whether the partner portal is still needed by business teams.',
          'If retired, delete the CNAME DNS record immediately.',
          'If active, reclaim the target app namespace under your verified corporate account.',
        ],
        commandSnippet: `dig +short CNAME partners.${rootDomain}`,
        effort: 'Low (< 15m)',
      },
    },
    {
      id: `as-${slug}-ssl-root`,
      name: `${rootDomain} (Root TLS)`,
      type: 'ssl_certificate',
      status: 'active',
      riskLevel: 'low',
      riskScore: 14,
      target: `TLS Cert · Valid ${sslHealthyDays}d`,
      provider: 'DigiCert Global G2',
      openPorts: [443],
      sslDaysRemaining: sslHealthyDays,
      lastSeenIso: nowIso,
      summary: `Valid OV certificate with ${sslHealthyDays} days remaining and modern cipher suites.`,
      remediation: {
        title: 'Keep Automated Renewal & CAA Records Active',
        plainEnglish:
          'Your root domain SSL certificate is healthy and expires far in the future. Adding a CAA DNS record ensures only approved certificate authorities can issue certs for your domain.',
        impact: 'Low risk; hardens against misissued certificates.',
        steps: [
          'Publish a DNS CAA record authorizing DigiCert and Let’s Encrypt only.',
          'Confirm TLS 1.0 and 1.1 remain disabled at the load balancer.',
        ],
        commandSnippet: `dig +short CAA ${rootDomain}`,
        effort: 'Low (< 15m)',
      },
    },
    {
      id: `as-${slug}-ip-edge`,
      name: ipEdge,
      type: 'ip_address',
      status: 'active',
      riskLevel: 'low',
      riskScore: 22,
      target: ipEdge,
      provider: 'Cloudflare Anycast',
      openPorts: [80, 443],
      software: 'Cloudflare WAF Managed',
      outdated: false,
      lastSeenIso: nowIso,
      summary: 'Protected anycast IP routing HTTP/HTTPS traffic through DDoS scrubbing and WAF rules.',
      remediation: {
        title: 'Verify Origin IP Cloaking',
        plainEnglish:
          'Your public traffic flows cleanly through an anycast edge proxy. Confirm your origin server rejects direct requests that bypass the proxy.',
        impact: 'Prevents direct-to-origin DDoS bypass.',
        steps: [
          'Restrict origin firewall ingress exclusively to Cloudflare IP ranges.',
          'Enable Authenticated Origin Pulls (mTLS).',
        ],
        commandSnippet: `curl -sI https://${rootDomain} | grep -i cf-ray`,
        effort: 'Low (< 15m)',
      },
    },
    {
      id: `as-${slug}-bucket-cdn`,
      name: `${slug}-public-media.storage.googleapis.com`,
      type: 'cloud_bucket',
      status: 'active',
      riskLevel: 'medium',
      riskScore: 38,
      target: `gs://${slug}-public-media`,
      provider: 'Google Cloud Storage',
      openPorts: [443],
      lastSeenIso: nowIso,
      summary: 'Public read media bucket intended for marketing assets; directory listing enabled.',
      remediation: {
        title: 'Disable Directory Listing & Enforce Signed URLs for Sensitive Files',
        plainEnglish:
          'This bucket is meant to serve public images, which is fine—but make sure no internal documents get uploaded there and disable bulk file listing.',
        impact: 'Prevents accidental exposure of internal uploads.',
        steps: [
          'Remove roles/storage.legacyObjectReader directory listing permissions.',
          'Serve media through Cloud CDN with cache rules and MIME validation.',
        ],
        commandSnippet: `gsutil iam ch -d allUsers:legacyBucketReader gs://${slug}-public-media`,
        effort: 'Low (< 15m)',
      },
    },
  ];

  const services: ExposedServiceRecord[] = [
    {
      id: `svc-${slug}-3389`,
      assetName: `remote-gw.${rootDomain}`,
      hostIp: ipAdmin,
      port: 3389,
      protocol: 'TCP',
      service: 'Microsoft RDP',
      version: '10.0.17763',
      outdated: true,
      severity: openRdpRisk ? 'critical' : 'high',
      cveNote: 'High brute-force & BlueKeep/ransomware exposure class when internet-facing',
      remediation: assets[1].remediation,
    },
    {
      id: `svc-${slug}-22`,
      assetName: `remote-gw.${rootDomain}`,
      hostIp: ipAdmin,
      port: 22,
      protocol: 'TCP',
      service: 'OpenSSH',
      version: '8.2p1 Ubuntu',
      outdated: true,
      severity: 'high',
      cveNote: 'Multiple legacy regressions patched in OpenSSH 9.8p1 (regreSSHion advisory)',
      remediation: assets[1].remediation,
    },
    {
      id: `svc-${slug}-8080`,
      assetName: `staging-api.${rootDomain}`,
      hostIp: ipLegacy,
      port: 8080,
      protocol: 'TCP',
      service: 'HTTP Proxy / Tomcat',
      version: 'Apache Tomcat 9.0.65',
      outdated: true,
      severity: 'high',
      cveNote: 'Unpatched DoS & request-smuggling advisories fixed in Tomcat 9.0.95+',
      remediation: assets[3].remediation,
    },
    {
      id: `svc-${slug}-8443`,
      assetName: ipVpn,
      port: 8443,
      hostIp: ipVpn,
      protocol: 'TCP',
      service: 'HTTPS Admin Gateway',
      version: 'OpenSSL 3.0.7',
      outdated: true,
      severity: 'medium',
      cveNote: 'Minor OpenSSL patch lag — recommend updating to 3.0.15+',
      remediation: assets[5].remediation,
    },
    {
      id: `svc-${slug}-80`,
      assetName: `app.${rootDomain}`,
      hostIp: ipEdge,
      port: 80,
      protocol: 'TCP',
      service: 'HTTP Redirector',
      version: 'Nginx 1.26.2',
      outdated: false,
      severity: 'low',
      cveNote: 'Redirects cleanly (301) to HTTPS',
      remediation: assets[0].remediation,
    },
    {
      id: `svc-${slug}-443`,
      assetName: `app.${rootDomain}`,
      hostIp: ipEdge,
      port: 443,
      protocol: 'TCP',
      service: 'HTTPS / TLS 1.3',
      version: 'Nginx 1.26.2',
      outdated: false,
      severity: 'low',
      cveNote: 'Modern cipher suite enforced',
      remediation: assets[0].remediation,
    },
  ];

  const dnsHealth: DnsHealthCheck[] = [
    {
      id: `dns-${slug}-dmarc`,
      record: `_dmarc.${rootDomain}`,
      category: 'DNS',
      status: 'critical',
      detail: 'DMARC policy set to p=none (monitoring only) — spoofing emails are not quarantined.',
      recommendation: 'Upgrade record to v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@' + rootDomain,
    },
    {
      id: `dns-${slug}-cname`,
      record: `partners.${rootDomain}`,
      category: 'Shadow IT',
      status: 'warning',
      detail: 'Dangling CNAME points to unclaimed PaaS hostname; takeover risk detected.',
      recommendation: 'Delete unused DNS record or reclaim the target application namespace.',
    },
    {
      id: `dns-${slug}-ssl`,
      record: `*.api.${rootDomain}`,
      category: 'SSL/TLS',
      status: 'warning',
      detail: `Wildcard TLS certificate expires in ${sslExpiringDays} days.`,
      recommendation: 'Fix ACME DNS-01 webhook renewal and validate full certificate chain.',
    },
    {
      id: `dns-${slug}-spf`,
      record: rootDomain,
      category: 'DNS',
      status: 'pass',
      detail: 'Valid SPF record present with 6 DNS lookups (under the 10-lookup limit).',
      recommendation: 'Tighten ~all to -all once all legitimate mail senders are confirmed.',
    },
  ];

  const alerts: SurfaceAlertItem[] = [
    {
      id: `al-${slug}-1`,
      assetName: `remote-gw.${rootDomain}`,
      severity: openRdpRisk ? 'critical' : 'high',
      category: 'Newly Exposed Port',
      message: openRdpRisk
        ? 'TCP port 3389 (Microsoft RDP) became reachable from 0.0.0.0/0.'
        : 'Legacy OpenSSH 8.2p1 banner detected on public interface.',
      detectedAgo: '4m ago',
      assetId: assets[1].id,
    },
    {
      id: `al-${slug}-2`,
      assetName: `${slug}-backups-prod.s3.amazonaws.com`,
      severity: 'critical',
      category: 'Public Cloud Bucket',
      message: 'Anonymous LIST access detected on production backup storage bucket.',
      detectedAgo: '19m ago',
      assetId: assets[2].id,
    },
    {
      id: `al-${slug}-3`,
      assetName: `staging-api.${rootDomain}`,
      severity: 'high',
      category: 'Shadow IT Asset',
      message: 'Unmanaged staging host discovered running outdated Apache Tomcat 9.0.65 on port 8080.',
      detectedAgo: '1h ago',
      assetId: assets[3].id,
    },
    {
      id: `al-${slug}-4`,
      assetName: `*.api.${rootDomain}`,
      severity: 'high',
      category: 'Expiring SSL Certificate',
      message: `Wildcard certificate expires in ${sslExpiringDays} days; auto-renew failed.`,
      detectedAgo: '3h ago',
      assetId: assets[4].id,
    },
    {
      id: `al-${slug}-5`,
      assetName: `partners.${rootDomain}`,
      severity: 'medium',
      category: 'DNS Misconfiguration',
      message: 'Dangling CNAME detected — potential subdomain takeover vector.',
      detectedAgo: '6h ago',
      assetId: assets[6].id,
    },
  ];

  const severityCounts: Record<AttackSurfaceSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  const categoryCounts: Record<AttackSurfaceAssetType, number> = {
    subdomain: 0,
    ip_address: 0,
    cloud_bucket: 0,
    ssl_certificate: 0,
    web_application: 0,
  };

  for (const asset of assets) {
    severityCounts[asset.riskLevel] += 1;
    categoryCounts[asset.type] += 1;
  }

  const rawScore = Math.round(
    assets.reduce((sum, a) => sum + a.riskScore, 0) / Math.max(1, assets.length) +
      severityCounts.critical * 11 +
      severityCounts.high * 4,
  );
  const overallRiskScore = Math.min(98, Math.max(15, rawScore));
  const riskGrade: AttackSurfaceScanResult['riskGrade'] =
    overallRiskScore >= 75
      ? 'Critical'
      : overallRiskScore >= 55
        ? 'High'
        : overallRiskScore >= 35
          ? 'Moderate'
          : 'Low';

  const trend: SurfaceTrendPoint[] = [
    { day: 'Mon', riskScore: Math.max(20, overallRiskScore - 11), exposures: 3 },
    { day: 'Tue', riskScore: Math.max(22, overallRiskScore - 9), exposures: 3 },
    { day: 'Wed', riskScore: Math.max(24, overallRiskScore - 6), exposures: 4 },
    { day: 'Thu', riskScore: Math.max(25, overallRiskScore - 8), exposures: 4 },
    { day: 'Fri', riskScore: Math.max(26, overallRiskScore - 3), exposures: 5 },
    { day: 'Sat', riskScore: Math.max(26, overallRiskScore - 1), exposures: 5 },
    { day: 'Sun', riskScore: overallRiskScore, exposures: severityCounts.critical + severityCounts.high },
  ];

  return {
    rootDomain,
    scannedAtIso: nowIso,
    overallRiskScore,
    riskGrade,
    severityCounts,
    categoryCounts,
    assets,
    services,
    dnsHealth,
    alerts,
    trend,
    shadowItCount: assets.filter((a) => a.status === 'shadow_it').length,
    expiringCertsCount: assets.filter((a) => a.status === 'expiring').length,
    outdatedServicesCount: services.filter((s) => s.outdated).length,
  };
}

// ---------- CSV Export (Formula-Injection Safe) ----------

function safeCsvCell(value: unknown): string {
  const raw = String(value ?? '');
  const neutralized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function buildAttackSurfaceCsv(scan: AttackSurfaceScanResult): string {
  const headers = [
    'Root Domain',
    'Asset Name',
    'Type',
    'Status',
    'Risk Level',
    'Risk Score',
    'Target / IP',
    'Provider',
    'Open Ports',
    'Software',
    'Summary',
    'Remediation Title',
  ];
  const rows = scan.assets.map((a) => [
    scan.rootDomain,
    a.name,
    ASSET_TYPE_LABELS[a.type],
    a.status,
    a.riskLevel,
    a.riskScore,
    a.target,
    a.provider,
    a.openPorts.join('; '),
    a.software || 'N/A',
    a.summary,
    a.remediation.title,
  ]);
  return [headers.map(safeCsvCell).join(','), ...rows.map((r) => r.map(safeCsvCell).join(','))].join(
    '\n',
  );
}

export const ATTACK_SURFACE_FAQ = [
  {
    q: 'Does AttackSurface AI safely discover assets without disrupting production?',
    a: 'Yes. In sandbox demo mode, discovery runs deterministically with zero external network probes. In production monitoring, passive DNS, certificate transparency, and verified non-intrusive checks keep your services online.',
  },
  {
    q: 'What types of external assets are automatically categorized?',
    a: 'Every scan groups your external footprint into Subdomains, IP Addresses, Cloud Storage Buckets, SSL/TLS Certificates, and Web Applications—plus open port/service banners and Shadow IT flags.',
  },
  {
    q: 'How does the AI Remediation Advisor calculate the 0–100 risk score?',
    a: 'Risk scores combine exposure severity (e.g., public RDP 3389 or anonymous S3 buckets), outdated software versions, expiring SSL certificates, and DNS misconfigurations into an actionable 0–100 score with plain-English fix steps.',
  },
  {
    q: 'Can I switch between monthly and annual billing or try it free first?',
    a: 'Yes. Start on the Free tier (1 root domain, weekly scans, one trial per account/email). Paid Starter and Professional plans save 20% with yearly billing, and Enterprise plans offer custom SIEM integrations and SLAs.',
  },
] as const;
