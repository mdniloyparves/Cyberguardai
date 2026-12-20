import type { IndicatorFinding, RiskLevel } from '../shared/types.ts';
import { getThreatIntelAdapter } from './providers.ts';

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'click', 'link', 'top', 'xyz', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'support', 'review', 'country',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'shorturl.at', 'rebrand.ly',
]);

const BRAND_LURE_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'secure', 'account', 'update', 'password',
  'credential', 'billing', 'invoice', 'wallet', 'bank', 'payroll', 'urgent', 'suspend', 'unlock',
];

const IPV4_REGEX = /^(\d{1,3}\.){3}\d{1,3}$/;

export interface StaticUrlAnalysisResult {
  submittedUrl: string;
  syntaxValid: boolean;
  protocol: string;
  hostname: string;
  threatProviderConnected: boolean;
  threatProviderStatus: string;
  verifiedSafe: boolean;
  riskLevel: RiskLevel;
  indicators: IndicatorFinding[];
  recommendations: string[];
}

export function analyzeUrlStatically(rawInput: string): StaticUrlAnalysisResult {
  const submittedUrl = rawInput.trim().slice(0, 2048);
  const intel = getThreatIntelAdapter();
  const indicators: IndicatorFinding[] = [];
  const recommendations: string[] = [];

  if (!submittedUrl) {
    return {
      submittedUrl,
      syntaxValid: false,
      protocol: '',
      hostname: '',
      threatProviderConnected: intel.connected,
      threatProviderStatus: intel.statusMessage,
      verifiedSafe: false,
      riskLevel: 'inconclusive',
      indicators: [{ label: 'Empty input', detail: 'No URL was supplied for syntax inspection.', severity: 'info' }],
      recommendations: ['Enter a full URL starting with https:// or http:// for static triage.'],
    };
  }

  // Block dangerous non-HTTP schemes immediately (never execute or fetch)
  const lower = submittedUrl.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:') ||
    lower.startsWith('file:')
  ) {
    return {
      submittedUrl,
      syntaxValid: false,
      protocol: lower.split(':')[0] + ':',
      hostname: '',
      threatProviderConnected: intel.connected,
      threatProviderStatus: intel.statusMessage,
      verifiedSafe: false,
      riskLevel: 'critical',
      indicators: [
        {
          label: 'Executable or local scheme detected',
          detail: `The scheme "${lower.split(':')[0]}:" can execute scripts or access local resources and should never be opened from untrusted messages.`,
          severity: 'critical',
        },
      ],
      recommendations: [
        'Do not click, open, or paste this URI into a browser address bar.',
        'Quarantine the source message and report it to your security team.',
      ],
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(submittedUrl);
  } catch {
    return {
      submittedUrl,
      syntaxValid: false,
      protocol: '',
      hostname: '',
      threatProviderConnected: intel.connected,
      threatProviderStatus: intel.statusMessage,
      verifiedSafe: false,
      riskLevel: 'inconclusive',
      indicators: [
        {
          label: 'Malformed URL syntax',
          detail: 'Input could not be parsed as a valid RFC 3986 URL. Include an explicit scheme such as https://.',
          severity: 'medium',
        },
      ],
      recommendations: ['Verify the URL text without visiting it and include the protocol prefix.'],
    };
  }

  const protocol = parsed.protocol.toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  let weight = 0;

  if (protocol !== 'https:' && protocol !== 'http:') {
    weight += 3;
    indicators.push({
      label: 'Non-web protocol',
      detail: `Uses "${protocol}" instead of standard HTTPS or HTTP.`,
      severity: 'high',
    });
  } else if (protocol === 'http:') {
    weight += 1;
    indicators.push({
      label: 'Unencrypted HTTP transport',
      detail: 'Traffic sent over HTTP is not protected by TLS encryption.',
      severity: 'medium',
    });
    recommendations.push('Avoid entering passwords or sensitive data on plain HTTP sites.');
  }

  // Userinfo / @ credential masking trick
  if (parsed.username || parsed.password || submittedUrl.includes('@')) {
    weight += 3;
    indicators.push({
      label: 'Embedded userinfo (@ symbol)',
      detail: 'URLs containing "@" before the host can disguise the true destination domain from users.',
      severity: 'high',
    });
    recommendations.push('Treat links containing "@" in the authority section as suspicious credential lures.');
  }

  // IP literal & private/loopback ranges
  if (IPV4_REGEX.test(hostname) || hostname.startsWith('[') || hostname === 'localhost') {
    weight += 2;
    const isLocalOrPrivate =
      hostname === 'localhost' ||
      hostname.startsWith('127.') ||
      hostname.startsWith('10.') ||
      hostname.startsWith('192.168.') ||
      hostname.startsWith('169.254.') ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(hostname);

    indicators.push({
      label: isLocalOrPrivate ? 'Internal or loopback address target' : 'Direct IP address host',
      detail: isLocalOrPrivate
        ? 'Points to a private, loopback, or cloud metadata address. Server-side fetching is strictly blocked.'
        : 'Uses a raw IP literal instead of a registered domain name, a common phishing evasion pattern.',
      severity: isLocalOrPrivate ? 'high' : 'medium',
    });
  }

  // Punycode / IDN homograph check
  if (hostname.includes('xn--')) {
    weight += 3;
    indicators.push({
      label: 'Punycode / internationalized domain',
      detail: 'Contains "xn--" labels which can mask lookalike Unicode characters (homograph impersonation).',
      severity: 'high',
    });
    recommendations.push('Inspect the decoded Unicode domain name before trusting this link.');
  }

  // Subdomain depth check
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length >= 4) {
    weight += 1;
    indicators.push({
      label: 'Deep subdomain nesting',
      detail: `Hostname contains ${parts.length} DNS labels, which is frequently used to push decoy brand names to the left.`,
      severity: 'medium',
    });
  }

  // TLD risk heuristic
  const tld = parts.length > 0 ? parts[parts.length - 1] : '';
  if (SUSPICIOUS_TLDS.has(tld)) {
    weight += 1;
    indicators.push({
      label: `Commonly abused TLD (.${tld})`,
      detail: `The .${tld} top-level domain has elevated abuse rates in phishing campaigns. This alone does not prove malice.`,
      severity: 'low',
    });
  }

  // Shortener check
  if (URL_SHORTENERS.has(hostname)) {
    weight += 1;
    indicators.push({
      label: 'URL shortening service',
      detail: 'Shorteners obscure the real destination. CyberGuard AI does not follow redirects automatically.',
      severity: 'medium',
    });
    recommendations.push('Request the full canonical URL from the sender or inspect via a connected threat intel sandbox.');
  }

  // Lure keywords inside host or path
  const hostAndPath = `${hostname}${parsed.pathname}`.toLowerCase();
  const matchedKeywords = BRAND_LURE_KEYWORDS.filter((kw) => hostAndPath.includes(kw));
  if (matchedKeywords.length >= 2) {
    weight += 2;
    indicators.push({
      label: 'Credential or urgency keywords in URL',
      detail: `Detected terms commonly used in phishing paths: ${matchedKeywords.slice(0, 5).join(', ')}.`,
      severity: 'medium',
    });
  }

  // Long URL / encoded characters
  if (submittedUrl.length > 120) {
    weight += 1;
    indicators.push({
      label: 'Unusually long URL string',
      detail: `Length is ${submittedUrl.length} characters, which can hide the true destination on mobile screens.`,
      severity: 'low',
    });
  }

  if (parsed.port && parsed.port !== '443' && parsed.port !== '80') {
    weight += 1;
    indicators.push({
      label: `Non-standard port (:${parsed.port})`,
      detail: 'Legitimate consumer login portals rarely run on custom TCP ports.',
      severity: 'medium',
    });
  }

  // Excessive percent-encoding obfuscation check
  const encodedMatches = submittedUrl.match(/%[0-9a-f]{2}/gi) || [];
  if (encodedMatches.length >= 4) {
    weight += 1;
    indicators.push({
      label: 'Heavy URL percent-encoding',
      detail: `Contains ${encodedMatches.length} percent-encoded byte sequences, which can obscure path names or redirect parameters.`,
      severity: 'low',
    });
  }

  // Excessive hyphenation in hostname (common lookalike tactic)
  const hyphenCount = (hostname.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    weight += 1;
    indicators.push({
      label: 'Heavily hyphenated hostname',
      detail: `Hostname uses ${hyphenCount} hyphens, a pattern frequently seen in impersonation or newly registered lure domains.`,
      severity: 'medium',
    });
  }

  // Executable or archive download suffix in path
  if (/\.(exe|scr|bat|cmd|ps1|vbs|js|msi|dmg|apk)(\?|$)/i.test(parsed.pathname)) {
    weight += 3;
    indicators.push({
      label: 'Executable file path extension',
      detail: 'URL path points directly to an executable or installer file type. Do not download from untrusted senders.',
      severity: 'high',
    });
    recommendations.push('Do not download or run executable files referenced inside unsolicited messages.');
  }

  if (indicators.length === 0) {
    indicators.push({
      label: 'No static lexical anomalies found',
      detail:
        'Syntax is valid HTTPS with no obvious obfuscation signals. This does NOT verify the URL is safe — live domain reputation and content checks require a connected threat intelligence feed.',
      severity: 'info',
    });
  }

  let riskLevel: RiskLevel = 'inconclusive';
  if (weight >= 6) riskLevel = 'critical';
  else if (weight >= 4) riskLevel = 'high';
  else if (weight >= 2) riskLevel = 'medium';
  else if (intel.connected && weight === 0) riskLevel = 'low';
  else riskLevel = 'inconclusive';

  recommendations.push('Navigate directly by typing known official domains into your browser instead of clicking links.');
  if (!intel.connected) {
    recommendations.push('No URL can be confirmed safe without verified threat intelligence evidence. Connect THREAT_INTEL_PROVIDER_URL and THREAT_INTEL_API_KEY for reputation lookups.');
  }

  return {
    submittedUrl,
    syntaxValid: true,
    protocol,
    hostname,
    threatProviderConnected: intel.connected,
    threatProviderStatus: intel.statusMessage,
    verifiedSafe: false,
    riskLevel,
    indicators,
    recommendations,
  };
}
