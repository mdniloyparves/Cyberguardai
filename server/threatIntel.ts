import crypto from 'crypto';
import type {
  IndicatorType,
  ThreatIntelLookupResponse,
  ThreatIntelProviderResult,
  ThreatIntelProviderSummary,
} from '../shared/types.ts';

const FETCH_TIMEOUT_MS = 6000;
const MAX_CACHE_ENTRIES = 500;
const HIT_TTL_MS = 15 * 60 * 1000; // 15 minutes
const CLEAN_TTL_MS = 5 * 60 * 1000; // 5 minutes

interface CacheEntry {
  response: ThreatIntelLookupResponse;
  storedAtMs: number;
  expiresAtMs: number;
}

const lookupCache = new Map<string, CacheEntry>();

function readEnvKey(name: string): string {
  const val = (process.env[name] || '').trim();
  if (!val || val.startsWith('MY_') || val.startsWith('REPLACE_')) return '';
  return val;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  if (!trimmed) return true;
  if (trimmed === 'localhost' || trimmed === '::1' || trimmed === '0:0:0:0:0:0:0:1') return true;
  if (trimmed.startsWith('fe80:') || trimmed.startsWith('fc00:') || trimmed.startsWith('fd')) return true;

  const m = trimmed.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b, c] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local / metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast / reserved
  return false;
}

export function isSafePublicHttpsUrl(raw: string): boolean {
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
      return false;
    }
    if (isPrivateOrReservedIp(host)) return false;
    return true;
  } catch {
    return false;
  }
}

export function classifyThreatIndicator(raw: string): {
  normalized: string;
  indicatorType: IndicatorType | 'invalid';
  reason?: string;
} {
  const input = (raw || '').trim();
  if (!input || input.length > 512) {
    return { normalized: input.slice(0, 512), indicatorType: 'invalid', reason: 'Indicator must be between 1 and 512 characters.' };
  }

  // SHA-256 / SHA-1 / MD5 hash
  if (/^[a-f0-9]{64}$/i.test(input) || /^[a-f0-9]{40}$/i.test(input) || /^[a-f0-9]{32}$/i.test(input)) {
    return { normalized: input.toLowerCase(), indicatorType: 'hash' };
  }

  // IPv4 address
  if (/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(input)) {
    if (isPrivateOrReservedIp(input)) {
      return {
        normalized: input,
        indicatorType: 'invalid',
        reason: 'Private, loopback, link-local, and RFC 5737 documentation IP addresses are blocked from outbound threat-intel lookups.',
      };
    }
    return { normalized: input, indicatorType: 'ip' };
  }

  // Full URL
  if (/^https?:\/\//i.test(input)) {
    try {
      const parsed = new URL(input);
      if (isPrivateOrReservedIp(parsed.hostname) || parsed.hostname.endsWith('.local') || parsed.hostname.endsWith('.invalid')) {
        return {
          normalized: input,
          indicatorType: 'invalid',
          reason: 'Internal, loopback, or RFC 2606 .invalid URLs are not sent to external threat-intel providers.',
        };
      }
      return { normalized: parsed.toString(), indicatorType: 'url' };
    } catch {
      return { normalized: input, indicatorType: 'invalid', reason: 'Malformed URL syntax.' };
    }
  }

  // Email address
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input)) {
    return { normalized: input.toLowerCase(), indicatorType: 'email' };
  }

  // Domain name
  if (/^(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(\.(?!-)[a-zA-Z0-9-]{1,63}(?<!-))+$/.test(input)) {
    const lower = input.toLowerCase();
    if (lower.endsWith('.local') || lower.endsWith('.internal') || lower.endsWith('.invalid')) {
      return {
        normalized: lower,
        indicatorType: 'invalid',
        reason: 'Internal or reserved RFC 2606 (.invalid/.local) domains are not sent to external providers.',
      };
    }
    return { normalized: lower, indicatorType: 'domain' };
  }

  return {
    normalized: input,
    indicatorType: 'invalid',
    reason: 'Unsupported indicator format. Provide a public URL, domain, IPv4 address, email, or MD5/SHA-1/SHA-256 hash.',
  };
}

export function getThreatIntelProvidersStatus(): {
  providers: ThreatIntelProviderSummary[];
  configuredCount: number;
  anyConfigured: boolean;
} {
  const customUrl = readEnvKey('THREAT_INTEL_PROVIDER_URL');
  const customKey = readEnvKey('THREAT_INTEL_API_KEY');
  const customOk = Boolean(customKey && isSafePublicHttpsUrl(customUrl));

  const providers: ThreatIntelProviderSummary[] = [
    {
      id: 'virustotal',
      label: 'VirusTotal API v3',
      configured: Boolean(readEnvKey('VIRUSTOTAL_API_KEY')),
      supportedTypes: ['url', 'domain', 'ip', 'hash'],
    },
    {
      id: 'google_safe_browsing',
      label: 'Google Safe Browsing v4',
      configured: Boolean(readEnvKey('GOOGLE_SAFE_BROWSING_API_KEY')),
      supportedTypes: ['url', 'domain'],
    },
    {
      id: 'abuseipdb',
      label: 'AbuseIPDB v2',
      configured: Boolean(readEnvKey('ABUSEIPDB_API_KEY')),
      supportedTypes: ['ip'],
    },
    {
      id: 'urlhaus',
      label: 'URLhaus (abuse.ch)',
      configured: Boolean(readEnvKey('URLHAUS_AUTH_KEY')),
      supportedTypes: ['url', 'domain'],
    },
    {
      id: 'malwarebazaar',
      label: 'MalwareBazaar (abuse.ch)',
      configured: Boolean(readEnvKey('MALWAREBAZAAR_AUTH_KEY')),
      supportedTypes: ['hash'],
    },
    {
      id: 'custom',
      label: 'Custom HTTPS Threat Feed',
      configured: customOk,
      supportedTypes: ['url', 'domain', 'ip', 'hash'],
    },
  ];

  const configuredCount = providers.filter((p) => p.configured).length;
  return { providers, configuredCount, anyConfigured: configuredCount > 0 };
}

function pruneCache(nowMs: number): void {
  for (const [k, v] of lookupCache) {
    if (nowMs >= v.expiresAtMs) lookupCache.delete(k);
  }
  while (lookupCache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = lookupCache.keys().next().value;
    if (!oldestKey) break;
    lookupCache.delete(oldestKey);
  }
}

function toBase64Url(input: string): string {
  return Buffer.from(input, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

async function queryVirusTotal(indicator: string, type: IndicatorType): Promise<ThreatIntelProviderResult> {
  const apiKey = readEnvKey('VIRUSTOTAL_API_KEY');
  const checkedAt = new Date().toISOString();
  let endpoint = '';
  if (type === 'hash') endpoint = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(indicator)}`;
  else if (type === 'domain') endpoint = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(indicator)}`;
  else if (type === 'ip') endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(indicator)}`;
  else if (type === 'url') endpoint = `https://www.virustotal.com/api/v3/urls/${toBase64Url(indicator)}`;
  else {
    return { provider: 'virustotal', providerLabel: 'VirusTotal API v3', queried: false, verdict: 'unknown', categories: [], summary: 'Indicator type not supported by VirusTotal lookup.', checkedAt };
  }

  try {
    const res = await fetch(endpoint, {
      method: 'GET',
      headers: { 'x-apikey': apiKey },
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (res.status === 404) {
      return { provider: 'virustotal', providerLabel: 'VirusTotal API v3', queried: true, verdict: 'unknown', positives: 0, totalEngines: 0, categories: [], summary: 'No prior VirusTotal record found for this indicator.', checkedAt };
    }
    if (!res.ok) {
      return { provider: 'virustotal', providerLabel: 'VirusTotal API v3', queried: true, verdict: 'error', categories: [], summary: `VirusTotal returned HTTP ${res.status}.`, checkedAt };
    }
    const json = (await res.json()) as { data?: { attributes?: { last_analysis_stats?: Record<string, number>; categories?: Record<string, string> } } };
    const stats = json.data?.attributes?.last_analysis_stats || {};
    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    const harmless = Number(stats.harmless || 0);
    const undetected = Number(stats.undetected || 0);
    const total = malicious + suspicious + harmless + undetected;
    const verdict = malicious >= 2 ? 'malicious' : malicious === 1 || suspicious >= 1 ? 'suspicious' : total > 0 ? 'clean' : 'unknown';
    const categories = Object.values(json.data?.attributes?.categories || {}).slice(0, 6);
    return {
      provider: 'virustotal',
      providerLabel: 'VirusTotal API v3',
      queried: true,
      verdict,
      positives: malicious + suspicious,
      totalEngines: total,
      confidenceScore: total > 0 ? Number(((malicious + suspicious) / total).toFixed(3)) : null,
      categories,
      summary: `VirusTotal engines: ${malicious} malicious, ${suspicious} suspicious out of ${total} total.`,
      checkedAt,
    };
  } catch {
    return { provider: 'virustotal', providerLabel: 'VirusTotal API v3', queried: true, verdict: 'error', categories: [], summary: 'VirusTotal lookup timed out or failed safely.', checkedAt };
  }
}

async function queryGoogleSafeBrowsing(indicator: string, type: IndicatorType): Promise<ThreatIntelProviderResult> {
  const apiKey = readEnvKey('GOOGLE_SAFE_BROWSING_API_KEY');
  const checkedAt = new Date().toISOString();
  const targetUrl = type === 'url' ? indicator : `https://${indicator}/`;

  try {
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        body: JSON.stringify({
          client: { clientId: 'cyberguard-ai', clientVersion: '1.0.0' },
          threatInfo: {
            threatTypes: ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
            platformTypes: ['ANY_PLATFORM'],
            threatEntryTypes: ['URL'],
            threatEntries: [{ url: targetUrl }],
          },
        }),
      },
    );
    if (!res.ok) {
      return { provider: 'google_safe_browsing', providerLabel: 'Google Safe Browsing v4', queried: true, verdict: 'error', categories: [], summary: `Google Safe Browsing returned HTTP ${res.status}.`, checkedAt };
    }
    const json = (await res.json()) as { matches?: Array<{ threatType?: string }> };
    const matches = Array.isArray(json.matches) ? json.matches : [];
    const categories = Array.from(new Set(matches.map((m) => m.threatType).filter((t): t is string => Boolean(t))));
    return {
      provider: 'google_safe_browsing',
      providerLabel: 'Google Safe Browsing v4',
      queried: true,
      verdict: matches.length > 0 ? 'malicious' : 'clean',
      positives: matches.length,
      categories,
      summary:
        matches.length > 0
          ? `Google Safe Browsing flagged ${matches.length} threat match(es): ${categories.join(', ')}.`
          : 'No active Google Safe Browsing threat matches returned.',
      checkedAt,
    };
  } catch {
    return { provider: 'google_safe_browsing', providerLabel: 'Google Safe Browsing v4', queried: true, verdict: 'error', categories: [], summary: 'Google Safe Browsing request timed out or failed safely.', checkedAt };
  }
}

async function queryAbuseIpDb(ip: string): Promise<ThreatIntelProviderResult> {
  const apiKey = readEnvKey('ABUSEIPDB_API_KEY');
  const checkedAt = new Date().toISOString();
  try {
    const res = await fetch(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
      {
        method: 'GET',
        headers: { Key: apiKey, Accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      },
    );
    if (!res.ok) {
      return { provider: 'abuseipdb', providerLabel: 'AbuseIPDB v2', queried: true, verdict: 'error', categories: [], summary: `AbuseIPDB returned HTTP ${res.status}.`, checkedAt };
    }
    const json = (await res.json()) as { data?: { abuseConfidenceScore?: number; totalReports?: number; isp?: string } };
    const score = Number(json.data?.abuseConfidenceScore ?? 0);
    const reports = Number(json.data?.totalReports ?? 0);
    const verdict = score >= 50 ? 'malicious' : score >= 15 || reports >= 5 ? 'suspicious' : 'clean';
    return {
      provider: 'abuseipdb',
      providerLabel: 'AbuseIPDB v2',
      queried: true,
      verdict,
      positives: reports,
      confidenceScore: Number((score / 100).toFixed(2)),
      categories: json.data?.isp ? [String(json.data.isp).slice(0, 60)] : [],
      summary: `AbuseIPDB confidence score ${score}% across ${reports} report(s) in the last 90 days.`,
      checkedAt,
    };
  } catch {
    return { provider: 'abuseipdb', providerLabel: 'AbuseIPDB v2', queried: true, verdict: 'error', categories: [], summary: 'AbuseIPDB lookup timed out or failed safely.', checkedAt };
  }
}

async function queryUrlhaus(indicator: string, type: IndicatorType): Promise<ThreatIntelProviderResult> {
  const authKey = readEnvKey('URLHAUS_AUTH_KEY');
  const checkedAt = new Date().toISOString();
  const isUrl = type === 'url';
  const endpoint = isUrl ? 'https://urlhaus-api.abuse.ch/v1/url/' : 'https://urlhaus-api.abuse.ch/v1/host/';
  const body = new URLSearchParams(isUrl ? { url: indicator } : { host: indicator });

  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Auth-Key': authKey, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) {
      return { provider: 'urlhaus', providerLabel: 'URLhaus (abuse.ch)', queried: true, verdict: 'error', categories: [], summary: `URLhaus returned HTTP ${res.status}.`, checkedAt };
    }
    const json = (await res.json()) as { query_status?: string; threat?: string; url_count?: string | number };
    const status = String(json.query_status || '').toLowerCase();
    if (status === 'ok') {
      const count = Number(json.url_count || 1);
      return {
        provider: 'urlhaus',
        providerLabel: 'URLhaus (abuse.ch)',
        queried: true,
        verdict: 'malicious',
        positives: count,
        categories: json.threat ? [String(json.threat)] : ['malware_distribution'],
        summary: `URLhaus matched known malware distribution records (${count} entry/entries).`,
        checkedAt,
      };
    }
    return {
      provider: 'urlhaus',
      providerLabel: 'URLhaus (abuse.ch)',
      queried: true,
      verdict: 'clean',
      positives: 0,
      categories: [],
      summary: 'No matching malware distribution record in URLhaus.',
      checkedAt,
    };
  } catch {
    return { provider: 'urlhaus', providerLabel: 'URLhaus (abuse.ch)', queried: true, verdict: 'error', categories: [], summary: 'URLhaus lookup timed out or failed safely.', checkedAt };
  }
}

async function queryMalwareBazaar(hash: string): Promise<ThreatIntelProviderResult> {
  const authKey = readEnvKey('MALWAREBAZAAR_AUTH_KEY');
  const checkedAt = new Date().toISOString();
  try {
    const res = await fetch('https://mb-api.abuse.ch/api/v1/', {
      method: 'POST',
      headers: { 'Auth-Key': authKey, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ query: 'get_info', hash }).toString(),
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) {
      return { provider: 'malwarebazaar', providerLabel: 'MalwareBazaar (abuse.ch)', queried: true, verdict: 'error', categories: [], summary: `MalwareBazaar returned HTTP ${res.status}.`, checkedAt };
    }
    const json = (await res.json()) as { query_status?: string; data?: Array<{ signature?: string; tags?: string[] }> };
    if (json.query_status === 'ok' && Array.isArray(json.data) && json.data.length > 0) {
      const sample = json.data[0];
      const tags = [sample.signature, ...(Array.isArray(sample.tags) ? sample.tags : [])]
        .filter((t): t is string => Boolean(t))
        .slice(0, 6);
      return {
        provider: 'malwarebazaar',
        providerLabel: 'MalwareBazaar (abuse.ch)',
        queried: true,
        verdict: 'malicious',
        positives: json.data.length,
        categories: tags,
        summary: `MalwareBazaar matched known malware sample${sample.signature ? ` (${sample.signature})` : ''}.`,
        checkedAt,
      };
    }
    return {
      provider: 'malwarebazaar',
      providerLabel: 'MalwareBazaar (abuse.ch)',
      queried: true,
      verdict: 'unknown',
      positives: 0,
      categories: [],
      summary: 'Hash not found in MalwareBazaar known-malware database.',
      checkedAt,
    };
  } catch {
    return { provider: 'malwarebazaar', providerLabel: 'MalwareBazaar (abuse.ch)', queried: true, verdict: 'error', categories: [], summary: 'MalwareBazaar lookup timed out or failed safely.', checkedAt };
  }
}

async function queryCustomFeed(indicator: string, type: IndicatorType): Promise<ThreatIntelProviderResult> {
  const endpoint = readEnvKey('THREAT_INTEL_PROVIDER_URL');
  const apiKey = readEnvKey('THREAT_INTEL_API_KEY');
  const checkedAt = new Date().toISOString();
  if (!isSafePublicHttpsUrl(endpoint)) {
    return { provider: 'custom', providerLabel: 'Custom HTTPS Threat Feed', queried: false, verdict: 'error', categories: [], summary: 'Custom provider URL rejected by HTTPS/SSRF policy.', checkedAt };
  }
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({ indicator, type }),
      redirect: 'error',
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) {
      return { provider: 'custom', providerLabel: 'Custom HTTPS Threat Feed', queried: true, verdict: 'error', categories: [], summary: `Custom threat feed returned HTTP ${res.status}.`, checkedAt };
    }
    const json = (await res.json()) as { verdict?: string; summary?: string; categories?: string[] };
    const rawVerdict = String(json.verdict || '').toLowerCase();
    const verdict =
      rawVerdict === 'malicious' || rawVerdict === 'suspicious' || rawVerdict === 'clean'
        ? rawVerdict
        : 'unknown';
    return {
      provider: 'custom',
      providerLabel: 'Custom HTTPS Threat Feed',
      queried: true,
      verdict,
      categories: Array.isArray(json.categories) ? json.categories.slice(0, 6).map(String) : [],
      summary: typeof json.summary === 'string' ? json.summary.slice(0, 240) : `Custom feed verdict: ${verdict}.`,
      checkedAt,
    };
  } catch {
    return { provider: 'custom', providerLabel: 'Custom HTTPS Threat Feed', queried: true, verdict: 'error', categories: [], summary: 'Custom threat feed timed out or failed safely.', checkedAt };
  }
}

export async function lookupThreatIndicator(rawIndicator: string): Promise<ThreatIntelLookupResponse> {
  const classified = classifyThreatIndicator(rawIndicator);
  const { providers, configuredCount } = getThreatIntelProvidersStatus();

  if (classified.indicatorType === 'invalid') {
    return {
      indicator: classified.normalized,
      indicatorType: 'invalid',
      liveLookupPerformed: false,
      cacheHit: false,
      cachedAt: null,
      ttlSeconds: 0,
      overallVerdict: 'unverified',
      providersConfigured: configuredCount,
      providersQueried: [],
      providerResults: [],
      summary: classified.reason || 'Invalid indicator.',
      recommendations: ['Provide a valid public URL, domain, IPv4 address, email, or file hash.'],
    };
  }

  const eligible = providers.filter(
    (p) => p.configured && p.supportedTypes.includes(classified.indicatorType as IndicatorType),
  );

  if (eligible.length === 0) {
    return {
      indicator: classified.normalized,
      indicatorType: classified.indicatorType,
      liveLookupPerformed: false,
      cacheHit: false,
      cachedAt: null,
      ttlSeconds: 0,
      overallVerdict: 'unverified',
      providersConfigured: configuredCount,
      providersQueried: [],
      providerResults: [],
      summary:
        configuredCount === 0
          ? 'No live threat intelligence API keys are configured on this server. No external lookup was performed and no verdict is fabricated.'
          : `Configured threat intelligence providers do not support "${classified.indicatorType}" lookups.`,
      recommendations: [
        'Configure VIRUSTOTAL_API_KEY, GOOGLE_SAFE_BROWSING_API_KEY, ABUSEIPDB_API_KEY, URLHAUS_AUTH_KEY, or MALWAREBAZAAR_AUTH_KEY in server environment variables.',
        'Treat unverified indicators cautiously and do not open or execute untrusted items.',
      ],
    };
  }

  const cacheKey = crypto
    .createHash('sha256')
    .update(`${classified.indicatorType}:${classified.normalized}`)
    .digest('hex');
  const nowMs = Date.now();
  pruneCache(nowMs);

  const cached = lookupCache.get(cacheKey);
  if (cached && nowMs < cached.expiresAtMs) {
    return {
      ...cached.response,
      cacheHit: true,
      cachedAt: new Date(cached.storedAtMs).toISOString(),
      ttlSeconds: Math.max(0, Math.round((cached.expiresAtMs - nowMs) / 1000)),
    };
  }

  const tasks: Array<Promise<ThreatIntelProviderResult>> = eligible.map((p) => {
    const t = classified.indicatorType as IndicatorType;
    if (p.id === 'virustotal') return queryVirusTotal(classified.normalized, t);
    if (p.id === 'google_safe_browsing') return queryGoogleSafeBrowsing(classified.normalized, t);
    if (p.id === 'abuseipdb') return queryAbuseIpDb(classified.normalized);
    if (p.id === 'urlhaus') return queryUrlhaus(classified.normalized, t);
    if (p.id === 'malwarebazaar') return queryMalwareBazaar(classified.normalized);
    return queryCustomFeed(classified.normalized, t);
  });

  const settled = await Promise.all(tasks);
  const hasMalicious = settled.some((r) => r.verdict === 'malicious');
  const hasSuspicious = settled.some((r) => r.verdict === 'suspicious');
  const hasClean = settled.some((r) => r.verdict === 'clean');
  const hasError = settled.some((r) => r.verdict === 'error');
  const allErrors = settled.length > 0 && settled.every((r) => r.verdict === 'error');

  let overallVerdict: ThreatIntelLookupResponse['overallVerdict'] = 'unverified';
  if (hasMalicious) overallVerdict = 'malicious';
  else if (hasSuspicious) overallVerdict = 'suspicious';
  else if (hasClean && !hasError) overallVerdict = 'clean';

  const summary = hasMalicious
    ? `Flagged as malicious by ${settled.filter((r) => r.verdict === 'malicious').map((r) => r.providerLabel).join(', ')}.`
    : hasSuspicious
      ? `Flagged as suspicious by ${settled.filter((r) => r.verdict === 'suspicious').map((r) => r.providerLabel).join(', ')}.`
      : overallVerdict === 'clean'
        ? `No threat matches returned across ${settled.length} live provider(s).`
        : 'External providers returned inconclusive or error responses.';

  const recommendations =
    overallVerdict === 'malicious'
      ? [
          'Block this indicator immediately in firewalls, DNS filtering, and email gateways.',
          'Check endpoint and SIEM logs for historical connections or file executions.',
        ]
      : overallVerdict === 'suspicious'
        ? [
            'Place this indicator in monitored quarantine and verify via secondary sandbox inspection.',
            'Do not allow users to click or execute until cleared by SOC review.',
          ]
        : [
            'Absence of hits does not guarantee absolute safety for newly created threats.',
            'Continue applying least-privilege access and email verification controls.',
          ];

  const ttlMs = hasMalicious || hasSuspicious ? HIT_TTL_MS : CLEAN_TTL_MS;
  const response: ThreatIntelLookupResponse = {
    indicator: classified.normalized,
    indicatorType: classified.indicatorType,
    liveLookupPerformed: true,
    cacheHit: false,
    cachedAt: null,
    ttlSeconds: allErrors ? 0 : Math.round(ttlMs / 1000),
    overallVerdict,
    providersConfigured: configuredCount,
    providersQueried: eligible.map((p) => p.label),
    providerResults: settled,
    summary,
    recommendations,
  };

  // Never cache pure error responses
  if (!allErrors) {
    lookupCache.set(cacheKey, {
      response,
      storedAtMs: nowMs,
      expiresAtMs: nowMs + ttlMs,
    });
  }

  return response;
}

export function clearThreatIntelCacheForTest(): void {
  lookupCache.clear();
}

export function sweepThreatIntelCache(nowMs = Date.now()): { removed: number; remaining: number } {
  const before = lookupCache.size;
  pruneCache(nowMs);
  return { removed: Math.max(0, before - lookupCache.size), remaining: lookupCache.size };
}
