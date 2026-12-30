import dns from 'node:dns/promises';
import net from 'node:net';
import {
  buildSampleDomainIntel,
  computeDaysBetween,
  computeDomainRiskSignals,
  isBlockedInternalHostname,
  type DarkWebDomainIntel,
} from '../shared/darkWeb.ts';

function isPrivateOrReservedIpv4(ip: string): boolean {
  const octets = ip.split('.').map((part) => Number(part));
  if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateOrReservedIp(address: string): boolean {
  const clean = address.trim().toLowerCase();
  const kind = net.isIP(clean);
  if (kind === 4) return isPrivateOrReservedIpv4(clean);
  if (kind !== 6) return true;

  if (clean === '::' || clean === '::1') return true;
  if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // unique local
  if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) {
    return true; // link-local
  }
  if (clean.startsWith('ff')) return true; // multicast
  const v4Mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(clean);
  if (v4Mapped) return isPrivateOrReservedIpv4(v4Mapped[1]);
  return false;
}

async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => reject(new Error('timeout')), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function cleanText(raw: unknown, maxLen = 120): string | null {
  if (typeof raw !== 'string') return null;
  const cleaned = raw.replace(/[\u0000-\u001F\u007F]/g, '').trim();
  if (!cleaned) return null;
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

interface RdapEntity {
  roles?: unknown;
  vcardArray?: unknown;
  entities?: unknown;
}

interface RdapPayload {
  ldhName?: unknown;
  status?: unknown;
  events?: unknown;
  nameservers?: unknown;
  secureDNS?: { delegationSigned?: unknown };
  entities?: unknown;
}

function extractVcardField(entity: RdapEntity, fieldName: string): string | null {
  const arr = entity.vcardArray;
  if (!Array.isArray(arr) || arr.length < 2 || !Array.isArray(arr[1])) return null;
  for (const row of arr[1]) {
    if (Array.isArray(row) && row[0] === fieldName && typeof row[3] === 'string') {
      return cleanText(row[3], 120);
    }
  }
  return null;
}

function extractEntityByRole(entities: unknown, role: string): RdapEntity | null {
  if (!Array.isArray(entities)) return null;
  for (const item of entities) {
    if (!item || typeof item !== 'object') continue;
    const entity = item as RdapEntity;
    if (Array.isArray(entity.roles) && entity.roles.includes(role)) {
      return entity;
    }
    const nested = extractEntityByRole(entity.entities, role);
    if (nested) return nested;
  }
  return null;
}

async function verifyPublicHttpsRedirect(location: string): Promise<URL | null> {
  let parsed: URL;
  try {
    parsed = new URL(location);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) return null;
  if (isBlockedInternalHostname(parsed.hostname)) return null;

  try {
    const resolved = await withTimeout(dns.lookup(parsed.hostname, { all: true }), 2500);
    if (!resolved.length) return null;
    if (resolved.some((entry) => isPrivateOrReservedIp(entry.address))) return null;
  } catch {
    return null;
  }
  return parsed;
}

async function fetchRdapJson(domain: string): Promise<RdapPayload | null> {
  const initialUrl = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);

  try {
    let response = await fetch(initialUrl, {
      method: 'GET',
      redirect: 'manual',
      headers: { Accept: 'application/rdap+json, application/json' },
      signal: controller.signal,
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) return null;
      const safeTarget = await verifyPublicHttpsRedirect(location);
      if (!safeTarget) return null;
      response = await fetch(safeTarget.toString(), {
        method: 'GET',
        redirect: 'manual',
        headers: { Accept: 'application/rdap+json, application/json' },
        signal: controller.signal,
      });
    }

    if (!response.ok) return null;
    const rawText = await response.text();
    if (rawText.length > 200_000) return null;
    const parsed = JSON.parse(rawText) as unknown;
    return parsed && typeof parsed === 'object' ? (parsed as RdapPayload) : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function lookupDnsIntelligence(domain: string): Promise<{
  nameservers: string[];
  mxHosts: string[];
  spfStatus: DarkWebDomainIntel['spfStatus'];
  dmarcStatus: DarkWebDomainIntel['dmarcStatus'];
  dnsResponded: boolean;
}> {
  const [nsResult, mxResult, txtResult, dmarcResult] = await Promise.allSettled([
    withTimeout(dns.resolveNs(domain), 2800),
    withTimeout(dns.resolveMx(domain), 2800),
    withTimeout(dns.resolveTxt(domain), 2800),
    withTimeout(dns.resolveTxt(`_dmarc.${domain}`), 2800),
  ]);

  const nameservers =
    nsResult.status === 'fulfilled'
      ? nsResult.value
          .map((ns) => cleanText(ns.toLowerCase(), 100))
          .filter((v): v is string => Boolean(v))
          .slice(0, 6)
      : [];

  const mxHosts =
    mxResult.status === 'fulfilled'
      ? [...mxResult.value]
          .sort((a, b) => a.priority - b.priority)
          .map((mx) => cleanText(mx.exchange.toLowerCase(), 100))
          .filter((v): v is string => Boolean(v))
          .slice(0, 5)
      : [];

  const spfStatus: DarkWebDomainIntel['spfStatus'] =
    txtResult.status === 'fulfilled'
      ? txtResult.value.some((chunks) => chunks.join('').toLowerCase().includes('v=spf1'))
        ? 'present'
        : 'missing'
      : 'unknown';

  const dmarcStatus: DarkWebDomainIntel['dmarcStatus'] =
    dmarcResult.status === 'fulfilled'
      ? dmarcResult.value.some((chunks) => chunks.join('').toLowerCase().includes('v=dmarc1'))
        ? 'present'
        : 'missing'
      : 'missing';

  const dnsResponded =
    nsResult.status === 'fulfilled' ||
    mxResult.status === 'fulfilled' ||
    txtResult.status === 'fulfilled';

  return { nameservers, mxHosts, spfStatus, dmarcStatus, dnsResponded };
}

function parseDateEvent(events: unknown, action: string): string | null {
  if (!Array.isArray(events)) return null;
  for (const ev of events) {
    if (!ev || typeof ev !== 'object') continue;
    const rec = ev as { eventAction?: unknown; eventDate?: unknown };
    if (rec.eventAction === action && typeof rec.eventDate === 'string') {
      const ts = Date.parse(rec.eventDate);
      if (Number.isFinite(ts)) {
        return new Date(ts).toISOString().slice(0, 10);
      }
    }
  }
  return null;
}

export async function lookupDarkWebDomainIntel(domainInput: string): Promise<DarkWebDomainIntel> {
  const domain = domainInput.trim().toLowerCase().replace(/\.$/, '');
  if (isBlockedInternalHostname(domain)) {
    throw new Error('Only valid public domain names are supported for WHOIS lookup.');
  }

  // Deterministic synthetic demo domain stays cleanly labeled as sandbox preview
  if (domain === 'acme-corp.io') {
    return buildSampleDomainIntel(domain);
  }

  const [rdap, dnsIntel] = await Promise.all([
    fetchRdapJson(domain),
    lookupDnsIntelligence(domain),
  ]);

  if (!rdap && !dnsIntel.dnsResponded) {
    return buildSampleDomainIntel(domain);
  }

  const nowMs = Date.now();
  const createdDate = rdap ? parseDateEvent(rdap.events, 'registration') : null;
  const updatedDate =
    rdap
      ? parseDateEvent(rdap.events, 'last changed') ??
        parseDateEvent(rdap.events, 'last update of RDAP database')
      : null;
  const expiresDate = rdap ? parseDateEvent(rdap.events, 'expiration') : null;

  const daysUntilExpiry = computeDaysBetween(nowMs, expiresDate);
  const createdDiff = computeDaysBetween(nowMs, createdDate);
  const domainAgeDays = createdDiff !== null ? Math.max(0, -createdDiff) : null;

  const registrarEntity = rdap ? extractEntityByRole(rdap.entities, 'registrar') : null;
  const abuseEntity = rdap ? extractEntityByRole(rdap.entities, 'abuse') : null;

  const registrar =
    (registrarEntity && extractVcardField(registrarEntity, 'fn')) || 'Not disclosed by registry';
  const abuseContact =
    (abuseEntity && extractVcardField(abuseEntity, 'email')) || null;

  const registryStatus =
    rdap && Array.isArray(rdap.status)
      ? rdap.status
          .map((s) => cleanText(s, 60))
          .filter((v): v is string => Boolean(v))
          .slice(0, 6)
      : [];

  const rdapNameservers =
    rdap && Array.isArray(rdap.nameservers)
      ? rdap.nameservers
          .map((ns) =>
            ns && typeof ns === 'object'
              ? cleanText((ns as { ldhName?: unknown }).ldhName, 100)?.toLowerCase() ?? null
              : null,
          )
          .filter((v): v is string => Boolean(v))
          .slice(0, 6)
      : [];

  const nameservers = dnsIntel.nameservers.length > 0 ? dnsIntel.nameservers : rdapNameservers;
  const dnssec: DarkWebDomainIntel['dnssec'] =
    rdap && typeof rdap.secureDNS?.delegationSigned === 'boolean'
      ? rdap.secureDNS.delegationSigned
        ? 'signed'
        : 'unsigned'
      : 'unknown';

  const riskSignals = computeDomainRiskSignals({
    daysUntilExpiry,
    domainAgeDays,
    dnssec,
    registryStatus,
    spfStatus: dnsIntel.spfStatus,
    dmarcStatus: dnsIntel.dmarcStatus,
  });

  return {
    domain,
    source: 'live_rdap',
    registrar,
    registryStatus,
    createdDate,
    updatedDate,
    expiresDate,
    daysUntilExpiry,
    domainAgeDays,
    dnssec,
    nameservers,
    mxHosts: dnsIntel.mxHosts,
    spfStatus: dnsIntel.spfStatus,
    dmarcStatus: dnsIntel.dmarcStatus,
    abuseContact,
    registrantCountry: null,
    riskSignals,
    checkedAtIso: new Date(nowMs).toISOString(),
  };
}
