import { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Ban,
  CheckCircle2,
  Globe,
  Lock,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  WEBGUARD_GEO_LOCATIONS,
  WEBGUARD_HTTP_PRESETS,
  WEBGUARD_SEED_ATTACK_FEED,
  buildBotTrafficSeries,
  createDefaultWebGuardRules,
  inspectHttpRequestWithWaf,
  type WebGuardAttackEvent,
  type WebGuardAuditLogEntry,
  type WebGuardHttpRequestInput,
  type WebGuardInspectionResult,
  type WebGuardMitigationRules,
} from '../../shared/webGuard';
import { useAuth } from '../contexts/AuthContext';
import {
  addWebGuardDomain,
  listWebGuardDomains,
  loadWebGuardRules,
  removeWebGuardDomain,
  saveWebGuardRules,
  subscribeWebGuardAuditLogs,
  writeWebGuardAuditLog,
  type WebGuardDomainDoc,
} from '../services/webGuardService';
import { ProtectWebsiteModal } from './ProtectWebsiteModal';
import { WebGuardThreatMap } from './WebGuardThreatMap';

export interface WebGuardWorkspaceProps {
  mode: 'demo' | 'live';
  ownerId?: string;
  actorEmail?: string;
  maxDomains?: number;
  onUpgradeClick?: () => void;
}

export function WebGuardWorkspace({
  mode,
  ownerId,
  actorEmail = '',
  maxDomains = 1,
  onUpgradeClick,
}: WebGuardWorkspaceProps) {
  const { getIdToken } = useAuth();
  const isLive = mode === 'live' && Boolean(ownerId);

  const [rules, setRules] = useState<WebGuardMitigationRules>(() => createDefaultWebGuardRules());
  const [domains, setDomains] = useState<WebGuardDomainDoc[]>(() =>
    isLive
      ? []
      : [
          {
            id: 'demo-dom-1',
            ownerId: 'demo',
            domain: 'shop.demo-cyberguard.io',
            mode: 'cname',
            sslStatus: 'active',
            firewallStatus: 'protected',
            createdAt: null,
          },
        ],
  );
  const [modalOpen, setModalOpen] = useState(false);
  const [busyDomain, setBusyDomain] = useState(false);

  // Live HTTP Inspector state
  const [httpReq, setHttpReq] = useState<WebGuardHttpRequestInput>(
    WEBGUARD_HTTP_PRESETS[0].request,
  );
  const [inspecting, setInspecting] = useState(false);
  const [result, setResult] = useState<WebGuardInspectionResult>(() =>
    inspectHttpRequestWithWaf(WEBGUARD_HTTP_PRESETS[0].request, createDefaultWebGuardRules()),
  );

  // Attack Feed & Map state
  const [attackFeed, setAttackFeed] = useState<WebGuardAttackEvent[]>([
    ...WEBGUARD_SEED_ATTACK_FEED,
  ]);
  const [selectedAttackId, setSelectedAttackId] = useState<string | null>(
    WEBGUARD_SEED_ATTACK_FEED[0]?.id ?? null,
  );
  const [vectorFilter, setVectorFilter] = useState<'all' | 'critical' | 'high' | 'medium'>('all');
  const [auditLogs, setAuditLogs] = useState<WebGuardAuditLogEntry[]>([]);

  useEffect(() => {
    if (!isLive || !ownerId) return;
    let active = true;
    void (async () => {
      const [loadedRules, loadedDomains] = await Promise.all([
        loadWebGuardRules(ownerId),
        listWebGuardDomains(ownerId),
      ]);
      if (!active) return;
      setRules(loadedRules);
      setDomains(loadedDomains);
    })();
    const unsub = subscribeWebGuardAuditLogs(ownerId, setAuditLogs, 25);
    return () => {
      active = false;
      unsub();
    };
  }, [isLive, ownerId]);

  const trafficStats = useMemo(() => buildBotTrafficSeries(rules), [rules]);

  const filteredFeed = useMemo(() => {
    if (vectorFilter === 'all') return attackFeed;
    return attackFeed.filter((e) => e.severity === vectorFilter);
  }, [attackFeed, vectorFilter]);

  const limitReached = maxDomains >= 0 && domains.length >= maxDomains;

  const persistRules = async (
    next: WebGuardMitigationRules,
    eventType: 'webguard_rule_toggled' | 'webguard_ip_banned' | 'webguard_ip_whitelisted',
    details: string,
  ) => {
    setRules(next);
    if (isLive && ownerId) {
      try {
        await saveWebGuardRules({ ownerId, actorEmail, rules: next, eventType, details });
      } catch {
        // Keep optimistic UI state intact when offline
      }
    }
  };

  const runInspection = async (target: WebGuardHttpRequestInput) => {
    setInspecting(true);
    let outcome: WebGuardInspectionResult;
    try {
      if (isLive) {
        const token = await getIdToken();
        if (token) {
          const resp = await fetch('/api/webguard/inspect', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Authorization: `Bearer ${token}`,
            },
            body: JSON.stringify({ ...target, rules }),
          });
          if (resp.ok) {
            outcome = (await resp.json()) as WebGuardInspectionResult;
          } else {
            outcome = inspectHttpRequestWithWaf(target, rules);
          }
        } else {
          outcome = inspectHttpRequestWithWaf(target, rules);
        }
      } else {
        outcome = inspectHttpRequestWithWaf(target, rules);
      }
    } catch {
      outcome = inspectHttpRequestWithWaf(target, rules);
    } finally {
      setInspecting(false);
    }

    setResult(outcome);

    if (outcome.statusCode === 403) {
      const nextEvt: WebGuardAttackEvent = {
        id: `wg-evt-${Date.now()}`,
        ip: outcome.attackerIp,
        geoCountry: outcome.geoCountry,
        geoLabel: outcome.geoLabel,
        coords: outcome.geoCoords,
        vector: outcome.attackVector,
        owaspRule: outcome.owaspRule.match(/\(([^)]+)\)/)?.[1] || 'WAF-RULE',
        endpoint: target.path,
        severity: outcome.severity,
        verdict: outcome.verdict,
        timeLabel: 'just now',
      };
      setAttackFeed((prev) => [nextEvt, ...prev].slice(0, 14));
      setSelectedAttackId(nextEvt.id);
    }

    if (isLive && ownerId) {
      void writeWebGuardAuditLog({
        ownerId,
        actorEmail,
        eventType: 'webguard_request_inspected',
        targetResource: `${target.method} ${target.path}`,
        details: `${outcome.verdict} · ${outcome.attackVector} (${outcome.latencyMs}ms) from ${outcome.attackerIp}`,
      });
    }
  };

  const handleToggleRule = (key: 'jsChallenge' | 'rateLimiting' | 'geoBlocking', label: string) => {
    const next = { ...rules, [key]: !rules[key] };
    void persistRules(
      next,
      'webguard_rule_toggled',
      `${next[key] ? 'Enabled' : 'Disabled'} ${label} mitigation rule.`,
    );
  };

  const handleBanIp = (ip: string) => {
    const isBanned = rules.bannedIps.includes(ip);
    const next: WebGuardMitigationRules = {
      ...rules,
      bannedIps: isBanned ? rules.bannedIps.filter((x) => x !== ip) : [ip, ...rules.bannedIps].slice(0, 50),
      whitelistedIps: rules.whitelistedIps.filter((x) => x !== ip),
    };
    void persistRules(
      next,
      'webguard_ip_banned',
      `${isBanned ? 'Removed ban for' : 'Banned'} IP ${ip} at WAF edge.`,
    );
  };

  const handleWhitelistIp = (ip: string) => {
    const isAllowed = rules.whitelistedIps.includes(ip);
    const next: WebGuardMitigationRules = {
      ...rules,
      whitelistedIps: isAllowed
        ? rules.whitelistedIps.filter((x) => x !== ip)
        : [ip, ...rules.whitelistedIps].slice(0, 50),
      bannedIps: rules.bannedIps.filter((x) => x !== ip),
    };
    void persistRules(
      next,
      'webguard_ip_whitelisted',
      `${isAllowed ? 'Removed whitelist for' : 'Whitelisted'} IP ${ip}.`,
    );
  };

  const handleAddDomain = async (domain: string, integrationMode: WebGuardDomainDoc['mode']) => {
    setBusyDomain(true);
    try {
      if (isLive && ownerId) {
        const docRec = await addWebGuardDomain({
          ownerId,
          actorEmail,
          domain,
          mode: integrationMode,
        });
        setDomains((prev) => [docRec, ...prev]);
      } else {
        setDomains((prev) => [
          {
            id: `demo-dom-${Date.now()}`,
            ownerId: 'demo',
            domain,
            mode: integrationMode,
            sslStatus: 'active',
            firewallStatus: 'protected',
            createdAt: null,
          },
          ...prev,
        ]);
      }
    } finally {
      setBusyDomain(false);
    }
  };

  const handleRemoveDomain = async (d: WebGuardDomainDoc) => {
    setDomains((prev) => prev.filter((item) => item.id !== d.id));
    if (isLive && ownerId) {
      await removeWebGuardDomain({
        id: d.id,
        ownerId,
        actorEmail,
        domain: d.domain,
      });
    }
  };

  const isBlocked = result.statusCode === 403;

  return (
    <div className="space-y-6">
      {/* Toolbar & Key Metrics */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-white">Web Application Firewall Overview</h2>
          <p className="text-xs text-slate-400">
            {isLive
              ? 'Live WAF rules, onboarded domains, and attack events synced to your workspace.'
              : 'Interactive sandbox — test OWASP Top 10 payloads, bot mitigation toggles, and IP controls.'}
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          {limitReached && onUpgradeClick && (
            <button
              type="button"
              onClick={onUpgradeClick}
              className="px-3.5 py-2 text-xs font-medium text-amber-300 bg-amber-950/40 hover:bg-amber-950/70 border border-amber-700/60 rounded-md cursor-pointer whitespace-nowrap"
            >
              Upgrade Domain Limit
            </button>
          )}
          <button
            type="button"
            onClick={() => setModalOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white rounded-md cursor-pointer whitespace-nowrap"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Protect Your Website</span>
          </button>
        </div>
      </div>

      {/* Single-elevation 4-KPI strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#071021]/90 border border-[#192b4a] rounded-xl p-4">
          <p className="text-xs text-slate-400">Protected Domains</p>
          <p className="text-2xl font-mono font-semibold text-white mt-1 tabular-nums">
            {domains.length}
            <span className="text-xs text-slate-500 font-normal ml-1.5">
              / {maxDomains < 0 ? 'Unlimited' : maxDomains}
            </span>
          </p>
        </div>
        <div className="bg-[#071021]/90 border border-[#192b4a] rounded-xl p-4">
          <p className="text-xs text-slate-400">Bot Mitigation Rate</p>
          <p className="text-2xl font-mono font-semibold text-cyan-300 mt-1 tabular-nums">
            {trafficStats.mitigationRatePct}%
          </p>
        </div>
        <div className="bg-[#071021]/90 border border-[#192b4a] rounded-xl p-4">
          <p className="text-xs text-slate-400">Malicious Bots Blocked (24h)</p>
          <p className="text-2xl font-mono font-semibold text-amber-300 mt-1 tabular-nums">
            {trafficStats.totalMaliciousBlocked.toLocaleString()}
          </p>
        </div>
        <div className="bg-[#071021]/90 border border-[#192b4a] rounded-xl p-4">
          <p className="text-xs text-slate-400">Banned IPs / Allowlist</p>
          <p className="text-2xl font-mono font-semibold text-white mt-1 tabular-nums">
            {rules.bannedIps.length}
            <span className="text-xs text-slate-500 font-normal mx-1.5">/</span>
            <span className="text-emerald-300">{rules.whitelistedIps.length}</span>
          </p>
        </div>
      </div>

      {/* Onboarded Domains Bar */}
      <div className="bg-[#071021]/90 border border-[#192b4a] rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-[#162642] flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-white">Protected Websites &amp; Domains</h3>
          <span className="text-xs text-slate-400 tabular-nums">{domains.length} active</span>
        </div>
        {domains.length === 0 ? (
          <div className="p-5 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
            <span>No domains onboarded yet. Add your first site to generate DNS CNAME, Cloudflare, or Nginx WAF rules.</span>
            <button
              type="button"
              onClick={() => setModalOpen(true)}
              className="px-3.5 py-1.5 font-semibold text-cyan-200 bg-[#0d1f3a] hover:bg-[#132d54] border border-cyan-500/40 rounded-md cursor-pointer"
            >
              Add First Domain
            </button>
          </div>
        ) : (
          <div className="divide-y divide-[#15233d]">
            {domains.map((d) => (
              <div
                key={d.id}
                className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs"
              >
                <div className="flex flex-wrap items-center gap-3">
                  <Globe className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span className="font-mono text-white font-semibold">{d.domain}</span>
                  <span className="text-slate-500">·</span>
                  <span className="text-slate-400 uppercase">{d.mode}</span>
                  <span className="text-slate-500">·</span>
                  <span className="inline-flex items-center gap-1 text-emerald-300">
                    <Lock className="w-3 h-3" />
                    SSL {d.sslStatus === 'active' ? 'Active' : 'Pending DNS'}
                  </span>
                  <span className="text-slate-500">·</span>
                  <span className="inline-flex items-center gap-1 text-cyan-300">
                    <ShieldCheck className="w-3 h-3" />
                    WAF Protected
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void handleRemoveDomain(d)}
                  className="inline-flex items-center gap-1 text-slate-400 hover:text-rose-300 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Remove</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Live HTTP Inspector Sandbox */}
      <section className="bg-[#071021]/90 border border-[#192b4a] rounded-xl p-5 lg:p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-white">Live HTTP Request Inspector</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Select an attack payload preset or craft a custom HTTP request to inspect OWASP Top 10 WAF verdicts.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {WEBGUARD_HTTP_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  setHttpReq(preset.request);
                  void runInspection(preset.request);
                }}
                className={`px-3 py-1.5 text-[11px] font-medium rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
                  preset.tone === 'danger'
                    ? 'bg-[#19120a] hover:bg-[#2a1c0c] border-amber-700/60 text-amber-200'
                    : 'bg-[#081a1f] hover:bg-[#0d2a32] border-emerald-700/60 text-emerald-200'
                }`}
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
          {/* Request Editor */}
          <div className="lg:col-span-7 space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-2.5">
              <select
                value={httpReq.method}
                onChange={(e) =>
                  setHttpReq((prev) => ({
                    ...prev,
                    method: e.target.value as WebGuardHttpRequestInput['method'],
                  }))
                }
                aria-label="HTTP Method"
                className="bg-[#040914] border border-[#1d3254] rounded-md px-3 py-2 text-xs font-mono text-white outline-none focus:border-cyan-500"
              >
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="DELETE">DELETE</option>
              </select>
              <input
                type="text"
                value={httpReq.path}
                onChange={(e) => setHttpReq((prev) => ({ ...prev, path: e.target.value }))}
                aria-label="Request path"
                placeholder="/api/v1/auth/login"
                className="sm:col-span-3 bg-[#040914] border border-[#1d3254] rounded-md px-3 py-2 text-xs font-mono text-white outline-none focus:border-cyan-500"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <input
                type="text"
                value={httpReq.sourceIp}
                onChange={(e) => setHttpReq((prev) => ({ ...prev, sourceIp: e.target.value }))}
                aria-label="Source IP"
                placeholder="185.220.101.42"
                className="bg-[#040914] border border-[#1d3254] rounded-md px-3 py-2 text-xs font-mono text-white outline-none focus:border-cyan-500"
              />
              <select
                value={httpReq.geoCountry}
                onChange={(e) => setHttpReq((prev) => ({ ...prev, geoCountry: e.target.value }))}
                aria-label="Origin Country"
                className="bg-[#040914] border border-[#1d3254] rounded-md px-3 py-2 text-xs text-white outline-none focus:border-cyan-500"
              >
                {Object.entries(WEBGUARD_GEO_LOCATIONS).map(([code, meta]) => (
                  <option key={code} value={code}>
                    {meta.label} ({code})
                  </option>
                ))}
              </select>
            </div>

            <textarea
              rows={2}
              value={httpReq.queryOrHeaders}
              onChange={(e) => setHttpReq((prev) => ({ ...prev, queryOrHeaders: e.target.value }))}
              aria-label="Query string or headers"
              placeholder="Query parameters or headers..."
              className="w-full bg-[#040914] border border-[#1d3254] rounded-md px-3 py-2 text-xs font-mono text-slate-200 outline-none focus:border-cyan-500"
            />
            <textarea
              rows={3}
              value={httpReq.body}
              onChange={(e) => setHttpReq((prev) => ({ ...prev, body: e.target.value }))}
              aria-label="Request body"
              placeholder="Optional JSON or form body..."
              className="w-full bg-[#040914] border border-[#1d3254] rounded-md px-3 py-2 text-xs font-mono text-slate-200 outline-none focus:border-cyan-500"
            />

            <button
              type="button"
              disabled={inspecting}
              onClick={() => void runInspection(httpReq)}
              className="inline-flex items-center gap-2 px-5 py-2 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-white rounded-md cursor-pointer"
            >
              <Activity className="w-3.5 h-3.5" />
              <span>{inspecting ? 'Inspecting...' : 'Inspect HTTP Request'}</span>
            </button>
          </div>

          {/* Verdict Output Panel */}
          <div
            className={`lg:col-span-5 rounded-xl p-5 border flex flex-col justify-between gap-4 ${
              isBlocked
                ? 'bg-[#1a1008]/90 border-amber-500/70'
                : 'bg-[#06181e]/90 border-emerald-500/60'
            }`}
          >
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {isBlocked ? (
                    <ShieldAlert className="w-5 h-5 text-amber-400 shrink-0" />
                  ) : (
                    <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                  )}
                  <span
                    className={`text-sm font-mono font-bold ${
                      isBlocked ? 'text-amber-300' : 'text-emerald-300'
                    }`}
                  >
                    {result.verdict}
                  </span>
                </div>
                <span className="text-xs font-mono text-slate-300 tabular-nums">
                  {result.latencyMs}ms
                </span>
              </div>

              <div className="space-y-2 pt-2 border-t border-white/10 text-xs">
                <div className="flex justify-between gap-3">
                  <span className="text-slate-400">OWASP Rule</span>
                  <span className="font-mono text-right text-white">{result.owaspRule}</span>
                </div>
                <div className="flex justify-between gap-3">
                  <span className="text-slate-400">Vector</span>
                  <span className="font-medium text-right text-slate-200">{result.attackVector}</span>
                </div>
                <div className="flex justify-between gap-3">
                  <span className="text-slate-400">Source IP / Geo</span>
                  <span className="font-mono text-right text-cyan-200">
                    {result.attackerIp} · {result.geoLabel} ({result.geoCountry})
                  </span>
                </div>
                {result.matchedSignature && (
                  <div className="flex justify-between gap-3">
                    <span className="text-slate-400">Signature</span>
                    <span className="font-mono text-right text-amber-200">{result.matchedSignature}</span>
                  </div>
                )}
              </div>

              <p className="text-xs text-slate-300 leading-relaxed pt-2 border-t border-white/10">
                {result.explanation}
              </p>
            </div>

            <div className="flex flex-wrap gap-2 pt-2">
              <button
                type="button"
                onClick={() => handleBanIp(result.attackerIp)}
                className="px-3 py-1.5 text-[11px] font-semibold bg-amber-950/70 hover:bg-amber-900/70 border border-amber-600/60 text-amber-200 rounded cursor-pointer"
              >
                {rules.bannedIps.includes(result.attackerIp) ? 'Unban IP' : 'Ban Source IP'}
              </button>
              <button
                type="button"
                onClick={() => handleWhitelistIp(result.attackerIp)}
                className="px-3 py-1.5 text-[11px] font-semibold bg-[#0c2233] hover:bg-[#12334d] border border-cyan-600/50 text-cyan-200 rounded cursor-pointer"
              >
                {rules.whitelistedIps.includes(result.attackerIp) ? 'Remove Allowlist' : 'Whitelist IP'}
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Bot Traffic Analysis + Toggleable Rules */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-8 bg-[#071021]/90 border border-[#192b4a] rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-white">Bot Traffic Analysis &amp; Mitigation (24h)</h3>
              <p className="text-[11px] text-slate-400">
                Human users vs. verified good bots (Googlebot, Bingbot) vs. remaining malicious bots.
              </p>
            </div>
            <div className="flex items-center gap-4 text-[11px] text-slate-300">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-cyan-400" aria-hidden="true" />
                Humans
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-blue-500" aria-hidden="true" />
                Good Bots
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-amber-500" aria-hidden="true" />
                Malicious Bots
              </span>
            </div>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trafficStats.points} margin={{ top: 6, right: 8, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="wgHumans" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="wgGoodBots" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3b82f6" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id="wgBadBots" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.45} />
                    <stop offset="95%" stopColor="#f59e0b" stopOpacity={0.04} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#15243e" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#071021',
                    borderColor: '#1f3559',
                    fontSize: '12px',
                    color: '#e2e8f0',
                  }}
                />
                <Area type="monotone" dataKey="humanUsers" name="Human Users" stroke="#22d3ee" fill="url(#wgHumans)" strokeWidth={2} />
                <Area type="monotone" dataKey="goodBots" name="Good Bots" stroke="#3b82f6" fill="url(#wgGoodBots)" strokeWidth={2} />
                <Area type="monotone" dataKey="maliciousBots" name="Malicious Bots (Active)" stroke="#f59e0b" fill="url(#wgBadBots)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Toggleable Mitigation Controls */}
        <div className="lg:col-span-4 bg-[#071021]/90 border border-[#192b4a] rounded-xl p-5 flex flex-col justify-between gap-4">
          <div className="space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-white">Active Mitigation Rules</h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Toggle edge defenses to observe real-time bot traffic suppression.
              </p>
            </div>

            <div className="divide-y divide-[#15233d]">
              {(
                [
                  {
                    key: 'jsChallenge' as const,
                    label: 'JS Challenge',
                    desc: 'Issues invisible proof-of-work challenge to headless scrapers.',
                  },
                  {
                    key: 'rateLimiting' as const,
                    label: 'Rate Limiting',
                    desc: 'Throttles credential stuffing & API spam bursts per IP.',
                  },
                  {
                    key: 'geoBlocking' as const,
                    label: 'Geo-Blocking',
                    desc: `Drops traffic from blocked regions (${rules.blockedCountries.join(', ')}).`,
                  },
                ] as const
              ).map((item) => {
                const enabled = rules[item.key];
                return (
                  <div key={item.key} className="py-3.5 flex items-start justify-between gap-3">
                    <div className="space-y-0.5">
                      <p className="text-xs font-semibold text-white">{item.label}</p>
                      <p className="text-[11px] text-slate-400 leading-relaxed">{item.desc}</p>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={enabled}
                      onClick={() => handleToggleRule(item.key, item.label)}
                      className={`shrink-0 px-2.5 py-1 text-[11px] font-semibold rounded border transition-colors cursor-pointer whitespace-nowrap ${
                        enabled
                          ? 'bg-cyan-600/25 border-cyan-500 text-cyan-200'
                          : 'bg-[#040914] border-[#1d3254] text-slate-400 hover:text-white'
                      }`}
                    >
                      {enabled ? 'Active' : 'Off'}
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="pt-3 border-t border-[#15233d] text-xs flex items-center justify-between text-slate-400 font-mono tabular-nums">
            <span>Blocked / Raw</span>
            <span className="text-amber-300">
              {trafficStats.totalMaliciousBlocked.toLocaleString()} /{' '}
              {trafficStats.totalMaliciousRaw.toLocaleString()}
            </span>
          </div>
        </div>
      </section>

      {/* Threat Origin Map + Live Attack Feed */}
      <section className="space-y-5">
        <WebGuardThreatMap
          events={filteredFeed}
          selectedId={selectedAttackId}
          onSelectEvent={(evt) => setSelectedAttackId(evt.id)}
        />

        <div className="bg-[#071021]/90 border border-[#192b4a] rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-[#162642] flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">Live Attack Feed</h3>
              <p className="text-[11px] text-slate-400">
                1-click IP ban or allowlist controls synced directly with the HTTP inspector.
              </p>
            </div>
            <div className="flex items-center gap-1 p-1 bg-[#040914] border border-[#172846] rounded-lg">
              {(['all', 'critical', 'high', 'medium'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setVectorFilter(sev)}
                  className={`px-2.5 py-1 text-[11px] font-medium rounded capitalize cursor-pointer ${
                    vectorFilter === sev ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#162642] text-slate-400 text-[11px]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">Source IP</th>
                  <th className="py-2.5 px-4 font-medium">Vector / Rule</th>
                  <th className="py-2.5 px-4 font-medium">Endpoint</th>
                  <th className="py-2.5 px-4 font-medium">Origin</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#15233d]">
                {filteredFeed.map((evt) => {
                  const isBanned = rules.bannedIps.includes(evt.ip);
                  const isAllowed = rules.whitelistedIps.includes(evt.ip);
                  const isSelected = evt.id === selectedAttackId;
                  return (
                    <tr
                      key={evt.id}
                      onClick={() => setSelectedAttackId(evt.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-cyan-950/25' : 'hover:bg-[#0c1931]'
                      }`}
                    >
                      <td className="py-2.5 px-4 font-mono text-white whitespace-nowrap">
                        {evt.ip}
                        {isBanned && (
                          <span className="ml-2 text-[10px] text-amber-300 font-sans">Banned</span>
                        )}
                        {isAllowed && (
                          <span className="ml-2 text-[10px] text-emerald-300 font-sans">Allowed</span>
                        )}
                      </td>
                      <td className="py-2.5 px-4 text-slate-200 whitespace-nowrap">
                        <span>{evt.vector}</span>
                        <span className="text-slate-500 mx-1.5">·</span>
                        <span className="font-mono text-slate-400 text-[11px]">{evt.owaspRule}</span>
                      </td>
                      <td className="py-2.5 px-4 font-mono text-cyan-200 whitespace-nowrap max-w-[220px] truncate">
                        {evt.endpoint}
                      </td>
                      <td className="py-2.5 px-4 text-slate-400 whitespace-nowrap">
                        {evt.geoLabel} ({evt.geoCountry}) · {evt.timeLabel}
                      </td>
                      <td
                        className="py-2.5 px-4 text-right whitespace-nowrap space-x-1.5"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={() => handleBanIp(evt.ip)}
                          className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded border cursor-pointer ${
                            isBanned
                              ? 'bg-amber-600 text-white border-amber-500'
                              : 'bg-[#17110a] hover:bg-amber-950/70 text-amber-300 border-amber-700/50'
                          }`}
                        >
                          <Ban className="w-3 h-3" />
                          <span>{isBanned ? 'Unban' : 'Ban IP'}</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => handleWhitelistIp(evt.ip)}
                          className={`inline-flex items-center gap-1 px-2.5 py-1 text-[11px] font-medium rounded border cursor-pointer ${
                            isAllowed
                              ? 'bg-emerald-700 text-white border-emerald-500'
                              : 'bg-[#081b20] hover:bg-emerald-950/70 text-emerald-300 border-emerald-700/50'
                          }`}
                        >
                          <ShieldCheck className="w-3 h-3" />
                          <span>{isAllowed ? 'Listed' : 'Whitelist'}</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* Live Firestore Audit Feed (signed-in live mode) */}
      {isLive && auditLogs.length > 0 && (
        <section className="bg-[#071021]/90 border border-[#192b4a] rounded-xl overflow-hidden">
          <div className="px-4 py-3 border-b border-[#162642]">
            <h3 className="text-sm font-semibold text-white">Recent WAF Audit Events</h3>
          </div>
          <div className="divide-y divide-[#15233d] max-h-56 overflow-y-auto">
            {auditLogs.map((log) => (
              <div key={log.id} className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <span className="font-mono text-cyan-300">{log.eventType}</span>
                  <span className="text-slate-500 mx-1.5">·</span>
                  <span className="text-slate-300">{log.details}</span>
                </div>
                <span className="font-mono text-[11px] text-slate-500 shrink-0 tabular-nums">
                  {log.createdAtIso.slice(11, 19)}Z
                </span>
              </div>
            ))}
          </div>
        </section>
      )}

      <ProtectWebsiteModal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        onAddDomain={handleAddDomain}
        busy={busyDomain}
        limitReached={limitReached}
      />
    </div>
  );
}
