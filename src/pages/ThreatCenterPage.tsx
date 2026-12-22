import React, { useEffect, useMemo, useState } from 'react';
import { Database, Globe, Plus, Search, Trash2 } from 'lucide-react';
import type {
  IndicatorType,
  ThreatCategory,
  ThreatIntelLookupResponse,
  ThreatIntelProviderSummary,
  ThreatSeverity,
} from '../../shared/types';
import { RiskLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import {
  addThreatIndicator,
  deleteThreatIndicator,
  formatTimestamp,
  listUserIndicators,
  loadSampleIndicatorsForUser,
  type ThreatIndicatorDoc,
} from '../services/firestoreService';

export function ThreatCenterPage() {
  const { user, providerHealth, getIdToken } = useAuth();
  const threatIntelConnected = Boolean(providerHealth?.threatIntelConnected);
  const [indicators, setIndicators] = useState<ThreatIndicatorDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<string>('all');
  const [showAddForm, setShowAddForm] = useState(false);

  // Add IOC form state
  const [indicatorType, setIndicatorType] = useState<IndicatorType>('domain');
  const [value, setValue] = useState('');
  const [category, setCategory] = useState<ThreatCategory>('phishing');
  const [severity, setSeverity] = useState<ThreatSeverity>('high');
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);
  const [loadingSamples, setLoadingSamples] = useState(false);

  // Live Threat Intelligence lookup state
  const [providersStatus, setProvidersStatus] = useState<ThreatIntelProviderSummary[]>([]);
  const [lookupInput, setLookupInput] = useState('');
  const [lookupLoading, setLookupLoading] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookupResult, setLookupResult] = useState<ThreatIntelLookupResponse | null>(null);
  const [savingLookupIoc, setSavingLookupIoc] = useState(false);

  const loadIndicators = async () => {
    if (!user?.uid) return;
    setLoading(true);
    setError(null);
    try {
      const rows = await listUserIndicators(user.uid, 100);
      setIndicators(rows);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load indicators.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadIndicators();
  }, [user?.uid]);

  useEffect(() => {
    let cancelled = false;
    fetch('/api/threat-intel/providers')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (!cancelled && data && Array.isArray(data.providers)) {
          setProvidersStatus(data.providers as ThreatIntelProviderSummary[]);
        }
      })
      .catch(() => {
        // Non-fatal: UI still shows honest disabled state from providerHealth.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleLiveLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!lookupInput.trim()) return;
    setLookupLoading(true);
    setLookupError(null);
    setLookupResult(null);
    try {
      const token = await getIdToken();
      const res = await fetch('/api/threat-intel/lookup', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ indicator: lookupInput.trim() }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Threat intelligence lookup failed.');
      }
      setLookupResult(data as ThreatIntelLookupResponse);
    } catch (err) {
      setLookupError(err instanceof Error ? err.message : 'Unable to query threat intelligence.');
    } finally {
      setLookupLoading(false);
    }
  };

  const handleSaveLookupAsIoc = async () => {
    if (!user || !lookupResult || lookupResult.indicatorType === 'invalid') return;
    setSavingLookupIoc(true);
    setError(null);
    try {
      const derivedSeverity: ThreatSeverity =
        lookupResult.overallVerdict === 'malicious'
          ? 'critical'
          : lookupResult.overallVerdict === 'suspicious'
            ? 'high'
            : 'low';
      await addThreatIndicator({
        ownerId: user.uid,
        actorEmail: user.email || '',
        indicatorType: lookupResult.indicatorType,
        value: lookupResult.indicator,
        category: 'other',
        severity: derivedSeverity,
        sourceType: lookupResult.liveLookupPerformed ? 'live_provider' : 'user_submitted',
        notes: lookupResult.summary.slice(0, 1200),
      });
      await loadIndicators();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save IOC.');
    } finally {
      setSavingLookupIoc(false);
    }
  };

  const filtered = useMemo(() => {
    return indicators.filter((item) => {
      const matchesCat = categoryFilter === 'all' || item.category === categoryFilter;
      const q = searchTerm.trim().toLowerCase();
      const matchesQuery =
        !q ||
        item.value.toLowerCase().includes(q) ||
        item.notes.toLowerCase().includes(q) ||
        item.indicatorType.toLowerCase().includes(q);
      return matchesCat && matchesQuery;
    });
  }, [indicators, categoryFilter, searchTerm]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !value.trim()) return;
    setSaving(true);
    setError(null);
    try {
      await addThreatIndicator({
        ownerId: user.uid,
        actorEmail: user.email || '',
        indicatorType,
        value,
        category,
        severity,
        sourceType: 'user_submitted',
        notes,
      });
      setValue('');
      setNotes('');
      setShowAddForm(false);
      await loadIndicators();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to add indicator.');
    } finally {
      setSaving(false);
    }
  };

  const handleLoadSamples = async () => {
    if (!user) return;
    setLoadingSamples(true);
    setError(null);
    try {
      await loadSampleIndicatorsForUser(user.uid, user.email || '');
      await loadIndicators();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load sample indicators.');
    } finally {
      setLoadingSamples(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await deleteThreatIndicator(id);
      setIndicators((prev) => prev.filter((i) => i.id !== id));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete indicator.');
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white tracking-tight">
            Threat Intelligence Center
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Manage Indicators of Compromise (IOCs). Sample reference entries are explicitly labeled
            separately from live provider feeds.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loadingSamples}
            onClick={handleLoadSamples}
            className="px-3.5 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer disabled:opacity-50"
          >
            {loadingSamples ? 'Adding Samples...' : 'Load Sample IOCs'}
          </button>
          <button
            type="button"
            onClick={() => setShowAddForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Indicator</span>
          </button>
        </div>
      </div>

      {/* Live Feed Status Disclosure */}
      <div className="bg-[#0a1222] border border-[#1e304d] rounded-lg p-4 space-y-3 text-xs">
        <div className="flex items-center justify-between gap-4 flex-wrap">
          <div className="flex items-center gap-2.5 text-slate-300">
            <Database className="w-4 h-4 text-blue-400 shrink-0" />
            <span>
              Live threat intelligence:{' '}
              {threatIntelConnected || providersStatus.some((p) => p.configured) ? (
                <span className="font-medium text-emerald-400">
                  {providersStatus.filter((p) => p.configured).length || 1} provider(s) configured
                </span>
              ) : (
                <>
                  <span className="font-medium text-amber-300">Not configured</span>. Configure
                  server API keys (VirusTotal, Google Safe Browsing, AbuseIPDB, URLhaus,
                  MalwareBazaar, or a custom HTTPS feed) to enable live reputation lookups.
                </>
              )}
            </span>
          </div>
          <span className="text-slate-500 font-mono tabular-nums">
            {indicators.filter((i) => i.sourceType === 'sample').length} sample ·{' '}
            {indicators.filter((i) => i.sourceType === 'user_submitted').length} user ·{' '}
            {indicators.filter((i) => i.sourceType === 'live_provider').length} live
          </span>
        </div>

        {providersStatus.length > 0 && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2 pt-2 border-t border-[#16243d]">
            {providersStatus.map((p) => (
              <div key={p.id} className="bg-[#050a14] border border-[#16243d] rounded px-2.5 py-2">
                <p className="text-slate-200 font-medium truncate">{p.label}</p>
                <p className={`text-[11px] mt-0.5 ${p.configured ? 'text-emerald-400' : 'text-slate-500'}`}>
                  {p.configured ? 'Ready' : 'Key Unset'}
                </p>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Live IOC & Domain Reputation Lookup */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-4">
        <div className="flex items-center gap-2 text-white font-semibold">
          <Globe className="w-4 h-4 text-blue-400" />
          <h2>Live IOC &amp; Domain Reputation Lookup</h2>
        </div>
        <p className="text-xs text-slate-400">
          Queries only configured, trusted security APIs over HTTPS with bounded caching and SSRF
          protection (private, loopback, and RFC-reserved targets are blocked).
        </p>
        <form onSubmit={handleLiveLookup} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            required
            maxLength={512}
            value={lookupInput}
            onChange={(e) => setLookupInput(e.target.value)}
            placeholder="Domain, URL, public IP, SHA-256 hash, or email..."
            className="flex-1 px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm font-mono text-white focus:outline-none focus:border-blue-500"
          />
          <button
            type="submit"
            disabled={lookupLoading}
            className="px-5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer whitespace-nowrap"
          >
            {lookupLoading ? 'Checking APIs...' : 'Lookup Reputation'}
          </button>
        </form>

        {lookupError && (
          <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
            {lookupError}
          </div>
        )}

        {lookupResult && (
          <div className="bg-[#050a14] border border-[#1e304d] rounded-md p-4 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[#16243d]">
              <div className="min-w-0">
                <p className="font-mono text-white break-all">{lookupResult.indicator}</p>
                <p className="text-[11px] text-slate-400 mt-0.5 capitalize">
                  Type: {lookupResult.indicatorType} ·{' '}
                  {lookupResult.liveLookupPerformed ? 'Live API result' : 'Unverified (no live API)'}
                  {lookupResult.cacheHit ? ' · Cached response' : ''}
                </p>
              </div>
              <div className="flex items-center gap-3 shrink-0">
                <span
                  className={
                    lookupResult.overallVerdict === 'malicious'
                      ? 'font-semibold text-red-400 uppercase'
                      : lookupResult.overallVerdict === 'suspicious'
                        ? 'font-semibold text-amber-300 uppercase'
                        : lookupResult.overallVerdict === 'clean'
                          ? 'font-semibold text-emerald-400 uppercase'
                          : 'font-semibold text-slate-400 uppercase'
                  }
                >
                  {lookupResult.overallVerdict}
                </span>
                {lookupResult.indicatorType !== 'invalid' && (
                  <button
                    type="button"
                    disabled={savingLookupIoc}
                    onClick={() => void handleSaveLookupAsIoc()}
                    className="px-3 py-1.5 bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-blue-300 rounded cursor-pointer disabled:opacity-50"
                  >
                    {savingLookupIoc ? 'Saving...' : 'Save to IOC List'}
                  </button>
                )}
              </div>
            </div>

            <p className="text-slate-300 leading-relaxed">{lookupResult.summary}</p>

            {lookupResult.providerResults.length > 0 && (
              <div className="divide-y divide-[#16243d] border border-[#16243d] rounded">
                {lookupResult.providerResults.map((pr) => (
                  <div key={pr.provider} className="p-3 flex flex-wrap items-start justify-between gap-2">
                    <div className="space-y-0.5 max-w-2xl">
                      <p className="font-medium text-slate-200">{pr.providerLabel}</p>
                      <p className="text-slate-400">{pr.summary}</p>
                    </div>
                    <span className="font-mono uppercase text-[11px] text-slate-300">
                      {pr.verdict}
                      {typeof pr.positives === 'number' && typeof pr.totalEngines === 'number'
                        ? ` (${pr.positives}/${pr.totalEngines})`
                        : ''}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {showAddForm && (
        <form
          onSubmit={handleAdd}
          className="bg-[#0a1222] border border-[#1e304d] rounded-lg p-6 space-y-4"
        >
          <h2 className="text-base font-semibold text-white">Add User-Submitted IOC</h2>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Indicator Type</label>
              <select
                value={indicatorType}
                onChange={(e) => setIndicatorType(e.target.value as IndicatorType)}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white"
              >
                <option value="domain">Domain</option>
                <option value="url">URL</option>
                <option value="ip">IP Address</option>
                <option value="hash">SHA-256 Hash</option>
                <option value="email">Email Address</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Category</label>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value as ThreatCategory)}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white"
              >
                <option value="phishing">Phishing</option>
                <option value="impersonation">Impersonation</option>
                <option value="malware">Malware</option>
                <option value="c2">Command &amp; Control</option>
                <option value="synthetic_media">Synthetic Media</option>
                <option value="other">Other</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Severity</label>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value as ThreatSeverity)}
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white"
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Indicator Value</label>
            <input
              type="text"
              required
              maxLength={512}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder="e.g., suspicious-portal.example.invalid"
              className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm font-mono text-white"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Analyst Notes</label>
            <input
              type="text"
              maxLength={1200}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Context, source ticket, or observations"
              className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="px-4 py-2 text-xs text-slate-300 border border-[#243859] rounded-md cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer disabled:opacity-50"
            >
              {saving ? 'Saving...' : 'Save Indicator'}
            </button>
          </div>
        </form>
      )}

      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Search & Filter */}
      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Lookup IOC value, type, or notes..."
            className="w-full pl-9 pr-4 py-2 bg-[#0a1222] border border-[#1e304d] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
          />
        </div>
        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="px-3.5 py-2 bg-[#0a1222] border border-[#1e304d] rounded-md text-sm text-slate-200"
        >
          <option value="all">All Categories</option>
          <option value="phishing">Phishing</option>
          <option value="impersonation">Impersonation</option>
          <option value="malware">Malware</option>
          <option value="c2">Command &amp; Control</option>
          <option value="synthetic_media">Synthetic Media</option>
          <option value="other">Other</option>
        </select>
      </div>

      {/* IOC Table */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        {loading ? (
          <div className="p-6 space-y-3">
            {[1, 2, 3].map((n) => (
              <div key={n} className="h-10 bg-[#0f1a2e] rounded animate-pulse" />
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-10 text-center space-y-3">
            <p className="text-sm text-slate-300">No threat indicators match your view.</p>
            <p className="text-xs text-slate-500">
              Add an indicator manually or load clearly labeled RFC-safe sample reference IOCs.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Type</th>
                  <th className="px-5 py-3 font-medium">Value</th>
                  <th className="px-5 py-3 font-medium">Category</th>
                  <th className="px-5 py-3 font-medium">Severity</th>
                  <th className="px-5 py-3 font-medium">Source</th>
                  <th className="px-5 py-3 font-medium text-right">Added</th>
                  <th className="px-5 py-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {filtered.map((ioc) => (
                  <tr key={ioc.id} className="hover:bg-[#0d172b]">
                    <td className="px-5 py-3 text-xs font-mono uppercase text-slate-300">
                      {ioc.indicatorType}
                    </td>
                    <td className="px-5 py-3 max-w-[280px]">
                      <p className="text-xs font-mono text-white truncate" title={ioc.value}>
                        {ioc.value}
                      </p>
                      {ioc.notes && (
                        <p className="text-[11px] text-slate-500 truncate mt-0.5">{ioc.notes}</p>
                      )}
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-300 capitalize">
                      {ioc.category.replace(/_/g, ' ')}
                    </td>
                    <td className="px-5 py-3">
                      <RiskLabel level={ioc.severity} />
                    </td>
                    <td className="px-5 py-3 text-xs whitespace-nowrap">
                      {ioc.sourceType === 'sample' ? (
                        <span className="text-amber-300">Sample Data</span>
                      ) : ioc.sourceType === 'live_provider' ? (
                        <span className="text-emerald-400">Live Provider</span>
                      ) : (
                        <span className="text-slate-300">User Entry</span>
                      )}
                    </td>
                    <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-400 text-right whitespace-nowrap">
                      {formatTimestamp(ioc.createdAt)}
                    </td>
                    <td className="px-5 py-3 text-right">
                      <button
                        type="button"
                        aria-label="Delete indicator"
                        onClick={() => void handleDelete(ioc.id)}
                        className="p-1.5 text-slate-500 hover:text-red-400 cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
