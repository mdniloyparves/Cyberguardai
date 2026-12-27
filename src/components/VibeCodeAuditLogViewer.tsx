import React, { useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Download,
  Pause,
  Play,
  Radio,
  ScrollText,
  Search,
  ShieldCheck,
  Sparkles,
  Code2,
  CreditCard,
  GitBranch,
} from 'lucide-react';
import {
  VIBE_CODE_AUDIT_EVENT_META,
  buildVibeCodeAuditCsv,
  type VibeCodeAuditCategory,
  type VibeCodeAuditLogEntry,
} from '../../shared/vibeCode';

export interface VibeCodeAuditLogViewerProps {
  entries: VibeCodeAuditLogEntry[];
  mode: 'demo' | 'workspace';
  streamConnected: boolean;
  streamError: string | null;
  paused: boolean;
  pendingCount: number;
  onTogglePause: () => void;
}

const TONE_BADGE_STYLES: Record<'cyan' | 'emerald' | 'amber' | 'red', string> = {
  cyan: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
  emerald: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35',
  amber: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  red: 'bg-red-500/15 text-red-300 border-red-500/35',
};

const CATEGORY_FILTERS: ReadonlyArray<{
  id: 'all' | VibeCodeAuditCategory;
  label: string;
}> = [
  { id: 'all', label: 'All Events' },
  { id: 'scans', label: 'AI Scans' },
  { id: 'patches', label: 'Patches' },
  { id: 'sources', label: 'Sources & Repos' },
  { id: 'billing', label: 'Billing & Plan' },
];

function CategoryIcon({ category }: { category: VibeCodeAuditCategory }) {
  if (category === 'patches') return <Sparkles className="w-3.5 h-3.5 text-emerald-400 shrink-0" />;
  if (category === 'sources') return <GitBranch className="w-3.5 h-3.5 text-amber-400 shrink-0" />;
  if (category === 'billing') return <CreditCard className="w-3.5 h-3.5 text-indigo-300 shrink-0" />;
  return <Code2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />;
}

function formatLogTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function VibeCodeAuditLogViewer({
  entries,
  mode,
  streamConnected,
  streamError,
  paused,
  pendingCount,
  onTogglePause,
}: VibeCodeAuditLogViewerProps) {
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<'all' | VibeCodeAuditCategory>('all');
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const counts = useMemo(() => {
    let scans = 0;
    let patches = 0;
    let billing = 0;
    for (const entry of entries) {
      const cat = VIBE_CODE_AUDIT_EVENT_META[entry.eventType]?.category;
      if (cat === 'scans') scans += 1;
      else if (cat === 'patches') patches += 1;
      else if (cat === 'billing') billing += 1;
    }
    return { total: entries.length, scans, patches, billing };
  }, [entries]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((entry) => {
      const meta = VIBE_CODE_AUDIT_EVENT_META[entry.eventType];
      if (category !== 'all' && meta?.category !== category) return false;
      if (!q) return true;
      return (
        entry.targetResource.toLowerCase().includes(q) ||
        entry.details.toLowerCase().includes(q) ||
        entry.actorEmail.toLowerCase().includes(q) ||
        entry.eventType.toLowerCase().includes(q) ||
        (meta?.label || '').toLowerCase().includes(q)
      );
    });
  }, [entries, category, search]);

  const handleExportCsv = () => {
    const csv = buildVibeCodeAuditCsv(filtered);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `vibecode-audit-logs-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  };

  const lastEntryTime = entries[0] ? formatLogTime(entries[0].createdAtIso) : 'Waiting…';

  return (
    <div className="space-y-5">
      {/* Header & Controls */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <h3 className="text-sm font-semibold text-white flex items-center gap-2">
                <ScrollText className="w-4 h-4 text-cyan-400" />
                Real-Time Audit Log Viewer
              </h3>
              <span
                className={`inline-flex items-center gap-1.5 text-[11px] font-medium px-2.5 py-0.5 rounded-md border ${
                  paused
                    ? 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                    : mode === 'workspace' && streamConnected
                      ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                      : 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300'
                }`}
              >
                <Radio
                  className={`w-3 h-3 ${
                    !paused && mode === 'workspace' && streamConnected ? 'animate-pulse' : ''
                  }`}
                />
                {paused
                  ? `Paused${pendingCount > 0 ? ` (${pendingCount} queued)` : ''}`
                  : mode === 'workspace'
                    ? streamConnected
                      ? 'Live Firestore Stream'
                      : 'Connecting…'
                    : 'Live Session Preview'}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              {mode === 'workspace'
                ? 'Streams scanner runs, file checks, repo verifications, automated patches, and billing changes in real time.'
                : 'Captures live scanner and patch events for this demo session. Sign in to stream persisted workspace audit logs.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={onTogglePause}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 text-xs font-medium cursor-pointer"
            >
              {paused ? (
                <>
                  <Play className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Resume Stream</span>
                </>
              ) : (
                <>
                  <Pause className="w-3.5 h-3.5 text-amber-400" />
                  <span>Pause Stream</span>
                </>
              )}
            </button>

            <button
              type="button"
              disabled={filtered.length === 0}
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-45 disabled:cursor-not-allowed border border-cyan-400/40 text-cyan-200 text-xs font-medium cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        {/* Summary Counters */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
          <div className="bg-[#050a14] border border-[#16243d] rounded-lg px-3.5 py-2.5">
            <p className="text-[11px] text-slate-400">Logged Events</p>
            <p className="text-lg font-semibold font-mono tabular-nums text-white mt-0.5">
              {counts.total}
            </p>
          </div>
          <div className="bg-[#050a14] border border-[#16243d] rounded-lg px-3.5 py-2.5">
            <p className="text-[11px] text-slate-400">AI Scans Recorded</p>
            <p className="text-lg font-semibold font-mono tabular-nums text-cyan-300 mt-0.5">
              {counts.scans}
            </p>
          </div>
          <div className="bg-[#050a14] border border-[#16243d] rounded-lg px-3.5 py-2.5">
            <p className="text-[11px] text-slate-400">Patch Events</p>
            <p className="text-lg font-semibold font-mono tabular-nums text-emerald-300 mt-0.5">
              {counts.patches}
            </p>
          </div>
          <div className="bg-[#050a14] border border-[#16243d] rounded-lg px-3.5 py-2.5">
            <p className="text-[11px] text-slate-400">Latest Activity</p>
            <p className="text-xs font-mono tabular-nums text-slate-200 mt-1.5 truncate">
              {lastEntryTime}
            </p>
          </div>
        </div>

        {/* Search & Category Filters */}
        <div className="flex flex-col md:flex-row md:items-center gap-3 pt-2 border-t border-[#16243d]">
          <div className="relative flex-1 min-w-0">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search resource, rule ID, details, or actor email…"
              aria-label="Filter audit logs"
              className="w-full pl-9 pr-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-400 rounded-md text-xs text-white placeholder:text-slate-600 outline-none"
            />
          </div>

          <div className="flex flex-wrap gap-1.5">
            {CATEGORY_FILTERS.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setCategory(f.id)}
                className={`px-3 py-1.5 rounded-md text-[11px] font-medium border transition-colors cursor-pointer ${
                  category === f.id
                    ? 'bg-cyan-500/15 border-cyan-400/60 text-cyan-200'
                    : 'bg-[#050a14] border-[#1f3354] text-slate-400 hover:text-white'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {streamError && (
        <div className="p-3.5 bg-red-500/10 border border-red-500/40 rounded-lg text-xs text-red-300">
          {streamError}
        </div>
      )}

      {/* Event Stream Table */}
      <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl overflow-hidden">
        {filtered.length === 0 ? (
          <div className="p-10 text-center space-y-2">
            <ShieldCheck className="w-8 h-8 text-slate-500 mx-auto" />
            <p className="text-sm font-medium text-slate-200">
              {entries.length === 0 ? 'No audit events recorded yet' : 'No events match your current filter'}
            </p>
            <p className="text-xs text-slate-400 max-w-md mx-auto">
              {entries.length === 0
                ? 'Run an AI codebase scan, upload a file, validate a GitHub repository, or apply a patch to see live entries appear here.'
                : 'Try clearing the search query or selecting All Events.'}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#16243d] text-slate-400 bg-[#070e1c]">
                  <th className="w-8 px-3 py-3" aria-label="Expand row" />
                  <th className="px-4 py-3 font-medium whitespace-nowrap">Timestamp</th>
                  <th className="px-4 py-3 font-medium whitespace-nowrap">Event</th>
                  <th className="px-4 py-3 font-medium">Target Resource</th>
                  <th className="px-4 py-3 font-medium">Activity Summary</th>
                  <th className="px-4 py-3 font-medium whitespace-nowrap">Actor</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {filtered.map((entry) => {
                  const meta = VIBE_CODE_AUDIT_EVENT_META[entry.eventType] ?? {
                    label: entry.eventType,
                    category: 'scans' as VibeCodeAuditCategory,
                    tone: 'cyan' as const,
                  };
                  const expanded = expandedId === entry.id;
                  return (
                    <React.Fragment key={entry.id}>
                      <tr
                        onClick={() => setExpandedId(expanded ? null : entry.id)}
                        className="hover:bg-[#0d172b]/70 cursor-pointer align-top transition-colors"
                      >
                        <td className="px-3 py-3 text-slate-500">
                          {expanded ? (
                            <ChevronDown className="w-3.5 h-3.5" />
                          ) : (
                            <ChevronRight className="w-3.5 h-3.5" />
                          )}
                        </td>
                        <td className="px-4 py-3 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                          {formatLogTime(entry.createdAtIso)}
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <span
                            className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-medium rounded border ${TONE_BADGE_STYLES[meta.tone]}`}
                          >
                            <CategoryIcon category={meta.category} />
                            {meta.label}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-white max-w-[200px] truncate">
                          {entry.targetResource}
                        </td>
                        <td className="px-4 py-3 text-slate-300 max-w-md truncate">
                          {entry.details}
                        </td>
                        <td className="px-4 py-3 text-slate-400 whitespace-nowrap max-w-[180px] truncate">
                          {entry.actorEmail}
                        </td>
                      </tr>
                      {expanded && (
                        <tr className="bg-[#050a14]">
                          <td colSpan={6} className="px-6 py-4 space-y-2">
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-[11px]">
                              <div>
                                <span className="text-slate-500 block">Event Code</span>
                                <span className="font-mono text-cyan-300">{entry.eventType}</span>
                              </div>
                              <div>
                                <span className="text-slate-500 block">UTC Timestamp</span>
                                <span className="font-mono text-slate-300">{entry.createdAtIso}</span>
                              </div>
                              <div>
                                <span className="text-slate-500 block">Record Source</span>
                                <span className="font-mono text-slate-300">
                                  {entry.source === 'firestore' ? 'Persisted (Firestore)' : 'Session Preview'}
                                </span>
                              </div>
                            </div>
                            <div className="pt-2 border-t border-[#16243d]">
                              <span className="text-[11px] text-slate-500 block mb-0.5">
                                Full Event Details
                              </span>
                              <p className="text-xs text-slate-200 leading-relaxed whitespace-pre-wrap break-words">
                                {entry.details}
                              </p>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <div className="px-5 py-3 border-t border-[#16243d] text-[11px] text-slate-500">
          Audit records store metadata only (file labels, rule IDs, finding counts, and score changes) — never raw source code or secret values.
        </div>
      </div>
    </div>
  );
}
