import { useEffect, useMemo, useState } from 'react';
import { BotMessageSquare, Eye, History, Search, Trash2, X } from 'lucide-react';
import { engineStatusLabel, RiskLabel, scanTypeLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import {
  deleteScan,
  formatTimestamp,
  listUserScans,
  type ScanDoc,
} from '../services/firestoreService';

export interface AssistantExplainPayload {
  title: string;
  context: string;
}

interface ScanHistoryPageProps {
  onExplainInAssistant?: (payload: AssistantExplainPayload) => void;
}

export function ScanHistoryPage({ onExplainInAssistant }: ScanHistoryPageProps) {
  const { user } = useAuth();
  const [scans, setScans] = useState<ScanDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [riskFilter, setRiskFilter] = useState('all');
  const [selected, setSelected] = useState<ScanDoc | null>(null);

  useEffect(() => {
    if (!user?.uid) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    listUserScans(user.uid, 100)
      .then((rows) => {
        if (!cancelled) setScans(rows);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load scan history.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [user?.uid]);

  const filtered = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return scans.filter((scan) => {
      const matchType = typeFilter === 'all' || scan.scanType === typeFilter;
      const matchRisk = riskFilter === 'all' || scan.riskLevel === riskFilter;
      const matchQuery =
        !q ||
        scan.targetLabel.toLowerCase().includes(q) ||
        scan.summary.toLowerCase().includes(q) ||
        scanTypeLabel(scan.scanType).toLowerCase().includes(q);
      return matchType && matchRisk && matchQuery;
    });
  }, [scans, typeFilter, riskFilter, searchTerm]);

  const handleDelete = async (id: string) => {
    setError(null);
    try {
      await deleteScan(id);
      setScans((prev) => prev.filter((s) => s.id !== id));
      if (selected?.id === id) setSelected(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete scan record.');
    }
  };

  const triggerExplain = (scan: ScanDoc) => {
    if (!onExplainInAssistant) return;
    onExplainInAssistant({
      title: `${scanTypeLabel(scan.scanType)} — ${scan.targetLabel}`,
      context: `Scan Type: ${scanTypeLabel(scan.scanType)}\nTarget: ${scan.targetLabel}\nRisk Level: ${scan.riskLevel}\nEngine Status: ${engineStatusLabel(scan.engineStatus)}\nRecorded: ${formatTimestamp(scan.createdAt)}\nSummary: ${scan.summary}`,
    });
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-white tracking-tight">Scan History</h1>
        <p className="text-sm text-slate-400 mt-1">
          Private scan records isolated to your account in Cloud Firestore.
        </p>
      </div>

      {/* Filters */}
      <div className="flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search target, summary, or module..."
            className="w-full pl-9 pr-4 py-2 bg-[#0a1222] border border-[#1e304d] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
          />
        </div>
        <select
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="px-3.5 py-2 bg-[#0a1222] border border-[#1e304d] rounded-md text-sm text-slate-200"
        >
          <option value="all">All Scan Types</option>
          <option value="url_scan">URL Triage</option>
          <option value="phishing_scan">Phishing Triage</option>
          <option value="deepfake_image">Image Forensics</option>
          <option value="deepfake_video">Video Forensics</option>
          <option value="malware_scan">Malware Static Analysis</option>
        </select>
        <select
          value={riskFilter}
          onChange={(e) => setRiskFilter(e.target.value)}
          className="px-3.5 py-2 bg-[#0a1222] border border-[#1e304d] rounded-md text-sm text-slate-200"
        >
          <option value="all">All Risk Levels</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="inconclusive">Inconclusive</option>
        </select>
      </div>

      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        {loading ? (
          <div className="p-6 space-y-3">
            {[1, 2, 3, 4].map((row) => (
              <div key={row} className="h-11 bg-[#0f1a2e] rounded animate-pulse" />
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-12 text-center space-y-2">
            <History className="w-8 h-8 text-slate-600 mx-auto" />
            <p className="text-sm text-slate-300">No scan history records match your view.</p>
            <p className="text-xs text-slate-500">
              Run a URL, phishing, image, or video inspection to store private records here.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Type</th>
                  <th className="px-5 py-3 font-medium">Target</th>
                  <th className="px-5 py-3 font-medium">Risk</th>
                  <th className="px-5 py-3 font-medium">Engine Status</th>
                  <th className="px-5 py-3 font-medium text-right">Timestamp</th>
                  <th className="px-5 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {filtered.map((scan) => (
                  <tr key={scan.id} className="hover:bg-[#0d172b] transition-colors">
                    <td className="px-5 py-3.5 text-xs text-slate-200 whitespace-nowrap">
                      {scanTypeLabel(scan.scanType)}
                    </td>
                    <td className="px-5 py-3.5 text-xs font-mono text-white max-w-[260px] truncate">
                      {scan.targetLabel}
                    </td>
                    <td className="px-5 py-3.5">
                      <RiskLabel level={scan.riskLevel} />
                    </td>
                    <td className="px-5 py-3.5 text-xs text-slate-400 whitespace-nowrap">
                      {engineStatusLabel(scan.engineStatus)}
                    </td>
                    <td className="px-5 py-3.5 text-xs font-mono tabular-nums text-slate-400 text-right whitespace-nowrap">
                      {formatTimestamp(scan.createdAt)}
                    </td>
                    <td className="px-5 py-3.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          title="View details"
                          onClick={() => setSelected(scan)}
                          className="p-1.5 text-slate-400 hover:text-white cursor-pointer"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        {onExplainInAssistant && (
                          <button
                            type="button"
                            title="Explain in AI Assistant"
                            onClick={() => triggerExplain(scan)}
                            className="p-1.5 text-blue-400 hover:text-blue-300 cursor-pointer"
                          >
                            <BotMessageSquare className="w-4 h-4" />
                          </button>
                        )}
                        <button
                          type="button"
                          title="Delete scan"
                          onClick={() => void handleDelete(scan.id)}
                          className="p-1.5 text-slate-500 hover:text-red-400 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Scan Detail Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="bg-[#0a1222] border border-[#1e304d] rounded-lg max-w-xl w-full p-6 space-y-5">
            <div className="flex items-start justify-between gap-4 pb-4 border-b border-[#16243d]">
              <div className="min-w-0">
                <h2 className="text-lg font-semibold text-white">
                  {scanTypeLabel(selected.scanType)}
                </h2>
                <p className="text-xs font-mono text-slate-400 break-all mt-1">
                  {selected.targetLabel}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => setSelected(null)}
                className="p-1.5 text-slate-400 hover:text-white cursor-pointer shrink-0"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-6 text-xs text-slate-400">
              <div className="flex items-center gap-2">
                <span>Risk:</span>
                <RiskLabel level={selected.riskLevel} />
              </div>
              <span>Engine: {engineStatusLabel(selected.engineStatus)}</span>
              <span className="font-mono tabular-nums">{formatTimestamp(selected.createdAt)}</span>
            </div>

            <div className="space-y-1.5">
              <p className="text-xs font-medium text-slate-200">Result Summary</p>
              <p className="text-sm text-slate-300 leading-relaxed bg-[#050a14] border border-[#16243d] rounded-md p-4">
                {selected.summary}
              </p>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="px-4 py-2 text-xs text-slate-300 border border-[#243859] rounded-md cursor-pointer"
              >
                Close
              </button>
              {onExplainInAssistant && (
                <button
                  type="button"
                  onClick={() => {
                    triggerExplain(selected);
                    setSelected(null);
                  }}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
                >
                  <BotMessageSquare className="w-3.5 h-3.5" />
                  <span>Explain in AI Assistant</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
