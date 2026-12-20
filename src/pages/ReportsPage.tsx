import { useEffect, useMemo, useState } from 'react';
import { Download, Eye, FileText, Trash2, X } from 'lucide-react';
import type { IndicatorFinding } from '../../shared/types';
import { RiskLabel, scanTypeLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import {
  deleteReport,
  formatTimestamp,
  listUserReports,
  type ReportDoc,
} from '../services/firestoreService';
import { exportReportToPdf } from '../services/pdfReport';

export function ReportsPage() {
  const { user } = useAuth();
  const [reports, setReports] = useState<ReportDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [riskFilter, setRiskFilter] = useState('all');
  const [selected, setSelected] = useState<ReportDoc | null>(null);

  useEffect(() => {
    if (!user?.uid) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    listUserReports(user.uid, 100)
      .then((rows) => {
        if (!cancelled) setReports(rows);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load reports.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [user?.uid]);

  const filtered = useMemo(() => {
    return reports.filter((r) => riskFilter === 'all' || r.riskLevel === riskFilter);
  }, [reports, riskFilter]);

  const handleDelete = async (id: string) => {
    try {
      await deleteReport(id);
      setReports((prev) => prev.filter((r) => r.id !== id));
      if (selected?.id === id) setSelected(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete report.');
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white tracking-tight">Reports &amp; History</h1>
          <p className="text-sm text-slate-400 mt-1">
            View user-specific forensic records and export timestamped PDF summaries.
          </p>
        </div>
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
            {[1, 2, 3].map((n) => (
              <div key={n} className="h-11 bg-[#0f1a2e] rounded animate-pulse" />
            ))}
          </div>
        ) : filtered.length === 0 ? (
          <div className="p-12 text-center space-y-2">
            <FileText className="w-8 h-8 text-slate-600 mx-auto" />
            <p className="text-sm text-slate-300">No saved reports yet.</p>
            <p className="text-xs text-slate-500">
              Complete any URL, phishing, image, or video inspection to generate an exportable report.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Title</th>
                  <th className="px-5 py-3 font-medium">Type</th>
                  <th className="px-5 py-3 font-medium">Risk</th>
                  <th className="px-5 py-3 font-medium text-right">Generated</th>
                  <th className="px-5 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {filtered.map((rep) => (
                  <tr key={rep.id} className="hover:bg-[#0d172b]">
                    <td className="px-5 py-3.5 text-slate-100 max-w-[300px] truncate">
                      {rep.title}
                    </td>
                    <td className="px-5 py-3.5 text-xs text-slate-400 whitespace-nowrap">
                      {scanTypeLabel(rep.reportType)}
                    </td>
                    <td className="px-5 py-3.5">
                      <RiskLabel level={rep.riskLevel} />
                    </td>
                    <td className="px-5 py-3.5 text-xs font-mono tabular-nums text-slate-400 text-right whitespace-nowrap">
                      {formatTimestamp(rep.createdAt)}
                    </td>
                    <td className="px-5 py-3.5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          title="Inspect report"
                          onClick={() => setSelected(rep)}
                          className="p-1.5 text-slate-400 hover:text-white cursor-pointer"
                        >
                          <Eye className="w-4 h-4" />
                        </button>
                        <button
                          type="button"
                          title="Download PDF"
                          onClick={() => exportReportToPdf(rep)}
                          className="p-1.5 text-blue-400 hover:text-blue-300 cursor-pointer"
                        >
                          <Download className="w-4 h-4" />
                        </button>
                        <button
                          type="button"
                          title="Delete report"
                          onClick={() => void handleDelete(rep.id)}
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

      {/* Report Detail Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="bg-[#0a1222] border border-[#1e304d] rounded-lg max-w-2xl w-full max-h-[85vh] overflow-y-auto p-6 space-y-5">
            <div className="flex items-start justify-between gap-4 pb-4 border-b border-[#16243d]">
              <div>
                <h2 className="text-lg font-semibold text-white">{selected.title}</h2>
                <p className="text-xs text-slate-400 mt-1">
                  {scanTypeLabel(selected.reportType)} · {formatTimestamp(selected.createdAt)}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close modal"
                onClick={() => setSelected(null)}
                className="p-1.5 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex items-center gap-3">
              <span className="text-xs text-slate-400">Risk Classification:</span>
              <RiskLabel level={selected.riskLevel} />
            </div>

            <div className="space-y-1.5">
              <p className="text-xs font-medium text-slate-200">Executive Summary</p>
              <p className="text-sm text-slate-300 leading-relaxed">{selected.executiveSummary}</p>
            </div>

            {selected.findings && selected.findings.length > 0 && (
              <div className="space-y-2">
                <p className="text-xs font-medium text-slate-200">Findings &amp; Indicators</p>
                <div className="space-y-2 bg-[#050a14] border border-[#16243d] rounded-md p-4 text-xs text-slate-300">
                  {selected.findings.map((f, idx) =>
                    typeof f === 'string' ? (
                      <p key={idx}>• {f}</p>
                    ) : (
                      <div key={idx} className="space-y-0.5">
                        <p className="font-medium text-white">
                          {(f as IndicatorFinding).label}{' '}
                          <span className="text-slate-400 font-normal">
                            ({(f as IndicatorFinding).severity})
                          </span>
                        </p>
                        <p className="text-slate-400">{(f as IndicatorFinding).detail}</p>
                      </div>
                    ),
                  )}
                </div>
              </div>
            )}

            {selected.recommendations && selected.recommendations.length > 0 && (
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-slate-200">Recommendations</p>
                <ul className="space-y-1 text-xs text-slate-300">
                  {selected.recommendations.map((rec, idx) => (
                    <li key={idx}>• {rec}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="pt-3 border-t border-[#16243d] text-xs text-slate-400 leading-relaxed">
              <p className="font-medium text-slate-300 mb-1">Methodology &amp; Limitations</p>
              <p>{selected.limitations}</p>
            </div>

            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="px-4 py-2 text-xs text-slate-300 border border-[#243859] rounded-md cursor-pointer"
              >
                Close
              </button>
              <button
                type="button"
                onClick={() => exportReportToPdf(selected)}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export PDF</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
