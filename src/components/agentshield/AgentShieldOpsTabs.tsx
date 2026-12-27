import { useMemo, useState } from 'react';
import { jsPDF } from 'jspdf';
import { Download, FilePlus2, Trash2 } from 'lucide-react';
import {
  AGENT_SHIELD_DEMO_ALERTS,
  AGENT_SHIELD_DISCLAIMER,
  AGENT_SHIELD_PLAN_ORDER,
  AGENT_SHIELD_PLANS,
  getAgentShieldPlan,
  neutralizeCsvCell,
  type AgentAlertStatus,
  type AgentRiskLevel,
  type AgentShieldPlanId,
} from '../../../shared/agentShield';
import { AIRTM_RECEIVER_EMAIL } from '../../../shared/types';
import { sendPaymentToFormspree } from '../../lib/http';
import {
  createAgentShieldReport,
  deleteAgentShieldReport,
  downgradeAgentShieldToFree,
  submitAgentShieldPayment,
  updateAgentShieldAlertStatus,
  type AgentShieldAlertDoc,
  type AgentShieldAuditLogDoc,
  type AgentShieldPaymentDoc,
  type AgentShieldReportDoc,
  type AgentShieldScanDoc,
  type AgentShieldSubDoc,
  type AiAgentDoc,
} from '../../services/agentShieldService';
import { formatTimestamp } from '../../services/firestoreService';

// ---------- Alerts & Incidents Tab ----------
export function AgentShieldAlertsTab({
  demoMode,
  uid,
  userEmail,
  alerts,
  onRefresh,
}: {
  demoMode: boolean;
  uid: string;
  userEmail: string;
  alerts: AgentShieldAlertDoc[];
  onRefresh: () => Promise<void>;
}) {
  const [statusFilter, setStatusFilter] = useState<'all' | AgentAlertStatus>('all');
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const items = useMemo(() => {
    const base = demoMode ? AGENT_SHIELD_DEMO_ALERTS : alerts;
    return base.filter((a) => statusFilter === 'all' || a.status === statusFilter);
  }, [demoMode, alerts, statusFilter]);

  const handleUpdate = async (alert: AgentShieldAlertDoc, status: AgentAlertStatus) => {
    setBusyId(alert.id);
    setError(null);
    setNotice(null);
    try {
      await updateAgentShieldAlertStatus({
        alertId: alert.id,
        ownerId: uid,
        actorEmail: userEmail,
        status,
        resolutionNote: notes[alert.id] || '',
      });
      setNotice(`Alert marked as ${status}.`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update alert status.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">Threat Alerts &amp; Incident Triage</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            {demoMode
              ? 'Simulated alerts illustrating triage workflows. Switch to Live Workspace to manage real alerts.'
              : 'Review high and critical findings, record analyst notes, and track remediation.'}
          </p>
        </div>
        <select
          aria-label="Filter alerts by status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as 'all' | AgentAlertStatus)}
          className="px-3 py-1.5 text-xs bg-[#070e1c] border border-[#1a2b47] rounded-md text-slate-200"
        >
          <option value="all">All statuses</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="dismissed">Dismissed</option>
        </select>
      </div>

      {notice && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-md text-xs text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
          {error}
        </div>
      )}

      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg divide-y divide-[#132138]">
        {items.length === 0 ? (
          <div className="p-10 text-center text-xs text-slate-500">
            No alerts match the selected filter.
          </div>
        ) : (
          items.map((alert) => {
            const isDemo = 'isDemo' in alert;
            const busy = busyId === alert.id;
            return (
              <div key={alert.id} className="p-5 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <p className="text-sm font-medium text-white">{alert.title}</p>
                    <p className="text-xs text-slate-400">
                      {alert.agentName} · <span className="capitalize">{alert.category.replace('_', ' ')}</span> ·{' '}
                      <span
                        className={`font-medium capitalize ${
                          alert.severity === 'critical'
                            ? 'text-red-400'
                            : alert.severity === 'high'
                              ? 'text-orange-400'
                              : 'text-amber-300'
                        }`}
                      >
                        {alert.severity}
                      </span>{' '}
                      · <span className="capitalize text-slate-300">{alert.status}</span>
                    </p>
                  </div>
                  <span className="text-xs font-mono tabular-nums text-slate-500 whitespace-nowrap">
                    {isDemo ? alert.createdAt : formatTimestamp(alert.createdAt)}
                  </span>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed">{alert.summary}</p>
                <p className="text-xs text-blue-300">Recommended action: {alert.recommendation}</p>

                {!isDemo && (
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <input
                      value={notes[alert.id] ?? (alert as AgentShieldAlertDoc).resolutionNote ?? ''}
                      onChange={(e) => setNotes((prev) => ({ ...prev, [alert.id]: e.target.value }))}
                      maxLength={500}
                      placeholder="Analyst resolution note..."
                      className="flex-1 min-w-[200px] px-3 py-1.5 text-xs bg-[#050a14] border border-[#243859] rounded-md text-white"
                    />
                    {(['investigating', 'resolved', 'dismissed'] as AgentAlertStatus[]).map((st) => (
                      <button
                        key={st}
                        type="button"
                        disabled={busy || alert.status === st}
                        onClick={() => void handleUpdate(alert as AgentShieldAlertDoc, st)}
                        className="px-2.5 py-1.5 text-xs bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded-md cursor-pointer capitalize disabled:opacity-40"
                      >
                        {st}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

// ---------- Reports & Audit Logs Tab ----------
function downloadBlob(content: string, mime: string, filename: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function AgentShieldReportsTab({
  uid,
  userEmail,
  agents,
  scans,
  alerts,
  reports,
  auditLogs,
  onRefresh,
}: {
  uid: string;
  userEmail: string;
  agents: AiAgentDoc[];
  scans: AgentShieldScanDoc[];
  alerts: AgentShieldAlertDoc[];
  reports: AgentShieldReportDoc[];
  auditLogs: AgentShieldAuditLogDoc[];
  onRefresh: () => Promise<void>;
}) {
  const [creating, setCreating] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleGenerateSnapshot = async () => {
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      const openAlerts = alerts.filter((a) => a.status === 'open' || a.status === 'investigating');
      const highestRisk: AgentRiskLevel =
        openAlerts.some((a) => a.severity === 'critical') || agents.some((a) => a.riskLevel === 'critical')
          ? 'critical'
          : openAlerts.some((a) => a.severity === 'high') || agents.some((a) => a.riskLevel === 'high')
            ? 'high'
            : agents.some((a) => a.riskLevel === 'medium')
              ? 'medium'
              : 'low';

      const dateStr = new Date().toISOString().slice(0, 10);
      await createAgentShieldReport({
        ownerId: uid,
        actorEmail: userEmail,
        title: `AgentShield Posture Snapshot — ${dateStr}`,
        summary: `Tracked ${agents.length} registered agent(s), ${scans.length} recent scan(s), and ${openAlerts.length} open/investigating alert(s). ${AGENT_SHIELD_DISCLAIMER}`,
        riskLevel: highestRisk,
        agentCount: agents.length,
        scanCount: scans.length,
        openAlertCount: openAlerts.length,
        recommendations: [
          'Enforce least-privilege permission scopes and remove unused tools from production agents.',
          'Rotate service tokens for any agent with open high or critical alerts.',
          'Separate untrusted user input from system instructions and enable output secret redaction.',
        ],
      });
      setNotice('Saved new AgentShield security posture snapshot.');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate snapshot report.');
    } finally {
      setCreating(false);
    }
  };

  const handleExportJson = (report: AgentShieldReportDoc) => {
    downloadBlob(
      JSON.stringify(
        {
          id: report.id,
          title: report.title,
          summary: report.summary,
          riskLevel: report.riskLevel,
          agentCount: report.agentCount,
          scanCount: report.scanCount,
          openAlertCount: report.openAlertCount,
          recommendations: report.recommendations,
          disclaimer: AGENT_SHIELD_DISCLAIMER,
          exportedAt: new Date().toISOString(),
        },
        null,
        2,
      ),
      'application/json',
      `agentshield-report-${report.id.slice(0, 8)}.json`,
    );
  };

  const handleExportCsv = (report: AgentShieldReportDoc) => {
    const csvRows = [
      ['Field', 'Value'],
      ['Title', report.title],
      ['Risk Level', report.riskLevel],
      ['Registered Agents', String(report.agentCount)],
      ['Recent Scans', String(report.scanCount)],
      ['Open Alerts', String(report.openAlertCount)],
      ['Summary', report.summary],
      ['Recommendations', report.recommendations.join(' | ')],
    ]
      .map((row) => row.map((v) => neutralizeCsvCell(v)).join(','))
      .join('\n');
    downloadBlob(csvRows, 'text/csv;charset=utf-8;', `agentshield-report-${report.id.slice(0, 8)}.csv`);
  };

  const handleExportPdf = (report: AgentShieldReportDoc) => {
    const pdf = new jsPDF({ unit: 'pt', format: 'a4' });
    pdf.setFontSize(16);
    pdf.text('AgentShield AI Security Report', 48, 56);
    pdf.setFontSize(11);
    pdf.text(report.title, 48, 82);
    pdf.setFontSize(10);
    pdf.text(`Overall Risk: ${report.riskLevel.toUpperCase()}`, 48, 108);
    pdf.text(
      `Agents: ${report.agentCount}   |   Scans: ${report.scanCount}   |   Open Alerts: ${report.openAlertCount}`,
      48,
      126,
    );
    const wrappedSummary = pdf.splitTextToSize(report.summary, 500);
    pdf.text(wrappedSummary, 48, 158);
    let y = 178 + wrappedSummary.length * 14;
    pdf.setFontSize(12);
    pdf.text('Recommendations', 48, y);
    y += 18;
    pdf.setFontSize(10);
    for (const rec of report.recommendations) {
      const lines = pdf.splitTextToSize(`• ${rec}`, 500);
      pdf.text(lines, 48, y);
      y += lines.length * 14 + 4;
    }
    pdf.save(`agentshield-report-${report.id.slice(0, 8)}.pdf`);
  };

  const handleDelete = async (id: string) => {
    setDeletingId(id);
    setError(null);
    try {
      await deleteAgentShieldReport(id);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete report.');
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">Security Reports &amp; Immutable Audit Logs</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Capture posture snapshots and export as JSON, CSV, or PDF.
          </p>
        </div>
        <button
          type="button"
          disabled={creating}
          onClick={() => void handleGenerateSnapshot()}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer whitespace-nowrap"
        >
          <FilePlus2 className="w-3.5 h-3.5" />
          <span>{creating ? 'Generating...' : 'Generate Snapshot Report'}</span>
        </button>
      </div>

      {notice && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-md text-xs text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
          {error}
        </div>
      )}

      {/* Reports */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d]">
          <h3 className="text-sm font-semibold text-white">Saved Posture Reports</h3>
        </div>
        {reports.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No reports generated yet. Click "Generate Snapshot Report" above to archive your posture.
          </div>
        ) : (
          <div className="divide-y divide-[#132138]">
            {reports.map((rep) => (
              <div key={rep.id} className="p-5 flex flex-wrap items-center justify-between gap-4">
                <div className="space-y-1">
                  <p className="text-sm font-medium text-white">{rep.title}</p>
                  <p className="text-xs text-slate-400">
                    Risk: <span className="capitalize text-slate-200">{rep.riskLevel}</span> ·{' '}
                    <span className="font-mono tabular-nums">{rep.agentCount}</span> agents ·{' '}
                    <span className="font-mono tabular-nums">{rep.scanCount}</span> scans ·{' '}
                    <span className="font-mono tabular-nums">{rep.openAlertCount}</span> open alerts ·{' '}
                    {formatTimestamp(rep.createdAt)}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleExportJson(rep)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-xs bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded cursor-pointer"
                  >
                    <Download className="w-3 h-3" /> JSON
                  </button>
                  <button
                    type="button"
                    onClick={() => handleExportCsv(rep)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-xs bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded cursor-pointer"
                  >
                    <Download className="w-3 h-3" /> CSV
                  </button>
                  <button
                    type="button"
                    onClick={() => handleExportPdf(rep)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 text-xs bg-blue-600/20 hover:bg-blue-600/35 border border-blue-500/50 text-blue-300 rounded cursor-pointer"
                  >
                    <Download className="w-3 h-3" /> PDF
                  </button>
                  <button
                    type="button"
                    title="Delete report"
                    disabled={deletingId === rep.id}
                    onClick={() => void handleDelete(rep.id)}
                    className="p-1.5 text-slate-400 hover:text-red-300 rounded cursor-pointer disabled:opacity-50"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Audit Logs */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d]">
          <h3 className="text-sm font-semibold text-white">Immutable Audit Logs</h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Append-only history of agent changes, scans, alert updates, reports, and billing events.
          </p>
        </div>
        {auditLogs.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">No audit entries recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Event</th>
                  <th className="px-5 py-3 font-medium">Actor</th>
                  <th className="px-5 py-3 font-medium">Details</th>
                  <th className="px-5 py-3 font-medium text-right">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {auditLogs.map((log) => (
                  <tr key={log.id}>
                    <td className="px-5 py-3 text-xs font-mono text-blue-300 whitespace-nowrap">
                      {log.eventType}
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-300 whitespace-nowrap">
                      {log.actorEmail}
                    </td>
                    <td className="px-5 py-3 text-xs text-slate-400 max-w-[360px] truncate">
                      {log.details}
                    </td>
                    <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-500 text-right whitespace-nowrap">
                      {formatTimestamp(log.createdAt)}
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

// ---------- Plans & Billing Tab ----------
export function AgentShieldBillingTab({
  uid,
  userEmail,
  userName = '',
  subscription,
  agentCount,
  payments,
  getToken,
  onRefresh,
}: {
  uid: string;
  userEmail: string;
  userName?: string;
  subscription: AgentShieldSubDoc | null;
  agentCount: number;
  payments: AgentShieldPaymentDoc[];
  getToken: () => Promise<string | null>;
  onRefresh: () => Promise<void>;
}) {
  const currentPlan: AgentShieldPlanId = subscription?.planId ?? 'free';
  const [checkoutPlan, setCheckoutPlan] = useState<'pro' | 'business' | 'enterprise' | null>(null);
  const [txId, setTxId] = useState('');
  const [notes, setNotes] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleSelectPlan = async (targetPlan: AgentShieldPlanId) => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const token = await getToken();
      const res = await fetch('/api/agentshield/subscription/change', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          targetPlan,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Plan change could not be completed.');
      }
      if (targetPlan === 'free') {
        await downgradeAgentShieldToFree(uid, userEmail);
        setCheckoutPlan(null);
        setNotice('Downgraded AgentShield AI subscription to Free ($0/month, 2 agents, 100 scans/month).');
        await onRefresh();
      } else {
        setCheckoutPlan(targetPlan);
        setNotice(data.message);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to evaluate plan change.');
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitPayment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!checkoutPlan) return;
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const token = await getToken();
      const valRes = await fetch('/api/agentshield/billing/validate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          planId: checkoutPlan,
          transactionId: txId,
          notes,
        }),
      });
      const valData = await valRes.json();
      if (!valRes.ok) {
        throw new Error(valData.error || 'Payment validation failed.');
      }

      const savedPayment = await submitAgentShieldPayment({
        uid,
        email: userEmail,
        planId: checkoutPlan,
        transactionId: valData.transactionId,
        notes: valData.notes,
      });

      // Fire background Formspree notification (Accept: application/json) without redirecting client
      const selectedPlanObj = AGENT_SHIELD_PLANS[checkoutPlan];
      void sendPaymentToFormspree({
        clientName: userName.trim() || userEmail.split('@')[0],
        clientEmail: userEmail,
        planName: selectedPlanObj.name,
        amountUsd: selectedPlanObj.monthlyPriceUsd,
        paymentMethod: 'Airtm',
        transactionId: valData.transactionId,
        notes: valData.notes,
        product: 'AgentShield AI',
      });

      // Best-effort server notification using the single-use signed receipt and stored paymentId
      if (valData.notificationReceipt && savedPayment.id) {
        void fetch('/api/agentshield/billing/notify', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...(token ? { Authorization: `Bearer ${token}` } : {}),
          },
          body: JSON.stringify({
            paymentId: savedPayment.id,
            planId: checkoutPlan,
            transactionId: valData.transactionId,
            notes: valData.notes,
            notificationReceipt: valData.notificationReceipt,
          }),
        }).catch(() => undefined);
      }

      setNotice(
        `Submitted Airtm TX ${valData.transactionId} for ${AGENT_SHIELD_PLANS[checkoutPlan].name}. An administrator will verify and activate your tier.`,
      );
      setTxId('');
      setNotes('');
      setCheckoutPlan(null);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to submit Airtm payment.');
    } finally {
      setBusy(false);
    }
  };

  const maxAgents = subscription?.maxAgents ?? 2;
  const scansUsed = subscription?.scansUsedThisPeriod ?? 0;
  const scanLimit = subscription?.monthlyScanLimit ?? 100;

  return (
    <div className="space-y-6">
      {/* Usage Summary */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400">Active Agents</span>
            <span className="font-mono tabular-nums text-white">
              {agentCount} / {maxAgents}
            </span>
          </div>
          <div className="w-full h-1.5 bg-[#122038] rounded-full overflow-hidden">
            <div
              className="h-full bg-blue-500"
              style={{ width: `${maxAgents > 0 ? Math.min(100, (agentCount / maxAgents) * 100) : 0}%` }}
            />
          </div>
        </div>
        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400">Monthly Scans ({subscription?.periodKey ?? 'current'})</span>
            <span className="font-mono tabular-nums text-white">
              {scansUsed.toLocaleString()} / {scanLimit.toLocaleString()}
            </span>
          </div>
          <div className="w-full h-1.5 bg-[#122038] rounded-full overflow-hidden">
            <div
              className="h-full bg-emerald-500"
              style={{ width: `${scanLimit > 0 ? Math.min(100, (scansUsed / scanLimit) * 100) : 0}%` }}
            />
          </div>
        </div>
      </div>

      {notice && (
        <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-md text-xs text-emerald-200">
          {notice}
        </div>
      )}
      {error && (
        <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
          {error}
        </div>
      )}

      {/* 4-Tier Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {AGENT_SHIELD_PLAN_ORDER.map((planId) => {
          const plan = AGENT_SHIELD_PLANS[planId];
          const isCurrent = currentPlan === planId && subscription?.status === 'active';
          const isPopular = plan.id === 'business';
          return (
            <div
              key={plan.id}
              className={`bg-[#0a1222] border rounded-lg p-5 flex flex-col justify-between gap-5 ${
                isCurrent ? 'border-blue-500' : isPopular ? 'border-cyan-500/70' : 'border-[#1a2b47]'
              }`}
            >
              <div className="space-y-3">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-base font-semibold text-white">{plan.name}</h3>
                    {isPopular && (
                      <span className="text-[11px] font-medium text-cyan-300">Most Popular</span>
                    )}
                  </div>
                  <p className="text-xs text-slate-400 mt-0.5">{plan.audience}</p>
                </div>
                <p className="text-2xl font-semibold text-white font-mono tabular-nums">
                  ${plan.monthlyPriceUsd}
                  <span className="text-xs font-sans font-normal text-slate-400"> / month</span>
                </p>
                <div className="text-xs text-slate-200 space-y-1 pt-2 border-t border-[#16243d]">
                  <p className="font-mono tabular-nums">
                    {plan.maxAgents} AI agents max
                  </p>
                  <p className="font-mono tabular-nums">
                    {plan.monthlyScanLimit.toLocaleString()} scans / month
                  </p>
                </div>
                <ul className="space-y-1.5 text-xs text-slate-400">
                  {plan.features.map((feat) => (
                    <li key={feat}>· {feat}</li>
                  ))}
                </ul>
              </div>
              <button
                type="button"
                disabled={isCurrent || busy}
                onClick={() => void handleSelectPlan(plan.id)}
                className={`w-full py-2 text-xs font-semibold rounded-md transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${
                  isCurrent
                    ? 'bg-[#122038] text-blue-300 border border-[#243859]'
                    : 'bg-blue-600 hover:bg-blue-500 text-white'
                }`}
              >
                {isCurrent
                  ? 'Current Plan'
                  : plan.id === 'free'
                    ? 'Downgrade to Free'
                    : `Select ${plan.name}`}
              </button>
            </div>
          );
        })}
      </div>

      {/* Airtm Checkout Form */}
      {checkoutPlan && (
        <form
          onSubmit={(e) => void handleSubmitPayment(e)}
          className="bg-[#0a1222] border border-blue-600/60 rounded-lg p-6 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#16243d]">
            <div>
              <h3 className="text-sm font-semibold text-white">
                Airtm Checkout · AgentShield {AGENT_SHIELD_PLANS[checkoutPlan].name} ($
                {AGENT_SHIELD_PLANS[checkoutPlan].monthlyPriceUsd}/mo)
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">
                Send <span className="font-mono text-white">${AGENT_SHIELD_PLANS[checkoutPlan].monthlyPriceUsd} USD</span>{' '}
                via Airtm to <span className="font-mono text-blue-300">{AIRTM_RECEIVER_EMAIL}</span>, then enter your Transaction ID below.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setCheckoutPlan(null)}
              className="text-xs text-slate-400 hover:text-white cursor-pointer"
            >
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <label className="space-y-1 text-xs">
              <span className="text-slate-300">Airtm Transaction ID *</span>
              <input
                required
                minLength={6}
                maxLength={64}
                value={txId}
                onChange={(e) => setTxId(e.target.value)}
                placeholder="e.g. TXN_2026_98AB12"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white font-mono"
              />
            </label>
            <label className="space-y-1 text-xs">
              <span className="text-slate-300">Reference Note (optional)</span>
              <input
                maxLength={400}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Sender handle or invoice reference"
                className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] rounded-md text-white"
              />
            </label>
          </div>
          <button
            type="submit"
            disabled={busy}
            className="px-4 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
          >
            {busy ? 'Submitting...' : 'Submit Payment for Verification'}
          </button>
        </form>
      )}

      {/* Billing History */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d]">
          <h3 className="text-sm font-semibold text-white">AgentShield Billing History</h3>
        </div>
        {payments.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500">
            No AgentShield Airtm payment submissions yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Transaction ID</th>
                  <th className="px-5 py-3 font-medium">Plan</th>
                  <th className="px-5 py-3 font-medium">Amount</th>
                  <th className="px-5 py-3 font-medium">Status</th>
                  <th className="px-5 py-3 font-medium text-right">Submitted</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {payments.map((p) => (
                  <tr key={p.id}>
                    <td className="px-5 py-3 text-xs font-mono text-white">{p.transactionId}</td>
                    <td className="px-5 py-3 text-xs text-slate-300">
                      {getAgentShieldPlan(p.planId).name}
                    </td>
                    <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-300">
                      ${p.amountUsd} USD
                    </td>
                    <td className="px-5 py-3 text-xs whitespace-nowrap">
                      <span
                        className={
                          p.status === 'approved'
                            ? 'text-emerald-400'
                            : p.status === 'rejected'
                              ? 'text-red-400'
                              : p.status === 'refunded'
                                ? 'text-slate-300'
                                : 'text-amber-300'
                        }
                      >
                        {p.status.replace('_', ' ')}
                      </span>
                    </td>
                    <td className="px-5 py-3 text-xs font-mono tabular-nums text-slate-500 text-right whitespace-nowrap">
                      {formatTimestamp(p.createdAt)}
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
