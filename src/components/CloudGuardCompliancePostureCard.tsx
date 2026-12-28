import { useEffect, useMemo, useState } from 'react';
import { FileDown, ShieldCheck } from 'lucide-react';
import {
  buildDefaultComplianceState,
  CLOUDGUARD_COMPLIANCE_STATUS_ORDER,
  type CloudGuardComplianceStateMap,
  type CloudGuardComplianceStatus,
} from '../../shared/cloudGuardCompliance';
import { computeEnterpriseComplianceReadiness } from '../../shared/cloudGuardEnterprise';
import { exportCloudGuardAuditPdf } from '../services/cloudGuardAuditPdf';

const STORAGE_PREFIX = 'cloudguard_compliance_matrix_v1:';
const VALID_STATUS_SET = new Set<string>(CLOUDGUARD_COMPLIANCE_STATUS_ORDER);
export const CLOUDGUARD_COMPLIANCE_EVENT = 'cloudguard:compliance-updated';

function loadState(scope: string): CloudGuardComplianceStateMap {
  const fallback = buildDefaultComplianceState();
  if (typeof window === 'undefined' || !window.localStorage) return fallback;
  try {
    const raw = window.localStorage.getItem(`${STORAGE_PREFIX}${scope}`);
    if (!raw) return fallback;
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return fallback;
    const merged: CloudGuardComplianceStateMap = { ...fallback };
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof v === 'string' && VALID_STATUS_SET.has(v)) {
        merged[k] = v as CloudGuardComplianceStatus;
      }
    }
    return merged;
  } catch {
    return fallback;
  }
}

export interface CloudGuardCompliancePostureCardProps {
  scope: string;
  scopeLabel: string;
  connectedAccountsCount?: number;
}

export function CloudGuardCompliancePostureCard({
  scope,
  scopeLabel,
  connectedAccountsCount = 0,
}: CloudGuardCompliancePostureCardProps) {
  const [stateMap, setStateMap] = useState<CloudGuardComplianceStateMap>(() => loadState(scope));
  const [exported, setExported] = useState(false);

  useEffect(() => {
    setStateMap(loadState(scope));
    const handleSync = () => setStateMap(loadState(scope));
    window.addEventListener(CLOUDGUARD_COMPLIANCE_EVENT, handleSync);
    window.addEventListener('storage', handleSync);
    return () => {
      window.removeEventListener(CLOUDGUARD_COMPLIANCE_EVENT, handleSync);
      window.removeEventListener('storage', handleSync);
    };
  }, [scope]);

  const meters = useMemo(() => computeEnterpriseComplianceReadiness(stateMap), [stateMap]);

  const handleExportPdf = () => {
    exportCloudGuardAuditPdf({
      scopeLabel,
      complianceState: stateMap,
      connectedAccountsCount,
    });
    setExported(true);
    window.setTimeout(() => setExported(false), 2200);
  };

  return (
    <div className="bg-[#0a1222]/90 border border-[#1a2b47] rounded-xl p-6 space-y-5 backdrop-blur-sm">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
          <div>
            <h2 className="text-base font-semibold text-white">Compliance Posture Dashboard</h2>
            <p className="text-xs text-slate-400">
              Live readiness meters across CIS Benchmark, SOC 2 Type II, ISO 27001, and GDPR.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={handleExportPdf}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer whitespace-nowrap"
        >
          <FileDown className="w-3.5 h-3.5" />
          <span>{exported ? 'PDF Exported' : 'Export PDF Audit Report'}</span>
        </button>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {meters.map((meter) => {
          const barClass =
            meter.percentage >= 85
              ? 'bg-emerald-400'
              : meter.percentage >= 70
                ? 'bg-cyan-400'
                : 'bg-amber-400';
          const textClass =
            meter.percentage >= 85
              ? 'text-emerald-300'
              : meter.percentage >= 70
                ? 'text-cyan-300'
                : 'text-amber-300';

          return (
            <div
              key={meter.id}
              className="bg-[#050a14] border border-[#1a2b47] rounded-lg p-4 space-y-3"
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="text-xs font-semibold text-white">{meter.label}</p>
                  <p className="text-[11px] text-slate-500 mt-0.5">{meter.statusLabel}</p>
                </div>
                <span className={`text-xl font-mono font-semibold tabular-nums ${textClass}`}>
                  {meter.percentage}%
                </span>
              </div>

              <div className="w-full h-2 bg-[#0d172b] rounded-full overflow-hidden">
                <div
                  className={`h-full transition-all duration-300 ${barClass}`}
                  style={{ width: `${meter.percentage}%` }}
                />
              </div>

              <p className="text-[11px] font-mono tabular-nums text-slate-400">
                <span className="text-emerald-400">{meter.passed}</span>/{meter.applicable} passing ·{' '}
                <span className="text-red-400">{meter.failed} fail</span>
              </p>
            </div>
          );
        })}
      </div>
    </div>
  );
}
