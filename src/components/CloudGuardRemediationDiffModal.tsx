import { useMemo, useState } from 'react';
import { Check, Copy, Download, ShieldCheck, X } from 'lucide-react';
import { computeSideBySideLines } from '../../shared/cloudGuardEnterprise';

export interface RemediationDiffTarget {
  id: string;
  title: string;
  resourceLabel: string;
  providerLabel: string;
  insecureCode: string;
  hardenedTerraform: string;
  cliScript?: string;
  controlCodes?: string[];
  onApplyFix?: () => void;
}

export interface CloudGuardRemediationDiffModalProps {
  target: RemediationDiffTarget | null;
  onClose: () => void;
}

export function CloudGuardRemediationDiffModal({
  target,
  onClose,
}: CloudGuardRemediationDiffModalProps) {
  const [viewMode, setViewMode] = useState<'diff' | 'cli'>('diff');
  const [copied, setCopied] = useState(false);
  const [applied, setApplied] = useState(false);

  const rows = useMemo(() => {
    if (!target) return [];
    return computeSideBySideLines(target.insecureCode, target.hardenedTerraform);
  }, [target]);

  if (!target) return null;

  const activeCopyText =
    viewMode === 'cli' && target.cliScript ? target.cliScript : target.hardenedTerraform;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeCopyText);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleDownload = () => {
    const ext = viewMode === 'cli' && target.cliScript ? 'sh' : 'tf';
    const blob = new Blob([activeCopyText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `fix-${target.id}.${ext}`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const handleApply = () => {
    target.onApplyFix?.();
    setApplied(true);
    window.setTimeout(() => setApplied(false), 2000);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Remediation Diff Preview for ${target.title}`}
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
    >
      <div className="w-full max-w-5xl bg-[#0a1222] border border-cyan-500/50 rounded-xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="px-6 py-4 border-b border-[#16243d] flex items-start justify-between gap-4 shrink-0">
          <div className="space-y-1">
            <p className="text-[11px] font-mono text-cyan-400 uppercase tracking-wider">
              Interactive Remediation Preview · {target.providerLabel}
              {target.controlCodes?.length ? ` · ${target.controlCodes.join(' · ')}` : ''}
            </p>
            <h3 className="text-base font-semibold text-white">{target.title}</h3>
            <p className="text-xs font-mono text-slate-400 break-all">{target.resourceLabel}</p>
          </div>
          <button
            type="button"
            aria-label="Close diff preview"
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-white rounded-md hover:bg-[#13223a] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Toolbar */}
        <div className="px-6 py-3 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-3 bg-[#070e1c] shrink-0">
          <div className="inline-flex bg-[#050a14] border border-[#1a2b47] rounded-md p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setViewMode('diff')}
              className={`px-3 py-1.5 rounded font-semibold cursor-pointer ${
                viewMode === 'diff' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Side-by-Side Terraform Diff
            </button>
            {target.cliScript && (
              <button
                type="button"
                onClick={() => setViewMode('cli')}
                className={`px-3 py-1.5 rounded font-semibold cursor-pointer ${
                  viewMode === 'cli' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                Cloud CLI (Dry-Run)
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded-md cursor-pointer"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-300">Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy Fix</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleDownload}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded-md cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download</span>
            </button>
            {target.onApplyFix && (
              <button
                type="button"
                onClick={handleApply}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 rounded-md cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>{applied ? 'Marked Fixed!' : 'Apply & Mark Fixed'}</span>
              </button>
            )}
          </div>
        </div>

        {/* Code Body */}
        <div className="p-6 overflow-y-auto flex-1 space-y-4">
          {viewMode === 'diff' ? (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              {/* Left: Insecure Config */}
              <div className="bg-[#050a14] border border-red-800/60 rounded-lg overflow-hidden">
                <div className="px-4 py-2 border-b border-red-900/50 bg-red-950/35 text-xs font-semibold text-red-300">
                  Insecure Config
                </div>
                <div className="font-mono text-xs overflow-x-auto divide-y divide-[#101a2c]">
                  {rows.map((row) => (
                    <div
                      key={`before-${row.lineNo}`}
                      className={`px-3 py-1 whitespace-pre flex gap-3 ${
                        row.status === 'changed'
                          ? 'bg-red-950/30 text-red-200'
                          : 'text-slate-400'
                      }`}
                    >
                      <span className="w-6 text-right text-slate-600 select-none shrink-0">
                        {row.lineNo}
                      </span>
                      <span>{row.before || ' '}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Right: Hardened Terraform Fix */}
              <div className="bg-[#050a14] border border-emerald-700/60 rounded-lg overflow-hidden">
                <div className="px-4 py-2 border-b border-emerald-900/50 bg-emerald-950/35 text-xs font-semibold text-emerald-300">
                  Hardened Terraform Fix
                </div>
                <div className="font-mono text-xs overflow-x-auto divide-y divide-[#101a2c]">
                  {rows.map((row) => (
                    <div
                      key={`after-${row.lineNo}`}
                      className={`px-3 py-1 whitespace-pre flex gap-3 ${
                        row.status === 'changed'
                          ? 'bg-emerald-950/30 text-emerald-200'
                          : 'text-slate-400'
                      }`}
                    >
                      <span className="w-6 text-right text-slate-600 select-none shrink-0">
                        {row.lineNo}
                      </span>
                      <span>{row.after || ' '}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <pre className="p-4 bg-[#050a14] border border-[#1a2b47] rounded-lg text-xs font-mono text-cyan-100 overflow-x-auto leading-relaxed whitespace-pre-wrap break-all">
              <code>{target.cliScript}</code>
            </pre>
          )}

          <p className="text-[11px] text-slate-400">
            Applying here updates your compliance posture readiness meters locally. Always run{' '}
            <code className="font-mono text-cyan-300">terraform plan</code> or dry-run CLI scripts
            in staging before applying changes to live cloud environments.
          </p>
        </div>
      </div>
    </div>
  );
}
