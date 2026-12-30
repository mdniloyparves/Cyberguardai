import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Code2,
  Play,
  ShieldCheck,
  X,
} from 'lucide-react';
import { CODIT_AUDIT_META, type CoditAuditPlanId } from '../../shared/coditAudit';

interface DemoFinding {
  id: string;
  severity: 'Critical' | 'High' | 'Medium';
  owasp: string;
  title: string;
  line: number;
  snippet: string;
  fix: string;
  rationale: string;
}

interface DemoPreset {
  id: string;
  label: string;
  fileName: string;
  code: string;
}

const DEMO_PRESETS: DemoPreset[] = [
  {
    id: 'sqli',
    label: 'SQL Injection',
    fileName: 'src/api/users.ts',
    code: `export async function findUser(db: any, email: string) {
  const query = "SELECT id, email, role FROM users WHERE email = '" + email + "'";
  const rows = await db.execute(query);
  return rows[0] ?? null;
}`,
  },
  {
    id: 'secret',
    label: 'Hardcoded Secret',
    fileName: 'src/config/stripe.ts',
    code: `export const paymentConfig = {
  mode: 'production',
  apiKey: 'EXAMPLE_TOKEN_FAKE_NOT_REAL_9876543210',
  webhookSecret: 'whsec_DEMO_PLACEHOLDER_VALUE_123456',
};`,
  },
  {
    id: 'xss',
    label: 'DOM XSS / eval',
    fileName: 'src/ui/renderNote.ts',
    code: `export function renderNote(container: HTMLElement, userNote: string, expr: string) {
  container.innerHTML = '<div class="note">' + userNote + '</div>';
  return eval(expr);
}`,
  },
  {
    id: 'clean',
    label: 'Safe Parameterized Query',
    fileName: 'src/api/users.safe.ts',
    code: `export async function findUser(db: any, email: string) {
  const rows = await db.execute(
    'SELECT id, email, role FROM users WHERE email = $1',
    [email.trim().toLowerCase()],
  );
  return rows[0] ?? null;
}`,
  },
];

function analyzeCodeLocally(code: string): DemoFinding[] {
  const lines = code.split('\n');
  const findings: DemoFinding[] = [];

  lines.forEach((line, idx) => {
    const lineNum = idx + 1;
    const trimmed = line.trim();

    if (/SELECT\s.+WHERE.+\+\s*[a-zA-Z_]/i.test(line) || /INSERT\s+INTO.+\+/i.test(line)) {
      findings.push({
        id: `sqli-${lineNum}`,
        severity: 'Critical',
        owasp: 'A03:2021 · Injection',
        title: 'String-concatenated SQL query',
        line: lineNum,
        snippet: trimmed,
        fix: `db.execute('SELECT id, email, role FROM users WHERE email = $1', [email]);`,
        rationale: 'User-controlled input concatenated into SQL allows query manipulation. Use parameterized placeholders.',
      });
    }

    if (/(apiKey|secret|password|token|webhookSecret)\s*[:=]\s*['"][^'"]{12,}['"]/i.test(line) && !/process\.env/.test(line)) {
      findings.push({
        id: `secret-${lineNum}`,
        severity: 'Critical',
        owasp: 'A02:2021 · Cryptographic Failures',
        title: 'Possible hardcoded credential or secret',
        line: lineNum,
        snippet: trimmed.replace(/(['"])([^'"]{6})[^'"]+([^'"]{4})(['"])/, '$1$2****$3$4'),
        fix: `apiKey: process.env.SERVICE_API_KEY ?? '',`,
        rationale: 'Credentials committed to source control can leak in git history or build artifacts. Load them from environment variables.',
      });
    }

    if (/\.innerHTML\s*=/.test(line)) {
      findings.push({
        id: `xss-${lineNum}`,
        severity: 'High',
        owasp: 'A03:2021 · Cross-Site Scripting (XSS)',
        title: 'Unsafe innerHTML assignment',
        line: lineNum,
        snippet: trimmed,
        fix: `container.textContent = userNote;`,
        rationale: 'Assigning untrusted text to innerHTML permits script injection. Use textContent or framework auto-escaping.',
      });
    }

    if (/\beval\s*\(/.test(line) || /\bnew\s+Function\s*\(/.test(line)) {
      findings.push({
        id: `eval-${lineNum}`,
        severity: 'Critical',
        owasp: 'A03:2021 · Code Injection',
        title: 'Dynamic code execution with eval()',
        line: lineNum,
        snippet: trimmed,
        fix: `// Replace eval() with an explicit allowlisted parser or JSON.parse()`,
        rationale: 'Executing dynamically constructed strings enables arbitrary code execution in the runtime.',
      });
    }

    if (/child_process|exec\s*\(|execSync\s*\(/.test(line) && /\+|\$\{/.test(line)) {
      findings.push({
        id: `cmd-${lineNum}`,
        severity: 'Critical',
        owasp: 'A03:2021 · Command Injection',
        title: 'Interpolated shell command execution',
        line: lineNum,
        snippet: trimmed,
        fix: `execFile('tool', [safeArg], { shell: false });`,
        rationale: 'Pass command arguments as an array with shell disabled to prevent command chaining.',
      });
    }
  });

  return findings;
}

const SEVERITY_STYLES: Record<DemoFinding['severity'], string> = {
  Critical: 'text-red-400',
  High: 'text-amber-300',
  Medium: 'text-yellow-300',
};

interface CoditAuditDemoModalProps {
  open: boolean;
  onClose: () => void;
  onOpenPlans: (planId?: CoditAuditPlanId) => void;
}

export function CoditAuditDemoModal({
  open,
  onClose,
  onOpenPlans,
}: CoditAuditDemoModalProps) {
  const [selectedPresetId, setSelectedPresetId] = useState(DEMO_PRESETS[0].id);
  const [fileName, setFileName] = useState(DEMO_PRESETS[0].fileName);
  const [code, setCode] = useState(DEMO_PRESETS[0].code);
  const [scanning, setScanning] = useState(false);
  const [findings, setFindings] = useState<DemoFinding[] | null>(null);

  useEffect(() => {
    if (!open) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open, onClose]);

  useEffect(() => {
    if (open && findings === null) {
      setFindings(analyzeCodeLocally(DEMO_PRESETS[0].code));
    }
  }, [open, findings]);

  if (!open) return null;

  const runScan = (nextCode?: string) => {
    const source = nextCode ?? code;
    setScanning(true);
    window.setTimeout(() => {
      setFindings(analyzeCodeLocally(source));
      setScanning(false);
    }, 260);
  };

  const handleSelectPreset = (preset: DemoPreset) => {
    setSelectedPresetId(preset.id);
    setFileName(preset.fileName);
    setCode(preset.code);
    runScan(preset.code);
  };

  const criticalCount = (findings ?? []).filter((f) => f.severity === 'Critical').length;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Codit Audit Live Demo"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-4xl max-h-[90vh] overflow-y-auto bg-[#0a1222] border border-emerald-500/40 rounded-xl shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="sticky top-0 z-10 flex items-center justify-between gap-4 px-6 py-4 bg-[#070e1c]/95 backdrop-blur border-b border-[#16243d]">
          <div className="flex items-center gap-3 min-w-0">
            <Code2 className="w-5 h-5 text-emerald-400 shrink-0" />
            <div className="min-w-0">
              <h2 className="text-base font-semibold text-white truncate">
                {CODIT_AUDIT_META.name} · Interactive Sandbox
              </h2>
              <p className="text-xs text-slate-400 truncate">
                Static OWASP Top 10 &amp; secret leak preview · Runs locally in your browser
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close demo modal"
            onClick={onClose}
            className="p-2 text-slate-400 hover:text-white rounded-md hover:bg-[#122038] transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5">
          <div className="flex flex-wrap items-center gap-2">
            {DEMO_PRESETS.map((preset) => {
              const active = selectedPresetId === preset.id;
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleSelectPreset(preset)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-emerald-500/15 border-emerald-500/60 text-emerald-300'
                      : 'bg-[#070e1c] border-[#1e304d] text-slate-300 hover:text-white hover:border-slate-500'
                  }`}
                >
                  {preset.label}
                </button>
              );
            })}
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between gap-3">
              <label htmlFor="codit-demo-code" className="text-xs font-mono text-slate-400">
                {fileName}
              </label>
              <button
                type="button"
                disabled={scanning}
                onClick={() => runScan()}
                className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white rounded-md transition-colors cursor-pointer whitespace-nowrap"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{scanning ? 'Auditing...' : 'Run Security Audit'}</span>
              </button>
            </div>
            <textarea
              id="codit-demo-code"
              rows={7}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              spellCheck={false}
              className="w-full px-4 py-3 bg-[#050a14] border border-[#1e304d] focus:border-emerald-500/70 focus:outline-none rounded-lg text-xs font-mono text-slate-100 leading-relaxed"
            />
          </div>

          {findings !== null && (
            <div className="space-y-3 pt-2 border-t border-[#16243d]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-medium text-white">
                  {findings.length === 0 ? (
                    <>
                      <ShieldCheck className="w-4 h-4 text-emerald-400" />
                      <span>0 issues detected by sample static rules</span>
                    </>
                  ) : (
                    <>
                      <AlertTriangle className="w-4 h-4 text-amber-300" />
                      <span className="font-mono tabular-nums">{findings.length}</span>
                      <span>
                        {findings.length === 1 ? 'finding' : 'findings'} ·{' '}
                        <span className="text-red-400 font-mono tabular-nums">{criticalCount}</span>{' '}
                        critical
                      </span>
                    </>
                  )}
                </div>
                <span className="text-[11px] text-slate-500">
                  Demo rules only · No code leaves your browser
                </span>
              </div>

              {findings.length === 0 ? (
                <div className="p-4 rounded-lg bg-emerald-950/30 border border-emerald-700/40 text-xs text-emerald-200 flex items-start gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <span>
                    No common SQLi, XSS, dynamic eval, or hardcoded secret patterns matched this snippet.
                    Run a full repository audit in the workspace for deep OWASP and compliance coverage.
                  </span>
                </div>
              ) : (
                <div className="space-y-3">
                  {findings.map((finding) => (
                    <div
                      key={finding.id}
                      className="p-4 rounded-lg bg-[#070e1c] border border-[#1a2b47] space-y-2.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-2.5">
                          <span className={`font-semibold ${SEVERITY_STYLES[finding.severity]}`}>
                            {finding.severity}
                          </span>
                          <span className="text-slate-600">·</span>
                          <span className="text-slate-200 font-medium">{finding.title}</span>
                        </div>
                        <span className="font-mono text-slate-400 tabular-nums">
                          Line {finding.line} · {finding.owasp}
                        </span>
                      </div>
                      <p className="text-xs text-slate-400 leading-relaxed">{finding.rationale}</p>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono">
                        <div className="p-2.5 rounded bg-red-950/30 border border-red-900/50 text-red-200 overflow-x-auto">
                          <p className="text-[10px] text-red-400 mb-1">Vulnerable line</p>
                          <code>{finding.snippet}</code>
                        </div>
                        <div className="p-2.5 rounded bg-emerald-950/30 border border-emerald-900/50 text-emerald-200 overflow-x-auto">
                          <p className="text-[10px] text-emerald-400 mb-1">Suggested fix</p>
                          <code>{finding.fix}</code>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          <div className="pt-4 border-t border-[#16243d] flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-slate-400">
              Ready to scan full GitHub/GitLab repositories with CI/CD webhooks and PDF reports?
            </p>
            <div className="flex items-center gap-2.5">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 text-xs font-medium text-slate-300 hover:text-white border border-[#243859] rounded-md cursor-pointer"
              >
                Close
              </button>
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenPlans('professional');
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer whitespace-nowrap"
              >
                <span>View Plans &amp; Subscribe</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
