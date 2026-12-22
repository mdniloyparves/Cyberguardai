import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  Cpu,
  FileJson,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type {
  ForensicReadinessReport,
  ManifestValidationResult,
  ModelLicenseStatus,
  ModelRegistryEntryView,
  ModelsCatalogResponse,
  ModelsStatusResponse,
  ReadinessCheckState,
} from '../../shared/types';
import { useAuth } from '../contexts/AuthContext';

function licenseLabel(status: ModelLicenseStatus): { text: string; className: string } {
  if (status === 'commercial_allowed') {
    return { text: 'Commercial Allowed', className: 'text-emerald-400' };
  }
  if (status === 'research_only') {
    return { text: 'Research Only', className: 'text-amber-300' };
  }
  return { text: 'License Unclear', className: 'text-red-300' };
}

function checkpointLabel(status: string): { text: string; className: string } {
  if (status === 'verified') return { text: 'Verified (SHA-256)', className: 'text-emerald-400' };
  if (status === 'checksum_mismatch') return { text: 'Checksum Mismatch', className: 'text-red-400' };
  if (status === 'unsupported_format') return { text: 'Blocked Format', className: 'text-red-400' };
  if (status === 'invalid_checkpoint') return { text: 'Invalid Checkpoint', className: 'text-red-400' };
  if (status === 'present_unverified') return { text: 'Unverified File', className: 'text-amber-300' };
  return { text: 'Missing', className: 'text-slate-400' };
}

function readinessLabel(state: ReadinessCheckState): { text: string; className: string } {
  if (state === 'pass') return { text: 'Pass', className: 'text-emerald-400' };
  if (state === 'warn') return { text: 'Warning', className: 'text-amber-300' };
  if (state === 'blocked') return { text: 'Blocked', className: 'text-red-400' };
  return { text: 'Pending', className: 'text-slate-400' };
}

export function ModelManagementPanel({
  adminPasscodeToken = null,
}: {
  adminPasscodeToken?: string | null;
} = {}) {
  const { isAdmin, getIdToken } = useAuth();
  const resolveToken = async () => (isAdmin ? getIdToken() : adminPasscodeToken);
  const [loading, setLoading] = useState(true);
  const [catalog, setCatalog] = useState<ModelsCatalogResponse | null>(null);
  const [status, setStatus] = useState<ModelsStatusResponse | null>(null);
  const [readiness, setReadiness] = useState<ForensicReadinessReport | null>(null);
  const [actionMessage, setActionMessage] = useState<{ type: 'ok' | 'error'; text: string } | null>(
    null,
  );
  const [activatingId, setActivatingId] = useState<string | null>(null);

  // Manifest validator state
  const [manifestText, setManifestText] = useState('');
  const [manifestLoading, setManifestLoading] = useState(false);
  const [manifestError, setManifestError] = useState<string | null>(null);
  const [manifestResult, setManifestResult] = useState<ManifestValidationResult | null>(null);

  const loadModels = async () => {
    setLoading(true);
    setActionMessage(null);
    try {
      const token = await resolveToken();
      const headers = token ? { Authorization: `Bearer ${token}` } : undefined;
      const [catRes, stRes, rdRes] = await Promise.all([
        fetch('/api/admin/models', { headers }),
        fetch('/api/admin/models/status', { headers }),
        fetch('/api/admin/models/readiness', { headers }),
      ]);
      if (catRes.ok) {
        setCatalog((await catRes.json()) as ModelsCatalogResponse);
      }
      if (stRes.ok) {
        setStatus((await stRes.json()) as ModelsStatusResponse);
      }
      if (rdRes.ok) {
        setReadiness((await rdRes.json()) as ForensicReadinessReport);
      }
    } catch (err) {
      setActionMessage({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to fetch model registry.',
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadModels();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleActivate = async (entry: ModelRegistryEntryView) => {
    setActivatingId(entry.model_id);
    setActionMessage(null);
    try {
      const token = await resolveToken();
      const res = await fetch('/api/admin/models/activate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ modelId: entry.model_id }),
      });
      const data = (await res.json()) as { activated?: boolean; message?: string };
      setActionMessage({
        type: res.ok && data.activated ? 'ok' : 'error',
        text: data.message || (res.ok ? 'Model activated.' : 'Activation rejected.'),
      });
      await loadModels();
    } catch (err) {
      setActionMessage({
        type: 'error',
        text: err instanceof Error ? err.message : 'Activation request failed.',
      });
    } finally {
      setActivatingId(null);
    }
  };

  const handleLoadTemplate = async () => {
    setManifestError(null);
    setManifestResult(null);
    try {
      const token = await resolveToken();
      const res = await fetch('/api/admin/models/manifest-template', {
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      });
      if (!res.ok) {
        setManifestError('Unable to load example template.');
        return;
      }
      const data = (await res.json()) as { template?: string };
      if (data.template) {
        setManifestText(data.template);
      }
    } catch {
      setManifestError('Unable to load example template.');
    }
  };

  const handleValidateManifest = async () => {
    setManifestError(null);
    setManifestResult(null);
    if (!manifestText.trim()) {
      setManifestError('Paste a model-registry JSON manifest or load the example template first.');
      return;
    }
    setManifestLoading(true);
    try {
      const token = await resolveToken();
      const res = await fetch('/api/admin/models/validate-manifest', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({ manifestText }),
      });
      const data = (await res.json()) as ManifestValidationResult & { error?: string };
      if (!res.ok) {
        setManifestError(data.error || 'Manifest validation failed.');
        return;
      }
      setManifestResult(data);
    } catch {
      setManifestError('Request failed while validating manifest.');
    } finally {
      setManifestLoading(false);
    }
  };

  const active = status?.active_model ?? null;
  const evalMetrics = active?.evaluation ?? null;
  const manifestWarnings = status?.manifest_warnings ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white">Pretrained Model Registry &amp; Licensing</h2>
          <p className="text-xs text-slate-400 mt-0.5">
            DeepfakeBench-referenced modular adapters. Commercial activation requires verified
            commercial licensing and SHA-256 checkpoint integrity.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadModels()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Registry</span>
        </button>
      </div>

      {actionMessage && (
        <div
          className={`p-3 rounded-md text-xs border ${
            actionMessage.type === 'ok'
              ? 'bg-emerald-950/30 border-emerald-800/60 text-emerald-300'
              : 'bg-red-950/40 border-red-800/70 text-red-300'
          }`}
        >
          {actionMessage.text}
        </div>
      )}

      {manifestWarnings.length > 0 && (
        <div className="p-3.5 rounded-md text-xs border bg-amber-950/30 border-amber-800/60 text-amber-200 space-y-1">
          <p className="font-semibold text-amber-300">Registry Configuration Warnings</p>
          <ul className="list-disc list-inside space-y-0.5 text-amber-200/90">
            {manifestWarnings.map((warning) => (
              <li key={warning}>{warning}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Active Model Overview */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-slate-400">Active Model</p>
          <p className="font-medium text-white mt-1.5 truncate">
            {loading ? '—' : active ? active.name : 'None (not_configured)'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-slate-400">Model Version</p>
          <p className="font-mono text-slate-200 mt-1.5">{loading ? '—' : active?.version || 'none'}</p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-slate-400">Checkpoint Status</p>
          <p
            className={`font-medium mt-1.5 ${
              active ? checkpointLabel(active.checkpoint_status).className : 'text-amber-300'
            }`}
          >
            {loading
              ? '—'
              : active
                ? checkpointLabel(active.checkpoint_status).text
                : 'Detector Not Connected'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-slate-400">License Status</p>
          <p
            className={`font-medium mt-1.5 ${
              active ? licenseLabel(active.provenance.license_status).className : 'text-slate-400'
            }`}
          >
            {loading
              ? '—'
              : active
                ? licenseLabel(active.provenance.license_status).text
                : 'Unassigned'}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-slate-400">Inference Status</p>
          <p
            className={`font-medium mt-1.5 inline-flex items-center gap-1.5 ${
              status?.model_loaded ? 'text-emerald-400' : 'text-amber-300'
            }`}
          >
            <Cpu className="w-3.5 h-3.5 shrink-0" />
            <span>
              {loading
                ? '—'
                : status?.model_loaded
                  ? `Ready (${status.device.toUpperCase()})`
                  : status?.detector_status || 'not_configured'}
            </span>
          </p>
        </div>
      </div>

      {/* Independent Evaluation Metrics */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-white">Independent Evaluation Metrics</h3>
          <span className="text-xs text-slate-400">
            {evalMetrics
              ? `${evalMetrics.dataset_name}${evalMetrics.is_cross_dataset ? ' · Cross-dataset' : ''}`
              : 'Not Evaluated (no benchmark dataset attached)'}
          </span>
        </div>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2.5 text-xs">
          {[
            { label: 'ROC-AUC', value: evalMetrics?.roc_auc },
            { label: 'Precision', value: evalMetrics?.precision },
            { label: 'Recall', value: evalMetrics?.recall },
            { label: 'F1 Score', value: evalMetrics?.f1_score },
            { label: 'FPR', value: evalMetrics?.false_positive_rate },
            { label: 'FNR', value: evalMetrics?.false_negative_rate },
          ].map((metric) => (
            <div key={metric.label} className="bg-[#050a14] border border-[#16243d] rounded p-3">
              <p className="text-slate-500">{metric.label}</p>
              <p className="font-mono tabular-nums text-slate-200 mt-1">
                {typeof metric.value === 'number' && Number.isFinite(metric.value)
                  ? metric.value.toFixed(4)
                  : 'N/A'}
              </p>
            </div>
          ))}
        </div>
        {!evalMetrics && (
          <p className="text-xs text-slate-500">
            CyberGuard AI never displays assumed or synthetic accuracy figures. Run
            `app/evaluation.py` against an independent labeled holdout dataset to attach metrics.
          </p>
        )}
      </div>

      {/* Registry Table */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white">Registered Detector Adapters</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              {catalog?.message ||
                'Connect the Python FastAPI ML service to inspect and activate mounted checkpoints.'}
            </p>
          </div>
          <span className="text-xs text-slate-400 font-mono">
            Mode: {status?.deployment_mode || 'commercial'}
          </span>
        </div>

        {loading ? (
          <div className="p-6 text-xs text-slate-500">Loading model registry...</div>
        ) : !catalog?.serviceConnected ? (
          <div className="p-8 text-center space-y-2">
            <ShieldAlert className="w-7 h-7 text-amber-400 mx-auto" />
            <p className="text-sm font-medium text-white">Detector Not Connected</p>
            <p className="text-xs text-slate-400 max-w-md mx-auto leading-relaxed">
              Set <span className="font-mono text-slate-200">DEEPFAKE_IMAGE_DETECTOR_URL</span> and{' '}
              <span className="font-mono text-slate-200">DEEPFAKE_IMAGE_DETECTOR_KEY</span> on the
              Node.js server to manage your Python ML service registry. No weights or scores are
              simulated.
            </p>
          </div>
        ) : catalog.models.length === 0 ? (
          <div className="p-6 text-xs text-slate-400">No adapters returned by the ML service.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead>
                <tr className="border-b border-[#16243d] text-xs text-slate-400">
                  <th className="px-5 py-3 font-medium">Model &amp; Input</th>
                  <th className="px-5 py-3 font-medium">Format / Checkpoint</th>
                  <th className="px-5 py-3 font-medium">License</th>
                  <th className="px-5 py-3 font-medium">Status</th>
                  <th className="px-5 py-3 font-medium text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#132138]">
                {catalog.models.map((entry) => {
                  const lic = licenseLabel(entry.provenance.license_status);
                  const ckpt = checkpointLabel(entry.checkpoint_status);
                  return (
                    <tr key={entry.model_id}>
                      <td className="px-5 py-3.5 max-w-xs">
                        <p className="text-sm font-medium text-white">{entry.name}</p>
                        <p className="text-xs font-mono text-slate-400 mt-0.5">
                          {entry.model_id} · v{entry.version} · {entry.preprocessing.input_width}×
                          {entry.preprocessing.input_height} RGB
                        </p>
                        <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
                          {entry.compatibility_note}
                        </p>
                      </td>
                      <td className="px-5 py-3.5 text-xs">
                        <p className="font-mono text-slate-300 uppercase">{entry.preferred_format}</p>
                        <p className={`mt-1 font-medium ${ckpt.className}`}>{ckpt.text}</p>
                      </td>
                      <td className="px-5 py-3.5 text-xs">
                        <span className={`inline-flex items-center gap-1.5 font-medium ${lic.className}`}>
                          {entry.provenance.license_status === 'commercial_allowed' ? (
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          ) : entry.provenance.license_status === 'research_only' ? (
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          ) : (
                            <XCircle className="w-3.5 h-3.5 shrink-0" />
                          )}
                          <span>{lic.text}</span>
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-xs">
                        {entry.active ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                            <ShieldCheck className="w-3.5 h-3.5" />
                            Active
                          </span>
                        ) : (
                          <span className="text-slate-400">Inactive</span>
                        )}
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        <button
                          type="button"
                          disabled={entry.active || activatingId === entry.model_id}
                          onClick={() => void handleActivate(entry)}
                          className="px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] disabled:opacity-50 border border-[#243859] text-slate-200 rounded-md cursor-pointer"
                        >
                          {entry.active
                            ? 'Active'
                            : activatingId === entry.model_id
                              ? 'Checking...'
                              : 'Activate'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Manifest Validator */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white inline-flex items-center gap-2">
              <FileJson className="w-4 h-4 text-sky-400" />
              <span>Model Registry Manifest Validator</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Validate a draft <span className="font-mono text-slate-300">model-registry.json</span>{' '}
              schema, SHA-256 pins, format safety, and licensing before mounting it. Works offline
              or against the live Python ML service.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleLoadTemplate()}
              className="px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md cursor-pointer"
            >
              Load Example Template
            </button>
            <button
              type="button"
              disabled={manifestLoading}
              onClick={() => void handleValidateManifest()}
              className="px-3 py-1.5 text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
            >
              {manifestLoading ? 'Validating...' : 'Validate Manifest'}
            </button>
          </div>
        </div>

        <textarea
          value={manifestText}
          onChange={(e) => setManifestText(e.target.value)}
          rows={9}
          spellCheck={false}
          placeholder='Paste model-registry.json here or click "Load Example Template"...'
          className="w-full rounded-md bg-[#050a14] border border-[#1a2b47] focus:border-sky-500 focus:outline-none p-3 text-xs font-mono text-slate-200 placeholder:text-slate-600"
        />

        {manifestError && (
          <div className="p-3 rounded-md text-xs border bg-red-950/40 border-red-800/70 text-red-300">
            {manifestError}
          </div>
        )}

        {manifestResult && (
          <div className="space-y-3 text-xs">
            <div
              className={`p-3 rounded-md border flex flex-wrap items-center justify-between gap-2 ${
                manifestResult.valid
                  ? 'bg-emerald-950/30 border-emerald-800/60 text-emerald-300'
                  : 'bg-red-950/40 border-red-800/70 text-red-300'
              }`}
            >
              <span className="font-medium">
                {manifestResult.valid
                  ? 'Manifest structure passed validation.'
                  : `Validation failed with ${manifestResult.errors.length} error(s).`}
              </span>
              <span className="font-mono text-[11px] opacity-80">
                Source: {manifestResult.source === 'python_ml_service' ? 'Python ML Service' : 'Local Server Validator'} ·{' '}
                {manifestResult.warnings.length} warning(s)
              </span>
            </div>

            {manifestResult.errors.length > 0 && (
              <div className="bg-[#050a14] border border-red-900/60 rounded-md p-3 space-y-1.5">
                <p className="font-semibold text-red-300">Errors</p>
                {manifestResult.errors.map((err, i) => (
                  <p key={`${err.code}-${i}`} className="text-red-200/90 leading-relaxed">
                    <span className="font-mono text-red-400">[{err.code}]</span>{' '}
                    {err.model_id ? <span className="font-mono text-slate-300">{err.model_id}: </span> : null}
                    {err.message}
                  </p>
                ))}
              </div>
            )}

            {manifestResult.warnings.length > 0 && (
              <div className="bg-[#050a14] border border-amber-900/60 rounded-md p-3 space-y-1.5">
                <p className="font-semibold text-amber-300">Warnings</p>
                {manifestResult.warnings.map((w, i) => (
                  <p key={`${w.code}-${i}`} className="text-amber-100/90 leading-relaxed">
                    <span className="font-mono text-amber-400">[{w.code}]</span>{' '}
                    {w.model_id ? <span className="font-mono text-slate-300">{w.model_id}: </span> : null}
                    {w.message}
                  </p>
                ))}
              </div>
            )}

            {manifestResult.summary.length > 0 && (
              <div className="overflow-x-auto border border-[#16243d] rounded-md">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="bg-[#050a14] border-b border-[#16243d] text-slate-400">
                      <th className="px-3 py-2 font-medium">Model ID</th>
                      <th className="px-3 py-2 font-medium">Format</th>
                      <th className="px-3 py-2 font-medium">SHA-256 Pin</th>
                      <th className="px-3 py-2 font-medium">License</th>
                      <th className="px-3 py-2 font-medium">Evaluation</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#132138]">
                    {manifestResult.summary.map((row) => (
                      <tr key={row.model_id}>
                        <td className="px-3 py-2 font-mono text-slate-200">{row.model_id}</td>
                        <td className="px-3 py-2 font-mono text-slate-300 uppercase">{row.preferred_format}</td>
                        <td className={`px-3 py-2 ${row.has_sha256_pin ? 'text-emerald-400' : 'text-amber-300'}`}>
                          {row.has_sha256_pin ? 'Pinned (64-hex)' : 'Missing'}
                        </td>
                        <td className={`px-3 py-2 ${row.commercial_allowed ? 'text-emerald-400' : 'text-amber-300'}`}>
                          {row.license_status}
                        </td>
                        <td className="px-3 py-2 text-slate-400">
                          {row.has_evaluation ? 'Attached' : 'Not Evaluated'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Forensic Test Harness & Readiness Checklist */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white inline-flex items-center gap-2">
              <ClipboardCheck className="w-4 h-4 text-sky-400" />
              <span>Forensic Readiness &amp; Verification Checklist</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Live server configuration checks plus endpoint verification steps for connecting the
              Python FastAPI service.
            </p>
          </div>
          {readiness && (
            <span className="text-xs font-mono text-slate-400">
              CLI: python3 -m app.model.manifest_validator model-registry.example.json
            </span>
          )}
        </div>

        {loading || !readiness ? (
          <p className="text-xs text-slate-500">Checking runtime readiness...</p>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="space-y-2">
              <p className="text-xs font-medium text-slate-300">Configuration &amp; Service Checks</p>
              <div className="divide-y divide-[#132138] border border-[#16243d] rounded-md bg-[#050a14]">
                {readiness.checks.map((item) => {
                  const badge = readinessLabel(item.state);
                  return (
                    <div key={item.id} className="p-3 text-xs space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-200">{item.label}</span>
                        <span className={`font-medium shrink-0 ${badge.className}`}>{badge.text}</span>
                      </div>
                      <p className="text-slate-400 leading-relaxed">{item.detail}</p>
                      {item.actionHint && (
                        <p className="text-slate-500 leading-relaxed">{item.actionHint}</p>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="space-y-2">
              <p className="text-xs font-medium text-slate-300">Live ML Endpoint Probe Checklist</p>
              <div className="divide-y divide-[#132138] border border-[#16243d] rounded-md bg-[#050a14]">
                {readiness.probeChecklist.map((probe) => (
                  <div key={probe.id} className="p-3 text-xs flex items-start justify-between gap-3">
                    <div className="space-y-0.5">
                      <p className="font-medium text-slate-200">{probe.label}</p>
                      <p className="font-mono text-[11px] text-slate-500">Expected: {probe.expected}</p>
                    </div>
                    <span
                      className={`shrink-0 font-medium ${
                        probe.status === 'verified' ? 'text-emerald-400' : 'text-slate-400'
                      }`}
                    >
                      {probe.status === 'verified' ? 'Verified' : 'Pending Service'}
                    </span>
                  </div>
                ))}
              </div>
              <p className="text-[11px] text-slate-500 leading-relaxed pt-1">
                Checks remain marked <span className="text-slate-300">Pending Service</span> until
                a real authenticated FastAPI ML service is reachable.
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

