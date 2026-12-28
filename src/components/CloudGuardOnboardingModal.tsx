import { useRef, useState } from 'react';
import {
  CheckCircle2,
  Cloud,
  FileCode2,
  KeyRound,
  ShieldCheck,
  Upload,
  X,
} from 'lucide-react';
import type { CloudGuardProvider } from '../../shared/cloudGuard';
import {
  CLOUDGUARD_IAC_MAX_BYTES,
  SAMPLE_VULNERABLE_TERRAFORM,
  scanIaCConfigText,
  validateAwsReadOnlyRoleArn,
  validateAzureOnboardingInput,
  validateGcpOnboardingInput,
  type CloudGuardConnectedAccount,
  type IaCScanFinding,
  type IaCScanResult,
} from '../../shared/cloudGuardEnterprise';

export interface CloudGuardOnboardingModalProps {
  open: boolean;
  onClose: () => void;
  onConnectAccount: (account: CloudGuardConnectedAccount) => void;
  onPreviewIaCFindingDiff?: (finding: IaCScanFinding) => void;
}

type OnboardingTab = 'aws' | 'azure_gcp' | 'iac';

export function CloudGuardOnboardingModal({
  open,
  onClose,
  onConnectAccount,
  onPreviewIaCFindingDiff,
}: CloudGuardOnboardingModalProps) {
  const [tab, setTab] = useState<OnboardingTab>('aws');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // AWS Role ARN
  const [awsLabel, setAwsLabel] = useState('Production AWS');
  const [awsRoleArn, setAwsRoleArn] = useState('');
  const [awsExternalId, setAwsExternalId] = useState(() => `cg-${Math.random().toString(36).slice(2, 10)}`);

  // Azure / GCP
  const [altProvider, setAltProvider] = useState<'azure' | 'gcp'>('azure');
  const [altLabel, setAltLabel] = useState('');
  const [azureTenantId, setAzureTenantId] = useState('');
  const [azureSubscriptionId, setAzureSubscriptionId] = useState('');
  const [azureClientId, setAzureClientId] = useState('');
  const [gcpProjectId, setGcpProjectId] = useState('');
  const [gcpSaEmail, setGcpSaEmail] = useState('');

  // IaC Upload
  const [isDragging, setIsDragging] = useState(false);
  const [scanResult, setScanResult] = useState<IaCScanResult | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  if (!open) return null;

  const resetFeedback = () => {
    setError(null);
    setNotice(null);
  };

  const handleAwsSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    resetFeedback();
    const check = validateAwsReadOnlyRoleArn(awsRoleArn);
    if (!check.valid) {
      setError(check.error || 'Invalid AWS IAM Role ARN.');
      return;
    }
    const account: CloudGuardConnectedAccount = {
      id: `aws-${Date.now()}`,
      provider: 'aws',
      label: awsLabel.trim() || `AWS ${check.accountId}`,
      identifier: check.arn,
      roleSummary: `Read-Only Role (${check.roleName})`,
      externalId: awsExternalId,
      status: 'connected_readonly',
      connectedAt: new Date().toISOString(),
      source: 'iam_role',
    };
    onConnectAccount(account);
    setNotice(`Linked AWS Read-Only role for account ${check.accountId}.`);
    setAwsRoleArn('');
  };

  const handleAzureGcpSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    resetFeedback();

    if (altProvider === 'azure') {
      const check = validateAzureOnboardingInput({
        tenantId: azureTenantId,
        subscriptionId: azureSubscriptionId,
        clientId: azureClientId,
      });
      if (!check.valid) {
        setError(check.error || 'Invalid Azure configuration.');
        return;
      }
      onConnectAccount({
        id: `azure-${Date.now()}`,
        provider: 'azure',
        label: altLabel.trim() || 'Azure Subscription',
        identifier: azureSubscriptionId.trim(),
        roleSummary: 'Security Reader + Reader (Metadata only)',
        status: 'connected_readonly',
        connectedAt: new Date().toISOString(),
        source: 'credentials_metadata',
      });
      setNotice('Saved Azure read-only subscription link. No client secrets are stored in your browser.');
      setAzureTenantId('');
      setAzureSubscriptionId('');
      setAzureClientId('');
      return;
    }

    const check = validateGcpOnboardingInput({
      projectId: gcpProjectId,
      serviceAccountEmail: gcpSaEmail,
    });
    if (!check.valid) {
      setError(check.error || 'Invalid GCP configuration.');
      return;
    }
    onConnectAccount({
      id: `gcp-${Date.now()}`,
      provider: 'gcp',
      label: altLabel.trim() || gcpProjectId.trim(),
      identifier: gcpProjectId.trim(),
      roleSummary: `roles/viewer (${gcpSaEmail.trim()})`,
      status: 'connected_readonly',
      connectedAt: new Date().toISOString(),
      source: 'credentials_metadata',
    });
    setNotice('Saved GCP read-only project link. No service account private keys are stored.');
    setGcpProjectId('');
    setGcpSaEmail('');
  };

  const processFile = async (file: File) => {
    resetFeedback();
    const lower = file.name.toLowerCase();
    if (!lower.endsWith('.tf') && !lower.endsWith('.json') && !lower.endsWith('.tfvars')) {
      setError('Upload a Terraform (.tf, .tfvars) or JSON (.json) configuration file.');
      return;
    }
    if (file.size > CLOUDGUARD_IAC_MAX_BYTES) {
      setError('File exceeds the 512 KB browser scan limit. Split large configs into modules.');
      return;
    }
    const text = await file.text();
    const result = scanIaCConfigText(file.name, text);
    setScanResult(result);
    setNotice(
      `Scanned ${result.filename} (${result.scannedLines} lines) — found ${result.findings.length} issue(s).`,
    );
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) void processFile(file);
  };

  const handleLoadSample = () => {
    resetFeedback();
    const result = scanIaCConfigText('sample-production-aws.tf', SAMPLE_VULNERABLE_TERRAFORM);
    setScanResult(result);
    setNotice(
      `Scanned sample-production-aws.tf (${result.scannedLines} lines) — found ${result.findings.length} misconfiguration(s).`,
    );
  };

  const handleSaveIaCAsConnected = (provider: CloudGuardProvider, filename: string) => {
    onConnectAccount({
      id: `iac-${Date.now()}`,
      provider,
      label: filename,
      identifier: `iac://${filename}`,
      roleSummary: 'Static Terraform / JSON Scan',
      status: 'connected_readonly',
      connectedAt: new Date().toISOString(),
      source: 'iac_upload',
    });
    setNotice(`Added "${filename}" to your workspace posture inventory.`);
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="cloudguard-onboarding-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/75 backdrop-blur-sm"
    >
      <div className="w-full max-w-3xl bg-[#0a1222] border border-cyan-500/45 rounded-xl shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="px-6 py-4 border-b border-[#16243d] flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-2.5">
            <Cloud className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 id="cloudguard-onboarding-title" className="text-base font-semibold text-white">
                Connect Cloud / Upload IaC
              </h2>
              <p className="text-xs text-slate-400">
                Link a read-only AWS, Azure, or GCP identity — or scan a Terraform (.tf) / JSON config safely in your browser.
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close onboarding modal"
            onClick={onClose}
            className="p-1.5 text-slate-400 hover:text-white rounded-md hover:bg-[#13223a] cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Mode Tabs */}
        <div className="px-6 pt-4 pb-2 border-b border-[#16243d] flex flex-wrap gap-2 shrink-0">
          {(
            [
              { id: 'aws', label: 'AWS Read-Only IAM Role', icon: KeyRound },
              { id: 'azure_gcp', label: 'Azure / GCP Credentials', icon: ShieldCheck },
              { id: 'iac', label: 'Upload Terraform / JSON', icon: FileCode2 },
            ] as const
          ).map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => {
                setTab(id);
                resetFeedback();
              }}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-md border transition-colors cursor-pointer ${
                tab === id
                  ? 'bg-cyan-500/20 border-cyan-500/70 text-cyan-200'
                  : 'bg-[#050a14] border-[#1a2b47] text-slate-400 hover:text-white'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              <span>{label}</span>
            </button>
          ))}
        </div>

        {/* Body */}
        <div className="p-6 space-y-5 overflow-y-auto">
          {error && (
            <div className="p-3 bg-red-950/45 border border-red-800/70 rounded-md text-xs text-red-300">
              {error}
            </div>
          )}
          {notice && (
            <div className="p-3 bg-emerald-950/40 border border-emerald-700/60 rounded-md text-xs text-emerald-200 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{notice}</span>
            </div>
          )}

          {tab === 'aws' && (
            <form onSubmit={handleAwsSubmit} className="space-y-4">
              <div className="p-3.5 bg-[#050a14] border border-[#1a2b47] rounded-lg text-xs text-slate-300 space-y-1">
                <p className="font-semibold text-cyan-300">Least-Privilege Read-Only Access Only</p>
                <p className="text-slate-400">
                  Attach AWS managed <code className="font-mono text-slate-200">SecurityAudit</code> and{' '}
                  <code className="font-mono text-slate-200">ViewOnlyAccess</code> policies with External ID{' '}
                  <code className="font-mono text-cyan-300">{awsExternalId}</code>.
                </p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <label className="space-y-1.5 text-xs">
                  <span className="text-slate-300">Environment Label</span>
                  <input
                    value={awsLabel}
                    onChange={(e) => setAwsLabel(e.target.value)}
                    placeholder="Production AWS"
                    className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-white outline-none"
                  />
                </label>
                <label className="space-y-1.5 text-xs">
                  <span className="text-slate-300">External ID (Read-Only Guard)</span>
                  <input
                    readOnly
                    value={awsExternalId}
                    onClick={() => setAwsExternalId(`cg-${Math.random().toString(36).slice(2, 10)}`)}
                    className="w-full px-3 py-2 bg-[#050a14] border border-[#1a2b47] rounded-md font-mono text-cyan-300"
                  />
                </label>
              </div>

              <label className="block space-y-1.5 text-xs">
                <span className="text-slate-300">AWS Read-Only IAM Role ARN *</span>
                <input
                  required
                  value={awsRoleArn}
                  onChange={(e) => setAwsRoleArn(e.target.value)}
                  placeholder="arn:aws:iam::123456789012:role/CloudGuardReadOnlyRole"
                  className="w-full px-3 py-2.5 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md font-mono text-white outline-none"
                />
              </label>

              <div className="flex justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-2 text-xs text-slate-300 hover:text-white cursor-pointer"
                >
                  Close
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                >
                  Link AWS Read-Only Role
                </button>
              </div>
            </form>
          )}

          {tab === 'azure_gcp' && (
            <form onSubmit={handleAzureGcpSubmit} className="space-y-4">
              <div className="inline-flex bg-[#050a14] border border-[#1a2b47] rounded-md p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setAltProvider('azure');
                    resetFeedback();
                  }}
                  className={`px-3.5 py-1.5 rounded font-semibold cursor-pointer ${
                    altProvider === 'azure' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Microsoft Azure
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setAltProvider('gcp');
                    resetFeedback();
                  }}
                  className={`px-3.5 py-1.5 rounded font-semibold cursor-pointer ${
                    altProvider === 'gcp' ? 'bg-cyan-600 text-white' : 'text-slate-400 hover:text-white'
                  }`}
                >
                  Google Cloud (GCP)
                </button>
              </div>

              <div className="p-3 bg-[#050a14] border border-[#1a2b47] rounded-md text-[11px] text-slate-400">
                For your security, CloudGuard AI only records read-only identity IDs here — never paste or store private keys, JSON keyfiles, or client secrets in the browser.
              </div>

              <label className="block space-y-1.5 text-xs">
                <span className="text-slate-300">Display Label</span>
                <input
                  value={altLabel}
                  onChange={(e) => setAltLabel(e.target.value)}
                  placeholder={altProvider === 'azure' ? 'Azure Production Subscription' : 'GCP Platform Project'}
                  className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md text-white outline-none"
                />
              </label>

              {altProvider === 'azure' ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <label className="space-y-1.5 text-xs sm:col-span-2">
                    <span className="text-slate-300">Tenant ID (UUID) *</span>
                    <input
                      required
                      value={azureTenantId}
                      onChange={(e) => setAzureTenantId(e.target.value)}
                      placeholder="11111111-2222-3333-4444-555555555555"
                      className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md font-mono text-white outline-none"
                    />
                  </label>
                  <label className="space-y-1.5 text-xs">
                    <span className="text-slate-300">Subscription ID (UUID) *</span>
                    <input
                      required
                      value={azureSubscriptionId}
                      onChange={(e) => setAzureSubscriptionId(e.target.value)}
                      placeholder="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
                      className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md font-mono text-white outline-none"
                    />
                  </label>
                  <label className="space-y-1.5 text-xs">
                    <span className="text-slate-300">Application (Client) ID *</span>
                    <input
                      required
                      value={azureClientId}
                      onChange={(e) => setAzureClientId(e.target.value)}
                      placeholder="99999999-8888-7777-6666-555555555555"
                      className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md font-mono text-white outline-none"
                    />
                  </label>
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <label className="space-y-1.5 text-xs">
                    <span className="text-slate-300">GCP Project ID *</span>
                    <input
                      required
                      value={gcpProjectId}
                      onChange={(e) => setGcpProjectId(e.target.value)}
                      placeholder="acme-prod-platform"
                      className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md font-mono text-white outline-none"
                    />
                  </label>
                  <label className="space-y-1.5 text-xs">
                    <span className="text-slate-300">Read-Only Service Account Email *</span>
                    <input
                      required
                      value={gcpSaEmail}
                      onChange={(e) => setGcpSaEmail(e.target.value)}
                      placeholder="cloudguard-reader@acme-prod.iam.gserviceaccount.com"
                      className="w-full px-3 py-2 bg-[#050a14] border border-[#243859] focus:border-cyan-500 rounded-md font-mono text-white outline-none"
                    />
                  </label>
                </div>
              )}

              <div className="flex justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="px-4 py-2 text-xs text-slate-300 hover:text-white cursor-pointer"
                >
                  Close
                </button>
                <button
                  type="submit"
                  className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                >
                  Link {altProvider === 'azure' ? 'Azure' : 'GCP'} Read-Only Identity
                </button>
              </div>
            </form>
          )}

          {tab === 'iac' && (
            <div className="space-y-4">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setIsDragging(true);
                }}
                onDragLeave={() => setIsDragging(false)}
                onDrop={handleDrop}
                className={`p-8 rounded-xl border-2 border-dashed text-center space-y-3 transition-colors ${
                  isDragging
                    ? 'border-cyan-400 bg-cyan-950/25'
                    : 'border-[#243859] bg-[#050a14]/70'
                }`}
              >
                <Upload className="w-8 h-8 text-cyan-400 mx-auto" />
                <div>
                  <p className="text-sm font-semibold text-white">
                    Drag &amp; drop Terraform (.tf) or JSON config file
                  </p>
                  <p className="text-xs text-slate-400 mt-1">
                    Scanned locally in your browser (max 512 KB). Any detected secrets are automatically redacted.
                  </p>
                </div>
                <div className="flex flex-wrap items-center justify-center gap-3 pt-1">
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
                  >
                    Choose File
                  </button>
                  <button
                    type="button"
                    onClick={handleLoadSample}
                    className="px-4 py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] border border-[#243859] text-slate-200 rounded-md cursor-pointer"
                  >
                    Load Sample Vulnerable .tf
                  </button>
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".tf,.tfvars,.json"
                    className="hidden"
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) void processFile(file);
                      e.target.value = '';
                    }}
                  />
                </div>
              </div>

              {scanResult && (
                <div className="bg-[#050a14] border border-[#1a2b47] rounded-xl overflow-hidden">
                  <div className="px-5 py-3.5 border-b border-[#16243d] flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <p className="text-xs font-semibold text-white font-mono">
                        {scanResult.filename} · {scanResult.provider.toUpperCase()}
                      </p>
                      <p className="text-[11px] text-slate-400">
                        {scanResult.scannedLines} lines · Security Score:{' '}
                        <span className="font-mono text-white">{scanResult.securityScore}/100</span>
                        {scanResult.secretsRedacted > 0
                          ? ` · ${scanResult.secretsRedacted} secret(s) redacted`
                          : ''}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleSaveIaCAsConnected(scanResult.provider, scanResult.filename)}
                      className="px-3 py-1.5 text-[11px] font-semibold bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-500/50 text-emerald-200 rounded-md cursor-pointer"
                    >
                      Add to Workspace
                    </button>
                  </div>

                  {scanResult.findings.length === 0 ? (
                    <div className="p-6 text-center text-xs text-emerald-300">
                      No common misconfigurations or hardcoded secrets detected in this file.
                    </div>
                  ) : (
                    <div className="divide-y divide-[#132138]">
                      {scanResult.findings.map((finding) => (
                        <div
                          key={finding.id}
                          className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                        >
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`px-1.5 py-0.5 text-[10px] font-semibold uppercase border rounded ${
                                  finding.severity === 'critical'
                                    ? 'bg-red-950/70 text-red-300 border-red-700/70'
                                    : finding.severity === 'high'
                                      ? 'bg-amber-950/70 text-amber-300 border-amber-700/70'
                                      : 'bg-cyan-950/70 text-cyan-300 border-cyan-700/70'
                                }`}
                              >
                                {finding.severity}
                              </span>
                              <span className="text-[11px] font-mono text-slate-400">
                                Line {finding.line} · {finding.controlCodes.join(' · ')}
                              </span>
                            </div>
                            <p className="text-xs font-semibold text-white">{finding.title}</p>
                            <p className="text-[11px] text-slate-400">{finding.summary}</p>
                          </div>
                          {onPreviewIaCFindingDiff && (
                            <button
                              type="button"
                              onClick={() => onPreviewIaCFindingDiff(finding)}
                              className="px-3 py-1.5 text-[11px] font-semibold bg-cyan-500/20 hover:bg-cyan-500/35 border border-cyan-500/50 text-cyan-200 rounded-md cursor-pointer whitespace-nowrap self-start sm:self-center"
                            >
                              Preview Fix Diff
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
