import React, { useEffect, useState } from 'react';
import { AlertTriangle, BotMessageSquare, FileImage, RefreshCw, Upload } from 'lucide-react';
import {
  FIELD_LIMITS,
  type ImageDetectorLiveStatus,
  type ImageDetectorStatusValue,
  type ImageMlAnalysisPayload,
  type IndicatorFinding,
  type RiskLevel,
} from '../../shared/types';
import { ModelCalibrationWidget } from '../components/ModelCalibrationWidget';
import { ForensicScanSweep, ScannerCardEntry } from '../components/MotionGraphics';
import { RiskLabel } from '../components/RiskText';
import { useAuth } from '../contexts/AuthContext';
import { assertScanQuotaAvailable, createScanRecordAndDetail } from '../services/firestoreService';
import type { AssistantExplainPayload } from './ScanHistoryPage';

interface ImageScanResponse {
  fileName: string;
  mimeType: string;
  fileSize: number;
  sha256: string;
  mlDetectorConnected: boolean;
  mlStatusMessage: string;
  mlDetailMessage: string;
  mlAnalysis: ImageMlAnalysisPayload | null;
  detectorStatus: ImageDetectorStatusValue;
  modelVersion: string | null;
  confidenceScore: number | null;
  preliminaryObservations: string;
  visualIndicators: IndicatorFinding[];
  limitations: string;
  riskLevel: RiskLevel;
}

const ALLOWED_TYPES = ['image/jpeg', 'image/png', 'image/webp'];

interface DeepfakeImagePageProps {
  onExplainInAssistant?: (payload: AssistantExplainPayload) => void;
}

function uploadImageWithProgress(
  formData: FormData,
  token: string | null,
  onProgress: (percent: number) => void,
  onStage: (stage: string) => void,
): Promise<{ status: number; body: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', '/api/scan/deepfake-image', true);
    if (token) {
      xhr.setRequestHeader('Authorization', `Bearer ${token}`);
    }

    xhr.upload.onprogress = (evt) => {
      if (evt.lengthComputable && evt.total > 0) {
        const pct = Math.min(100, Math.round((evt.loaded / evt.total) * 100));
        onProgress(pct);
        if (pct >= 100) {
          onStage('Validating signature, running forensics & checking model...');
        }
      }
    };

    xhr.onload = () => {
      let parsed: Record<string, unknown> = {};
      try {
        parsed = JSON.parse(xhr.responseText || '{}') as Record<string, unknown>;
      } catch {
        parsed = {};
      }
      resolve({ status: xhr.status, body: parsed });
    };

    xhr.onerror = () => reject(new Error('Network error while uploading image.'));
    xhr.ontimeout = () => reject(new Error('Image analysis timed out. Please retry.'));
    xhr.timeout = 45000;
    xhr.send(formData);
  });
}

export function DeepfakeImagePage({ onExplainInAssistant }: DeepfakeImagePageProps) {
  const { user, getIdToken, refreshUserData, providerHealth } = useAuth();
  const geminiMissing = providerHealth !== null && !providerHealth.geminiConfigured;

  const [file, setFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [uploadPercent, setUploadPercent] = useState(0);
  const [analysisStage, setAnalysisStage] = useState<string>('');
  const [result, setResult] = useState<ImageScanResponse | null>(null);
  const [savedReportId, setSavedReportId] = useState<string | null>(null);

  const [liveStatus, setLiveStatus] = useState<ImageDetectorLiveStatus | null>(null);
  const [statusLoading, setStatusLoading] = useState(false);

  const fetchDetectorStatus = async () => {
    if (!user) return;
    setStatusLoading(true);
    try {
      const token = await getIdToken();
      const res = await fetch('/api/scan/deepfake-image/status', {
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      });
      if (res.ok) {
        const data = (await res.json()) as ImageDetectorLiveStatus;
        setLiveStatus(data);
      }
    } catch {
      // Leave liveStatus untouched on transient network errors
    } finally {
      setStatusLoading(false);
    }
  };

  useEffect(() => {
    void fetchDetectorStatus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user?.uid]);

  const validateAndSelectFile = (chosen?: File) => {
    setError(null);
    setResult(null);
    setSavedReportId(null);
    setUploadPercent(0);
    setAnalysisStage('');
    if (!chosen) return;

    if (!ALLOWED_TYPES.includes(chosen.type)) {
      setError('Unsupported file type. Upload a JPEG, PNG, or WebP image.');
      return;
    }
    if (chosen.size > FIELD_LIMITS.MAX_IMAGE_BYTES) {
      setError('Image exceeds the 10 MB upload limit.');
      return;
    }

    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setFile(chosen);
    setPreviewUrl(URL.createObjectURL(chosen));
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    validateAndSelectFile(e.target.files?.[0]);
  };

  const handleDrop = (e: React.DragEvent<HTMLLabelElement>) => {
    e.preventDefault();
    setIsDragging(false);
    validateAndSelectFile(e.dataTransfer.files?.[0]);
  };

  const handleAnalyze = async () => {
    if (!file || !user) return;
    setLoading(true);
    setError(null);
    setSavedReportId(null);
    setUploadPercent(0);
    setAnalysisStage('Uploading image securely...');

    try {
      await assertScanQuotaAvailable(user.uid);
      const token = await getIdToken();
      const formData = new FormData();
      formData.append('image', file);

      const { status, body } = await uploadImageWithProgress(
        formData,
        token,
        setUploadPercent,
        setAnalysisStage,
      );
      if (status < 200 || status >= 300) {
        throw new Error(typeof body.error === 'string' ? body.error : 'Image inspection failed.');
      }

      const typed = body as unknown as ImageScanResponse;
      setResult(typed);
      setUploadPercent(100);
      setAnalysisStage('Saving forensic record...');

      const saved = await createScanRecordAndDetail({
        ownerId: user.uid,
        actorEmail: user.email || '',
        scanType: 'deepfake_image',
        targetLabel: typed.fileName,
        riskLevel: typed.riskLevel,
        engineStatus:
          typed.detectorStatus === 'ready'
            ? 'completed'
            : typed.mlDetectorConnected
              ? 'preliminary_only'
              : 'detector_unavailable',
        summary: typed.mlStatusMessage + '. ' + typed.preliminaryObservations.slice(0, 600),
        detailCollection: 'deepfake_results',
        detailPayload: {
          fileName: typed.fileName,
          mimeType: typed.mimeType,
          fileSize: typed.fileSize,
          sha256: typed.sha256,
          mlDetectorConnected: typed.mlDetectorConnected,
          mlStatusMessage: typed.mlStatusMessage,
          detectorStatus: typed.detectorStatus,
          modelVersion: typed.modelVersion,
          preliminaryObservations: typed.preliminaryObservations,
          visualIndicators: typed.visualIndicators,
          limitations: typed.limitations,
          riskLevel: typed.riskLevel,
        },
        reportTitle: `Image Forensic Triage — ${typed.fileName}`,
        reportFindings: typed.visualIndicators,
        reportRecommendations: typed.mlAnalysis?.recommendations ?? [
          'Do not rely on preliminary AI vision notes alone for legal or identity verification.',
          'Connect the Python/FastAPI PyTorch detector service via DEEPFAKE_IMAGE_DETECTOR_URL.',
          'Verify image provenance through C2PA credentials or original camera source when available.',
        ],
        reportLimitations: typed.limitations,
      });
      setSavedReportId(saved.reportId);
      setAnalysisStage('');
      await refreshUserData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to analyze image.');
      setAnalysisStage('');
    } finally {
      setLoading(false);
    }
  };

  const forensics = result?.mlAnalysis?.forensic_indicators ?? null;
  const statusBadgeText = liveStatus?.statusLabel || 'Detector Not Connected';

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-white tracking-tight">Deepfake Image Detector</h1>
        <p className="text-sm text-slate-400 mt-1">
          Upload an image for magic-byte validation, SHA-256 fingerprinting, Python/FastAPI forensic
          analysis, optional PyTorch model scoring, and preliminary Gemini visual observations.
        </p>
      </div>

      {/* Live detector connection & honesty notice */}
      <div className="bg-[#0a1222] border border-amber-800/60 rounded-lg p-4 flex items-start justify-between gap-4">
        <div className="flex items-start gap-3 min-w-0">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="text-sm text-amber-100/90 space-y-1">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <p className="font-medium">PyTorch ML Detector Status</p>
              <span
                className={`text-xs font-medium ${
                  liveStatus?.modelLoaded ? 'text-emerald-400' : 'text-amber-300'
                }`}
              >
                {statusBadgeText}
                {liveStatus?.modelVersion ? ` (${liveStatus.modelVersion})` : ''}
              </span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              {liveStatus?.message ||
                'Detector Not Connected. When no dedicated Python/PyTorch checkpoint is configured, this tool never generates fake confidence scores.'}
              {geminiMissing && (
                <>
                  {' '}Preliminary Gemini notes are paused until{' '}
                  <span className="font-mono text-slate-100">GEMINI_API_KEY</span> is configured.
                </>
              )}
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={() => void fetchDetectorStatus()}
          disabled={statusLoading}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white border border-[#243859] rounded-md whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${statusLoading ? 'animate-spin' : ''}`} />
          <span>Check</span>
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <ScannerCardEntry
          active={loading}
          className="lg:col-span-5 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-5"
        >
          <label
            htmlFor="image-upload"
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            className={`flex flex-col items-center justify-center border border-dashed rounded-lg p-8 text-center cursor-pointer transition-colors bg-[#070e1c] ${
              isDragging ? 'border-blue-400 bg-blue-950/20' : 'border-[#2a4066] hover:border-blue-500'
            }`}
          >
            <Upload className="w-7 h-7 text-blue-400 mb-3" />
            <p className="text-sm font-medium text-white">Drop an image here or click to select</p>
            <p className="text-xs text-slate-400 mt-1">JPEG, PNG, or WebP · Max 10 MB</p>
            <input
              id="image-upload"
              type="file"
              accept="image/jpeg,image/png,image/webp"
              onChange={handleFileChange}
              className="sr-only"
            />
          </label>

          {previewUrl && file && (
            <div className="space-y-3">
              <div className="relative rounded-md overflow-hidden border border-[#1e304d] bg-[#050a14] aspect-video flex items-center justify-center">
                <img src={previewUrl} alt="Selected preview" className="max-h-full max-w-full object-contain" />
                <ForensicScanSweep active={loading} />
              </div>
              <div className="text-xs text-slate-400 flex items-center justify-between gap-2 font-mono">
                <span className="truncate">{file.name}</span>
                <span className="whitespace-nowrap">{(file.size / 1024).toFixed(1)} KB</span>
              </div>
            </div>
          )}

          {loading && (
            <div className="space-y-2 bg-[#070e1c] border border-[#1e304d] rounded-md p-3.5">
              <div className="flex items-center justify-between text-xs text-slate-300">
                <span>{analysisStage || 'Processing...'}</span>
                <span className="font-mono tabular-nums">{uploadPercent}%</span>
              </div>
              <div className="w-full h-1.5 bg-[#122038] rounded-full overflow-hidden">
                <div
                  className="h-full bg-blue-500 transition-all duration-150"
                  style={{ width: `${uploadPercent}%` }}
                />
              </div>
            </div>
          )}

          {error && (
            <div className="p-3 bg-red-950/40 border border-red-800/70 rounded-md text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            type="button"
            disabled={!file || loading}
            onClick={handleAnalyze}
            className="w-full py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md transition-colors cursor-pointer"
          >
            {loading ? 'Analyzing Image...' : 'Run Forensic Inspection'}
          </button>
        </ScannerCardEntry>

        <div className="lg:col-span-7 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6">
          {!result ? (
            <div className="h-full min-h-[300px] flex flex-col items-center justify-center text-center text-slate-400 p-6">
              <FileImage className="w-9 h-9 text-slate-600 mb-3" />
              <p className="text-sm text-slate-300 font-medium">No forensic report yet</p>
              <p className="text-xs text-slate-500 mt-1 max-w-sm">
                Upload an image to inspect its SHA-256 fingerprint, measurable forensic metrics,
                PyTorch detector availability, and preliminary visual observations.
              </p>
            </div>
          ) : (
            <div className="space-y-6">
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-[#16243d]">
                <div>
                  <h2 className="text-lg font-semibold text-white">Forensic Inspection Report</h2>
                  <p className="text-xs text-slate-400 mt-0.5 font-mono">
                    {result.fileName} · {result.mimeType} · {(result.fileSize / 1024).toFixed(1)} KB
                  </p>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <RiskLabel level={result.riskLevel} />
                  {onExplainInAssistant && (
                    <button
                      type="button"
                      onClick={() =>
                        onExplainInAssistant({
                          title: `Image Forensics — ${result.fileName}`,
                          context: `Scan Type: Deepfake Image Detector\nFile: ${result.fileName} (${result.mimeType}, ${((result.fileSize || 0) / 1024).toFixed(1)} KB)\nSHA-256: ${result.sha256}\nDetector Status: ${result.detectorStatus || 'not_configured'}\nModel Version: ${result.modelVersion || 'none'}\nConfidence Score: ${typeof result.confidenceScore === 'number' && Number.isFinite(result.confidenceScore) ? result.confidenceScore : 'null (unavailable)'}\nML Status: ${result.mlStatusMessage}\nPreliminary Gemini Visual Notes: ${result.preliminaryObservations}`,
                        })
                      }
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#0f1a2e] hover:bg-[#16243d] border border-[#243859] text-blue-300 rounded-md whitespace-nowrap cursor-pointer"
                    >
                      <BotMessageSquare className="w-3.5 h-3.5" />
                      <span>Explain in AI Assistant</span>
                    </button>
                  )}
                </div>
              </div>

              <div className="space-y-1">
                <p className="text-xs text-slate-400">SHA-256 Fingerprint</p>
                <p className="text-xs font-mono text-blue-300 bg-[#050a14] border border-[#16243d] rounded px-3 py-2 break-all">
                  {result.sha256}
                </p>
              </div>

              {/* Section A: Verified ML Detector Result */}
              <div className="bg-[#070e1c] border border-amber-800/50 rounded-md p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-semibold text-white">
                    Section A — Verified Python/PyTorch ML Detector
                  </p>
                  <span
                    className={`text-xs font-medium ${
                      result.detectorStatus === 'ready' ? 'text-emerald-400' : 'text-amber-300'
                    }`}
                  >
                    {result.detectorStatus === 'ready'
                      ? 'Model Ready'
                      : result.mlDetectorConnected
                        ? 'Model Not Configured'
                        : 'Detector Not Connected'}
                  </span>
                </div>
                <p className="text-xs font-medium text-amber-200">{result.mlStatusMessage}</p>
                <p className="text-xs text-slate-300 leading-relaxed">{result.mlDetailMessage}</p>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2 text-xs">
                  <div className="bg-[#050a14] border border-[#16243d] rounded px-3 py-2">
                    <span className="text-slate-500 block">detector_status</span>
                    <span className="font-mono text-slate-200">{result.detectorStatus}</span>
                  </div>
                  <div className="bg-[#050a14] border border-[#16243d] rounded px-3 py-2">
                    <span className="text-slate-500 block">model_version</span>
                    <span className="font-mono text-slate-200">{result.modelVersion || 'none'}</span>
                  </div>
                  <div className="bg-[#050a14] border border-[#16243d] rounded px-3 py-2">
                    <span className="text-slate-500 block">confidence_score</span>
                    <span className="font-mono text-slate-200">
                      {typeof result.confidenceScore === 'number' &&
                      Number.isFinite(result.confidenceScore)
                        ? result.confidenceScore.toFixed(4)
                        : 'null (unavailable)'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Section B: Measurable Image Forensics (from Python FastAPI service) */}
              {forensics && (
                <div className="bg-[#070e1c] border border-[#1e304d] rounded-md p-4 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-xs font-semibold text-white">
                      Section B — Measurable Image Forensics (Python Service)
                    </p>
                    <span className="text-xs text-slate-400">Preliminary metrics only</span>
                  </div>
                  {result.mlAnalysis?.analysis_id && (
                    <p className="text-[11px] font-mono text-slate-400">
                      Analysis ID: <span className="text-slate-200">{result.mlAnalysis.analysis_id}</span>
                    </p>
                  )}
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5 text-xs">
                    <div className="bg-[#050a14] border border-[#16243d] rounded p-2.5">
                      <span className="text-slate-500 block">Dimensions</span>
                      <span className="font-mono text-slate-200">
                        {forensics.metadata.width} × {forensics.metadata.height}
                      </span>
                    </div>
                    <div className="bg-[#050a14] border border-[#16243d] rounded p-2.5">
                      <span className="text-slate-500 block">EXIF Tags</span>
                      <span className="font-mono text-slate-200">
                        {forensics.metadata.has_exif ? forensics.metadata.exif_tag_count : 'None'}
                      </span>
                    </div>
                    <div className="bg-[#050a14] border border-[#16243d] rounded p-2.5">
                      <span className="text-slate-500 block">Bits / Pixel</span>
                      <span className="font-mono text-slate-200">
                        {forensics.compression.bits_per_pixel}
                      </span>
                    </div>
                    <div className="bg-[#050a14] border border-[#16243d] rounded p-2.5">
                      <span className="text-slate-500 block">Sharpness (Laplacian)</span>
                      <span className="font-mono text-slate-200">
                        {forensics.artifacts.laplacian_sharpness}
                      </span>
                    </div>
                    <div className="bg-[#050a14] border border-[#16243d] rounded p-2.5">
                      <span className="text-slate-500 block">High-Freq FFT Ratio</span>
                      <span className="font-mono text-slate-200">
                        {forensics.artifacts.high_frequency_energy_ratio}
                      </span>
                    </div>
                    <div className="bg-[#050a14] border border-[#16243d] rounded p-2.5">
                      <span className="text-slate-500 block">Noise Sigma</span>
                      <span className="font-mono text-slate-200">
                        {forensics.artifacts.noise_sigma_estimate}
                      </span>
                    </div>
                    <div className="bg-[#050a14] border border-[#16243d] rounded p-2.5">
                      <span className="text-slate-500 block">Faces Detected</span>
                      <span className="font-mono text-slate-200">
                        {forensics.face_regions.face_detector_available
                          ? forensics.face_regions.detected_face_count
                          : 'Unavailable'}
                      </span>
                    </div>
                    <div className="bg-[#050a14] border border-[#16243d] rounded p-2.5">
                      <span className="text-slate-500 block">File Integrity</span>
                      <span className="font-mono text-slate-200">
                        {forensics.integrity.full_decode_passed &&
                        forensics.integrity.decompression_guard_passed
                          ? 'Passed'
                          : 'Review'}
                      </span>
                    </div>
                    <div className="bg-[#050a14] border border-[#16243d] rounded p-2.5">
                      <span className="text-slate-500 block">ICC Profile</span>
                      <span className="font-mono text-slate-200">
                        {forensics.metadata.has_icc_profile ? 'Present' : 'Absent'}
                      </span>
                    </div>
                  </div>
                  {forensics.metadata.exif_software_hint && (
                    <p className="text-xs text-slate-300">
                      EXIF Software Tag:{' '}
                      <span className="font-mono text-slate-200">
                        {forensics.metadata.exif_software_hint}
                      </span>
                    </p>
                  )}
                  {forensics.compression.ela_mean_diff !== null && (
                    <p className="text-xs text-slate-300 leading-relaxed">
                      JPEG ELA (q=90): mean={forensics.compression.ela_mean_diff}, std=
                      {forensics.compression.ela_std_diff}, max={forensics.compression.ela_max_diff}.{' '}
                      {forensics.compression.ela_summary}
                    </p>
                  )}
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {forensics.classification_note}
                  </p>
                </div>
              )}

              {/* Section C: Preliminary Gemini Visual Observations */}
              <div className="bg-[#070e1c] border border-[#1e304d] rounded-md p-4 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs font-semibold text-white">
                    {forensics ? 'Section C' : 'Section B'} — Preliminary Gemini Visual Observations
                  </p>
                  <span className="text-xs text-blue-300">Non-definitive AI notes</span>
                </div>
                <p className="text-sm text-slate-300 leading-relaxed">
                  {result.preliminaryObservations}
                </p>

                {result.visualIndicators.length > 0 && (
                  <div className="space-y-2">
                    <p className="text-xs font-medium text-slate-200">Observable Visual Notes</p>
                    <div className="divide-y divide-[#16243d] border border-[#16243d] rounded-md bg-[#050a14]">
                      {result.visualIndicators.map((ind, idx) => (
                        <div key={idx} className="p-3.5 text-xs space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-slate-100">{ind.label}</span>
                            <span className="text-slate-400 capitalize">{ind.severity}</span>
                          </div>
                          <p className="text-slate-400 leading-relaxed">{ind.detail}</p>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div className="pt-3 border-t border-[#16243d] text-xs text-slate-400 space-y-2.5">
                {result.mlAnalysis && result.mlAnalysis.recommendations.length > 0 && (
                  <div className="space-y-1">
                    <p className="font-medium text-slate-200">Recommendations</p>
                    <ul className="space-y-1 text-slate-300">
                      {result.mlAnalysis.recommendations.map((rec, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <span className="text-blue-400">•</span>
                          <span>{rec}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
                <p className="leading-relaxed">{result.limitations}</p>
                {savedReportId && (
                  <p className="text-emerald-400 pt-1">
                    Saved to your scan history and exportable from Reports.
                  </p>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      <ModelCalibrationWidget
        modality="image"
        liveImageStatus={liveStatus}
        latestInference={
          result
            ? {
                executed: Boolean(result.mlAnalysis?.model_inference?.executed),
                rawLogit: result.mlAnalysis?.model_inference?.raw_logit ?? null,
                calibratedProbability:
                  result.mlAnalysis?.model_inference?.calibrated_probability ?? null,
                calibrationMethod: result.mlAnalysis?.model_inference?.calibration_method ?? null,
                thresholdNote: result.mlAnalysis?.model_inference?.threshold_note ?? null,
                confidenceScore: result.confidenceScore,
                modelVersion: result.modelVersion,
              }
            : null
        }
      />
    </div>
  );
}
