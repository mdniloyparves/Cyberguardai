import React, { useState } from 'react';
import { AlertTriangle, Film, Upload } from 'lucide-react';
import { FIELD_LIMITS } from '../../shared/types';
import { ModelCalibrationWidget } from '../components/ModelCalibrationWidget';
import { ScannerCardEntry } from '../components/MotionGraphics';
import { useAuth } from '../contexts/AuthContext';
import { assertScanQuotaAvailable, createScanRecordAndDetail } from '../services/firestoreService';

interface VideoScanResponse {
  fileName: string;
  mimeType: string;
  fileSize: number;
  sha256: string;
  mlDetectorConnected: boolean;
  mlStatusMessage: string;
  mlDetailMessage: string;
  unavailableCapabilities: string[];
}

interface LocalVideoMeta {
  durationSeconds: number;
  width: number;
  height: number;
}

const ALLOWED_TYPES = ['video/mp4', 'video/webm', 'video/quicktime'];

export function DeepfakeVideoPage() {
  const { user, getIdToken, refreshUserData, providerHealth } = useAuth();
  const [file, setFile] = useState<File | null>(null);
  const [videoMeta, setVideoMeta] = useState<LocalVideoMeta | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<VideoScanResponse | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setError(null);
    setResult(null);
    setVideoMeta(null);
    setSavedNotice(false);
    const chosen = e.target.files?.[0];
    if (!chosen) return;

    if (!ALLOWED_TYPES.includes(chosen.type)) {
      setError('Unsupported video format. Upload MP4, WebM, or QuickTime (MOV).');
      return;
    }
    if (chosen.size > FIELD_LIMITS.MAX_VIDEO_BYTES) {
      setError('Video exceeds the 50 MB upload limit.');
      return;
    }

    setFile(chosen);
    const objUrl = URL.createObjectURL(chosen);
    const el = document.createElement('video');
    el.preload = 'metadata';
    el.onloadedmetadata = () => {
      setVideoMeta({
        durationSeconds: Number.isFinite(el.duration) ? Math.round(el.duration * 10) / 10 : 0,
        width: el.videoWidth || 0,
        height: el.videoHeight || 0,
      });
      URL.revokeObjectURL(objUrl);
    };
    el.onerror = () => {
      URL.revokeObjectURL(objUrl);
    };
    el.src = objUrl;
  };

  const handleAnalyze = async () => {
    if (!file || !user) return;
    setLoading(true);
    setError(null);
    setSavedNotice(false);

    try {
      await assertScanQuotaAvailable(user.uid);
      const token = await getIdToken();
      const formData = new FormData();
      formData.append('video', file);

      const res = await fetch('/api/scan/deepfake-video', {
        method: 'POST',
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        body: formData,
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'Video validation failed.');
      }

      const typed = data as VideoScanResponse;
      setResult(typed);

      await createScanRecordAndDetail({
        ownerId: user.uid,
        actorEmail: user.email || '',
        scanType: 'deepfake_video',
        targetLabel: typed.fileName,
        riskLevel: 'inconclusive',
        engineStatus: 'detector_unavailable',
        summary: `${typed.mlStatusMessage}. Metadata verified (${(typed.fileSize / (1024 * 1024)).toFixed(2)} MB); frame-level ML analysis requires Python/OpenCV/FFmpeg/PyTorch worker.`,
        detailCollection: 'video_analyses',
        detailPayload: {
          fileName: typed.fileName,
          mimeType: typed.mimeType,
          fileSize: typed.fileSize,
          sha256: typed.sha256,
          durationSeconds: videoMeta?.durationSeconds ?? 0,
          width: videoMeta?.width ?? 0,
          height: videoMeta?.height ?? 0,
          mlDetectorConnected: typed.mlDetectorConnected,
          mlStatusMessage: typed.mlStatusMessage,
          unavailableCapabilities: typed.unavailableCapabilities,
        },
        reportTitle: `Video Metadata & Adapter Check — ${typed.fileName}`,
        reportFindings: typed.unavailableCapabilities.map((c) => `Pending external service: ${c}`),
        reportRecommendations: [
          'Deploy a Python/OpenCV/FFmpeg and PyTorch video analysis microservice and set DEEPFAKE_VIDEO_DETECTOR_URL.',
          'Preserve the SHA-256 hash below for chain-of-custody verification.',
        ],
        reportLimitations: typed.mlDetailMessage,
      });
      setSavedNotice(true);
      await refreshUserData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to process video.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold text-white tracking-tight">Deepfake Video Detector</h1>
        <p className="text-sm text-slate-400 mt-1">
          Validate video uploads, inspect technical metadata, compute SHA-256 hashes, and route
          jobs to a modular Python/OpenCV/FFmpeg + PyTorch pipeline.
        </p>
      </div>

      <div className="bg-[#0a1222] border border-amber-800/60 rounded-lg p-4 flex items-start gap-3">
        <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
        <div className="text-xs text-slate-300 leading-relaxed space-y-1">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <p className="text-sm font-medium text-amber-200">Frame-by-Frame ML Service Required</p>
            {providerHealth !== null && !providerHealth.videoDetectorConnected && (
              <span className="text-xs font-medium text-amber-300">Detector Not Connected</span>
            )}
          </div>
          <p>
            FFmpeg keyframe extraction, OpenCV facial tracking, and PyTorch temporal analysis run
            on an external worker service. When unconfigured, this module displays{' '}
            <span className="font-medium text-amber-300">“Detector Not Connected”</span> and validates
            file metadata and hashes honestly without generating fake frame manipulation scores.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <ScannerCardEntry
          active={loading}
          className="lg:col-span-5 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-5"
        >
          <label
            htmlFor="video-upload"
            className="flex flex-col items-center justify-center border border-dashed border-[#2a4066] hover:border-blue-500 rounded-lg p-8 text-center cursor-pointer transition-colors bg-[#070e1c]"
          >
            <Upload className="w-7 h-7 text-blue-400 mb-3" />
            <p className="text-sm font-medium text-white">Select a video file</p>
            <p className="text-xs text-slate-400 mt-1">MP4, WebM, or MOV · Max 50 MB</p>
            <input
              id="video-upload"
              type="file"
              accept="video/mp4,video/webm,video/quicktime"
              onChange={handleFileChange}
              className="sr-only"
            />
          </label>

          {file && (
            <div className="bg-[#050a14] border border-[#16243d] rounded-md p-4 space-y-2 text-xs">
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">File</span>
                <span className="text-slate-200 font-mono truncate">{file.name}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Size</span>
                <span className="text-slate-200 font-mono tabular-nums">
                  {(file.size / (1024 * 1024)).toFixed(2)} MB
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">MIME</span>
                <span className="text-slate-200 font-mono">{file.type}</span>
              </div>
              {videoMeta && (
                <>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Duration</span>
                    <span className="text-slate-200 font-mono tabular-nums">
                      {videoMeta.durationSeconds}s
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span className="text-slate-400">Resolution</span>
                    <span className="text-slate-200 font-mono tabular-nums">
                      {videoMeta.width} × {videoMeta.height}
                    </span>
                  </div>
                </>
              )}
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
            className="w-full py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-md cursor-pointer"
          >
            {loading ? 'Verifying Signature & Hashing...' : 'Verify Metadata & Check Pipeline'}
          </button>
        </ScannerCardEntry>

        <div className="lg:col-span-7 bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6">
          {!result ? (
            <div className="h-full min-h-[280px] flex flex-col items-center justify-center text-center text-slate-400 p-6">
              <Film className="w-9 h-9 text-slate-600 mb-3" />
              <p className="text-sm text-slate-300 font-medium">Awaiting video upload</p>
              <p className="text-xs text-slate-500 mt-1 max-w-sm">
                Uploaded videos are checked in memory for container signature integrity and
                fingerprinted with SHA-256 without writing files to public storage.
              </p>
            </div>
          ) : (
            <div className="space-y-6">
              <div className="pb-4 border-b border-[#16243d]">
                <h2 className="text-lg font-semibold text-white">Video Forensic Status</h2>
                <p className="text-xs text-slate-400 font-mono mt-0.5">{result.fileName}</p>
              </div>

              <div className="space-y-1">
                <p className="text-xs text-slate-400">SHA-256 Fingerprint</p>
                <p className="text-xs font-mono text-blue-300 bg-[#050a14] border border-[#16243d] rounded px-3 py-2 break-all">
                  {result.sha256}
                </p>
              </div>

              <div className="bg-[#070e1c] border border-amber-800/50 rounded-md p-4 space-y-1">
                <p className="text-xs font-semibold text-amber-300">{result.mlStatusMessage}</p>
                <p className="text-xs text-slate-300 leading-relaxed">{result.mlDetailMessage}</p>
              </div>

              <div className="space-y-2">
                <p className="text-sm font-medium text-white">Capabilities Currently Unavailable</p>
                <ul className="space-y-2 text-xs text-slate-300 bg-[#050a14] border border-[#16243d] rounded-md p-4">
                  {result.unavailableCapabilities.map((item) => (
                    <li key={item} className="flex items-start gap-2">
                      <span className="text-slate-500">•</span>
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {savedNotice && (
                <p className="text-xs text-emerald-400">
                  Metadata record saved to history and Reports.
                </p>
              )}
            </div>
          )}
        </div>
      </div>

      <ModelCalibrationWidget modality="video" />
    </div>
  );
}
