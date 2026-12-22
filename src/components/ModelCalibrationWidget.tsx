import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BarChart3,
  Info,
  RefreshCw,
  SlidersHorizontal,
} from 'lucide-react';
import {
  Bar,
  CartesianGrid,
  ComposedChart,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  DetectorCalibrationSummary,
  ImageDetectorLiveStatus,
  ModelEvaluationMetricsView,
} from '../../shared/types';
import { useAuth } from '../contexts/AuthContext';

export interface LatestInferenceReadout {
  executed: boolean;
  rawLogit?: number | null;
  calibratedProbability?: number | null;
  calibrationMethod?: string | null;
  thresholdNote?: string | null;
  confidenceScore?: number | null;
  modelVersion?: string | null;
}

interface ModelCalibrationWidgetProps {
  modality: 'image' | 'video';
  liveImageStatus?: ImageDetectorLiveStatus | null;
  latestInference?: LatestInferenceReadout | null;
}

type WidgetTab = 'overview' | 'curve' | 'threshold' | 'provenance';
type ViewMode = 'live' | 'preview';
type CurveSubView = 'reliability' | 'bins' | 'roc';

interface CalibrationBin {
  binLabel: string;
  midpoint: number;
  meanPredicted: number;
  observedPositive: number;
  perfect: number;
  sampleCount: number;
}

interface RocPoint {
  fpr: number;
  tpr: number;
  baseline: number;
  threshold: number;
}

interface MatrixStats {
  threshold: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  total: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
  fnr: number;
  accuracy: number;
  youdenJ: number;
}

function fmtNum(value: number | null | undefined, digits = 4): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return 'N/A';
  return value.toFixed(digits);
}

function fmtPct(value: number | null | undefined, digits = 1): string {
  if (typeof value !== 'number' || !Number.isFinite(value)) return 'N/A';
  return `${(value * 100).toFixed(digits)}%`;
}

// Normal CDF approximation (Abramowitz & Stegun) for deterministic reference demo preview
function normalCdf(x: number): number {
  const t = 1 / (1 + 0.2316419 * Math.abs(x));
  const d = 0.3989423 * Math.exp((-x * x) / 2);
  const prob =
    d *
    t *
    (0.3193815 +
      t * (-0.3565638 + t * (1.781478 + t * (-1.821256 + t * 1.330274))));
  return x > 0 ? 1 - prob : prob;
}

// Illustrative score distributions used strictly in "Simulated Reference Preview (Demo Only)" mode
function getPreviewParams(modality: 'image' | 'video') {
  if (modality === 'video') {
    return {
      positives: 600,
      negatives: 600,
      muPos: 1.05,
      sigmaPos: 0.78,
      muNeg: -1.05,
      sigmaNeg: 0.76,
      ece: 0.0412,
      brier: 0.0894,
      rocAuc: 0.9412,
      calibrationMethod: 'Temperature Scaling (T = 1.24)',
      bins: [
        { binLabel: '0.0–0.1', midpoint: 0.05, meanPredicted: 0.05, observedPositive: 0.04, perfect: 0.05, sampleCount: 168 },
        { binLabel: '0.1–0.2', midpoint: 0.15, meanPredicted: 0.15, observedPositive: 0.12, perfect: 0.15, sampleCount: 152 },
        { binLabel: '0.2–0.3', midpoint: 0.25, meanPredicted: 0.25, observedPositive: 0.21, perfect: 0.25, sampleCount: 118 },
        { binLabel: '0.3–0.4', midpoint: 0.35, meanPredicted: 0.35, observedPositive: 0.33, perfect: 0.35, sampleCount: 84 },
        { binLabel: '0.4–0.5', midpoint: 0.45, meanPredicted: 0.45, observedPositive: 0.49, perfect: 0.45, sampleCount: 74 },
        { binLabel: '0.5–0.6', midpoint: 0.55, meanPredicted: 0.55, observedPositive: 0.58, perfect: 0.55, sampleCount: 79 },
        { binLabel: '0.6–0.7', midpoint: 0.65, meanPredicted: 0.65, observedPositive: 0.69, perfect: 0.65, sampleCount: 92 },
        { binLabel: '0.7–0.8', midpoint: 0.75, meanPredicted: 0.75, observedPositive: 0.79, perfect: 0.75, sampleCount: 121 },
        { binLabel: '0.8–0.9', midpoint: 0.85, meanPredicted: 0.85, observedPositive: 0.89, perfect: 0.85, sampleCount: 146 },
        { binLabel: '0.9–1.0', midpoint: 0.95, meanPredicted: 0.95, observedPositive: 0.96, perfect: 0.95, sampleCount: 166 },
      ] as CalibrationBin[],
    };
  }
  return {
    positives: 1000,
    negatives: 1000,
    muPos: 1.25,
    sigmaPos: 0.72,
    muNeg: -1.25,
    sigmaNeg: 0.74,
    ece: 0.0284,
    brier: 0.0641,
    rocAuc: 0.9648,
    calibrationMethod: 'Temperature Scaling (T = 1.18)',
    bins: [
      { binLabel: '0.0–0.1', midpoint: 0.05, meanPredicted: 0.05, observedPositive: 0.03, perfect: 0.05, sampleCount: 312 },
      { binLabel: '0.1–0.2', midpoint: 0.15, meanPredicted: 0.15, observedPositive: 0.13, perfect: 0.15, sampleCount: 248 },
      { binLabel: '0.2–0.3', midpoint: 0.25, meanPredicted: 0.25, observedPositive: 0.22, perfect: 0.25, sampleCount: 164 },
      { binLabel: '0.3–0.4', midpoint: 0.35, meanPredicted: 0.35, observedPositive: 0.34, perfect: 0.35, sampleCount: 132 },
      { binLabel: '0.4–0.5', midpoint: 0.45, meanPredicted: 0.45, observedPositive: 0.48, perfect: 0.45, sampleCount: 120 },
      { binLabel: '0.5–0.6', midpoint: 0.55, meanPredicted: 0.55, observedPositive: 0.57, perfect: 0.55, sampleCount: 118 },
      { binLabel: '0.6–0.7', midpoint: 0.65, meanPredicted: 0.65, observedPositive: 0.68, perfect: 0.65, sampleCount: 144 },
      { binLabel: '0.7–0.8', midpoint: 0.75, meanPredicted: 0.75, observedPositive: 0.77, perfect: 0.75, sampleCount: 186 },
      { binLabel: '0.8–0.9', midpoint: 0.85, meanPredicted: 0.85, observedPositive: 0.88, perfect: 0.85, sampleCount: 264 },
      { binLabel: '0.9–1.0', midpoint: 0.95, meanPredicted: 0.95, observedPositive: 0.97, perfect: 0.95, sampleCount: 312 },
    ] as CalibrationBin[],
  };
}

function computePreviewMatrix(modality: 'image' | 'video', threshold: number): MatrixStats {
  const params = getPreviewParams(modality);
  const clamped = Math.min(0.95, Math.max(0.05, threshold));
  const logit = Math.log(clamped / (1 - clamped));

  const tpr = 1 - normalCdf((logit - params.muPos) / params.sigmaPos);
  const fpr = 1 - normalCdf((logit - params.muNeg) / params.sigmaNeg);

  const tp = Math.round(params.positives * tpr);
  const fn = params.positives - tp;
  const fp = Math.round(params.negatives * fpr);
  const tn = params.negatives - fp;
  const total = tp + fp + fn + tn;

  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fnr = 1 - recall;
  const accuracy = total > 0 ? (tp + tn) / total : 0;

  return {
    threshold: clamped,
    tp,
    fp,
    fn,
    tn,
    total,
    precision,
    recall,
    f1,
    fpr,
    fnr,
    accuracy,
    youdenJ: recall - fpr,
  };
}

function computePreviewRoc(modality: 'image' | 'video'): RocPoint[] {
  const points: RocPoint[] = [];
  for (let i = 0; i <= 20; i += 1) {
    const threshold = 0.05 + i * 0.045;
    const stats = computePreviewMatrix(modality, threshold);
    points.push({
      fpr: Number(stats.fpr.toFixed(4)),
      tpr: Number(stats.recall.toFixed(4)),
      baseline: Number(stats.fpr.toFixed(4)),
      threshold: Number(threshold.toFixed(2)),
    });
  }
  return points.sort((a, b) => a.fpr - b.fpr);
}

function deriveMatrixFromLiveEvaluation(evaluation: ModelEvaluationMetricsView): MatrixStats {
  const pos = Math.max(0, Math.round(evaluation.positive_count || 0));
  const neg = Math.max(0, Math.round(evaluation.negative_count || 0));
  const fp = Math.round(neg * Math.min(1, Math.max(0, evaluation.false_positive_rate || 0)));
  const tn = Math.max(0, neg - fp);
  const fn = Math.round(pos * Math.min(1, Math.max(0, evaluation.false_negative_rate || 0)));
  const tp = Math.max(0, pos - fn);
  const total = tp + fp + fn + tn;
  const accuracy = total > 0 ? (tp + tn) / total : 0;
  const fpr = typeof evaluation.false_positive_rate === 'number' ? evaluation.false_positive_rate : 0;
  const recall = typeof evaluation.recall === 'number' ? evaluation.recall : 0;

  return {
    threshold: evaluation.threshold,
    tp,
    fp,
    fn,
    tn,
    total,
    precision: evaluation.precision,
    recall,
    f1: evaluation.f1_score,
    fpr,
    fnr: evaluation.false_negative_rate,
    accuracy,
    youdenJ: recall - fpr,
  };
}

function formatDetectorLabel(status?: string): string {
  switch (status) {
    case 'ready':
      return 'Model Ready';
    case 'checkpoint_error':
      return 'Checkpoint Error';
    case 'inference_error':
      return 'Inference Error';
    case 'unreachable':
      return 'Service Unreachable';
    default:
      return 'Detector Not Connected';
  }
}

export function ModelCalibrationWidget({
  modality,
  liveImageStatus,
  latestInference,
}: ModelCalibrationWidgetProps) {
  const { user, getIdToken } = useAuth();
  const [activeTab, setActiveTab] = useState<WidgetTab>('overview');
  const [viewMode, setViewMode] = useState<ViewMode>('live');
  const [curveSubView, setCurveSubView] = useState<CurveSubView>('reliability');
  const [previewThreshold, setPreviewThreshold] = useState<number>(0.5);

  const [summary, setSummary] = useState<DetectorCalibrationSummary | null>(null);
  const [loading, setLoading] = useState(false);
  const [fetchError, setFetchError] = useState<string | null>(null);

  const fetchCalibration = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setFetchError(null);
    try {
      const token = await getIdToken();
      const res = await fetch(`/api/scan/detector-calibration?modality=${modality}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: string };
        throw new Error(body.error || `Failed to load calibration status (HTTP ${res.status}).`);
      }
      const data = (await res.json()) as DetectorCalibrationSummary;
      setSummary(data);
    } catch (err) {
      setFetchError(
        err instanceof Error ? err.message : 'Unable to fetch detector calibration metadata.',
      );
    } finally {
      setLoading(false);
    }
  }, [user, getIdToken, modality]);

  useEffect(() => {
    void fetchCalibration();
  }, [fetchCalibration]);

  const isPreview = viewMode === 'preview';
  const liveEval = summary?.evaluation ?? null;

  const previewParams = useMemo(() => getPreviewParams(modality), [modality]);
  const previewRoc = useMemo(() => computePreviewRoc(modality), [modality]);
  const activeMatrix = useMemo<MatrixStats | null>(() => {
    if (isPreview) return computePreviewMatrix(modality, previewThreshold);
    if (liveEval) return deriveMatrixFromLiveEvaluation(liveEval);
    return null;
  }, [isPreview, modality, previewThreshold, liveEval]);

  const effectiveDetectorStatus =
    modality === 'image' && liveImageStatus?.detectorStatus
      ? liveImageStatus.detectorStatus
      : summary?.detectorStatus ?? 'not_configured';
  const effectiveModelLoaded =
    modality === 'image' && liveImageStatus ? liveImageStatus.modelLoaded : summary?.modelLoaded ?? false;
  const effectiveVersion =
    summary?.modelVersion ??
    (modality === 'image' ? liveImageStatus?.modelVersion ?? null : null);

  const statusText = isPreview
    ? 'Simulated Reference Preview (Demo Only)'
    : formatDetectorLabel(effectiveDetectorStatus);

  const metricCards = isPreview && activeMatrix
    ? [
        { label: 'ROC-AUC', value: fmtNum(previewParams.rocAuc), hint: 'Simulated rank separation' },
        { label: 'Precision', value: fmtNum(activeMatrix.precision), hint: `At threshold ${fmtNum(activeMatrix.threshold, 2)}` },
        { label: 'Recall (TPR)', value: fmtNum(activeMatrix.recall), hint: 'Sensitivity on positives' },
        { label: 'F1 Score', value: fmtNum(activeMatrix.f1), hint: 'Harmonic mean of P & R' },
        { label: 'False Positive Rate', value: fmtPct(activeMatrix.fpr), hint: 'Authentic flagged synthetic' },
        { label: 'False Negative Rate', value: fmtPct(activeMatrix.fnr), hint: 'Synthetic missed as real' },
      ]
    : [
        {
          label: 'ROC-AUC',
          value: liveEval ? fmtNum(liveEval.roc_auc) : 'N/A',
          hint: liveEval ? liveEval.dataset_name : 'Not Evaluated',
        },
        {
          label: 'Precision',
          value: liveEval ? fmtNum(liveEval.precision) : 'N/A',
          hint: liveEval ? `At threshold ${fmtNum(liveEval.threshold, 2)}` : 'Not Evaluated',
        },
        {
          label: 'Recall (TPR)',
          value: liveEval ? fmtNum(liveEval.recall) : 'N/A',
          hint: liveEval ? 'Holdout sensitivity' : 'Not Evaluated',
        },
        {
          label: 'F1 Score',
          value: liveEval ? fmtNum(liveEval.f1_score) : 'N/A',
          hint: liveEval ? 'Harmonic mean of P & R' : 'Not Evaluated',
        },
        {
          label: 'False Positive Rate',
          value: liveEval ? fmtPct(liveEval.false_positive_rate) : 'N/A',
          hint: liveEval ? 'Holdout FPR' : 'Not Evaluated',
        },
        {
          label: 'False Negative Rate',
          value: liveEval ? fmtPct(liveEval.false_negative_rate) : 'N/A',
          hint: liveEval ? 'Holdout FNR' : 'Not Evaluated',
        },
      ];

  const tabs: Array<{ id: WidgetTab; label: string }> = [
    { id: 'overview', label: 'Overview' },
    { id: 'curve', label: 'Calibration Curve' },
    { id: 'threshold', label: 'Threshold & Matrix' },
    { id: 'provenance', label: 'Provenance & Specs' },
  ];

  const hasCalibrationData = isPreview;
  const pipelineLabel = modality === 'image' ? 'Image Pipeline' : 'Video Pipeline';

  return (
    <section
      aria-label="Model Calibration and Performance Metrics"
      className="bg-[#0a1222] border border-[#1a2b47] rounded-lg overflow-hidden"
    >
      {/* Header */}
      <div className="p-5 sm:p-6 border-b border-[#16243d] space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-white tracking-tight">
              Model Calibration &amp; Performance Metrics
            </h2>
            <p className="text-xs text-slate-400">
              <span>{pipelineLabel}</span>
              <span className="mx-2 text-slate-600">·</span>
              <span
                className={
                  isPreview
                    ? 'text-amber-300 font-medium'
                    : effectiveModelLoaded
                      ? 'text-emerald-400 font-medium'
                      : 'text-amber-300 font-medium'
                }
              >
                {statusText}
              </span>
              {!isPreview && effectiveVersion && (
                <>
                  <span className="mx-2 text-slate-600">·</span>
                  <span className="font-mono text-slate-300">{effectiveVersion}</span>
                </>
              )}
              <span className="mx-2 text-slate-600">·</span>
              <span>
                {isPreview
                  ? 'Illustrative demo values'
                  : liveEval
                    ? `${liveEval.sample_count.toLocaleString()} holdout samples`
                    : 'Not Evaluated'}
              </span>
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div
              role="group"
              aria-label="Data source mode"
              className="inline-flex rounded-md border border-[#243859] bg-[#070e1c] p-0.5 text-xs"
            >
              <button
                type="button"
                onClick={() => setViewMode('live')}
                className={`px-2.5 py-1 rounded-sm transition-colors cursor-pointer whitespace-nowrap ${
                  !isPreview
                    ? 'bg-[#1a2b47] text-white font-medium'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Live Model Data
              </button>
              <button
                type="button"
                onClick={() => setViewMode('preview')}
                className={`px-2.5 py-1 rounded-sm transition-colors cursor-pointer whitespace-nowrap ${
                  isPreview
                    ? 'bg-amber-900/60 text-amber-200 font-medium'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Reference Preview (Demo Only)
              </button>
            </div>

            <button
              type="button"
              onClick={() => void fetchCalibration()}
              disabled={loading}
              aria-label="Refresh calibration metadata"
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs text-slate-300 hover:text-white border border-[#243859] rounded-md whitespace-nowrap cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        {/* Navigation tabs */}
        <div
          role="tablist"
          aria-label="Calibration breakdown sections"
          className="flex items-center gap-1 overflow-x-auto border-t border-[#16243d] pt-3 -mb-1"
        >
          {tabs.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                role="tab"
                type="button"
                aria-selected={active}
                onClick={() => setActiveTab(tab.id)}
                className={`px-3 py-1.5 text-xs rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-blue-600/20 text-blue-300 font-medium border border-blue-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Explicit Demo Only disclaimer bar */}
      {isPreview && (
        <div className="px-5 sm:px-6 py-3 bg-amber-950/30 border-b border-amber-800/50 flex items-start gap-2.5 text-xs text-amber-100/90">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <p className="leading-relaxed">
            <span className="font-semibold text-amber-200">
              Simulated Reference Preview (Demo Only).
            </span>{' '}
            These curves, ECE/Brier figures, and confusion matrix counts are mathematically
            generated examples to demonstrate how calibration and threshold tradeoffs work. They do{' '}
            <span className="font-medium text-white">not</span> represent live CyberGuard AI{' '}
            {modality} detector accuracy.
          </p>
        </div>
      )}

      {fetchError && !isPreview && (
        <div className="px-5 sm:px-6 py-3 bg-red-950/30 border-b border-red-800/50 text-xs text-red-300">
          {fetchError}
        </div>
      )}

      {/* Body */}
      <div className="p-5 sm:p-6">
        {activeTab === 'overview' && (
          <div className="space-y-6">
            {/* 6-metric hairline grid */}
            <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-x-6 gap-y-5 border-b border-[#16243d] pb-6">
              {metricCards.map((metric) => (
                <div key={metric.label} className="space-y-1 min-w-0">
                  <p className="text-[11px] uppercase tracking-wider text-slate-400 truncate">
                    {metric.label}
                  </p>
                  <p
                    className={`text-xl font-semibold font-mono tabular-nums ${
                      metric.value === 'N/A' ? 'text-slate-500' : 'text-white'
                    }`}
                  >
                    {metric.value}
                  </p>
                  <p className="text-[11px] text-slate-500 truncate">{metric.hint}</p>
                </div>
              ))}
            </div>

            {/* Calibration summary strip */}
            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4 text-xs">
              <div className="space-y-0.5">
                <span className="text-slate-500 block">Calibration Status</span>
                <span className="text-slate-200 font-medium">
                  {isPreview
                    ? 'Simulated'
                    : summary?.calibrationEnabled
                      ? 'Enabled'
                      : 'Not Calibrated'}
                </span>
              </div>
              <div className="space-y-0.5">
                <span className="text-slate-500 block">Method</span>
                <span className="text-slate-200 font-mono">
                  {isPreview
                    ? previewParams.calibrationMethod
                    : summary?.calibrationMethod || 'N/A'}
                </span>
              </div>
              <div className="space-y-0.5">
                <span className="text-slate-500 block">ECE (10-bin)</span>
                <span className="text-slate-200 font-mono tabular-nums">
                  {isPreview ? fmtNum(previewParams.ece) : 'N/A'}
                </span>
              </div>
              <div className="space-y-0.5">
                <span className="text-slate-500 block">Brier Score</span>
                <span className="text-slate-200 font-mono tabular-nums">
                  {isPreview ? fmtNum(previewParams.brier) : 'N/A'}
                </span>
              </div>
              <div className="space-y-0.5">
                <span className="text-slate-500 block">Operating Threshold</span>
                <span className="text-slate-200 font-mono tabular-nums">
                  {isPreview
                    ? fmtNum(previewThreshold, 2)
                    : liveEval
                      ? fmtNum(liveEval.threshold, 2)
                      : 'N/A'}
                </span>
              </div>
              <div className="space-y-0.5">
                <span className="text-slate-500 block">Holdout Samples</span>
                <span className="text-slate-200 font-mono tabular-nums">
                  {isPreview
                    ? (previewParams.positives + previewParams.negatives).toLocaleString()
                    : liveEval
                      ? liveEval.sample_count.toLocaleString()
                      : '0'}
                </span>
              </div>
            </div>

            {/* Honest status explanation when live data is unavailable */}
            {!isPreview && !liveEval && (
              <div className="bg-[#070e1c] border border-[#16243d] rounded-md p-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div className="flex items-start gap-2.5 text-xs text-slate-300 leading-relaxed">
                  <Info className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
                  <p>
                    {summary?.unavailableReason ||
                      'Detector Not Connected. CyberGuard AI never fabricates real benchmark accuracy, ECE, or Brier metrics.'}{' '}
                    Use the reference preview to inspect reliability curves and threshold behavior.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setViewMode('preview');
                    setActiveTab('curve');
                  }}
                  className="px-3 py-1.5 text-xs font-medium text-amber-200 bg-amber-950/40 hover:bg-amber-900/50 border border-amber-800/60 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
                >
                  Explore Reference Preview (Demo Only)
                </button>
              </div>
            )}

            {/* Latest Scan Inference Readout (Image detector after scan) */}
            {latestInference && !isPreview && (
              <div className="pt-4 border-t border-[#16243d] space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-xs font-semibold text-white">
                    Latest Scan Inference Readout
                  </h3>
                  <span className="text-xs text-slate-400">
                    {latestInference.executed ? 'Executed on ML service' : 'Inference not executed'}
                  </span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs bg-[#070e1c] border border-[#16243d] rounded-md p-3.5">
                  <div>
                    <span className="text-slate-500 block">raw_logit</span>
                    <span className="font-mono tabular-nums text-slate-200">
                      {typeof latestInference.rawLogit === 'number' &&
                      Number.isFinite(latestInference.rawLogit)
                        ? latestInference.rawLogit.toFixed(4)
                        : 'null (unavailable)'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">calibrated_probability</span>
                    <span className="font-mono tabular-nums text-slate-200">
                      {typeof latestInference.calibratedProbability === 'number' &&
                      Number.isFinite(latestInference.calibratedProbability)
                        ? latestInference.calibratedProbability.toFixed(4)
                        : 'null (unavailable)'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">confidence_score</span>
                    <span className="font-mono tabular-nums text-slate-200">
                      {typeof latestInference.confidenceScore === 'number' &&
                      Number.isFinite(latestInference.confidenceScore)
                        ? latestInference.confidenceScore.toFixed(4)
                        : 'null (unavailable)'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block">calibration_method</span>
                    <span className="font-mono text-slate-200">
                      {latestInference.calibrationMethod || 'none'}
                    </span>
                  </div>
                </div>
                {latestInference.thresholdNote && (
                  <p className="text-[11px] text-slate-400">{latestInference.thresholdNote}</p>
                )}
              </div>
            )}
          </div>
        )}

        {activeTab === 'curve' && (
          <div className="space-y-5">
            {!hasCalibrationData ? (
              <div className="min-h-[240px] flex flex-col items-center justify-center text-center bg-[#070e1c] border border-[#16243d] rounded-md p-8 space-y-3">
                <BarChart3 className="w-8 h-8 text-slate-600" />
                <div className="space-y-1 max-w-md">
                  <p className="text-sm font-medium text-slate-200">
                    No live calibration curve available
                  </p>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Per-bin reliability diagrams and ROC curves require a mounted checkpoint evaluated
                    against a labeled holdout dataset on the Python ML service.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setViewMode('preview')}
                  className="px-3 py-1.5 text-xs font-medium text-amber-200 bg-amber-950/40 hover:bg-amber-900/50 border border-amber-800/60 rounded-md cursor-pointer"
                >
                  Explore Reference Preview (Demo Only)
                </button>
              </div>
            ) : (
              <>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="text-xs text-slate-400">
                    {curveSubView === 'reliability'
                      ? 'Mean predicted probability vs empirical positive rate across 10 equal-width bins (dashed line = perfect calibration).'
                      : curveSubView === 'bins'
                        ? 'Distribution of simulated holdout predictions across probability deciles.'
                        : `Receiver Operating Characteristic curve (simulated AUC = ${fmtNum(previewParams.rocAuc)}).`}
                  </p>
                  <div
                    role="group"
                    aria-label="Chart visualization mode"
                    className="inline-flex rounded-md border border-[#243859] bg-[#070e1c] p-0.5 text-xs"
                  >
                    {(
                      [
                        { id: 'reliability', label: 'Reliability' },
                        { id: 'bins', label: 'Bin Counts' },
                        { id: 'roc', label: 'ROC Curve' },
                      ] as const
                    ).map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        onClick={() => setCurveSubView(opt.id)}
                        className={`px-2.5 py-1 rounded-sm cursor-pointer whitespace-nowrap ${
                          curveSubView === opt.id
                            ? 'bg-[#1a2b47] text-white font-medium'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="h-72 w-full bg-[#070e1c] border border-[#16243d] rounded-md p-3">
                  <ResponsiveContainer width="100%" height="100%">
                    {curveSubView === 'reliability' ? (
                      <ComposedChart
                        data={previewParams.bins}
                        margin={{ top: 10, right: 18, left: 0, bottom: 16 }}
                      >
                        <CartesianGrid stroke="#16243d" strokeDasharray="3 3" />
                        <XAxis
                          dataKey="meanPredicted"
                          type="number"
                          domain={[0, 1]}
                          tick={{ fill: '#94a3b8', fontSize: 11 }}
                          tickFormatter={(v) => Number(v).toFixed(1)}
                          label={{
                            value: 'Mean Predicted Probability',
                            position: 'insideBottom',
                            offset: -10,
                            fill: '#64748b',
                            fontSize: 11,
                          }}
                        />
                        <YAxis
                          domain={[0, 1]}
                          tick={{ fill: '#94a3b8', fontSize: 11 }}
                          tickFormatter={(v) => Number(v).toFixed(1)}
                          width={40}
                        />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#0a1222',
                            borderColor: '#243859',
                            fontSize: '12px',
                            color: '#e2e8f0',
                          }}
                          formatter={(val: unknown, name: unknown) => {
                            const num = typeof val === 'number' ? val.toFixed(3) : String(val);
                            const label =
                              name === 'observedPositive'
                                ? 'Observed Rate (Demo)'
                                : 'Perfect Calibration';
                            return [num, label];
                          }}
                          labelFormatter={(label) => `Predicted Bin: ${Number(label).toFixed(2)}`}
                        />
                        <ReferenceLine x={previewThreshold} stroke="#f59e0b" strokeDasharray="4 4" />
                        <Line
                          type="linear"
                          dataKey="perfect"
                          stroke="#475569"
                          strokeDasharray="5 5"
                          strokeWidth={1.5}
                          dot={false}
                          isAnimationActive={false}
                        />
                        <Line
                          type="monotone"
                          dataKey="observedPositive"
                          stroke="#38bdf8"
                          strokeWidth={2}
                          dot={{ r: 3.5, fill: '#38bdf8', stroke: '#070e1c', strokeWidth: 1.5 }}
                          isAnimationActive={false}
                        />
                      </ComposedChart>
                    ) : curveSubView === 'bins' ? (
                      <ComposedChart
                        data={previewParams.bins}
                        margin={{ top: 10, right: 18, left: 0, bottom: 16 }}
                      >
                        <CartesianGrid stroke="#16243d" strokeDasharray="3 3" />
                        <XAxis
                          dataKey="binLabel"
                          tick={{ fill: '#94a3b8', fontSize: 11 }}
                          label={{
                            value: 'Probability Bin',
                            position: 'insideBottom',
                            offset: -10,
                            fill: '#64748b',
                            fontSize: 11,
                          }}
                        />
                        <YAxis tick={{ fill: '#94a3b8', fontSize: 11 }} width={42} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#0a1222',
                            borderColor: '#243859',
                            fontSize: '12px',
                            color: '#e2e8f0',
                          }}
                          formatter={(val: unknown) => [String(val), 'Samples (Demo)']}
                        />
                        <Bar
                          dataKey="sampleCount"
                          fill="#2563eb"
                          radius={[3, 3, 0, 0]}
                          isAnimationActive={false}
                        />
                      </ComposedChart>
                    ) : (
                      <LineChart
                        data={previewRoc}
                        margin={{ top: 10, right: 18, left: 0, bottom: 16 }}
                      >
                        <CartesianGrid stroke="#16243d" strokeDasharray="3 3" />
                        <XAxis
                          dataKey="fpr"
                          type="number"
                          domain={[0, 1]}
                          tick={{ fill: '#94a3b8', fontSize: 11 }}
                          tickFormatter={(v) => Number(v).toFixed(1)}
                          label={{
                            value: 'False Positive Rate (FPR)',
                            position: 'insideBottom',
                            offset: -10,
                            fill: '#64748b',
                            fontSize: 11,
                          }}
                        />
                        <YAxis
                          domain={[0, 1]}
                          tick={{ fill: '#94a3b8', fontSize: 11 }}
                          tickFormatter={(v) => Number(v).toFixed(1)}
                          width={40}
                        />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#0a1222',
                            borderColor: '#243859',
                            fontSize: '12px',
                            color: '#e2e8f0',
                          }}
                          formatter={(val: unknown, name: unknown) => [
                            typeof val === 'number' ? val.toFixed(4) : String(val),
                            name === 'tpr' ? 'True Positive Rate (Demo)' : 'Random Baseline',
                          ]}
                          labelFormatter={(label) => `FPR: ${Number(label).toFixed(4)}`}
                        />
                        <Line
                          type="linear"
                          dataKey="baseline"
                          stroke="#475569"
                          strokeDasharray="5 5"
                          strokeWidth={1.5}
                          dot={false}
                          isAnimationActive={false}
                        />
                        <Line
                          type="monotone"
                          dataKey="tpr"
                          stroke="#34d399"
                          strokeWidth={2}
                          dot={false}
                          isAnimationActive={false}
                        />
                      </LineChart>
                    )}
                  </ResponsiveContainer>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                  <span>
                    Gap between cyan curve and dashed diagonal reflects miscalibration (simulated
                    ECE = <span className="font-mono text-slate-200">{fmtNum(previewParams.ece)}</span>,
                    Brier = <span className="font-mono text-slate-200">{fmtNum(previewParams.brier)}</span>).
                  </span>
                  <span className="text-amber-300">Simulated Reference Preview (Demo Only)</span>
                </div>
              </>
            )}
          </div>
        )}

        {activeTab === 'threshold' && (
          <div className="space-y-6">
            {!activeMatrix ? (
              <div className="min-h-[220px] flex flex-col items-center justify-center text-center bg-[#070e1c] border border-[#16243d] rounded-md p-8 space-y-3">
                <SlidersHorizontal className="w-8 h-8 text-slate-600" />
                <div className="space-y-1 max-w-md">
                  <p className="text-sm font-medium text-slate-200">
                    Confusion matrix not evaluated
                  </p>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Once a labeled holdout evaluation is attached to the active checkpoint, TP, FP,
                    FN, and TN counts appear here locked to the evaluated threshold.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setViewMode('preview')}
                  className="px-3 py-1.5 text-xs font-medium text-amber-200 bg-amber-950/40 hover:bg-amber-900/50 border border-amber-800/60 rounded-md cursor-pointer"
                >
                  Simulate Threshold Tradeoff (Demo Only)
                </button>
              </div>
            ) : (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                {/* Confusion Matrix */}
                <div className="lg:col-span-6 space-y-3">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-semibold text-white">Confusion Matrix</span>
                    <span className="font-mono text-slate-400 tabular-nums">
                      n = {activeMatrix.total.toLocaleString()}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-2 text-xs">
                    <div />
                    <div className="text-center text-[11px] text-slate-400 pb-1">
                      Pred: Synthetic
                    </div>
                    <div className="text-center text-[11px] text-slate-400 pb-1">
                      Pred: Authentic
                    </div>

                    <div className="flex items-center justify-end pr-2 text-[11px] text-slate-400 text-right">
                      Actual: Synthetic
                    </div>
                    <div className="bg-emerald-950/30 border border-emerald-800/50 rounded-md p-3.5 text-center space-y-0.5">
                      <span className="block text-[10px] uppercase tracking-wider text-emerald-300">
                        TP
                      </span>
                      <span className="block text-lg font-mono font-semibold tabular-nums text-white">
                        {activeMatrix.tp.toLocaleString()}
                      </span>
                      <span className="block text-[11px] font-mono tabular-nums text-slate-400">
                        {fmtPct(activeMatrix.recall)}
                      </span>
                    </div>
                    <div className="bg-red-950/25 border border-red-900/50 rounded-md p-3.5 text-center space-y-0.5">
                      <span className="block text-[10px] uppercase tracking-wider text-red-300">
                        FN
                      </span>
                      <span className="block text-lg font-mono font-semibold tabular-nums text-white">
                        {activeMatrix.fn.toLocaleString()}
                      </span>
                      <span className="block text-[11px] font-mono tabular-nums text-slate-400">
                        {fmtPct(activeMatrix.fnr)}
                      </span>
                    </div>

                    <div className="flex items-center justify-end pr-2 text-[11px] text-slate-400 text-right">
                      Actual: Authentic
                    </div>
                    <div className="bg-amber-950/25 border border-amber-900/50 rounded-md p-3.5 text-center space-y-0.5">
                      <span className="block text-[10px] uppercase tracking-wider text-amber-300">
                        FP
                      </span>
                      <span className="block text-lg font-mono font-semibold tabular-nums text-white">
                        {activeMatrix.fp.toLocaleString()}
                      </span>
                      <span className="block text-[11px] font-mono tabular-nums text-slate-400">
                        {fmtPct(activeMatrix.fpr)}
                      </span>
                    </div>
                    <div className="bg-blue-950/30 border border-blue-900/50 rounded-md p-3.5 text-center space-y-0.5">
                      <span className="block text-[10px] uppercase tracking-wider text-blue-300">
                        TN
                      </span>
                      <span className="block text-lg font-mono font-semibold tabular-nums text-white">
                        {activeMatrix.tn.toLocaleString()}
                      </span>
                      <span className="block text-[11px] font-mono tabular-nums text-slate-400">
                        {fmtPct(1 - activeMatrix.fpr)}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Threshold Slider & Derived Metrics */}
                <div className="lg:col-span-6 space-y-4">
                  <div className="bg-[#070e1c] border border-[#16243d] rounded-md p-4 space-y-3">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <label htmlFor={`threshold-slider-${modality}`} className="font-medium text-white">
                        Decision Threshold
                      </label>
                      <span className="font-mono tabular-nums text-blue-300">
                        {fmtNum(activeMatrix.threshold, 2)}
                      </span>
                    </div>
                    {isPreview ? (
                      <>
                        <input
                          id={`threshold-slider-${modality}`}
                          type="range"
                          min={0.1}
                          max={0.9}
                          step={0.05}
                          value={previewThreshold}
                          onChange={(e) => setPreviewThreshold(Number(e.target.value))}
                          className="w-full accent-blue-500 cursor-pointer"
                        />
                        <div className="flex justify-between text-[11px] text-slate-500">
                          <span>0.10 (High Recall)</span>
                          <span>0.50 (Balanced)</span>
                          <span>0.90 (Low FPR)</span>
                        </div>
                      </>
                    ) : (
                      <p className="text-[11px] text-slate-400">
                        Locked to the threshold recorded in the active holdout evaluation report.
                      </p>
                    )}
                  </div>

                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-x-4 gap-y-3 text-xs">
                    <div>
                      <span className="text-slate-500 block">Accuracy</span>
                      <span className="font-mono tabular-nums text-slate-100">
                        {fmtPct(activeMatrix.accuracy)}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500 block">Precision</span>
                      <span className="font-mono tabular-nums text-slate-100">
                        {fmtNum(activeMatrix.precision)}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500 block">Recall</span>
                      <span className="font-mono tabular-nums text-slate-100">
                        {fmtNum(activeMatrix.recall)}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500 block">F1 Score</span>
                      <span className="font-mono tabular-nums text-slate-100">
                        {fmtNum(activeMatrix.f1)}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500 block">Youden&apos;s J</span>
                      <span className="font-mono tabular-nums text-slate-100">
                        {fmtNum(activeMatrix.youdenJ)}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-500 block">FPR / FNR</span>
                      <span className="font-mono tabular-nums text-slate-100">
                        {fmtPct(activeMatrix.fpr)} / {fmtPct(activeMatrix.fnr)}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            )}

            <p className="text-xs text-slate-400 leading-relaxed pt-3 border-t border-[#16243d]">
              {modality === 'video'
                ? 'Video calibration caveat: clip-level probability depends on temporal frame-pooling strategy, face-tracking continuity, and audio-visual lip-sync drift. Thresholds should be tuned separately per compression profile.'
                : 'Image calibration caveat: spatial CNN/Transformer logits can shift under heavy JPEG recompression, social-media resizing, or unseen generative architectures. Always verify cross-dataset FPR before automated blocking.'}
            </p>
          </div>
        )}

        {activeTab === 'provenance' && (
          <div className="space-y-4">
            <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-4 text-xs">
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Pipeline Modality</dt>
                <dd className="text-slate-200 mt-0.5 capitalize">{modality} deepfake detection</dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Detector Status</dt>
                <dd className="text-slate-200 mt-0.5 font-mono">
                  {effectiveDetectorStatus}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Expected Checkpoint Format</dt>
                <dd className="text-slate-200 mt-0.5 font-mono">
                  {summary?.expectedFormat ||
                    (modality === 'video'
                      ? 'FFmpeg + OpenCV + PyTorch Temporal'
                      : 'TorchScript / SafeTensors')}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Checkpoint Verification</dt>
                <dd className="text-slate-200 mt-0.5 font-mono">
                  {summary?.checkpointStatus || 'missing'}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">License Status</dt>
                <dd className="text-slate-200 mt-0.5 font-mono">
                  {summary?.licenseStatus || 'unassigned'}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Compute Device</dt>
                <dd className="text-slate-200 mt-0.5 font-mono">
                  {summary?.device || 'unassigned'}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Preprocessing</dt>
                <dd className="text-slate-200 mt-0.5">
                  {summary?.preprocessingSummary || 'Pending checkpoint attachment'}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Calibration Method</dt>
                <dd className="text-slate-200 mt-0.5">
                  {summary?.calibrationMethod || 'Not configured'}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Holdout Dataset / Cross-Dataset</dt>
                <dd className="text-slate-200 mt-0.5">
                  {liveEval
                    ? `${liveEval.dataset_name} (${liveEval.is_cross_dataset ? 'Cross-dataset' : 'In-distribution'})`
                    : 'Not Evaluated'}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Active Model</dt>
                <dd className="text-slate-200 mt-0.5 font-mono">
                  {summary?.modelName
                    ? `${summary.modelName}${summary.modelVersion ? ` (${summary.modelVersion})` : ''}`
                    : 'none'}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Last Evaluated</dt>
                <dd className="text-slate-200 mt-0.5 font-mono tabular-nums">
                  {liveEval?.evaluated_at || 'N/A'}
                </dd>
              </div>
              <div className="border-b border-[#16243d] pb-3">
                <dt className="text-slate-500">Status Checked</dt>
                <dd className="text-slate-200 mt-0.5 font-mono tabular-nums">
                  {summary?.checkedAt ? new Date(summary.checkedAt).toLocaleTimeString() : '—'}
                </dd>
              </div>
            </dl>
            {liveEval?.notes && (
              <p className="text-xs text-slate-300 leading-relaxed">{liveEval.notes}</p>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
