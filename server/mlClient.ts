import type {
  ImageDetectorLiveStatus,
  ImageMlAnalysisPayload,
  ModelRegistryEntryView,
  ModelsCatalogResponse,
  ModelsStatusResponse,
} from '../shared/types.ts';

export interface MlClientConfig {
  configured: boolean;
  validUrl: boolean;
  endpoint: string;
  hasApiKey: boolean;
  statusMessage: string;
}

export interface MlHealthCheckResult {
  reachable: boolean;
  ok: boolean;
  detectorStatus: ImageDetectorLiveStatus['detectorStatus'];
  modelVersion: string | null;
  message: string;
}

export interface MlDetectResult {
  connected: boolean;
  detectorStatus: ImageDetectorLiveStatus['detectorStatus'];
  modelVersion: string | null;
  confidenceScore: number | null;
  message: string;
  mlAnalysis: ImageMlAnalysisPayload | null;
}

const HEALTH_TIMEOUT_MS = 5000;
const STATUS_TIMEOUT_MS = 5000;
const DETECT_TIMEOUT_MS = 25000;

function isValidHttpUrl(value: string): boolean {
  if (!value) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function getMlClientConfig(): MlClientConfig {
  const rawEndpoint = (process.env.DEEPFAKE_IMAGE_DETECTOR_URL || '').trim();
  const endpoint = rawEndpoint.replace(/\/+$/, '');
  const apiKey = (process.env.DEEPFAKE_IMAGE_DETECTOR_KEY || '').trim();
  const validUrl = isValidHttpUrl(endpoint);

  if (!validUrl) {
    return {
      configured: false,
      validUrl: false,
      endpoint: '',
      hasApiKey: Boolean(apiKey),
      statusMessage: rawEndpoint
        ? 'Detector Not Connected — Invalid detector URL format'
        : apiKey
          ? 'Detector Not Connected — Detector URL missing'
          : 'Detector Not Connected',
    };
  }

  return {
    configured: true,
    validUrl: true,
    endpoint,
    hasApiKey: Boolean(apiKey),
    statusMessage: 'External Python/FastAPI detector endpoint configured.',
  };
}

function getAuthHeaders(): Record<string, string> {
  const apiKey = (process.env.DEEPFAKE_IMAGE_DETECTOR_KEY || '').trim();
  return apiKey ? { 'X-ML-Service-Key': apiKey } : {};
}

function isAllowedStatus(value: unknown): value is ImageDetectorLiveStatus['detectorStatus'] {
  return (
    value === 'not_configured' ||
    value === 'ready' ||
    value === 'checkpoint_error' ||
    value === 'inference_error' ||
    value === 'unreachable'
  );
}

function safeDetailMessage(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  return raw.trim().slice(0, 240);
}

function sanitizeConfidenceScore(
  detectorStatus: ImageDetectorLiveStatus['detectorStatus'],
  rawScore: unknown,
): number | null {
  if (detectorStatus !== 'ready') return null;
  if (typeof rawScore !== 'number' || !Number.isFinite(rawScore)) return null;
  if (rawScore < 0 || rawScore > 1) return null;
  return rawScore;
}

/**
 * Authenticated server-side client for the private CyberGuard AI Python FastAPI ML service.
 * Credentials are read strictly from server environment variables and never logged or leaked.
 * Redirects are rejected (`redirect: 'error'`) so service keys cannot leak to unexpected hosts.
 */
export const mlServiceClient = {
  async checkHealth(): Promise<MlHealthCheckResult> {
    const config = getMlClientConfig();
    if (!config.configured) {
      return {
        reachable: false,
        ok: false,
        detectorStatus: 'not_configured',
        modelVersion: null,
        message: config.statusMessage,
      };
    }

    try {
      const res = await fetch(`${config.endpoint}/health`, {
        method: 'GET',
        redirect: 'error',
        signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS),
      });
      if (!res.ok) {
        return {
          reachable: false,
          ok: false,
          detectorStatus: 'unreachable',
          modelVersion: null,
          message: `ML service health check returned HTTP ${res.status}.`,
        };
      }
      const data = (await res.json()) as {
        ok?: boolean;
        detector_status?: unknown;
        model_version?: unknown;
      };
      const detectorStatus = isAllowedStatus(data.detector_status)
        ? data.detector_status
        : 'not_configured';
      return {
        reachable: true,
        ok: Boolean(data.ok),
        detectorStatus,
        modelVersion: typeof data.model_version === 'string' ? data.model_version : null,
        message: 'Python ML service responded to health check.',
      };
    } catch (err) {
      const isTimeout = err instanceof Error && err.name === 'TimeoutError';
      return {
        reachable: false,
        ok: false,
        detectorStatus: 'unreachable',
        modelVersion: null,
        message: isTimeout
          ? 'Python ML service health check timed out.'
          : 'Configured Python ML service could not be reached.',
      };
    }
  },

  async getDetectorStatus(): Promise<ImageDetectorLiveStatus> {
    const config = getMlClientConfig();
    if (!config.configured) {
      const rawUrl = (process.env.DEEPFAKE_IMAGE_DETECTOR_URL || '').trim();
      return {
        serviceConfigured: false,
        serviceReachable: false,
        detectorStatus: 'not_configured',
        modelLoaded: false,
        modelVersion: null,
        calibrationEnabled: false,
        statusLabel: 'Detector Not Connected',
        message: rawUrl
          ? 'DEEPFAKE_IMAGE_DETECTOR_URL is invalid. Expected an HTTP/HTTPS base URL.'
          : config.hasApiKey
            ? 'DEEPFAKE_IMAGE_DETECTOR_KEY is set without DEEPFAKE_IMAGE_DETECTOR_URL.'
            : 'Detector Not Connected. Set DEEPFAKE_IMAGE_DETECTOR_URL (and DEEPFAKE_IMAGE_DETECTOR_KEY) to connect the Python FastAPI ML service.',
        productionReady: false,
      };
    }

    try {
      const res = await fetch(`${config.endpoint}/api/v1/detector/status`, {
        method: 'GET',
        headers: getAuthHeaders(),
        redirect: 'error',
        signal: AbortSignal.timeout(STATUS_TIMEOUT_MS),
      });

      if (!res.ok) {
        const message =
          res.status === 401 || res.status === 403
            ? 'Authentication rejected by ML service. Verify DEEPFAKE_IMAGE_DETECTOR_KEY matches ML_SERVICE_API_KEY.'
            : res.status === 503
              ? 'ML service authentication is not configured on the Python server (ML_SERVICE_API_KEY).'
              : `ML service returned HTTP ${res.status}.`;
        return {
          serviceConfigured: true,
          serviceReachable: false,
          detectorStatus: 'unreachable',
          modelLoaded: false,
          modelVersion: null,
          calibrationEnabled: false,
          statusLabel: 'Detector Not Connected',
          message,
          productionReady: false,
        };
      }

      const data = (await res.json()) as {
        detector_status?: unknown;
        model_loaded?: unknown;
        model_version?: unknown;
        calibration_enabled?: unknown;
        message?: unknown;
        production_ready?: unknown;
      };
      const detectorStatus = isAllowedStatus(data.detector_status)
        ? data.detector_status
        : 'not_configured';
      const modelLoaded = Boolean(data.model_loaded && detectorStatus === 'ready');

      return {
        serviceConfigured: true,
        serviceReachable: true,
        detectorStatus,
        modelLoaded,
        modelVersion: typeof data.model_version === 'string' ? data.model_version : null,
        calibrationEnabled: Boolean(data.calibration_enabled),
        statusLabel: modelLoaded ? 'Model Ready' : 'Forensics Connected — Model Not Configured',
        message: safeDetailMessage(data.message, 'Python ML service connected.'),
        productionReady: Boolean(data.production_ready),
      };
    } catch (err) {
      const isTimeout = err instanceof Error && err.name === 'TimeoutError';
      return {
        serviceConfigured: true,
        serviceReachable: false,
        detectorStatus: 'unreachable',
        modelLoaded: false,
        modelVersion: null,
        calibrationEnabled: false,
        statusLabel: 'Detector Not Connected',
        message: isTimeout
          ? 'Configured Python ML service timed out. No scores are fabricated.'
          : 'Configured Python ML service could not be reached. No scores are fabricated.',
        productionReady: false,
      };
    }
  },

  async detectImage(input: {
    buffer: Buffer;
    mimeType: string;
    fileName: string;
  }): Promise<MlDetectResult> {
    const config = getMlClientConfig();
    if (!config.configured) {
      const rawUrl = (process.env.DEEPFAKE_IMAGE_DETECTOR_URL || '').trim();
      return {
        connected: false,
        detectorStatus: 'not_configured',
        modelVersion: null,
        confidenceScore: null,
        mlAnalysis: null,
        message: rawUrl
          ? 'DEEPFAKE_IMAGE_DETECTOR_URL is set but is not a valid HTTP/HTTPS URL. Automatic ML inference is disabled.'
          : config.hasApiKey
            ? 'DEEPFAKE_IMAGE_DETECTOR_KEY is set without DEEPFAKE_IMAGE_DETECTOR_URL. Automatic ML inference is disabled.'
            : 'Detector Not Connected. Configure optional DEEPFAKE_IMAGE_DETECTOR_URL to link the FastAPI Python/PyTorch service. Gemini visual observations below are preliminary only and cannot verify image authenticity.',
      };
    }

    try {
      const form = new FormData();
      const blob = new Blob([new Uint8Array(input.buffer)], { type: input.mimeType });
      form.append('file', blob, input.fileName);

      const res = await fetch(`${config.endpoint}/api/v1/detect/image`, {
        method: 'POST',
        headers: getAuthHeaders(),
        body: form,
        redirect: 'error',
        signal: AbortSignal.timeout(DETECT_TIMEOUT_MS),
      });

      if (!res.ok) {
        const errPayload = (await res.json().catch(() => ({}))) as { detail?: unknown };
        const safeDetail = safeDetailMessage(errPayload.detail, `HTTP ${res.status}`);
        return {
          connected: false,
          detectorStatus:
            res.status === 401 || res.status === 403 || res.status === 503
              ? 'unreachable'
              : 'inference_error',
          modelVersion: null,
          confidenceScore: null,
          mlAnalysis: null,
          message: `Python ML service rejected or could not complete analysis (${safeDetail}). No score was fabricated.`,
        };
      }

      const payload = (await res.json()) as ImageMlAnalysisPayload;
      const detectorStatus = isAllowedStatus(payload.detector_status)
        ? payload.detector_status
        : 'not_configured';
      const confidenceScore = sanitizeConfidenceScore(detectorStatus, payload.confidence_score);
      const modelVersion =
        typeof payload.model_version === 'string' && payload.model_version.trim()
          ? payload.model_version.trim().slice(0, 120)
          : null;

      const sanitized: ImageMlAnalysisPayload = {
        ...payload,
        detector_status: detectorStatus,
        model_version: modelVersion,
        confidence_score: confidenceScore,
      };

      return {
        connected: true,
        detectorStatus,
        modelVersion,
        confidenceScore,
        mlAnalysis: sanitized,
        message:
          detectorStatus === 'ready' && confidenceScore !== null
            ? `Calibrated PyTorch model inference completed (${modelVersion || 'unknown version'}).`
            : 'Python forensic analysis completed. No validated PyTorch checkpoint is loaded (detector_status: "not_configured"), so confidence_score is null.',
      };
    } catch (err) {
      const isTimeout = err instanceof Error && err.name === 'TimeoutError';
      return {
        connected: false,
        detectorStatus: 'unreachable',
        modelVersion: null,
        confidenceScore: null,
        mlAnalysis: null,
        message: isTimeout
          ? 'Detector Not Connected — Python ML service request timed out. No confidence scores were generated.'
          : 'Detector Not Connected — unable to reach the configured Python ML service. No confidence scores were generated.',
      };
    }
  },

  async checkDetectorHealth(): Promise<{
    serviceConnected: boolean;
    ok: boolean;
    detector_status: ImageDetectorLiveStatus['detectorStatus'];
    deployment_mode: 'commercial' | 'research';
    model_loaded: boolean;
    active_model_id: string | null;
    model_version: string | null;
    device: string;
    message: string;
    production_ready: boolean;
  }> {
    const config = getMlClientConfig();
    if (!config.configured) {
      return {
        serviceConnected: false,
        ok: false,
        detector_status: 'not_configured',
        deployment_mode: 'commercial',
        model_loaded: false,
        active_model_id: null,
        model_version: null,
        device: 'cpu',
        message: config.statusMessage,
        production_ready: false,
      };
    }

    try {
      const res = await fetch(`${config.endpoint}/api/v1/detector/health`, {
        method: 'GET',
        headers: getAuthHeaders(),
        redirect: 'error',
        signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS),
      });
      if (!res.ok) {
        return {
          serviceConnected: false,
          ok: false,
          detector_status: 'unreachable',
          deployment_mode: 'commercial',
          model_loaded: false,
          active_model_id: null,
          model_version: null,
          device: 'cpu',
          message: `ML detector health returned HTTP ${res.status}.`,
          production_ready: false,
        };
      }
      const data = (await res.json()) as Record<string, unknown>;
      return {
        serviceConnected: true,
        ok: Boolean(data.ok),
        detector_status: isAllowedStatus(data.detector_status)
          ? data.detector_status
          : 'not_configured',
        deployment_mode: data.deployment_mode === 'research' ? 'research' : 'commercial',
        model_loaded: Boolean(data.model_loaded),
        active_model_id: typeof data.active_model_id === 'string' ? data.active_model_id : null,
        model_version: typeof data.model_version === 'string' ? data.model_version : null,
        device: typeof data.device === 'string' ? data.device : 'cpu',
        message: safeDetailMessage(data.message, 'Connected.'),
        production_ready: Boolean(data.production_ready),
      };
    } catch {
      return {
        serviceConnected: false,
        ok: false,
        detector_status: 'unreachable',
        deployment_mode: 'commercial',
        model_loaded: false,
        active_model_id: null,
        model_version: null,
        device: 'cpu',
        message: 'Detector Not Connected — unable to reach Python ML service health endpoint.',
        production_ready: false,
      };
    }
  },

  async listModels(): Promise<ModelsCatalogResponse> {
    const config = getMlClientConfig();
    if (!config.configured) {
      return {
        serviceConnected: false,
        deployment_mode: 'commercial',
        detector_status: 'not_configured',
        active_model_id: null,
        message:
          'Detector Not Connected. Set DEEPFAKE_IMAGE_DETECTOR_URL and DEEPFAKE_IMAGE_DETECTOR_KEY to query the live Python model registry.',
        models: [],
      };
    }

    try {
      const res = await fetch(`${config.endpoint}/api/v1/models`, {
        method: 'GET',
        headers: getAuthHeaders(),
        redirect: 'error',
        signal: AbortSignal.timeout(STATUS_TIMEOUT_MS),
      });
      if (!res.ok) {
        return {
          serviceConnected: false,
          deployment_mode: 'commercial',
          detector_status: 'unreachable',
          active_model_id: null,
          message: `Python ML service rejected model listing (HTTP ${res.status}).`,
          models: [],
        };
      }
      const data = (await res.json()) as {
        deployment_mode?: unknown;
        detector_status?: unknown;
        active_model_id?: unknown;
        models?: ModelRegistryEntryView[];
      };
      return {
        serviceConnected: true,
        deployment_mode: data.deployment_mode === 'research' ? 'research' : 'commercial',
        detector_status: isAllowedStatus(data.detector_status)
          ? data.detector_status
          : 'not_configured',
        active_model_id: typeof data.active_model_id === 'string' ? data.active_model_id : null,
        message: 'Live model registry loaded from Python ML service.',
        models: Array.isArray(data.models) ? data.models : [],
      };
    } catch {
      return {
        serviceConnected: false,
        deployment_mode: 'commercial',
        detector_status: 'unreachable',
        active_model_id: null,
        message: 'Detector Not Connected — unable to reach Python ML model registry.',
        models: [],
      };
    }
  },

  async getModelsStatus(): Promise<ModelsStatusResponse> {
    const config = getMlClientConfig();
    if (!config.configured) {
      return {
        serviceConnected: false,
        detector_status: 'not_configured',
        deployment_mode: 'commercial',
        device: 'cpu',
        model_loaded: false,
        active_model: null,
        message: config.statusMessage,
        registered_count: 0,
        require_checkpoint_checksum: true,
        production_ready: false,
      };
    }

    try {
      const res = await fetch(`${config.endpoint}/api/v1/models/status`, {
        method: 'GET',
        headers: getAuthHeaders(),
        redirect: 'error',
        signal: AbortSignal.timeout(STATUS_TIMEOUT_MS),
      });
      if (!res.ok) {
        return {
          serviceConnected: false,
          detector_status: 'unreachable',
          deployment_mode: 'commercial',
          device: 'cpu',
          model_loaded: false,
          active_model: null,
          message: `Python ML service rejected model status check (HTTP ${res.status}).`,
          registered_count: 0,
          require_checkpoint_checksum: true,
          production_ready: false,
        };
      }
      const data = (await res.json()) as Record<string, unknown>;
      return {
        serviceConnected: true,
        detector_status: isAllowedStatus(data.detector_status)
          ? data.detector_status
          : 'not_configured',
        deployment_mode: data.deployment_mode === 'research' ? 'research' : 'commercial',
        device: typeof data.device === 'string' ? data.device : 'cpu',
        model_loaded: Boolean(data.model_loaded),
        active_model: (data.active_model as ModelRegistryEntryView | null) || null,
        message: safeDetailMessage(data.message, 'Model status retrieved.'),
        registered_count: typeof data.registered_count === 'number' ? data.registered_count : 0,
        require_checkpoint_checksum: Boolean(data.require_checkpoint_checksum),
        manifest_warnings: Array.isArray(data.manifest_warnings)
          ? data.manifest_warnings.filter((w): w is string => typeof w === 'string').slice(0, 25)
          : [],
        production_ready: Boolean(data.production_ready),
      };
    } catch {
      return {
        serviceConnected: false,
        detector_status: 'unreachable',
        deployment_mode: 'commercial',
        device: 'cpu',
        model_loaded: false,
        active_model: null,
        message: 'Detector Not Connected — unable to reach Python ML model status endpoint.',
        registered_count: 0,
        require_checkpoint_checksum: true,
        manifest_warnings: [],
        production_ready: false,
      };
    }
  },

  async validateManifest(payload: Record<string, unknown>): Promise<Record<string, unknown> | null> {
    const config = getMlClientConfig();
    if (!config.configured) return null;
    try {
      const res = await fetch(`${config.endpoint}/api/v1/models/validate-manifest`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getAuthHeaders(),
        },
        body: JSON.stringify(payload),
        redirect: 'error',
        signal: AbortSignal.timeout(STATUS_TIMEOUT_MS),
      });
      if (!res.ok) return null;
      return (await res.json()) as Record<string, unknown>;
    } catch {
      return null;
    }
  },

  async activateModel(
    modelId: string,
    deploymentMode?: 'commercial' | 'research',
  ): Promise<{
    httpStatus: number;
    activated: boolean;
    detector_status: ImageDetectorLiveStatus['detectorStatus'];
    message: string;
    model: ModelRegistryEntryView | null;
  }> {
    const config = getMlClientConfig();
    if (!config.configured) {
      return {
        httpStatus: 503,
        activated: false,
        detector_status: 'not_configured',
        message:
          'Detector Not Connected. Configure DEEPFAKE_IMAGE_DETECTOR_URL and DEEPFAKE_IMAGE_DETECTOR_KEY before activating a model.',
        model: null,
      };
    }

    try {
      const res = await fetch(`${config.endpoint}/api/v1/models/activate`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...getAuthHeaders(),
        },
        body: JSON.stringify({
          model_id: modelId,
          ...(deploymentMode ? { deployment_mode: deploymentMode } : {}),
        }),
        redirect: 'error',
        signal: AbortSignal.timeout(15000),
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      return {
        httpStatus: res.status,
        activated: Boolean(res.ok && data.activated),
        detector_status: isAllowedStatus(data.detector_status)
          ? data.detector_status
          : 'not_configured',
        message: safeDetailMessage(
          data.message || data.detail,
          res.ok ? 'Model activation completed.' : `Activation denied (HTTP ${res.status}).`,
        ),
        model: (data.model as ModelRegistryEntryView | null) || null,
      };
    } catch {
      return {
        httpStatus: 502,
        activated: false,
        detector_status: 'unreachable',
        message: 'Detector Not Connected — unable to reach Python ML service during activation.',
        model: null,
      };
    }
  },
};
