import fs from 'fs';
import path from 'path';
import type {
  ImageDetectorLiveStatus,
  ImageMlAnalysisPayload,
  IntegrationConfigStatus,
  IntegrationStatusState,
  ProviderHealthStatus,
} from '../shared/types.ts';
import { isGeminiConfigured } from './gemini.ts';
import { getMlClientConfig, mlServiceClient } from './mlClient.ts';

export interface DeepfakeImageDetectorAdapter {
  readonly connected: boolean;
  readonly statusState: IntegrationStatusState;
  readonly providerName: string;
  readonly statusMessage: string;
  checkStatus(): Promise<ImageDetectorLiveStatus>;
  analyzeImage(input: {
    buffer: Buffer;
    mimeType: string;
    fileName: string;
    sha256: string;
  }): Promise<{
    connected: boolean;
    detectorStatus: ImageDetectorLiveStatus['detectorStatus'];
    modelVersion: string | null;
    confidenceScore: number | null;
    message: string;
    mlAnalysis: ImageMlAnalysisPayload | null;
  }>;
}

export interface DeepfakeVideoDetectorAdapter {
  readonly connected: boolean;
  readonly statusState: IntegrationStatusState;
  readonly providerName: string;
  readonly statusMessage: string;
  unavailableCapabilities: string[];
  analyzeVideo(input: {
    fileName: string;
    mimeType: string;
    fileSize: number;
    sha256: string;
  }): Promise<{
    connected: boolean;
    message: string;
    unavailableCapabilities: string[];
  }>;
}

export interface ThreatIntelProviderAdapter {
  readonly connected: boolean;
  readonly statusState: IntegrationStatusState;
  readonly providerName: string;
  readonly statusMessage: string;
  lookupUrlReputation(hostname: string): Promise<{
    connected: boolean;
    verified: boolean;
    summary: string;
  }>;
}

export interface PaymentProviderAdapter {
  readonly connected: boolean;
  readonly statusState: IntegrationStatusState;
  readonly providerName: string;
  readonly statusMessage: string;
}

function isValidHttpUrl(value: string): boolean {
  if (!value) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function isFirebaseConfigPresent(): boolean {
  if ((process.env.FIREBASE_PROJECT_ID || '').trim()) return true;
  try {
    const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(configPath)) return false;
    const parsed = JSON.parse(fs.readFileSync(configPath, 'utf-8')) as { projectId?: string };
    return Boolean(parsed.projectId && parsed.projectId.trim().length > 0);
  } catch {
    return false;
  }
}

export function hasCustomAdminEmails(): boolean {
  return Boolean((process.env.ADMIN_EMAILS || '').trim());
}

export function getImageDetectorAdapter(): DeepfakeImageDetectorAdapter {
  const config = getMlClientConfig();
  const statusState: IntegrationStatusState = config.configured
    ? 'configured'
    : (process.env.DEEPFAKE_IMAGE_DETECTOR_URL || '').trim() || config.hasApiKey
      ? 'partial'
      : 'not_configured';

  return {
    connected: config.configured,
    statusState,
    providerName: config.configured ? 'Python/FastAPI PyTorch Image Detector' : 'Unconnected ML Adapter',
    statusMessage: config.statusMessage,
    checkStatus: () => mlServiceClient.getDetectorStatus(),
    analyzeImage: ({ buffer, mimeType, fileName }) =>
      mlServiceClient.detectImage({ buffer, mimeType, fileName }),
  };
}

export function getVideoDetectorAdapter(): DeepfakeVideoDetectorAdapter {
  const endpoint = (process.env.DEEPFAKE_VIDEO_DETECTOR_URL || '').trim();
  const apiKey = (process.env.DEEPFAKE_VIDEO_DETECTOR_KEY || '').trim();
  const hasValidEndpoint = isValidHttpUrl(endpoint);
  const statusState: IntegrationStatusState = hasValidEndpoint
    ? 'configured'
    : endpoint || apiKey
      ? 'partial'
      : 'not_configured';

  const unavailableCapabilities = [
    'FFmpeg frame extraction and keyframe sampling',
    'OpenCV facial landmark & optical-flow tracking',
    'PyTorch temporal deepfake classification (CNN/Transformer)',
    'Lip-sync and audio-visual coherence verification',
    'Frame-by-frame manipulation probability timeline',
  ];

  return {
    connected: hasValidEndpoint,
    statusState,
    providerName: hasValidEndpoint ? 'External Python/OpenCV/FFmpeg Video Service' : 'Unconnected Video ML Adapter',
    statusMessage: hasValidEndpoint
      ? 'External video forensic endpoint configured.'
      : endpoint
        ? 'Detector Not Connected — Invalid video service URL format'
        : apiKey
          ? 'Detector Not Connected — Video service URL missing'
          : 'Detector Not Connected',
    unavailableCapabilities,
    async analyzeVideo() {
      return {
        connected: false,
        message: hasValidEndpoint
          ? 'External video service endpoint declared, awaiting authenticated worker integration. No frame-level scores generated.'
          : endpoint
            ? 'DEEPFAKE_VIDEO_DETECTOR_URL is set but is not a valid HTTP/HTTPS URL. Video ML analysis is disabled.'
            : apiKey
              ? 'DEEPFAKE_VIDEO_DETECTOR_KEY is set without DEEPFAKE_VIDEO_DETECTOR_URL. Video ML analysis is disabled.'
              : 'Detector Not Connected. Connect an optional Python/OpenCV/FFmpeg and PyTorch video service via DEEPFAKE_VIDEO_DETECTOR_URL to enable frame extraction and temporal analysis.',
        unavailableCapabilities,
      };
    },
  };
}

export function getThreatIntelAdapter(): ThreatIntelProviderAdapter {
  const endpoint = (process.env.THREAT_INTEL_PROVIDER_URL || '').trim();
  const apiKey = (process.env.THREAT_INTEL_API_KEY || '').trim();
  const hasValidEndpoint = isValidHttpUrl(endpoint);
  const hasKey = Boolean(apiKey && apiKey !== 'MY_THREAT_INTEL_API_KEY');
  const connected = hasValidEndpoint && hasKey;
  const partial = !connected && Boolean(endpoint || apiKey);
  const statusState: IntegrationStatusState = connected
    ? 'configured'
    : partial
      ? 'partial'
      : 'not_configured';

  return {
    connected,
    statusState,
    providerName: connected ? 'Configured External Threat Intel API' : 'Threat Intelligence Adapter (Unconnected)',
    statusMessage: connected
      ? 'External threat intelligence provider configured.'
      : partial
        ? 'Live threat intelligence disabled: both a valid provider URL and API key are required. No fabricated threat results are generated.'
        : 'Live threat intelligence is disabled (optional integration not configured). Results reflect static lexical triage only.',
    async lookupUrlReputation() {
      if (!connected) {
        return {
          connected: false,
          verified: false,
          summary:
            'Live threat intelligence is not connected. No external reputation lookup was performed and no URL is verified safe.',
        };
      }
      return {
        connected: true,
        verified: false,
        summary:
          'External threat intelligence credentials are configured, awaiting provider-specific query mapping. Never fetches submitted URLs directly.',
      };
    },
  };
}

export function getPaymentProviderAdapter(): PaymentProviderAdapter {
  const secretKey = (process.env.PAYMENT_PROVIDER_SECRET_KEY || '').trim();
  const webhookSecret = (process.env.PAYMENT_PROVIDER_WEBHOOK_SECRET || '').trim();
  const hasKey = Boolean(secretKey && secretKey !== 'MY_PAYMENT_SECRET_KEY');
  const hasWebhook = Boolean(webhookSecret && webhookSecret !== 'MY_WEBHOOK_SECRET');
  const connected = hasKey && hasWebhook;
  const partial = !connected && Boolean(hasKey || hasWebhook);
  const statusState: IntegrationStatusState = connected
    ? 'configured'
    : partial
      ? 'partial'
      : 'not_configured';

  return {
    connected,
    statusState,
    providerName: connected ? 'Configured Payment Provider' : 'Payment Provider Interface (Disabled)',
    statusMessage: connected
      ? 'Payment provider keys configured. Verify webhook handler binding before enabling live billing.'
      : partial
        ? 'Billing disabled: both secret key and webhook signing secret are required. No payments are processed or simulated.'
        : 'Payment functionality is disabled during development (optional keys not configured). No payments are processed or simulated.',
  };
}

export function getProviderHealth(): ProviderHealthStatus {
  return {
    geminiConfigured: isGeminiConfigured(),
    imageDetectorConnected: getImageDetectorAdapter().connected,
    videoDetectorConnected: getVideoDetectorAdapter().connected,
    threatIntelConnected: getThreatIntelAdapter().connected,
    paymentProviderConnected: getPaymentProviderAdapter().connected,
    adminAuthConfigured: isFirebaseConfigPresent(),
    checkedAt: new Date().toISOString(),
  };
}

/**
 * Returns integration configuration indicators for the verified Admin Settings page.
 * Never returns secret values, API keys, endpoints, or ADMIN_EMAILS contents.
 */
export function getAdminIntegrationStatuses(): IntegrationConfigStatus[] {
  const geminiReady = isGeminiConfigured();
  const imageAdapter = getImageDetectorAdapter();
  const videoAdapter = getVideoDetectorAdapter();
  const threatAdapter = getThreatIntelAdapter();
  const paymentAdapter = getPaymentProviderAdapter();
  const firebaseReady = isFirebaseConfigPresent();
  const extraAdmins = hasCustomAdminEmails();

  return [
    {
      id: 'gemini_ai',
      label: 'Gemini AI Analysis',
      scope: 'Phishing text triage, AI Security Assistant, preliminary image notes',
      envVarHint: 'GEMINI_API_KEY',
      status: geminiReady ? 'configured' : 'not_configured',
      required: false,
      details: geminiReady
        ? 'Configured server-side. AI-assisted features are active.'
        : 'Missing. Non-AI features continue working; AI endpoints show a configuration notice.',
    },
    {
      id: 'threat_intel',
      label: 'Live Threat Intelligence',
      scope: 'External domain/IOC reputation lookups',
      envVarHint: 'THREAT_INTEL_PROVIDER_URL · THREAT_INTEL_API_KEY',
      status: threatAdapter.statusState,
      required: false,
      details: threatAdapter.statusMessage,
    },
    {
      id: 'deepfake_image_ml',
      label: 'Deepfake Image ML Service',
      scope: 'Calibrated Python/PyTorch image authenticity detection',
      envVarHint: 'DEEPFAKE_IMAGE_DETECTOR_URL · DEEPFAKE_IMAGE_DETECTOR_KEY',
      status: imageAdapter.statusState,
      required: false,
      details: imageAdapter.connected
        ? 'Endpoint format validated; mutual auth forwarding pending.'
        : imageAdapter.statusMessage,
    },
    {
      id: 'deepfake_video_ml',
      label: 'Deepfake Video ML Service',
      scope: 'FFmpeg/OpenCV/PyTorch frame-by-frame temporal detection',
      envVarHint: 'DEEPFAKE_VIDEO_DETECTOR_URL · DEEPFAKE_VIDEO_DETECTOR_KEY',
      status: videoAdapter.statusState,
      required: false,
      details: videoAdapter.connected
        ? 'Endpoint format validated; worker dispatch pending.'
        : videoAdapter.statusMessage,
    },
    {
      id: 'payment_provider',
      label: 'Payment Processing',
      scope: 'Pro and Business plan billing & upgrades',
      envVarHint: 'PAYMENT_PROVIDER_SECRET_KEY · PAYMENT_PROVIDER_WEBHOOK_SECRET',
      status: paymentAdapter.statusState,
      required: false,
      details: paymentAdapter.statusMessage,
    },
    {
      id: 'firebase_core',
      label: 'Firebase Auth & Firestore',
      scope: 'Authentication, user isolation, persistent scans & reports',
      envVarHint: 'firebase-applet-config.json / FIREBASE_PROJECT_ID',
      status: firebaseReady ? 'configured' : 'not_configured',
      required: true,
      details: firebaseReady
        ? 'Project configuration detected for token verification.'
        : 'Missing Firebase project config. Authenticated API verification will be unavailable.',
    },
    {
      id: 'admin_authorization',
      label: 'Server-Side Admin Authorization',
      scope: 'Verified role checks for admin routes',
      envVarHint: 'ADMIN_EMAILS (server-only, never exposed)',
      status: extraAdmins ? 'configured' : 'partial',
      required: false,
      details: extraAdmins
        ? 'Server-side admin allowlist is configured. Values are never sent to clients.'
        : 'Using default verified operator rule only. Optional ADMIN_EMAILS env var is unset.',
    },
  ];
}
