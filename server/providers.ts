import fs from 'fs';
import path from 'path';
import {
  AIRTM_RECEIVER_EMAIL,
  type ImageDetectorLiveStatus,
  type ImageMlAnalysisPayload,
  type IntegrationConfigStatus,
  type IntegrationStatusState,
  type ProviderHealthStatus,
} from '../shared/types.ts';
import { isBillingWebhookConfigured } from './billing.ts';
import { getContactEnvConfig } from './contactSecurity.ts';
import { isGeminiConfigured } from './gemini.ts';
import { getMlClientConfig, mlServiceClient } from './mlClient.ts';
import { getThreatIntelProvidersStatus } from './threatIntel.ts';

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
  readonly receiverEmail: string;
  readonly verificationMode: 'manual_transaction_id';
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
  const status = getThreatIntelProvidersStatus();
  const rawEndpoint = (process.env.THREAT_INTEL_PROVIDER_URL || '').trim();
  const rawKey = (process.env.THREAT_INTEL_API_KEY || '').trim();
  const hasAnyPartial = Boolean(rawEndpoint || rawKey);
  const connected = status.anyConfigured;
  const statusState: IntegrationStatusState = connected
    ? 'configured'
    : hasAnyPartial
      ? 'partial'
      : 'not_configured';

  const activeLabels = status.providers.filter((p) => p.configured).map((p) => p.label);

  return {
    connected,
    statusState,
    providerName: connected
      ? `${activeLabels.join(', ')}`
      : 'Threat Intelligence Adapter (Unconnected)',
    statusMessage: connected
      ? `${status.configuredCount} live threat intelligence provider(s) configured: ${activeLabels.join(', ')}.`
      : hasAnyPartial
        ? 'Live threat intelligence disabled: custom provider requires a valid HTTPS URL and API key. No fabricated results are generated.'
        : 'Live threat intelligence is disabled (optional API keys not configured). Results reflect static triage only.',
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
        summary: `Connected to ${activeLabels.join(', ')}. Use /api/threat-intel/lookup for cached live lookups.`,
      };
    },
  };
}

export function getPaymentProviderAdapter(): PaymentProviderAdapter {
  const configuredEmail = (process.env.AIRTM_RECEIVER_EMAIL || AIRTM_RECEIVER_EMAIL)
    .trim()
    .toLowerCase();
  const receiverEmail =
    configuredEmail && configuredEmail.includes('@') ? configuredEmail : AIRTM_RECEIVER_EMAIL;

  return {
    connected: true,
    statusState: 'configured',
    providerName: 'Airtm',
    receiverEmail,
    verificationMode: 'manual_transaction_id',
    statusMessage: `Airtm active — send payment to ${receiverEmail} and submit your Transaction ID for verification and plan activation.`,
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
      scope: 'External URL, domain, IP, and malware hash reputation lookups',
      envVarHint: 'VIRUSTOTAL_API_KEY · GOOGLE_SAFE_BROWSING_API_KEY · ABUSEIPDB_API_KEY · URLHAUS_AUTH_KEY · MALWAREBAZAAR_AUTH_KEY',
      status: threatAdapter.statusState,
      required: false,
      details: threatAdapter.statusMessage,
    },
    {
      id: 'billing_webhook',
      label: 'Billing Webhook Signature Verification',
      scope: 'HMAC-SHA256 replay-protected payment & renewal webhooks',
      envVarHint: 'PAYMENT_PROVIDER_WEBHOOK_SECRET (min 16 chars)',
      status: isBillingWebhookConfigured() ? 'configured' : 'not_configured',
      required: false,
      details: isBillingWebhookConfigured()
        ? 'HMAC-SHA256 verification and replay protection active for /api/billing/webhook.'
        : 'Unset. /api/billing/webhook fails closed (HTTP 503) until a strong secret is configured; manual Airtm verification remains active.',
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
      label: 'Airtm Payment Gateway',
      scope: 'Pro & Business upgrades via Airtm Transaction ID verification',
      envVarHint: 'AIRTM_RECEIVER_EMAIL (manual verification)',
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
    (() => {
      const contactCfg = getContactEnvConfig();
      const partialTurnstile =
        !contactCfg.turnstileEnabled &&
        Boolean(contactCfg.turnstileSiteKey || contactCfg.turnstileSecretKey);
      return {
        id: 'contact_turnstile',
        label: 'Contact Bot Protection (Turnstile / App Check)',
        scope: 'Public contact form anti-bot & spam prevention',
        envVarHint: 'TURNSTILE_SITE_KEY · TURNSTILE_SECRET_KEY · FIREBASE_APP_CHECK_ENABLED',
        status: contactCfg.turnstileEnabled || contactCfg.appCheckEnabled
          ? 'configured'
          : partialTurnstile
            ? 'partial'
            : 'not_configured',
        required: false,
        details: contactCfg.turnstileEnabled
          ? 'Cloudflare Turnstile active with server-side verification, honeypot, timing, and duplicate checks.'
          : contactCfg.appCheckEnabled
            ? 'Firebase App Check verification active alongside honeypot, timing, and duplicate checks.'
            : 'Using server-signed challenge tokens, honeypot, rate limits, and duplicate locks. Add Turnstile keys for full CAPTCHA verification.',
      };
    })(),
    (() => {
      const contactCfg = getContactEnvConfig();
      return {
        id: 'contact_notifications',
        label: 'Contact Email Notifications',
        scope: 'Dispatched strictly after successful Firestore storage',
        envVarHint: 'RESEND_API_KEY · CONTACT_WEBHOOK_URL · CONTACT_NOTIFICATION_TO',
        status: contactCfg.notificationConfigured ? 'configured' : 'not_configured',
        required: false,
        details: contactCfg.notificationConfigured
          ? `Notifications dispatch after confirmed Firestore write to ${contactCfg.notificationTo}.`
          : 'Messages are saved to the Admin Inbox; configure RESEND_API_KEY or CONTACT_WEBHOOK_URL to send email alerts.',
      };
    })(),
  ];
}
