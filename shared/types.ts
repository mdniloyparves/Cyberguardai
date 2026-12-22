export type UserRole = 'user' | 'admin';
export type PlanId = 'free' | 'pro' | 'business';
export type ScanType = 'deepfake_image' | 'deepfake_video' | 'url_scan' | 'phishing_scan' | 'malware_scan';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical' | 'inconclusive';
export type EngineStatus = 'completed' | 'preliminary_only' | 'detector_unavailable';
export type EngineProvenance = 'validated_ml' | 'deterministic_static' | 'live_threat_intel' | 'ai_preliminary' | 'demo_static' | 'not_connected';
export type IndicatorType = 'domain' | 'ip' | 'url' | 'hash' | 'email';
export type ThreatCategory = 'phishing' | 'malware' | 'c2' | 'impersonation' | 'synthetic_media' | 'other';
export type ThreatSeverity = 'low' | 'medium' | 'high' | 'critical';
export type ThreatSourceType = 'sample' | 'user_submitted' | 'live_provider';

export const ID_PATTERN = /^[a-zA-Z0-9_-]+$/;
export const SHA256_PATTERN = /^[a-f0-9]{64}$/;
export const AIRTM_RECEIVER_EMAIL = 'mdniloyparves76@gmail.com';
export const CONTACT_EMAIL = 'growbizaiautomation@gmail.com';
export const AIRTM_TRANSACTION_ID_PATTERN = /^[a-zA-Z0-9_-]{6,64}$/;
export const FREE_TRIAL_SCAN_LIMIT = 25;

export const FIELD_LIMITS = {
  DISPLAY_NAME_MAX: 120,
  ORG_MAX: 160,
  TITLE_MAX: 120,
  TARGET_LABEL_MAX: 240,
  SUMMARY_MAX: 1200,
  FILE_NAME_MAX: 200,
  STATUS_MSG_MAX: 400,
  OBSERVATIONS_MAX: 4000,
  LIMITATIONS_MAX: 1200,
  URL_MAX: 2048,
  HOSTNAME_MAX: 255,
  EXCERPT_MAX: 4000,
  ASSESSMENT_MAX: 3000,
  IOC_VALUE_MAX: 512,
  NOTES_MAX: 1200,
  REPORT_TITLE_MAX: 200,
  REPORT_SUMMARY_MAX: 2000,
  CONTACT_NAME_MAX: 120,
  CONTACT_COMPANY_MAX: 160,
  CONTACT_MSG_MAX: 2000,
  CONTACT_ADMIN_NOTES_MAX: 1000,
  MAX_ARRAY_ITEMS: 25,
  MAX_IMAGE_BYTES: 10 * 1024 * 1024, // 10 MB
  MAX_VIDEO_BYTES: 50 * 1024 * 1024, // 50 MB
  MAX_MALWARE_FILE_BYTES: 15 * 1024 * 1024, // 15 MB
  MAX_IMAGE_DIMENSION: 8192,
  MAX_IMAGE_PIXELS: 50_000_000,
} as const;

export interface PlanDefinition {
  id: PlanId;
  name: string;
  audience: string;
  monthlyPriceDisplay: string;
  monthlyPriceUsd: number;
  monthlyScanLimit: number;
  maxUploadMb: number;
  features: string[];
  limitations: string[];
}

export const SUBSCRIPTION_PLANS: Record<PlanId, PlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free Trial',
    audience: 'One-time trial per user ID & email',
    monthlyPriceDisplay: '$0 (One-Time Trial)',
    monthlyPriceUsd: 0,
    monthlyScanLimit: 25,
    maxUploadMb: 10,
    features: [
      '25 scans one-time across URL, phishing, and media triage',
      'Basic printable and PDF forensic reports',
      'AI Security Assistant for defensive Q&A',
      'Personal scan history (up to 50 recent records)',
    ],
    limitations: [
      'Strictly one free trial per user ID and email address',
      'Repeat trials are blocked; paid upgrades require Airtm',
    ],
  },
  pro: {
    id: 'pro',
    name: 'Pro',
    audience: 'For security analysts and creators',
    monthlyPriceDisplay: '$49 / month',
    monthlyPriceUsd: 49,
    monthlyScanLimit: 500,
    maxUploadMb: 50,
    features: [
      '500 scans per month with priority Gemini triage',
      'Advanced structured PDF reports with SHA-256 hashes',
      'Persistent scan history and IOC bookmarking',
      'Custom threat intelligence adapter support',
    ],
    limitations: [
      'Single organization workspace',
      'Activated after Airtm Transaction ID verification',
    ],
  },
  business: {
    id: 'business',
    name: 'Business',
    audience: 'For enterprise SOC and trust teams',
    monthlyPriceDisplay: '$249 / month',
    monthlyPriceUsd: 249,
    monthlyScanLimit: 5000,
    maxUploadMb: 100,
    features: [
      '5,000 scans per month and multi-seat team access',
      'Modular REST API access for PyTorch & OpenCV pipelines',
      'Organization audit logs and admin console controls',
      'Executive PDF briefs and compliance documentation',
    ],
    limitations: [
      'Activated after Airtm Transaction ID verification',
    ],
  },
};

export type ContactInquiryStatus = 'new' | 'read' | 'replied' | 'archived' | 'spam';

export interface ContactSecurityConfigResponse {
  challengeToken: string;
  turnstileEnabled: boolean;
  turnstileSiteKey: string;
  appCheckEnabled: boolean;
  minSubmitMs: number;
  notificationConfigured: boolean;
}

export interface ContactValidationResponse {
  ok: true;
  inquiryId: string;
  receiptToken: string;
  contentHash: string;
  dedupKey: string;
  spamScore: number;
  sanitized: {
    name: string;
    email: string;
    company: string;
    message: string;
  };
  verificationMode: 'turnstile' | 'app_check' | 'challenge_and_honeypot';
}

export interface ContactNotifyResponse {
  ok: boolean;
  sent: boolean;
  status: 'sent' | 'provider_not_configured' | 'failed';
  channel: 'resend' | 'webhook' | 'none';
  message: string;
}

export type AirtmPaymentStatus = 'pending_verification' | 'approved' | 'rejected' | 'refunded';

export interface AirtmBillingStatus {
  paymentProviderConnected: boolean;
  providerName: string;
  receiverEmail: string;
  verificationMode: 'manual_transaction_id';
  webhookConfigured?: boolean;
  statusMessage: string;
}

export interface ThreatIntelProviderSummary {
  id: 'virustotal' | 'google_safe_browsing' | 'abuseipdb' | 'urlhaus' | 'malwarebazaar' | 'custom';
  label: string;
  configured: boolean;
  supportedTypes: IndicatorType[];
}

export interface ThreatIntelProviderResult {
  provider: ThreatIntelProviderSummary['id'];
  providerLabel: string;
  queried: boolean;
  verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown' | 'error';
  positives?: number;
  totalEngines?: number;
  confidenceScore?: number | null;
  categories: string[];
  summary: string;
  checkedAt: string;
}

export interface ThreatIntelLookupResponse {
  indicator: string;
  indicatorType: IndicatorType | 'invalid';
  liveLookupPerformed: boolean;
  cacheHit: boolean;
  cachedAt: string | null;
  ttlSeconds: number;
  overallVerdict: 'malicious' | 'suspicious' | 'clean' | 'unverified';
  providersConfigured: number;
  providersQueried: string[];
  providerResults: ThreatIntelProviderResult[];
  summary: string;
  recommendations: string[];
}

export interface MalwareStaticAnalysisResult {
  fileName: string;
  declaredMimeType: string;
  detectedFileType: string;
  extensionMismatch: boolean;
  fileSize: number;
  hashes: {
    sha256: string;
    sha1: string;
    md5: string;
  };
  entropy: number;
  highEntropyPacked: boolean;
  suspiciousStrings: string[];
  extractedUrls: string[];
  extractedIps: string[];
  riskLevel: RiskLevel;
  engineProvenance: EngineProvenance;
  indicators: IndicatorFinding[];
  threatIntel: ThreatIntelLookupResponse | null;
  aiAssessment: {
    executed: boolean;
    sourceLabel: string;
    summary: string;
  };
  recommendations: string[];
  limitations: string;
}

export interface IndicatorFinding {
  label: string;
  detail: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
}

export type IntegrationStatusState = 'configured' | 'partial' | 'not_configured';

export interface IntegrationConfigStatus {
  id: string;
  label: string;
  scope: string;
  envVarHint: string;
  status: IntegrationStatusState;
  required: boolean;
  details: string;
}

export interface ProviderHealthStatus {
  geminiConfigured: boolean;
  imageDetectorConnected: boolean;
  videoDetectorConnected: boolean;
  threatIntelConnected: boolean;
  paymentProviderConnected: boolean;
  adminAuthConfigured: boolean;
  checkedAt: string;
}

export type ImageDetectorStatusValue =
  | 'not_configured'
  | 'ready'
  | 'checkpoint_error'
  | 'inference_error'
  | 'unreachable';

export interface ImageMlForensicIndicators {
  classification_note: string;
  metadata: {
    format: string;
    mime_type: string;
    mode: string;
    width: number;
    height: number;
    megapixels: number;
    file_size_bytes: number;
    has_exif: boolean;
    exif_tag_count: number;
    exif_software_hint: string | null;
    exif_camera_hint: string | null;
    has_icc_profile: boolean;
    sha256: string;
  };
  compression: {
    bits_per_pixel: number;
    format_lossy: boolean;
    jpeg_quality_estimate_note: string;
    ela_mean_diff: number | null;
    ela_std_diff: number | null;
    ela_max_diff: number | null;
    ela_summary: string;
  };
  integrity: {
    magic_bytes_valid: boolean;
    pillow_verify_passed: boolean;
    full_decode_passed: boolean;
    truncation_detected: boolean;
    decompression_guard_passed: boolean;
  };
  face_regions: {
    face_detector_available: boolean;
    detected_face_count: number;
    bounding_boxes: Array<{ x: number; y: number; width: number; height: number }>;
    note: string;
  };
  artifacts: {
    laplacian_sharpness: number;
    high_frequency_energy_ratio: number;
    noise_sigma_estimate: number;
    channel_correlation_rg: number | null;
    channel_correlation_rb: number | null;
    channel_correlation_gb: number | null;
    aspect_ratio: number;
    summary: string;
  };
}

export interface ImageMlAnalysisPayload {
  analysis_id: string;
  detector_status: ImageDetectorStatusValue;
  model_version: string | null;
  forensic_indicators: ImageMlForensicIndicators;
  confidence_score: number | null;
  model_inference: {
    executed: boolean;
    raw_logit?: number | null;
    calibrated_probability?: number | null;
    calibration_method?: string | null;
    threshold_note?: string | null;
    details?: Record<string, unknown>;
  };
  limitations: string[];
  recommendations: string[];
}

export interface ImageDetectorLiveStatus {
  serviceConfigured: boolean;
  serviceReachable: boolean;
  detectorStatus: ImageDetectorStatusValue;
  modelLoaded: boolean;
  modelVersion: string | null;
  calibrationEnabled: boolean;
  statusLabel: string;
  message: string;
  productionReady: boolean;
}

export type ModelLicenseStatus = 'commercial_allowed' | 'research_only' | 'license_unclear';

export interface ModelEvaluationMetricsView {
  dataset_name: string;
  is_cross_dataset: boolean;
  sample_count: number;
  positive_count: number;
  negative_count: number;
  threshold: number;
  roc_auc: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  false_negative_rate: number;
  evaluated_at: string;
  notes?: string;
}

export interface DetectorCalibrationSummary {
  modality: 'image' | 'video';
  serviceConnected: boolean;
  detectorStatus: ImageDetectorStatusValue;
  modelLoaded: boolean;
  modelName: string | null;
  modelVersion: string | null;
  calibrationEnabled: boolean;
  calibrationMethod: string | null;
  expectedFormat: string;
  checkpointStatus: string;
  licenseStatus: ModelLicenseStatus | null;
  device: string;
  preprocessingSummary: string;
  evaluation: ModelEvaluationMetricsView | null;
  unavailableReason: string | null;
  checkedAt: string;
}

export interface ModelRegistryEntryView {
  model_id: string;
  adapter_type: string;
  name: string;
  version: string;
  description: string;
  preferred_format: 'torchscript' | 'safetensors';
  checkpoint_status: string;
  actual_sha256: string | null;
  expected_sha256: string;
  compatibility_status: 'untested' | 'compatible' | 'incompatible';
  compatibility_note: string;
  provenance: {
    source_repository: string;
    reference_benchmark: string;
    training_datasets_note: string;
    license_name: string;
    license_url: string | null;
    license_status: ModelLicenseStatus;
    license_notes: string;
  };
  preprocessing: {
    color_space: string;
    input_width: number;
    input_height: number;
    mean: number[];
    std: number[];
  };
  evaluation: ModelEvaluationMetricsView | null;
  active: boolean;
  commercial_activation_allowed: boolean;
  commercial_block_reason: string | null;
}

export interface ModelsCatalogResponse {
  serviceConnected: boolean;
  deployment_mode: 'commercial' | 'research';
  detector_status: ImageDetectorStatusValue;
  active_model_id: string | null;
  message: string;
  models: ModelRegistryEntryView[];
}

export interface ModelsStatusResponse {
  serviceConnected: boolean;
  detector_status: ImageDetectorStatusValue;
  deployment_mode: 'commercial' | 'research';
  device: string;
  model_loaded: boolean;
  active_model: ModelRegistryEntryView | null;
  message: string;
  registered_count: number;
  require_checkpoint_checksum: boolean;
  manifest_warnings?: string[];
  production_ready: boolean;
}

export interface ManifestValidationIssue {
  level: 'error' | 'warning';
  code: string;
  message: string;
  model_id: string | null;
  field: string | null;
}

export interface ManifestValidationEntrySummary {
  model_id: string;
  adapter_type: string;
  preferred_format: string;
  license_status: string;
  commercial_allowed: boolean;
  has_checkpoint_path: boolean;
  has_sha256_pin: boolean;
  has_evaluation: boolean;
  active_requested: boolean;
}

export interface ManifestValidationResult {
  valid: boolean;
  source: 'local_validator' | 'python_ml_service';
  errors: ManifestValidationIssue[];
  warnings: ManifestValidationIssue[];
  summary: ManifestValidationEntrySummary[];
}

export type ReadinessCheckState = 'pass' | 'warn' | 'blocked' | 'pending';

export interface ForensicReadinessCheckItem {
  id: string;
  label: string;
  state: ReadinessCheckState;
  detail: string;
  actionHint?: string;
}

export interface ForensicReadinessReport {
  checkedAt: string;
  deploymentMode: 'commercial' | 'research';
  serviceConnected: boolean;
  modelLoaded: boolean;
  overallStatus: 'ready' | 'action_required' | 'not_connected';
  checks: ForensicReadinessCheckItem[];
  probeChecklist: Array<{
    id: string;
    label: string;
    expected: string;
    status: 'verified' | 'pending_live_service';
  }>;
}

export const SAMPLE_THREAT_INDICATORS: Array<{
  indicatorType: IndicatorType;
  value: string;
  category: ThreatCategory;
  severity: ThreatSeverity;
  notes: string;
}> = [
  {
    indicatorType: 'domain',
    value: 'secure-login-verify-example.invalid',
    category: 'phishing',
    severity: 'high',
    notes: 'Sample reference indicator illustrating a lookalike credential-harvesting domain pattern (RFC 2606 .invalid TLD).',
  },
  {
    indicatorType: 'url',
    value: 'https://payroll-update.example.invalid/auth?session=reset',
    category: 'impersonation',
    severity: 'medium',
    notes: 'Sample indicator representing an HR/payroll lure used in awareness training scenarios.',
  },
  {
    indicatorType: 'hash',
    value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    category: 'other',
    severity: 'low',
    notes: 'Sample empty-file SHA-256 hash placeholder for demonstrating IOC hash lookup formatting.',
  },
  {
    indicatorType: 'email',
    value: 'billing-urgent@vendor-portal.example.invalid',
    category: 'impersonation',
    severity: 'high',
    notes: 'Sample invoice-fraud sender pattern demonstrating urgency and external reply-to triage.',
  },
  {
    indicatorType: 'ip',
    value: '198.51.100.42',
    category: 'c2',
    severity: 'critical',
    notes: 'Sample documentation-range IP (TEST-NET-2, RFC 5737) for testing IOC categorization and severity filtering.',
  },
];
