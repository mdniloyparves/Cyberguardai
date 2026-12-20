import path from 'node:path';
import { readFileSync } from 'node:fs';
import type {
  ForensicReadinessCheckItem,
  ForensicReadinessReport,
  ManifestValidationEntrySummary,
  ManifestValidationIssue,
  ManifestValidationResult,
  ModelsStatusResponse,
} from '../shared/types.ts';

const ALLOWED_ADAPTER_TYPES = new Set([
  'deepfakebench_xception',
  'deepfakebench_efficientnet_b4',
  'custom_torchscript',
  'safetensors_binary',
]);
const ALLOWED_FORMATS = new Set(['torchscript', 'safetensors']);
const ALLOWED_LICENSES = new Set(['commercial_allowed', 'research_only', 'license_unclear']);
const ALLOWED_OUTPUT_CONVENTIONS = new Set(['single_logit_fake', 'binary_logits_real_fake']);
const UNSAFE_EXTENSIONS = new Set(['.pkl', '.pickle', '.ckpt', '.joblib', '.dill']);
const TORCHSCRIPT_EXTENSIONS = new Set(['.pt', '.pth', '.torchscript']);
const SAFETENSORS_EXTENSIONS = new Set(['.safetensors']);
const MODEL_ID_RE = /^[a-zA-Z0-9._-]+$/;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

export function getExampleManifestTemplate(): string {
  try {
    const filePath = path.resolve(process.cwd(), 'ml-service', 'model-registry.example.json');
    return readFileSync(filePath, 'utf-8');
  } catch {
    return JSON.stringify(
      {
        models: [
          {
            model_id: 'custom-torchscript-v1',
            adapter_type: 'custom_torchscript',
            name: 'Custom TorchScript Binary Detector (Template)',
            version: '0.0.0-template',
            description: 'Replace with a verified TorchScript checkpoint outside source control.',
            preferred_format: 'torchscript',
            checkpoint_path: '',
            expected_sha256: '',
            provenance: {
              source_repository: 'Internal / Replace with verified source',
              training_datasets_note: 'Document exact training datasets and licensing.',
              license_name: 'Unverified',
              license_status: 'license_unclear',
              license_notes: 'Keep license_unclear until commercial rights are verified.',
            },
            preprocessing: {
              color_space: 'RGB',
              input_width: 224,
              input_height: 224,
              mean: [0.485, 0.456, 0.406],
              std: [0.229, 0.224, 0.225],
              scale_to_unit: true,
              output_convention: 'single_logit_fake',
            },
            evaluation: null,
            active: false,
          },
        ],
      },
      null,
      2,
    );
  }
}

export function validateModelRegistryManifest(
  data: unknown,
  options: {
    deploymentMode?: 'commercial' | 'research';
    requireChecksum?: boolean;
  } = {},
): ManifestValidationResult {
  const deploymentMode = options.deploymentMode ?? 'commercial';
  const requireChecksum = options.requireChecksum ?? true;
  const errors: ManifestValidationIssue[] = [];
  const warnings: ManifestValidationIssue[] = [];
  const summary: ManifestValidationEntrySummary[] = [];

  const pushIssue = (
    level: 'error' | 'warning',
    code: string,
    message: string,
    model_id: string | null = null,
    field: string | null = null,
  ) => {
    const entry: ManifestValidationIssue = { level, code, message, model_id, field };
    if (level === 'error') errors.push(entry);
    else warnings.push(entry);
  };

  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    pushIssue('error', 'INVALID_ROOT', "Manifest root must be a JSON object with a 'models' array.");
    return { valid: false, source: 'local_validator', errors, warnings, summary };
  }

  const models = (data as Record<string, unknown>).models;
  if (!Array.isArray(models) || models.length === 0) {
    pushIssue('error', 'MISSING_MODELS', "Manifest must contain a non-empty 'models' array.", null, 'models');
    return { valid: false, source: 'local_validator', errors, warnings, summary };
  }

  const seenIds = new Set<string>();
  let activeCount = 0;

  models.forEach((raw, idx) => {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      pushIssue('error', 'INVALID_ENTRY', `Entry at index ${idx} must be a JSON object.`);
      return;
    }
    const item = raw as Record<string, unknown>;
    let modelId: string | null = null;
    if (typeof item.model_id !== 'string' || !item.model_id.trim() || !MODEL_ID_RE.test(item.model_id.trim())) {
      pushIssue('error', 'INVALID_MODEL_ID', `Entry at index ${idx} has missing or invalid model_id.`, null, 'model_id');
    } else {
      modelId = item.model_id.trim();
      if (seenIds.has(modelId)) {
        pushIssue('error', 'DUPLICATE_MODEL_ID', `Duplicate model_id '${modelId}'.`, modelId, 'model_id');
      }
      seenIds.add(modelId);
    }

    const adapterType = typeof item.adapter_type === 'string' ? item.adapter_type : '';
    if (!ALLOWED_ADAPTER_TYPES.has(adapterType)) {
      pushIssue(
        'error',
        'INVALID_ADAPTER_TYPE',
        `Unsupported adapter_type '${adapterType}'. Allowed: ${Array.from(ALLOWED_ADAPTER_TYPES).join(', ')}.`,
        modelId,
        'adapter_type',
      );
    }

    for (const reqField of ['name', 'version', 'description'] as const) {
      if (typeof item[reqField] !== 'string' || !(item[reqField] as string).trim()) {
        pushIssue('error', 'MISSING_FIELD', `Required string field '${reqField}' is missing or empty.`, modelId, reqField);
      }
    }

    const preferredFormat = typeof item.preferred_format === 'string' ? item.preferred_format : 'torchscript';
    if (!ALLOWED_FORMATS.has(preferredFormat)) {
      pushIssue('error', 'INVALID_FORMAT', "preferred_format must be 'torchscript' or 'safetensors'.", modelId, 'preferred_format');
    }

    const ckptRaw = item.checkpoint_path === undefined ? '' : item.checkpoint_path;
    let ckptClean = '';
    if (typeof ckptRaw !== 'string') {
      pushIssue('error', 'INVALID_PATH', 'checkpoint_path must be a string.', modelId, 'checkpoint_path');
    } else {
      ckptClean = ckptRaw.trim();
      if (ckptClean) {
        const ext = path.extname(ckptClean).toLowerCase();
        if (UNSAFE_EXTENSIONS.has(ext)) {
          pushIssue(
            'error',
            'UNSAFE_CHECKPOINT_FORMAT',
            `Rejected unsafe pickle checkpoint format '${ext}'. Use TorchScript or .safetensors.`,
            modelId,
            'checkpoint_path',
          );
        } else if (!TORCHSCRIPT_EXTENSIONS.has(ext) && !SAFETENSORS_EXTENSIONS.has(ext)) {
          pushIssue(
            'error',
            'UNSUPPORTED_EXTENSION',
            `Unsupported extension '${ext}'. Allowed: .torchscript, .pt, .pth, .safetensors.`,
            modelId,
            'checkpoint_path',
          );
        } else if (SAFETENSORS_EXTENSIONS.has(ext)) {
          pushIssue(
            'warning',
            'SAFETENSORS_INSPECTION_ONLY',
            '.safetensors checkpoints are header-verified only until a matching PyTorch architecture factory is attached.',
            modelId,
            'checkpoint_path',
          );
        }
        if (ckptClean.includes('..')) {
          pushIssue(
            'warning',
            'RELATIVE_PARENT_SEGMENT',
            'checkpoint_path contains parent directory traversal segments (..). Use a canonical path inside ALLOWED_MODEL_DIR.',
            modelId,
            'checkpoint_path',
          );
        }
      } else {
        pushIssue(
          'warning',
          'CHECKPOINT_PATH_EMPTY',
          "checkpoint_path is empty; adapter will remain 'missing' / 'not_configured'.",
          modelId,
          'checkpoint_path',
        );
      }
    }

    const shaRaw = item.expected_sha256 === undefined ? '' : item.expected_sha256;
    let shaClean = '';
    if (typeof shaRaw !== 'string') {
      pushIssue('error', 'INVALID_SHA256', 'expected_sha256 must be a string.', modelId, 'expected_sha256');
    } else {
      shaClean = shaRaw.trim().toLowerCase();
      if (shaClean && !SHA256_HEX_RE.test(shaClean)) {
        pushIssue(
          'error',
          'MALFORMED_SHA256',
          'expected_sha256 must be exactly 64 lowercase hexadecimal characters.',
          modelId,
          'expected_sha256',
        );
      } else if (!shaClean && ckptClean) {
        pushIssue(
          requireChecksum ? 'error' : 'warning',
          'MISSING_SHA256',
          'expected_sha256 is required when REQUIRE_CHECKPOINT_CHECKSUM=true and checkpoint_path is set.',
          modelId,
          'expected_sha256',
        );
      } else if (!shaClean) {
        pushIssue(
          'warning',
          'SHA256_UNPINNED',
          'expected_sha256 is blank. Pin a real SHA-256 digest before mounting a checkpoint.',
          modelId,
          'expected_sha256',
        );
      }
    }

    let licenseStatus = 'license_unclear';
    if (!item.provenance || typeof item.provenance !== 'object' || Array.isArray(item.provenance)) {
      pushIssue('error', 'MISSING_PROVENANCE', 'provenance object is required.', modelId, 'provenance');
    } else {
      const prov = item.provenance as Record<string, unknown>;
      for (const pfield of ['source_repository', 'training_datasets_note', 'license_name', 'license_notes'] as const) {
        if (typeof prov[pfield] !== 'string' || !(prov[pfield] as string).trim()) {
          pushIssue('error', 'MISSING_PROVENANCE_FIELD', `provenance.${pfield} is required.`, modelId, `provenance.${pfield}`);
        }
      }
      if (typeof prov.license_status !== 'string' || !ALLOWED_LICENSES.has(prov.license_status)) {
        pushIssue(
          'error',
          'INVALID_LICENSE_STATUS',
          "provenance.license_status must be 'commercial_allowed', 'research_only', or 'license_unclear'.",
          modelId,
          'provenance.license_status',
        );
      } else {
        licenseStatus = prov.license_status;
      }
    }

    const commercialAllowed = licenseStatus === 'commercial_allowed';
    if (deploymentMode === 'commercial' && !commercialAllowed) {
      pushIssue(
        'warning',
        'COMMERCIAL_ACTIVATION_BLOCKED',
        `Entry has license_status='${licenseStatus}' and will be blocked in commercial mode.`,
        modelId,
        'provenance.license_status',
      );
    }

    if (item.preprocessing !== undefined && item.preprocessing !== null) {
      if (typeof item.preprocessing !== 'object' || Array.isArray(item.preprocessing)) {
        pushIssue('error', 'INVALID_PREPROCESSING', 'preprocessing must be an object.', modelId, 'preprocessing');
      } else {
        const prep = item.preprocessing as Record<string, unknown>;
        for (const dim of ['input_width', 'input_height'] as const) {
          const dv = prep[dim] ?? 224;
          if (typeof dv !== 'number' || !Number.isInteger(dv) || dv < 32 || dv > 1024) {
            pushIssue('error', 'INVALID_DIMENSION', `preprocessing.${dim} must be an integer between 32 and 1024.`, modelId, `preprocessing.${dim}`);
          }
        }
        if (prep.mean !== undefined) {
          if (!Array.isArray(prep.mean) || prep.mean.length !== 3 || !prep.mean.every((x) => typeof x === 'number' && Number.isFinite(x))) {
            pushIssue('error', 'INVALID_MEAN', 'preprocessing.mean must be a 3-number array.', modelId, 'preprocessing.mean');
          }
        }
        if (prep.std !== undefined) {
          if (!Array.isArray(prep.std) || prep.std.length !== 3 || !prep.std.every((x) => typeof x === 'number' && Number.isFinite(x) && x > 0)) {
            pushIssue('error', 'INVALID_STD', 'preprocessing.std must be a 3-number array with values > 0.', modelId, 'preprocessing.std');
          }
        }
        const oc = typeof prep.output_convention === 'string' ? prep.output_convention : 'single_logit_fake';
        if (!ALLOWED_OUTPUT_CONVENTIONS.has(oc)) {
          pushIssue('error', 'INVALID_OUTPUT_CONVENTION', "output_convention must be 'single_logit_fake' or 'binary_logits_real_fake'.", modelId, 'preprocessing.output_convention');
        }
      }
    }

    if (item.evaluation !== undefined && item.evaluation !== null) {
      if (typeof item.evaluation !== 'object' || Array.isArray(item.evaluation)) {
        pushIssue('error', 'INVALID_EVALUATION', 'evaluation must be null or an object.', modelId, 'evaluation');
      } else {
        const ev = item.evaluation as Record<string, unknown>;
        const sc = ev.sample_count;
        const pc = ev.positive_count;
        const nc = ev.negative_count;
        if (![sc, pc, nc].every((v) => typeof v === 'number' && Number.isInteger(v))) {
          pushIssue('error', 'INVALID_EVAL_COUNTS', 'evaluation sample_count, positive_count, and negative_count must be integers.', modelId, 'evaluation');
        } else if ((pc as number) < 1 || (nc as number) < 1 || (sc as number) < 2 || (pc as number) + (nc as number) !== sc) {
          pushIssue('error', 'EVAL_COUNT_MISMATCH', 'evaluation requires positive_count >= 1, negative_count >= 1, and positive_count + negative_count == sample_count.', modelId, 'evaluation');
        }
        for (const metric of ['threshold', 'roc_auc', 'precision', 'recall', 'f1_score', 'false_positive_rate', 'false_negative_rate'] as const) {
          const mv = ev[metric];
          if (typeof mv !== 'number' || !Number.isFinite(mv) || mv < 0 || mv > 1) {
            pushIssue('error', 'INVALID_EVAL_METRIC', `evaluation.${metric} must be a number in [0.0, 1.0].`, modelId, `evaluation.${metric}`);
          }
        }
      }
    }

    const activeRequested = Boolean(item.active);
    if (activeRequested) {
      activeCount += 1;
      if (activeCount > 1) {
        pushIssue('warning', 'MULTIPLE_ACTIVE_ENTRIES', 'Multiple entries have active=true; only the first valid entry auto-activates.', modelId, 'active');
      }
    }

    summary.push({
      model_id: modelId || `index-${idx}`,
      adapter_type: adapterType || 'unknown',
      preferred_format: preferredFormat,
      license_status: licenseStatus,
      commercial_allowed: commercialAllowed,
      has_checkpoint_path: Boolean(ckptClean),
      has_sha256_pin: Boolean(shaClean && SHA256_HEX_RE.test(shaClean)),
      has_evaluation: Boolean(item.evaluation && typeof item.evaluation === 'object'),
      active_requested: activeRequested,
    });
  });

  return {
    valid: errors.length === 0,
    source: 'local_validator',
    errors,
    warnings,
    summary,
  };
}

export function buildForensicReadinessReport(params: {
  isProduction: boolean;
  mlUrlSet: boolean;
  mlKeySet: boolean;
  geminiConfigured: boolean;
  threatIntelConnected: boolean;
  mlHealth: {
    serviceConnected: boolean;
    ok: boolean;
    detector_status: string;
    deployment_mode: 'commercial' | 'research';
    model_loaded: boolean;
    message: string;
  };
  modelsStatus: ModelsStatusResponse;
}): ForensicReadinessReport {
  const { isProduction, mlUrlSet, mlKeySet, geminiConfigured, threatIntelConnected, mlHealth, modelsStatus } = params;

  const checks: ForensicReadinessCheckItem[] = [
    {
      id: 'node_ml_env',
      label: 'Node.js ML Service Connection Config',
      state: mlUrlSet && mlKeySet ? 'pass' : mlUrlSet || mlKeySet ? 'warn' : 'pending',
      detail:
        mlUrlSet && mlKeySet
          ? 'Both DEEPFAKE_IMAGE_DETECTOR_URL and DEEPFAKE_IMAGE_DETECTOR_KEY are configured.'
          : mlUrlSet
            ? 'DEEPFAKE_IMAGE_DETECTOR_URL is set, but DEEPFAKE_IMAGE_DETECTOR_KEY is missing.'
            : mlKeySet
              ? 'DEEPFAKE_IMAGE_DETECTOR_KEY is set without DEEPFAKE_IMAGE_DETECTOR_URL.'
              : 'Neither DEEPFAKE_IMAGE_DETECTOR_URL nor DEEPFAKE_IMAGE_DETECTOR_KEY is configured.',
      actionHint:
        mlUrlSet && mlKeySet
          ? undefined
          : 'Set both variables in your server environment to link the private FastAPI ML service.',
    },
    {
      id: 'fastapi_health',
      label: 'FastAPI Detector Health Check',
      state: mlHealth.serviceConnected && mlHealth.ok ? 'pass' : mlUrlSet ? 'blocked' : 'pending',
      detail: mlHealth.serviceConnected && mlHealth.ok
        ? `Connected (${mlHealth.detector_status}).`
        : mlHealth.message,
      actionHint:
        mlHealth.serviceConnected && mlHealth.ok
          ? undefined
          : 'Deploy ml-service/ with requirements.txt and expose it privately to this Node.js backend.',
    },
    {
      id: 'model_loaded',
      label: 'Verified Checkpoint Active',
      state: modelsStatus.model_loaded ? 'pass' : 'pending',
      detail: modelsStatus.model_loaded && modelsStatus.active_model
        ? `Loaded ${modelsStatus.active_model.model_id} v${modelsStatus.active_model.version} on ${modelsStatus.device.toUpperCase()}.`
        : `No validated checkpoint active (detector_status: ${modelsStatus.detector_status}). No confidence scores are generated.`,
      actionHint: modelsStatus.model_loaded
        ? undefined
        : 'Mount a TorchScript checkpoint inside ALLOWED_MODEL_DIR with a pinned SHA-256 and commercial_allowed license.',
    },
    {
      id: 'checksum_policy',
      label: 'SHA-256 Checksum Enforcement',
      state: modelsStatus.require_checkpoint_checksum ? 'pass' : 'warn',
      detail: modelsStatus.require_checkpoint_checksum
        ? 'REQUIRE_CHECKPOINT_CHECKSUM is enforced with constant-time digest comparison and 64-hex validation.'
        : 'Checksum pinning is disabled. Re-enable REQUIRE_CHECKPOINT_CHECKSUM=true before production.',
    },
    {
      id: 'license_gate',
      label: 'Production Commercial License Gate',
      state: isProduction || modelsStatus.deployment_mode === 'commercial' ? 'pass' : 'warn',
      detail: isProduction
        ? 'Production environment locks deployment_mode to commercial (blocks research_only and license_unclear).'
        : `Current mode is '${modelsStatus.deployment_mode}'. Production always forces 'commercial'.`,
    },
    {
      id: 'manifest_warnings',
      label: 'Registry Manifest Health',
      state:
        !modelsStatus.manifest_warnings || modelsStatus.manifest_warnings.length === 0
          ? mlHealth.serviceConnected
            ? 'pass'
            : 'pending'
          : 'warn',
      detail:
        modelsStatus.manifest_warnings && modelsStatus.manifest_warnings.length > 0
          ? modelsStatus.manifest_warnings.join(' ')
          : mlHealth.serviceConnected
            ? 'No manifest or legacy configuration warnings reported.'
            : 'Validate draft manifests offline with the validator below or via python3 -m app.model.manifest_validator.',
    },
    {
      id: 'gemini_triage',
      label: 'Gemini Preliminary Visual Triage',
      state: geminiConfigured ? 'pass' : 'warn',
      detail: geminiConfigured
        ? 'GEMINI_API_KEY is configured for preliminary visual notes (strictly separated from ML verdicts).'
        : 'GEMINI_API_KEY is not configured; preliminary AI observations are unavailable.',
    },
    {
      id: 'threat_intel',
      label: 'Optional Threat Intelligence Provider',
      state: threatIntelConnected ? 'pass' : 'pending',
      detail: threatIntelConnected
        ? 'External threat intelligence integration is configured.'
        : 'Optional provider not connected; URL scanner uses static lexical heuristics only.',
    },
  ];

  const live = mlHealth.serviceConnected && mlHealth.ok;
  const probeChecklist: ForensicReadinessReport['probeChecklist'] = [
    {
      id: 'probe_health',
      label: 'GET /api/v1/detector/health returns ok: true',
      expected: 'HTTP 200',
      status: live ? 'verified' : 'pending_live_service',
    },
    {
      id: 'probe_auth',
      label: 'Unauthenticated request to /api/v1/models rejected',
      expected: 'HTTP 401',
      status: 'pending_live_service',
    },
    {
      id: 'probe_magic',
      label: 'Corrupted or non-image upload rejected via magic bytes',
      expected: 'HTTP 400',
      status: 'pending_live_service',
    },
    {
      id: 'probe_size',
      label: 'Image upload exceeding 10 MB rejected',
      expected: 'HTTP 413',
      status: 'pending_live_service',
    },
    {
      id: 'probe_missing_ckpt',
      label: 'Image scan without checkpoint returns null score',
      expected: 'detector_status: "not_configured", confidence_score: null',
      status: live && !modelsStatus.model_loaded ? 'verified' : 'pending_live_service',
    },
    {
      id: 'probe_license',
      label: 'Research-only adapter activation blocked in commercial mode',
      expected: 'HTTP 403',
      status: 'pending_live_service',
    },
  ];

  const overallStatus: ForensicReadinessReport['overallStatus'] =
    live && modelsStatus.model_loaded
      ? 'ready'
      : live
        ? 'action_required'
        : 'not_connected';

  return {
    checkedAt: new Date().toISOString(),
    deploymentMode: isProduction ? 'commercial' : modelsStatus.deployment_mode,
    serviceConnected: live,
    modelLoaded: modelsStatus.model_loaded,
    overallStatus,
    checks,
    probeChecklist,
  };
}
