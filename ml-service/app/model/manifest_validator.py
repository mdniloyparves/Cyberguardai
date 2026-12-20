"""Pure-stdlib validator and CLI for CyberGuard AI model-registry JSON manifests.

Usage (runs with standard Python 3 — no ML dependencies required):
    python3 -m app.model.manifest_validator model-registry.example.json --mode commercial
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

ALLOWED_ADAPTER_TYPES = {
    "deepfakebench_xception",
    "deepfakebench_efficientnet_b4",
    "custom_torchscript",
    "safetensors_binary",
}
ALLOWED_FORMATS = {"torchscript", "safetensors"}
ALLOWED_LICENSES = {"commercial_allowed", "research_only", "license_unclear"}
ALLOWED_OUTPUT_CONVENTIONS = {"single_logit_fake", "binary_logits_real_fake"}
UNSAFE_EXTENSIONS = {".pkl", ".pickle", ".ckpt", ".joblib", ".dill"}
TORCHSCRIPT_EXTENSIONS = {".pt", ".pth", ".torchscript"}
SAFETENSORS_EXTENSIONS = {".safetensors"}
MODEL_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")


def _issue(level: str, code: str, message: str, model_id: str | None = None, field: str | None = None) -> dict[str, Any]:
    return {
        "level": level,
        "code": code,
        "message": message,
        "model_id": model_id,
        "field": field,
    }


def _check_confined(raw_path: str, allowed_dir_raw: str) -> bool:
    candidate = Path(raw_path).resolve()
    allowed_dir = Path(allowed_dir_raw).resolve()
    return str(candidate).startswith(str(allowed_dir) + os.sep)


def validate_manifest_dict(
    data: Any,
    *,
    allowed_model_dir: str = "",
    require_checksum: bool = True,
    deployment_mode: str = "commercial",
) -> dict[str, Any]:
    """Validate a parsed model registry manifest dictionary."""
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    entries_summary: list[dict[str, Any]] = []

    if not isinstance(data, dict):
        errors.append(_issue("error", "INVALID_ROOT", "Manifest root must be a JSON object with a 'models' array."))
        return {"valid": False, "errors": errors, "warnings": warnings, "summary": entries_summary}

    models = data.get("models")
    if not isinstance(models, list) or len(models) == 0:
        errors.append(_issue("error", "MISSING_MODELS", "Manifest must contain a non-empty 'models' array.", field="models"))
        return {"valid": False, "errors": errors, "warnings": warnings, "summary": entries_summary}

    seen_ids: set[str] = set()
    active_count = 0

    for idx, raw in enumerate(models):
        prefix_id: str | None = None
        if not isinstance(raw, dict):
            errors.append(_issue("error", "INVALID_ENTRY", f"Entry at index {idx} must be a JSON object."))
            continue

        model_id = raw.get("model_id")
        if not isinstance(model_id, str) or not model_id.strip() or not MODEL_ID_RE.match(model_id.strip()):
            errors.append(
                _issue("error", "INVALID_MODEL_ID", f"Entry at index {idx} has missing or invalid model_id.", field="model_id")
            )
        else:
            prefix_id = model_id.strip()
            if prefix_id in seen_ids:
                errors.append(_issue("error", "DUPLICATE_MODEL_ID", f"Duplicate model_id '{prefix_id}'.", prefix_id, "model_id"))
            seen_ids.add(prefix_id)

        adapter_type = raw.get("adapter_type")
        if not isinstance(adapter_type, str) or adapter_type not in ALLOWED_ADAPTER_TYPES:
            errors.append(
                _issue(
                    "error",
                    "INVALID_ADAPTER_TYPE",
                    f"Unsupported adapter_type '{adapter_type}'. Allowed: {', '.join(sorted(ALLOWED_ADAPTER_TYPES))}.",
                    prefix_id,
                    "adapter_type",
                )
            )

        for req_str in ("name", "version", "description"):
            val = raw.get(req_str)
            if not isinstance(val, str) or not val.strip():
                errors.append(_issue("error", "MISSING_FIELD", f"Required string field '{req_str}' is missing or empty.", prefix_id, req_str))

        preferred_format = raw.get("preferred_format", "torchscript")
        if preferred_format not in ALLOWED_FORMATS:
            errors.append(
                _issue("error", "INVALID_FORMAT", f"preferred_format must be one of {sorted(ALLOWED_FORMATS)}.", prefix_id, "preferred_format")
            )

        # Checkpoint path, extension & confinement checks
        ckpt_path = raw.get("checkpoint_path", "")
        if not isinstance(ckpt_path, str):
            errors.append(_issue("error", "INVALID_PATH", "checkpoint_path must be a string.", prefix_id, "checkpoint_path"))
            ckpt_path = ""
        ckpt_clean = ckpt_path.strip()
        if ckpt_clean:
            suffix = Path(ckpt_clean).suffix.lower()
            if suffix in UNSAFE_EXTENSIONS:
                errors.append(
                    _issue(
                        "error",
                        "UNSAFE_CHECKPOINT_FORMAT",
                        f"Rejected unsafe pickle checkpoint format '{suffix}'. Use TorchScript or .safetensors.",
                        prefix_id,
                        "checkpoint_path",
                    )
                )
            elif suffix not in TORCHSCRIPT_EXTENSIONS and suffix not in SAFETENSORS_EXTENSIONS:
                errors.append(
                    _issue(
                        "error",
                        "UNSUPPORTED_EXTENSION",
                        f"Unsupported extension '{suffix}'. Allowed: .torchscript, .pt, .pth, .safetensors.",
                        prefix_id,
                        "checkpoint_path",
                    )
                )
            elif suffix in SAFETENSORS_EXTENSIONS:
                warnings.append(
                    _issue(
                        "warning",
                        "SAFETENSORS_INSPECTION_ONLY",
                        ".safetensors checkpoints are header-verified only until a matching PyTorch architecture factory is attached.",
                        prefix_id,
                        "checkpoint_path",
                    )
                )

            if allowed_model_dir.strip() and not _check_confined(ckpt_clean, allowed_model_dir):
                errors.append(
                    _issue(
                        "error",
                        "PATH_OUTSIDE_ALLOWED_DIR",
                        "checkpoint_path escapes ALLOWED_MODEL_DIR and will be rejected at load time.",
                        prefix_id,
                        "checkpoint_path",
                    )
                )
        else:
            warnings.append(
                _issue(
                    "warning",
                    "CHECKPOINT_PATH_EMPTY",
                    "checkpoint_path is empty; adapter will remain 'missing' / 'not_configured'.",
                    prefix_id,
                    "checkpoint_path",
                )
            )

        # SHA-256 pin check
        expected_sha = raw.get("expected_sha256", "")
        if not isinstance(expected_sha, str):
            errors.append(_issue("error", "INVALID_SHA256", "expected_sha256 must be a string.", prefix_id, "expected_sha256"))
            expected_sha = ""
        sha_clean = expected_sha.strip().lower()
        if sha_clean and not SHA256_HEX_RE.match(sha_clean):
            errors.append(
                _issue(
                    "error",
                    "MALFORMED_SHA256",
                    "expected_sha256 must be exactly 64 lowercase hexadecimal characters.",
                    prefix_id,
                    "expected_sha256",
                )
            )
        elif not sha_clean and ckpt_clean:
            level = "error" if require_checksum else "warning"
            bucket = errors if require_checksum else warnings
            bucket.append(
                _issue(
                    level,
                    "MISSING_SHA256",
                    "expected_sha256 is required when REQUIRE_CHECKPOINT_CHECKSUM=true and checkpoint_path is set.",
                    prefix_id,
                    "expected_sha256",
                )
            )
        elif not sha_clean:
            warnings.append(
                _issue(
                    "warning",
                    "SHA256_UNPINNED",
                    "expected_sha256 is blank. Pin a real SHA-256 digest before mounting a checkpoint.",
                    prefix_id,
                    "expected_sha256",
                )
            )

        # Provenance & license checks
        prov = raw.get("provenance")
        license_status = "license_unclear"
        if not isinstance(prov, dict):
            errors.append(_issue("error", "MISSING_PROVENANCE", "provenance object is required.", prefix_id, "provenance"))
        else:
            for pfield in ("source_repository", "training_datasets_note", "license_name", "license_notes"):
                pval = prov.get(pfield)
                if not isinstance(pval, str) or not pval.strip():
                    errors.append(_issue("error", "MISSING_PROVENANCE_FIELD", f"provenance.{pfield} is required.", prefix_id, f"provenance.{pfield}"))
            lic = prov.get("license_status")
            if lic not in ALLOWED_LICENSES:
                errors.append(
                    _issue("error", "INVALID_LICENSE_STATUS", f"provenance.license_status must be one of {sorted(ALLOWED_LICENSES)}.", prefix_id, "provenance.license_status")
                )
            else:
                license_status = lic

        commercial_ok = license_status == "commercial_allowed"
        if deployment_mode == "commercial" and not commercial_ok:
            warnings.append(
                _issue(
                    "warning",
                    "COMMERCIAL_ACTIVATION_BLOCKED",
                    f"Entry has license_status='{license_status}' and will be blocked in commercial mode.",
                    prefix_id,
                    "provenance.license_status",
                )
            )

        # Preprocessing checks
        prep = raw.get("preprocessing")
        if prep is not None:
            if not isinstance(prep, dict):
                errors.append(_issue("error", "INVALID_PREPROCESSING", "preprocessing must be an object.", prefix_id, "preprocessing"))
            else:
                for dim in ("input_width", "input_height"):
                    dv = prep.get(dim, 224)
                    if not isinstance(dv, int) or isinstance(dv, bool) or not (32 <= dv <= 1024):
                        errors.append(_issue("error", "INVALID_DIMENSION", f"preprocessing.{dim} must be an integer between 32 and 1024.", prefix_id, f"preprocessing.{dim}"))
                mean = prep.get("mean")
                std = prep.get("std")
                if mean is not None and (not isinstance(mean, list) or len(mean) != 3 or not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in mean)):
                    errors.append(_issue("error", "INVALID_MEAN", "preprocessing.mean must be a 3-number array.", prefix_id, "preprocessing.mean"))
                if std is not None and (not isinstance(std, list) or len(std) != 3 or not all(isinstance(x, (int, float)) and not isinstance(x, bool) and x > 0 for x in std)):
                    errors.append(_issue("error", "INVALID_STD", "preprocessing.std must be a 3-number array with values > 0.", prefix_id, "preprocessing.std"))
                oc = prep.get("output_convention", "single_logit_fake")
                if oc not in ALLOWED_OUTPUT_CONVENTIONS:
                    errors.append(_issue("error", "INVALID_OUTPUT_CONVENTION", f"output_convention must be one of {sorted(ALLOWED_OUTPUT_CONVENTIONS)}.", prefix_id, "preprocessing.output_convention"))

        # Optional evaluation metrics sanity checks
        ev = raw.get("evaluation")
        if ev is not None:
            if not isinstance(ev, dict):
                errors.append(_issue("error", "INVALID_EVALUATION", "evaluation must be null or an object.", prefix_id, "evaluation"))
            else:
                sc = ev.get("sample_count")
                pc = ev.get("positive_count")
                nc = ev.get("negative_count")
                if not all(isinstance(v, int) and not isinstance(v, bool) for v in (sc, pc, nc)):
                    errors.append(_issue("error", "INVALID_EVAL_COUNTS", "evaluation sample_count, positive_count, and negative_count must be integers.", prefix_id, "evaluation"))
                elif pc < 1 or nc < 1 or sc < 2 or pc + nc != sc:
                    errors.append(_issue("error", "EVAL_COUNT_MISMATCH", "evaluation requires positive_count >= 1, negative_count >= 1, and positive_count + negative_count == sample_count.", prefix_id, "evaluation"))
                for metric in ("threshold", "roc_auc", "precision", "recall", "f1_score", "false_positive_rate", "false_negative_rate"):
                    mv = ev.get(metric)
                    if not isinstance(mv, (int, float)) or isinstance(mv, bool) or not (0.0 <= float(mv) <= 1.0):
                        errors.append(_issue("error", "INVALID_EVAL_METRIC", f"evaluation.{metric} must be a number in [0.0, 1.0].", prefix_id, f"evaluation.{metric}"))

        is_active = bool(raw.get("active", False))
        if is_active:
            active_count += 1
            if active_count > 1:
                warnings.append(
                    _issue("warning", "MULTIPLE_ACTIVE_ENTRIES", "Multiple entries have active=true; only the first valid entry will auto-activate.", prefix_id, "active")
                )

        entries_summary.append(
            {
                "model_id": prefix_id or f"index-{idx}",
                "adapter_type": adapter_type if isinstance(adapter_type, str) else "unknown",
                "preferred_format": preferred_format if isinstance(preferred_format, str) else "unknown",
                "license_status": license_status,
                "commercial_allowed": commercial_ok,
                "has_checkpoint_path": bool(ckpt_clean),
                "has_sha256_pin": bool(sha_clean and SHA256_HEX_RE.match(sha_clean)),
                "has_evaluation": isinstance(ev, dict),
                "active_requested": is_active,
            }
        )

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "summary": entries_summary,
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate a CyberGuard AI model-registry JSON manifest.")
    parser.add_argument("manifest", help="Path to model-registry JSON file")
    parser.add_argument("--allowed-model-dir", default="", help="Optional ALLOWED_MODEL_DIR boundary")
    parser.add_argument("--mode", choices=["commercial", "research"], default="commercial")
    parser.add_argument("--allow-missing-checksum", action="store_true")
    args = parser.parse_args(argv)

    path = Path(args.manifest).resolve()
    if not path.is_file():
        print(json.dumps({"valid": False, "error": f"Manifest file not found: {path}"}, indent=2))
        return 2
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(json.dumps({"valid": False, "error": f"Invalid JSON: {exc}"}, indent=2))
        return 2

    result = validate_manifest_dict(
        payload,
        allowed_model_dir=args.allowed_model_dir,
        require_checksum=not args.allow_missing_checksum,
        deployment_mode=args.mode,
    )
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(_main())
