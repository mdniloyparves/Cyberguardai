"""Thread-safe model registry managing detector adapters, licensing, and active model."""

import json
import math
from pathlib import Path
import re
import stat
import threading
from typing import Any
from urllib.parse import urlparse

from app.config import Settings
from app.model.adapters import get_adapter, get_default_catalog
from app.model.loader import (
    SHA256_HEX_RE,
    CheckpointLoadResult,
    check_license_policy,
    load_verified_checkpoint,
    resolve_confined_path,
    resolve_device,
    verify_checkpoint_file,
)
from app.model.metadata import DeploymentMode, ModelRegistryEntry
from app.schemas import DetectorStatus

MODEL_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
MAX_MANIFEST_BYTES = 1 * 1024 * 1024  # 1 MB cap for registry manifest JSON
MAX_METADATA_BYTES = 256 * 1024  # 256 KB cap for legacy metadata JSON
MAX_MANIFEST_ENTRIES = 100
ALLOWED_LICENSES = {"commercial_allowed", "research_only", "license_unclear"}


def _is_safe_http_url(value: str) -> bool:
    try:
        parsed = urlparse(value)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
    except Exception:
        return False


class ModelRegistry:
    """Maintains model provenance catalog, active checkpoint, and license enforcement."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._lock = threading.RLock()
        self._entries: dict[str, ModelRegistryEntry] = {}
        self._manifest_warnings: list[str] = []
        self._active_model_id: str | None = None
        self._active_model_obj: Any = None
        self._detector_status: DetectorStatus = "not_configured"
        self._status_message: str = (
            "Detector Not Connected — no validated checkpoint is active. "
            "No deepfake confidence scores are generated."
        )
        self._device: str = resolve_device(settings.torch_device)
        self._init_catalog()

    def _effective_deployment_mode(self, requested: DeploymentMode | None = None) -> DeploymentMode:
        # Never allow weakening commercial license policy in production, even for direct callers.
        if self._settings.app_env == "production":
            return "commercial"
        return requested or self._settings.deployment_mode

    def _read_bounded_json_file(
        self,
        raw_path: str,
        label: str,
        max_bytes: int,
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Validate path confinement, symlink/type safety, extension, and size before parsing JSON."""
        resolved, confine_err = resolve_confined_path(
            raw_path,
            self._settings.allowed_model_dir,
            reject_symlinks=True,
        )
        if confine_err or resolved is None:
            return None, f"{label} rejected: {confine_err or 'invalid path.'}"

        if resolved.suffix.lower() != ".json":
            return None, f"{label} rejected: expected a .json file."

        try:
            st = resolved.stat()
        except FileNotFoundError:
            return None, f"{label} does not point to an existing file."
        except OSError:
            return None, f"{label} could not be accessed safely."

        if not stat.S_ISREG(st.st_mode):
            return None, f"{label} rejected: path must be a regular file."

        if st.st_size == 0:
            return None, f"{label} rejected: file is empty."

        if st.st_size > max_bytes:
            return None, f"{label} rejected: file exceeds the {max_bytes // 1024} KB safety limit."

        try:
            raw_text = resolved.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
        except UnicodeDecodeError:
            return None, f"{label} could not be decoded as UTF-8."
        except json.JSONDecodeError:
            return None, f"{label} could not be parsed as valid JSON."
        except OSError:
            return None, f"{label} could not be read safely."

        if not isinstance(parsed, dict):
            return None, f"{label} root must be a JSON object."

        return parsed, None

    def _init_catalog(self) -> None:
        with self._lock:
            for entry in get_default_catalog():
                self._entries[entry.model_id] = self._apply_policy_flags(entry)

            if self._settings.app_env == "production" and not self._settings.allowed_model_dir.strip():
                self._manifest_warnings.append(
                    "ALLOWED_MODEL_DIR is unset in production. Set ALLOWED_MODEL_DIR before mounting checkpoints."
                )

            manifest_loaded_ids: set[str] = set()
            manifest_failed = False

            # Optional external JSON registry manifest (confined, non-symlink, size-bounded).
            raw_reg = self._settings.model_registry_path.strip()
            if raw_reg:
                payload, err = self._read_bounded_json_file(
                    raw_reg,
                    "MODEL_REGISTRY_PATH",
                    max_bytes=MAX_MANIFEST_BYTES,
                )
                if err or payload is None:
                    manifest_failed = True
                    self._manifest_warnings.append(err or "MODEL_REGISTRY_PATH failed validation.")
                    self._status_message = self._manifest_warnings[-1]
                else:
                    manifest_loaded_ids, ok = self._load_registry_manifest(payload)
                    if not ok:
                        manifest_failed = True

            # Support legacy single-model env vars cleanly without overriding a manifest entry
            # or weakening license/checksum rules.
            legacy_ckpt = self._settings.model_checkpoint_path.strip()
            legacy_applied = False
            if legacy_ckpt and "custom-torchscript-v1" in self._entries:
                if "custom-torchscript-v1" in manifest_loaded_ids or any(
                    self._entries[mid].active for mid in manifest_loaded_ids
                ):
                    self._manifest_warnings.append(
                        "Legacy MODEL_CHECKPOINT_PATH ignored because MODEL_REGISTRY_PATH takes precedence."
                    )
                else:
                    legacy_applied = self._apply_legacy_config(legacy_ckpt)

            # Inspect filesystem presence of each entry's checkpoint without executing pickle.
            for model_id, entry in list(self._entries.items()):
                if entry.checkpoint_path:
                    ckpt_status, actual_sha, note, _ = verify_checkpoint_file(entry, self._settings)
                    self._entries[model_id] = entry.model_copy(
                        update={
                            "checkpoint_status": ckpt_status,
                            "actual_sha256": actual_sha,
                            "compatibility_note": note,
                        }
                    )

            # Clear stale active flags if manifest validation failed so fallback stays unconfigured.
            if manifest_failed:
                for model_id, entry in list(self._entries.items()):
                    if entry.active:
                        self._entries[model_id] = entry.model_copy(update={"active": False})

            # Attempt automatic activation ONLY if a single validated entry is marked active
            # (or legacy config was accepted) AND passes license + checksum + safe load checks.
            auto_target: str | None = None
            if not manifest_failed:
                active_candidates = [e.model_id for e in self._entries.values() if e.active]
                if len(active_candidates) > 1:
                    self._manifest_warnings.append(
                        "Multiple registry entries marked active=true; auto-activation skipped for safety."
                    )
                    for cid in active_candidates:
                        self._entries[cid] = self._entries[cid].model_copy(update={"active": False})
                elif len(active_candidates) == 1:
                    auto_target = active_candidates[0]
            if auto_target is None and legacy_applied:
                auto_target = "custom-torchscript-v1"

            if auto_target:
                effective_mode = self._effective_deployment_mode()
                ok, _, _ = self.activate_model(auto_target, deployment_mode=effective_mode, strict=False)
                if not ok:
                    # Safe fallback: never leave partial active state after failed startup activation.
                    self._active_model_id = None
                    self._active_model_obj = None
                    for model_id, entry in list(self._entries.items()):
                        if entry.active:
                            self._entries[model_id] = entry.model_copy(update={"active": False})

    def _apply_legacy_config(self, legacy_ckpt: str) -> bool:
        """Apply legacy single-model env vars with strict path confinement and safe fallback.

        Returns True only when the legacy checkpoint path passes initial path checks.
        """
        resolved_ckpt, confine_err = resolve_confined_path(
            legacy_ckpt,
            self._settings.allowed_model_dir,
            reject_symlinks=True,
        )
        if confine_err or resolved_ckpt is None:
            self._manifest_warnings.append(
                f"Legacy MODEL_CHECKPOINT_PATH rejected: {confine_err or 'invalid path.'}"
            )
            self._status_message = self._manifest_warnings[-1]
            return False

        base = self._entries["custom-torchscript-v1"]
        version_override = self._settings.model_version_override.strip()
        safe_version = (version_override or resolved_ckpt.stem or "legacy")[:120]
        updates: dict[str, Any] = {
            "checkpoint_path": str(resolved_ckpt),
            "version": safe_version,
        }

        # Apply optional legacy input size and finite calibration temperature only when valid.
        input_size = self._settings.model_input_size
        if isinstance(input_size, int) and not isinstance(input_size, bool) and 32 <= input_size <= 1024:
            updates["preprocessing"] = base.preprocessing.model_copy(
                update={
                    "input_width": input_size,
                    "input_height": input_size,
                }
            )
        else:
            self._manifest_warnings.append(
                "Legacy MODEL_INPUT_SIZE is out of range [32, 1024]; using adapter default."
            )

        temp = self._settings.calibration_temperature
        if isinstance(temp, (int, float)) and not isinstance(temp, bool) and math.isfinite(temp) and 0.01 <= temp <= 100.0:
            updates["calibration"] = base.calibration.model_copy(
                update={
                    "method": "temperature_scaling" if temp != 1.0 else base.calibration.method,
                    "temperature": float(temp),
                }
            )
        else:
            self._manifest_warnings.append(
                "Legacy CALIBRATION_TEMPERATURE is invalid (expected finite 0.01–100.0); using 1.0."
            )

        # Optional legacy MODEL_METADATA_PATH (confined, non-symlink, size-bounded JSON).
        raw_meta = self._settings.model_metadata_path.strip()
        if raw_meta:
            meta, meta_err = self._read_bounded_json_file(
                raw_meta,
                "MODEL_METADATA_PATH",
                max_bytes=MAX_METADATA_BYTES,
            )
            if meta_err or meta is None:
                self._manifest_warnings.append(meta_err or "MODEL_METADATA_PATH failed validation.")
            else:
                if "expected_sha256" in meta:
                    raw_sha = meta.get("expected_sha256")
                    if isinstance(raw_sha, str) and SHA256_HEX_RE.match(raw_sha.strip().lower()):
                        updates["expected_sha256"] = raw_sha.strip().lower()
                    elif raw_sha not in (None, ""):
                        self._manifest_warnings.append(
                            "MODEL_METADATA_PATH expected_sha256 is not valid 64-hex and was ignored."
                        )

                if isinstance(meta.get("version"), str) and meta["version"].strip():
                    updates["version"] = meta["version"].strip()[:120]

                prov_updates: dict[str, Any] = {}
                for key in (
                    "source_repository",
                    "license_name",
                    "license_url",
                    "license_status",
                    "license_notes",
                    "training_datasets_note",
                ):
                    val = meta.get(key)
                    if not isinstance(val, str) or not val.strip():
                        continue
                    cleaned_val = val.strip()[:500]
                    if key == "license_url" and not _is_safe_http_url(cleaned_val):
                        self._manifest_warnings.append(
                            "MODEL_METADATA_PATH license_url must use http:// or https:// and was ignored."
                        )
                        continue
                    if key == "license_status" and cleaned_val not in ALLOWED_LICENSES:
                        self._manifest_warnings.append(
                            "MODEL_METADATA_PATH contained an invalid license_status and was ignored."
                        )
                        continue
                    prov_updates[key] = cleaned_val

                if prov_updates:
                    updates["provenance"] = base.provenance.model_copy(update=prov_updates)

        merged = self._apply_policy_flags(base.model_copy(update=updates))
        self._entries["custom-torchscript-v1"] = merged

        effective_mode = self._effective_deployment_mode()
        if effective_mode == "commercial" and merged.provenance.license_status != "commercial_allowed":
            self._manifest_warnings.append(
                "Legacy MODEL_CHECKPOINT_PATH is configured on 'custom-torchscript-v1' without "
                "license_status='commercial_allowed'. Use MODEL_REGISTRY_PATH or MODEL_METADATA_PATH "
                "to supply verified licensing and expected_sha256."
            )
        if self._settings.require_checkpoint_checksum and not merged.expected_sha256.strip():
            self._manifest_warnings.append(
                "Legacy MODEL_CHECKPOINT_PATH has no expected_sha256 while REQUIRE_CHECKPOINT_CHECKSUM=true."
            )
        return True

    def _apply_policy_flags(self, entry: ModelRegistryEntry) -> ModelRegistryEntry:
        allowed, reason = check_license_policy(entry, "commercial")
        return entry.model_copy(
            update={
                "commercial_activation_allowed": allowed,
                "commercial_block_reason": reason,
            }
        )

    def _load_registry_manifest(self, raw: dict[str, Any]) -> tuple[set[str], bool]:
        """Stage and strictly validate manifest entries before merging into the registry."""
        items = raw.get("models")
        if not isinstance(items, list):
            self._manifest_warnings.append(
                "Registry manifest must be a JSON object with a 'models' array."
            )
            self._status_message = self._manifest_warnings[-1]
            return set(), False

        if len(items) > MAX_MANIFEST_ENTRIES:
            self._manifest_warnings.append(
                f"Registry manifest exceeds maximum allowed entry count ({MAX_MANIFEST_ENTRIES})."
            )
            self._status_message = self._manifest_warnings[-1]
            return set(), False

        staged: dict[str, ModelRegistryEntry] = {}
        seen_ids: set[str] = set()
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                self._manifest_warnings.append(
                    f"Registry manifest entry at index {idx} must be a JSON object and was skipped."
                )
                continue
            try:
                entry = ModelRegistryEntry.model_validate(item)
            except Exception:
                self._manifest_warnings.append(
                    f"Registry manifest entry at index {idx} failed schema validation and was skipped."
                )
                continue

            model_id = entry.model_id.strip()
            if not MODEL_ID_RE.match(model_id):
                self._manifest_warnings.append(
                    f"Registry manifest entry at index {idx} has invalid model_id characters and was skipped."
                )
                continue
            if model_id in seen_ids:
                self._manifest_warnings.append(
                    f"Registry manifest contains duplicate model_id '{model_id}'; duplicate skipped."
                )
                continue
            if get_adapter(entry.adapter_type) is None:
                self._manifest_warnings.append(
                    f"Registry manifest entry '{model_id}' references unknown adapter_type '{entry.adapter_type}' and was skipped."
                )
                continue

            cleaned_sha = (entry.expected_sha256 or "").strip().lower()
            if cleaned_sha and not SHA256_HEX_RE.match(cleaned_sha):
                self._manifest_warnings.append(
                    f"Registry manifest entry '{model_id}' has malformed expected_sha256 and was skipped."
                )
                continue

            # Validate optional checkpoint_path confinement eagerly during staging.
            cleaned_ckpt = (entry.checkpoint_path or "").strip()
            if cleaned_ckpt:
                resolved_ckpt, confine_err = resolve_confined_path(
                    cleaned_ckpt,
                    self._settings.allowed_model_dir,
                    reject_symlinks=True,
                )
                if confine_err or resolved_ckpt is None:
                    self._manifest_warnings.append(
                        f"Registry manifest entry '{model_id}' checkpoint_path rejected: {confine_err or 'invalid path.'}"
                    )
                    cleaned_ckpt = ""
                    entry = entry.model_copy(update={"active": False, "compatibility_note": confine_err or "Invalid checkpoint path."})
                else:
                    cleaned_ckpt = str(resolved_ckpt)

            seen_ids.add(model_id)
            normalized = entry.model_copy(
                update={
                    "model_id": model_id,
                    "checkpoint_path": cleaned_ckpt,
                    "expected_sha256": cleaned_sha,
                }
            )
            staged[model_id] = self._apply_policy_flags(normalized)

        for model_id, entry in staged.items():
            self._entries[model_id] = entry

        return set(staged.keys()), True

    def get_manifest_warnings(self) -> list[str]:
        with self._lock:
            return list(self._manifest_warnings)

    def list_models(self) -> list[ModelRegistryEntry]:
        with self._lock:
            return [entry.model_copy(deep=True) for entry in self._entries.values()]

    def get_entry(self, model_id: str) -> ModelRegistryEntry | None:
        with self._lock:
            found = self._entries.get(model_id)
            return found.model_copy(deep=True) if found else None

    def get_active_entry(self) -> ModelRegistryEntry | None:
        with self._lock:
            if not self._active_model_id:
                return None
            found = self._entries.get(self._active_model_id)
            return found.model_copy(deep=True) if found else None

    @property
    def active_model_obj(self) -> Any:
        with self._lock:
            return self._active_model_obj

    @property
    def detector_status(self) -> DetectorStatus:
        with self._lock:
            return self._detector_status

    @property
    def status_message(self) -> str:
        with self._lock:
            return self._status_message

    @property
    def device(self) -> str:
        with self._lock:
            return self._device

    @property
    def model_loaded(self) -> bool:
        with self._lock:
            return self._active_model_obj is not None and self._detector_status == "ready"

    @property
    def model_version(self) -> str | None:
        active = self.get_active_entry()
        return active.version if active else None

    def activate_model(
        self,
        model_id: str,
        deployment_mode: DeploymentMode | None = None,
        strict: bool = True,
    ) -> tuple[bool, str, ModelRegistryEntry | None]:
        """Validate licensing, checksum, format safety, and compatibility before activation."""
        mode: DeploymentMode = self._effective_deployment_mode(deployment_mode)
        with self._lock:
            entry = self._entries.get(model_id)
            if entry is None:
                msg = f"Model '{model_id}' is not registered."
                return False, msg, None

            allowed, license_err = check_license_policy(entry, mode)
            if not allowed:
                updated = entry.model_copy(update={"active": False})
                self._entries[model_id] = updated
                if strict:
                    return False, license_err or "Blocked by licensing policy.", updated
                self._status_message = license_err or self._status_message
                self._detector_status = "not_configured"
                return False, self._status_message, updated

            load_res: CheckpointLoadResult = load_verified_checkpoint(entry, self._settings)
            updated = entry.model_copy(
                update={
                    "checkpoint_status": load_res.checkpoint_status,
                    "actual_sha256": load_res.actual_sha256,
                    "compatibility_status": load_res.compatibility_status,
                    "compatibility_note": load_res.message,
                    "active": load_res.loaded,
                }
            )
            self._entries[model_id] = updated
            self._device = load_res.device

            if not load_res.loaded:
                if self._active_model_id == model_id:
                    self._active_model_id = None
                    self._active_model_obj = None
                if self._active_model_obj is None:
                    self._detector_status = (
                        "not_configured"
                        if load_res.checkpoint_status == "missing"
                        else "checkpoint_error"
                    )
                    self._status_message = load_res.message
                return False, load_res.message, updated

            # Deactivate any previously active entry.
            for other_id, other_entry in list(self._entries.items()):
                if other_id != model_id and other_entry.active:
                    self._entries[other_id] = other_entry.model_copy(update={"active": False})

            self._active_model_id = model_id
            self._active_model_obj = load_res.model
            self._detector_status = "ready"
            self._status_message = load_res.message
            return True, load_res.message, updated
