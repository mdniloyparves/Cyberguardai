"""Safe checkpoint verification and loading (SHA-256, confinement, zero untrusted pickle).

SECURITY RULES:
- Never calls pickle.load or torch.load(..., weights_only=False).
- Explicitly rejects .pkl, .pickle, .ckpt, .bin raw pickle formats.
- Verifies SHA-256 checksum when expected_sha256 is supplied (or always when
  require_checkpoint_checksum=True).
- Enforces directory confinement inside allowed_model_dir when configured.
- Checks commercial licensing before activation in commercial deployment mode.
"""

from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import re
from typing import Any

from app.config import Settings
from app.model.adapters import get_adapter
from app.model.metadata import CheckpointStatus, DeploymentMode, ModelRegistryEntry

UNSAFE_EXTENSIONS = {".pkl", ".pickle", ".ckpt", ".joblib", ".dill"}
TORCHSCRIPT_EXTENSIONS = {".pt", ".pth", ".torchscript"}
SAFETENSORS_EXTENSIONS = {".safetensors"}
SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")

try:
    import torch  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    torch = None  # type: ignore[assignment]

try:
    from safetensors import safe_open  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    safe_open = None  # type: ignore[assignment]


@dataclass(frozen=True)
class CheckpointLoadResult:
    loaded: bool
    model: Any
    checkpoint_status: CheckpointStatus
    actual_sha256: str | None
    compatibility_status: str
    device: str
    message: str


def compute_file_sha256(file_path: Path) -> str:
    """Compute streaming SHA-256 digest without loading huge checkpoints into RAM."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_confined_path(
    raw_path: str,
    allowed_dir_raw: str,
    *,
    reject_symlinks: bool = True,
) -> tuple[Path | None, str | None]:
    """Resolve a path and enforce strict containment inside allowed_dir when configured."""
    cleaned = (raw_path or "").strip()
    if not cleaned:
        return None, "Path is empty."
    if "\x00" in cleaned:
        return None, "Path contains an invalid null byte and was rejected."
    raw_obj = Path(cleaned)
    if reject_symlinks and raw_obj.is_symlink():
        return None, "Symlink paths are rejected for security."
    try:
        candidate = raw_obj.resolve(strict=False)
    except OSError:
        return None, "Path could not be resolved safely."
    allowed_clean = (allowed_dir_raw or "").strip()
    if allowed_clean:
        if "\x00" in allowed_clean:
            return None, "ALLOWED_MODEL_DIR contains an invalid null byte."
        try:
            allowed_dir = Path(allowed_clean).resolve(strict=False)
        except OSError:
            return None, "ALLOWED_MODEL_DIR could not be resolved safely."
        if candidate == allowed_dir or not str(candidate).startswith(str(allowed_dir) + os.sep):
            return None, "Path is outside ALLOWED_MODEL_DIR and was rejected."
    return candidate, None


def resolve_device(requested: str) -> str:
    req = (requested or "cpu").strip().lower()
    if req.startswith("cuda") and torch is not None and torch.cuda.is_available():
        return req
    return "cpu"


def check_license_policy(entry: ModelRegistryEntry, deployment_mode: DeploymentMode) -> tuple[bool, str | None]:
    """Check whether entry's license allows activation under the target deployment mode."""
    status = entry.provenance.license_status
    if deployment_mode == "commercial":
        if status == "commercial_allowed":
            return True, None
        return (
            False,
            f"Activation blocked: license_status is '{status}'. Commercial deployment requires 'commercial_allowed'.",
        )
    # Research mode permits research_only or commercial_allowed, still warns on unclear.
    if status == "license_unclear":
        return (
            False,
            "Activation blocked: license_status is 'license_unclear'. Document source license before activation.",
        )
    return True, None


def verify_checkpoint_file(entry: ModelRegistryEntry, settings: Settings) -> tuple[CheckpointStatus, str | None, str, Path | None]:
    """Validate path confinement, file extension safety, and SHA-256 checksum."""
    raw_path = (entry.checkpoint_path or "").strip()
    if not raw_path:
        return "missing", None, "No checkpoint path configured for this model.", None

    candidate, confine_err = resolve_confined_path(raw_path, settings.allowed_model_dir)
    if confine_err or candidate is None:
        return (
            "invalid_checkpoint",
            None,
            "Checkpoint path is outside ALLOWED_MODEL_DIR and was rejected.",
            None,
        )

    if not candidate.is_file():
        return "missing", None, "Configured checkpoint file does not exist.", None

    suffix = candidate.suffix.lower()
    if suffix in UNSAFE_EXTENSIONS:
        return (
            "unsupported_format",
            None,
            f"Rejected unsafe pickle checkpoint format '{suffix}'. Use TorchScript (.pt/.torchscript) or .safetensors.",
            None,
        )

    if suffix not in TORCHSCRIPT_EXTENSIONS and suffix not in SAFETENSORS_EXTENSIONS:
        return (
            "unsupported_format",
            None,
            f"Unsupported checkpoint extension '{suffix}'. Allowed: .torchscript, .pt, .pth, .safetensors.",
            None,
        )

    expected_sha = (entry.expected_sha256 or "").strip().lower()
    if expected_sha and not SHA256_HEX_RE.match(expected_sha):
        return (
            "invalid_checkpoint",
            None,
            "Invalid expected_sha256 format. Expected exactly 64 hexadecimal characters.",
            None,
        )

    actual_sha = compute_file_sha256(candidate)
    if expected_sha:
        if not hmac.compare_digest(actual_sha.encode("ascii"), expected_sha.encode("ascii")):
            return (
                "checksum_mismatch",
                actual_sha,
                "SHA-256 checksum mismatch! Checkpoint rejected before loading.",
                candidate,
            )
        return "verified", actual_sha, "Checkpoint SHA-256 verified.", candidate

    if settings.require_checkpoint_checksum:
        return (
            "present_unverified",
            actual_sha,
            "Checkpoint rejected: REQUIRE_CHECKPOINT_CHECKSUM is enabled and expected_sha256 is empty.",
            candidate,
        )

    return "present_unverified", actual_sha, "Checkpoint present (no expected SHA-256 pin supplied).", candidate


def _probe_compatibility(model: Any, entry: ModelRegistryEntry, device: str) -> tuple[bool, str]:
    """Run a single zero-tensor shape compatibility probe (never produces real verdicts)."""
    if torch is None:
        return False, "PyTorch runtime unavailable."
    try:
        adapter = get_adapter(entry.adapter_type)
        dummy = torch.zeros(
            (1, 3, entry.preprocessing.input_height, entry.preprocessing.input_width),
            dtype=torch.float32,
            device=device,
        )
        with torch.no_grad():
            output = model(dummy)
        if isinstance(output, (tuple, list)):
            output = output[0]
        flat = output.detach().float().cpu().view(-1)
        if adapter is not None and not adapter.validate_output_shape(int(flat.numel())):
            return False, f"Incompatible output shape: expected 1 or 2 logits, got {flat.numel()}."
        if flat.numel() not in {1, 2}:
            return False, f"Incompatible output shape: expected 1 or 2 logits, got {flat.numel()}."
        return True, (
            f"Compatible binary output ({flat.numel()} logit(s)) for "
            f"{entry.preprocessing.input_width}x{entry.preprocessing.input_height} RGB input."
        )
    except Exception:
        return False, "Model failed input/output compatibility shape probe."


def load_verified_checkpoint(entry: ModelRegistryEntry, settings: Settings) -> CheckpointLoadResult:
    """Safely verify and initialize a model checkpoint without untrusted pickle loading."""
    device = resolve_device(settings.torch_device)
    ckpt_status, actual_sha, msg, path = verify_checkpoint_file(entry, settings)

    if ckpt_status in {"missing", "checksum_mismatch", "unsupported_format", "invalid_checkpoint"} or path is None:
        return CheckpointLoadResult(
            loaded=False,
            model=None,
            checkpoint_status=ckpt_status,
            actual_sha256=actual_sha,
            compatibility_status="untested",
            device=device,
            message=msg,
        )

    if settings.require_checkpoint_checksum and ckpt_status != "verified":
        return CheckpointLoadResult(
            loaded=False,
            model=None,
            checkpoint_status=ckpt_status,
            actual_sha256=actual_sha,
            compatibility_status="untested",
            device=device,
            message=msg,
        )

    suffix = path.suffix.lower()
    if suffix in SAFETENSORS_EXTENSIONS:
        if safe_open is None:
            return CheckpointLoadResult(
                loaded=False,
                model=None,
                checkpoint_status="present_unverified",
                actual_sha256=actual_sha,
                compatibility_status="untested",
                device=device,
                message="safetensors package is not installed; install safetensors to inspect this checkpoint.",
            )
        try:
            # Verify header integrity safely without executing arbitrary code.
            with safe_open(str(path), framework="numpy", device="cpu") as f:
                tensor_count = len(list(f.keys()))
            return CheckpointLoadResult(
                loaded=False,
                model=None,
                checkpoint_status=ckpt_status,
                actual_sha256=actual_sha,
                compatibility_status="untested",
                device=device,
                message=(
                    f"SafeTensors archive integrity verified ({tensor_count} tensors). "
                    "Attach the matching PyTorch architecture module to run forward inference."
                ),
            )
        except Exception:
            return CheckpointLoadResult(
                loaded=False,
                model=None,
                checkpoint_status="invalid_checkpoint",
                actual_sha256=actual_sha,
                compatibility_status="incompatible",
                device=device,
                message="Invalid or corrupted .safetensors checkpoint file.",
            )

    if torch is None:
        return CheckpointLoadResult(
            loaded=False,
            model=None,
            checkpoint_status="invalid_checkpoint",
            actual_sha256=actual_sha,
            compatibility_status="untested",
            device=device,
            message="PyTorch runtime is not installed; cannot load TorchScript checkpoint.",
        )

    # Strictly TorchScript archive only (rejects raw pickled state_dict files).
    try:
        model = torch.jit.load(str(path), map_location=device)
        model.eval()
    except Exception:
        return CheckpointLoadResult(
            loaded=False,
            model=None,
            checkpoint_status="invalid_checkpoint",
            actual_sha256=actual_sha,
            compatibility_status="incompatible",
            device=device,
            message=(
                "Checkpoint could not be loaded as a TorchScript archive. "
                "Untrusted pickle checkpoints are blocked; export via torch.jit.script or torch.jit.trace."
            ),
        )

    compatible, compat_msg = _probe_compatibility(model, entry, device)
    if not compatible:
        return CheckpointLoadResult(
            loaded=False,
            model=None,
            checkpoint_status="invalid_checkpoint",
            actual_sha256=actual_sha,
            compatibility_status="incompatible",
            device=device,
            message=compat_msg,
        )

    return CheckpointLoadResult(
        loaded=True,
        model=model,
        checkpoint_status=ckpt_status,
        actual_sha256=actual_sha,
        compatibility_status="compatible",
        device=device,
        message=f"Verified TorchScript model loaded on {device}. {compat_msg}",
    )
