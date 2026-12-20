"""Modular PyTorch checkpoint loader and confidence calibration interface.

SAFETY & INTEGRITY RULES:
- Never invents model weights or trains on synthetic placeholder data.
- Never fabricates confidence scores.
- Reports detector_status="not_configured" when no validated checkpoint is mounted.
- Loads TorchScript models safely; refuses arbitrary unsafe pickle execution.
"""

from dataclasses import dataclass
import json
import math
from pathlib import Path
from typing import Any

import numpy as np

from app.config import Settings
from app.schemas import DetectorStatus

try:
    import torch  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - allows non-torch metadata checks
    torch = None  # type: ignore[assignment]


@dataclass(frozen=True)
class ModelMetadata:
    version: str
    input_size: int
    calibration_temperature: float
    calibration_method: str
    platt_slope: float | None = None
    platt_intercept: float | None = None
    threshold_note: str | None = None


def _sigmoid(value: float) -> float:
    clamped = max(-60.0, min(60.0, value))
    return 1.0 / (1.0 + math.exp(-clamped))


class DeepfakeImageDetector:
    """Loads an external validated TorchScript deepfake detector checkpoint."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._model: Any = None
        self._status: DetectorStatus = "not_configured"
        self._status_message: str = (
            "Detector Not Connected — no MODEL_CHECKPOINT_PATH is configured. "
            "No deepfake confidence scores are generated."
        )
        self._metadata: ModelMetadata | None = None
        self._device: str = self._resolve_device(settings.torch_device)
        self._load_if_configured()

    @staticmethod
    def _resolve_device(requested: str) -> str:
        req = (requested or "cpu").strip().lower()
        if req.startswith("cuda") and torch is not None and torch.cuda.is_available():
            return req
        return "cpu"

    @property
    def status(self) -> DetectorStatus:
        return self._status

    @property
    def status_message(self) -> str:
        return self._status_message

    @property
    def model_loaded(self) -> bool:
        return self._model is not None and self._status == "ready"

    @property
    def model_version(self) -> str | None:
        return self._metadata.version if self._metadata else None

    @property
    def device(self) -> str:
        return self._device

    @property
    def input_size(self) -> int:
        return self._metadata.input_size if self._metadata else self._settings.model_input_size

    @property
    def calibration_enabled(self) -> bool:
        if self._metadata is None:
            return False
        if self._metadata.platt_slope is not None and self._metadata.platt_intercept is not None:
            return True
        return self._metadata.calibration_temperature > 0 and self._metadata.calibration_temperature != 1.0

    def _load_metadata(self, checkpoint_path: Path) -> ModelMetadata:
        version = self._settings.model_version_override.strip() or checkpoint_path.stem
        input_size = int(self._settings.model_input_size)
        temperature = max(1e-3, float(self._settings.calibration_temperature))
        calibration_method = "temperature_scaling" if temperature != 1.0 else "sigmoid"
        platt_slope: float | None = None
        platt_intercept: float | None = None
        threshold_note: str | None = None

        meta_path_str = self._settings.model_metadata_path.strip()
        if meta_path_str:
            meta_path = Path(meta_path_str).resolve()
            if meta_path.is_file():
                payload = json.loads(meta_path.read_text(encoding="utf-8"))
                version = str(payload.get("model_version") or version)[:100]
                if isinstance(payload.get("input_size"), int) and 32 <= payload["input_size"] <= 1024:
                    input_size = payload["input_size"]
                cal = payload.get("calibration") or {}
                if isinstance(cal.get("temperature"), (int, float)) and cal["temperature"] > 0:
                    temperature = float(cal["temperature"])
                    calibration_method = "temperature_scaling"
                if (
                    isinstance(cal.get("platt_slope"), (int, float))
                    and isinstance(cal.get("platt_intercept"), (int, float))
                ):
                    platt_slope = float(cal["platt_slope"])
                    platt_intercept = float(cal["platt_intercept"])
                    calibration_method = "platt_scaling"
                if payload.get("threshold_note"):
                    threshold_note = str(payload["threshold_note"])[:240]

        return ModelMetadata(
            version=version,
            input_size=input_size,
            calibration_temperature=temperature,
            calibration_method=calibration_method,
            platt_slope=platt_slope,
            platt_intercept=platt_intercept,
            threshold_note=threshold_note,
        )

    def _load_if_configured(self) -> None:
        raw_path = self._settings.model_checkpoint_path.strip()
        if not raw_path:
            self._status = "not_configured"
            self._status_message = (
                "Detector Not Connected — no validated PyTorch checkpoint is configured. "
                "Set MODEL_CHECKPOINT_PATH to mount a trained TorchScript model."
            )
            return

        checkpoint_path = Path(raw_path).resolve()
        if not checkpoint_path.is_file():
            self._status = "not_configured"
            self._status_message = (
                "Detector Not Connected — configured MODEL_CHECKPOINT_PATH file was not found. "
                "Verify the mounted checkpoint path."
            )
            return

        if torch is None:
            self._status = "checkpoint_error"
            self._status_message = "PyTorch runtime is not installed; cannot load checkpoint."
            return

        try:
            metadata = self._load_metadata(checkpoint_path)
            # Load TorchScript archive strictly (never loads arbitrary raw pickle state dicts).
            model = torch.jit.load(str(checkpoint_path), map_location=self._device)
            model.eval()
            self._model = model
            self._metadata = metadata
            self._status = "ready"
            self._status_message = (
                f"Validated TorchScript checkpoint loaded ({metadata.version}) on {self._device}."
            )
        except Exception:
            self._model = None
            self._metadata = None
            self._status = "checkpoint_error"
            self._status_message = (
                "Failed to load MODEL_CHECKPOINT_PATH. Provide a valid TorchScript (.pt) "
                "model exported via torch.jit.trace or torch.jit.script."
            )

    def calibrate_logit(self, raw_logit: float) -> tuple[float, str]:
        """Convert raw model logit to calibrated probability in [0, 1]."""
        if self._metadata is not None:
            if self._metadata.platt_slope is not None and self._metadata.platt_intercept is not None:
                z = (self._metadata.platt_slope * raw_logit) + self._metadata.platt_intercept
                return round(_sigmoid(z), 4), "platt_scaling"
            temp = max(1e-3, self._metadata.calibration_temperature)
            method = "temperature_scaling" if temp != 1.0 else "sigmoid"
            return round(_sigmoid(raw_logit / temp), 4), method
        return round(_sigmoid(raw_logit), 4), "sigmoid"

    def predict(self, input_tensor_np: np.ndarray) -> tuple[float, float, str, str | None]:
        """Run CPU/GPU forward inference and return (raw_logit, calibrated_prob, method, threshold_note)."""
        if not self.model_loaded or torch is None:
            raise RuntimeError("Detector model is not loaded.")

        tensor = torch.from_numpy(input_tensor_np).to(self._device)
        with torch.no_grad():
            output = self._model(tensor)

        if isinstance(output, (tuple, list)):
            output = output[0]
        flat = output.detach().float().cpu().view(-1)
        if flat.numel() == 0:
            raise ValueError("Model returned an empty output tensor.")

        if flat.numel() == 1:
            raw_logit = float(flat[0].item())
        elif flat.numel() == 2:
            # Binary logits [real, manipulated] -> log-odds margin for manipulated class.
            raw_logit = float((flat[1] - flat[0]).item())
        else:
            raise ValueError(f"Unsupported model output shape with {flat.numel()} values.")

        if not math.isfinite(raw_logit):
            raise ValueError("Model returned a non-finite logit value.")

        calibrated_prob, method = self.calibrate_logit(raw_logit)
        note = self._metadata.threshold_note if self._metadata else None
        return round(raw_logit, 5), calibrated_prob, method, note
