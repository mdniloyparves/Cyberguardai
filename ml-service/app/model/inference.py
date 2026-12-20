"""Inference orchestration supporting ModelRegistry, CPU/GPU, batch control, and timeouts."""

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
import math
import uuid

import numpy as np

from app.config import Settings
from app.forensic_analysis import run_forensic_analysis
from app.model.adapters import get_adapter
from app.model.detector import DeepfakeImageDetector
from app.model.metadata import ModelCalibrationConfig, ModelRegistryEntry
from app.model.registry import ModelRegistry
from app.preprocessing import DecodedImageBundle, preprocess_for_model, preprocess_with_config
from app.schemas import ImageDetectionResponse, ModelInferenceResult

try:
    import torch  # type: ignore[import-not-found]
except Exception:  # pragma: no cover
    torch = None  # type: ignore[assignment]


def _sigmoid(value: float) -> float:
    clamped = max(-60.0, min(60.0, value))
    return 1.0 / (1.0 + math.exp(-clamped))


def calibrate_probability(raw_logit: float, cal: ModelCalibrationConfig) -> tuple[float, str]:
    """Apply configured calibration (Platt or temperature scaling) to a raw logit."""
    if cal.platt_slope is not None and cal.platt_intercept is not None:
        z = (cal.platt_slope * raw_logit) + cal.platt_intercept
        return round(_sigmoid(z), 4), "platt_scaling"
    temp = max(1e-3, float(cal.temperature))
    method = "temperature_scaling" if temp != 1.0 else "sigmoid"
    return round(_sigmoid(raw_logit / temp), 4), method


class InferenceEngine:
    """Runs measurable forensics and optional validated PyTorch inference with timeout guards."""

    def __init__(
        self,
        detector: DeepfakeImageDetector | ModelRegistry,
        settings: Settings,
    ) -> None:
        self._settings = settings
        self._registry: ModelRegistry | None = detector if isinstance(detector, ModelRegistry) else None
        self._legacy_detector: DeepfakeImageDetector | None = (
            detector if isinstance(detector, DeepfakeImageDetector) else None
        )
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="cg-infer")

    def _run_registry_batch(
        self,
        entry: ModelRegistryEntry,
        model_obj: object,
        batch_np: np.ndarray,
        device: str,
    ) -> list[tuple[float, float, str]]:
        if torch is None:
            raise RuntimeError("PyTorch runtime unavailable.")
        if batch_np.shape[0] > max(1, self._settings.max_batch_size):
            raise ValueError("Batch size exceeds MAX_BATCH_SIZE limit.")

        tensor = torch.from_numpy(batch_np).to(device)
        with torch.no_grad():
            output = model_obj(tensor)  # type: ignore[operator]
        if isinstance(output, (tuple, list)):
            output = output[0]

        out_cpu = output.detach().float().cpu()
        if out_cpu.ndim == 1:
            out_cpu = out_cpu.unsqueeze(0)

        adapter = get_adapter(entry.adapter_type)
        results: list[tuple[float, float, str]] = []
        for row_idx in range(batch_np.shape[0]):
            flat = out_cpu[row_idx].view(-1)
            if adapter is not None:
                raw_logit = adapter.extract_fake_logit(flat, entry.preprocessing.output_convention)
            elif flat.numel() == 1:
                raw_logit = float(flat[0].item())
            elif flat.numel() == 2:
                raw_logit = float((flat[1] - flat[0]).item())
            else:
                raise ValueError(f"Unsupported output shape: {flat.numel()} values.")

            if not math.isfinite(raw_logit):
                raise ValueError("Model returned a non-finite logit.")

            prob, method = calibrate_probability(raw_logit, entry.calibration)
            results.append((round(raw_logit, 5), prob, method))
        return results

    def analyze(
        self,
        bundle: DecodedImageBundle,
        file_size_bytes: int,
        sha256: str,
    ) -> ImageDetectionResponse:
        analysis_id = str(uuid.uuid4())
        forensics = run_forensic_analysis(
            bundle=bundle,
            file_size_bytes=file_size_bytes,
            sha256=sha256,
            max_faces=self._settings.max_faces_to_report,
        )

        limitations = [
            "Preliminary image forensic indicators (metadata, compression/ELA, sharpness, noise, face localization) cannot prove authenticity or manipulation on their own.",
            "This service is not production-ready for evidentiary decisions until a validated checkpoint is benchmarked on representative real and manipulated datasets.",
        ]
        recommendations = [
            "Verify image provenance through original camera files, publishing source, or C2PA Content Credentials when available.",
            "Do not make legal, identity, or disciplinary decisions from automated scores alone.",
        ]

        # Registry-backed path (Phase 3.2)
        if self._registry is not None:
            active_entry = self._registry.get_active_entry()
            model_obj = self._registry.active_model_obj
            if not self._registry.model_loaded or active_entry is None or model_obj is None:
                limitations.insert(0, self._registry.status_message)
                recommendations.insert(
                    0,
                    "Mount a verified TorchScript checkpoint with approved licensing to enable calibrated ML scoring.",
                )
                return ImageDetectionResponse(
                    analysis_id=analysis_id,
                    detector_status=self._registry.detector_status,
                    model_version=self._registry.model_version,
                    forensic_indicators=forensics,
                    confidence_score=None,
                    model_inference=ModelInferenceResult(
                        executed=False,
                        details={"reason": self._registry.status_message},
                    ),
                    limitations=limitations,
                    recommendations=recommendations,
                )

            try:
                prep = active_entry.preprocessing
                batch_np = preprocess_with_config(
                    bundle.pil_image,
                    input_width=prep.input_width,
                    input_height=prep.input_height,
                    mean=prep.mean,
                    std=prep.std,
                    scale_to_unit=prep.scale_to_unit,
                )
                timeout_s = max(1.0, float(self._settings.inference_timeout_seconds))
                future = self._executor.submit(
                    self._run_registry_batch,
                    active_entry,
                    model_obj,
                    batch_np,
                    self._registry.device,
                )
                raw_logit, calibrated_prob, method = future.result(timeout=timeout_s)[0]
                return ImageDetectionResponse(
                    analysis_id=analysis_id,
                    detector_status="ready",
                    model_version=active_entry.version,
                    forensic_indicators=forensics,
                    confidence_score=calibrated_prob,
                    model_inference=ModelInferenceResult(
                        executed=True,
                        raw_logit=raw_logit,
                        calibrated_probability=calibrated_prob,
                        calibration_method=method,
                        threshold_note=active_entry.calibration.threshold_note,
                        details={
                            "model_id": active_entry.model_id,
                            "device": self._registry.device,
                            "input_size": f"{prep.input_width}x{prep.input_height}",
                            "batch_size": 1,
                            "license_status": active_entry.provenance.license_status,
                        },
                    ),
                    limitations=limitations,
                    recommendations=recommendations,
                )
            except FuturesTimeoutError:
                limitations.insert(0, "Model inference exceeded the configured timeout; no score was produced.")
                return ImageDetectionResponse(
                    analysis_id=analysis_id,
                    detector_status="inference_error",
                    model_version=active_entry.version,
                    forensic_indicators=forensics,
                    confidence_score=None,
                    model_inference=ModelInferenceResult(
                        executed=False,
                        details={"reason": "Inference timeout."},
                    ),
                    limitations=limitations,
                    recommendations=recommendations,
                )
            except Exception:
                limitations.insert(0, "Model inference failed at runtime; no confidence score was produced.")
                return ImageDetectionResponse(
                    analysis_id=analysis_id,
                    detector_status="inference_error",
                    model_version=active_entry.version,
                    forensic_indicators=forensics,
                    confidence_score=None,
                    model_inference=ModelInferenceResult(
                        executed=False,
                        details={"reason": "Inference runtime error."},
                    ),
                    limitations=limitations,
                    recommendations=recommendations,
                )

        # Backwards-compatible legacy DeepfakeImageDetector path (used by Phase 3 unit tests)
        assert self._legacy_detector is not None
        if not self._legacy_detector.model_loaded:
            limitations.insert(0, self._legacy_detector.status_message)
            recommendations.insert(
                0,
                "Mount a validated TorchScript deepfake detection checkpoint via MODEL_CHECKPOINT_PATH to enable calibrated ML scoring.",
            )
            return ImageDetectionResponse(
                analysis_id=analysis_id,
                detector_status=self._legacy_detector.status,
                model_version=self._legacy_detector.model_version,
                forensic_indicators=forensics,
                confidence_score=None,
                model_inference=ModelInferenceResult(
                    executed=False,
                    details={"reason": self._legacy_detector.status_message},
                ),
                limitations=limitations,
                recommendations=recommendations,
            )

        try:
            tensor_input = preprocess_for_model(bundle.pil_image, self._legacy_detector.input_size)
            raw_logit, calibrated_prob, method, threshold_note = self._legacy_detector.predict(tensor_input)
            return ImageDetectionResponse(
                analysis_id=analysis_id,
                detector_status="ready",
                model_version=self._legacy_detector.model_version,
                forensic_indicators=forensics,
                confidence_score=calibrated_prob,
                model_inference=ModelInferenceResult(
                    executed=True,
                    raw_logit=raw_logit,
                    calibrated_probability=calibrated_prob,
                    calibration_method=method,
                    threshold_note=threshold_note,
                    details={
                        "device": self._legacy_detector.device,
                        "input_size": self._legacy_detector.input_size,
                    },
                ),
                limitations=limitations,
                recommendations=recommendations,
            )
        except Exception:
            limitations.insert(0, "Model inference failed at runtime; no confidence score was produced.")
            return ImageDetectionResponse(
                analysis_id=analysis_id,
                detector_status="inference_error",
                model_version=self._legacy_detector.model_version,
                forensic_indicators=forensics,
                confidence_score=None,
                model_inference=ModelInferenceResult(
                    executed=False,
                    details={"reason": "Inference runtime error."},
                ),
                limitations=limitations,
                recommendations=recommendations,
            )
