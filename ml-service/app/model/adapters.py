"""Modular detector adapters referencing DeepfakeBench architectures.

IMPORTANT:
- No pretrained research weights are bundled with CyberGuard AI.
- Research reference entries default to `research_only` or `license_unclear`
  and CANNOT be activated in commercial mode unless verified commercial rights
  are documented.
"""

from abc import ABC, abstractmethod
from typing import Any

from app.model.metadata import (
    EvaluationMetrics,
    ModelCalibrationConfig,
    ModelPreprocessConfig,
    ModelProvenance,
    ModelRegistryEntry,
)


class BaseDetectorAdapter(ABC):
    """Abstract adapter interface implemented by each detector architecture."""

    adapter_type: str
    display_name: str

    @abstractmethod
    def build_default_entry(self) -> ModelRegistryEntry:
        """Return default unconfigured registry metadata for this adapter."""

    def validate_output_shape(self, output_numel: int) -> bool:
        """Check whether flattened model output conforms to binary detection."""
        return output_numel in {1, 2}

    def extract_fake_logit(self, flat_tensor: Any, convention: str) -> float:
        """Convert 1-logit or 2-logit binary output into a single fake-class logit."""
        if flat_tensor.numel() == 1:
            return float(flat_tensor[0].item())
        if flat_tensor.numel() == 2:
            if convention == "binary_logits_real_fake":
                return float((flat_tensor[1] - flat_tensor[0]).item())
            return float(flat_tensor[1].item())
        raise ValueError(f"Unsupported model output element count: {flat_tensor.numel()}")


class DeepfakeBenchXceptionAdapter(BaseDetectorAdapter):
    """Adapter contract aligned with DeepfakeBench Xception reference preprocessing."""

    adapter_type = "deepfakebench_xception"
    display_name = "Xception (DeepfakeBench Reference)"

    def build_default_entry(self) -> ModelRegistryEntry:
        return ModelRegistryEntry(
            model_id="xception-deepfakebench-ref",
            adapter_type=self.adapter_type,
            name="Xception — DeepfakeBench Reference Adapter",
            version="ref-0.1.0",
            description=(
                "Modular adapter matching the DeepfakeBench Xception input specification "
                "(299×299 RGB, [-1, 1] normalization). No weights are bundled."
            ),
            preferred_format="torchscript",
            provenance=ModelProvenance(
                source_repository="https://github.com/SCLBD/DeepfakeBench",
                training_datasets_note=(
                    "Reference benchmark datasets (e.g., FaceForensics++, Celeb-DF) carry "
                    "non-commercial/research restrictions. Obtain separate legal approval "
                    "before any commercial deployment."
                ),
                license_name="Research / Benchmark Reference (Verify Weights Separately)",
                license_url="https://github.com/SCLBD/DeepfakeBench",
                license_status="research_only",
                license_notes=(
                    "Research only: DeepfakeBench code and common academic deepfake datasets "
                    "do not grant blanket commercial rights for pretrained weights."
                ),
            ),
            preprocessing=ModelPreprocessConfig(
                color_space="RGB",
                input_width=299,
                input_height=299,
                mean=[0.5, 0.5, 0.5],
                std=[0.5, 0.5, 0.5],
                scale_to_unit=True,
                output_convention="binary_logits_real_fake",
            ),
            calibration=ModelCalibrationConfig(method="sigmoid", temperature=1.0),
            evaluation=None,
            commercial_activation_allowed=False,
            commercial_block_reason="Blocked: research_only license is not approved for commercial mode.",
        )


class DeepfakeBenchEfficientNetB4Adapter(BaseDetectorAdapter):
    """Adapter contract aligned with DeepfakeBench EfficientNet-B4 reference preprocessing."""

    adapter_type = "deepfakebench_efficientnet_b4"
    display_name = "EfficientNet-B4 (DeepfakeBench Reference)"

    def build_default_entry(self) -> ModelRegistryEntry:
        return ModelRegistryEntry(
            model_id="efficientnet-b4-deepfakebench-ref",
            adapter_type=self.adapter_type,
            name="EfficientNet-B4 — DeepfakeBench Reference Adapter",
            version="ref-0.1.0",
            description=(
                "Modular adapter matching EfficientNet-B4 input specification "
                "(380×380 RGB, ImageNet normalization). No weights are bundled."
            ),
            preferred_format="torchscript",
            provenance=ModelProvenance(
                source_repository="https://github.com/SCLBD/DeepfakeBench",
                training_datasets_note=(
                    "Check licensing of both backbone weights and fine-tuning datasets before "
                    "commercial use. Evaluation must be performed on independent datasets."
                ),
                license_name="Research / Benchmark Reference (Verify Weights Separately)",
                license_url="https://github.com/SCLBD/DeepfakeBench",
                license_status="research_only",
                license_notes=(
                    "Research only until replaced with a checkpoint trained on commercially "
                    "cleared datasets and documented in an external registry manifest."
                ),
            ),
            preprocessing=ModelPreprocessConfig(
                color_space="RGB",
                input_width=380,
                input_height=380,
                mean=[0.485, 0.456, 0.406],
                std=[0.229, 0.224, 0.225],
                scale_to_unit=True,
                output_convention="binary_logits_real_fake",
            ),
            calibration=ModelCalibrationConfig(method="sigmoid", temperature=1.0),
            evaluation=None,
            commercial_activation_allowed=False,
            commercial_block_reason="Blocked: research_only license is not approved for commercial mode.",
        )


class CustomTorchScriptAdapter(BaseDetectorAdapter):
    """Generic safe TorchScript adapter for verified internal or licensed checkpoints."""

    adapter_type = "custom_torchscript"
    display_name = "Custom TorchScript Detector"

    def build_default_entry(self) -> ModelRegistryEntry:
        return ModelRegistryEntry(
            model_id="custom-torchscript-v1",
            adapter_type=self.adapter_type,
            name="Custom TorchScript Binary Detector",
            version="unconfigured",
            description=(
                "Slot for a verified TorchScript (.pt / .torchscript) checkpoint with "
                "documented SHA-256 checksum, provenance, and commercial licensing."
            ),
            preferred_format="torchscript",
            provenance=ModelProvenance(
                source_repository="Internal / Customer-Supplied",
                reference_benchmark="Evaluate via app.evaluation against independent test sets",
                training_datasets_note="Document training data provenance in model registry JSON.",
                license_name="Unverified — Supply License Documentation",
                license_status="license_unclear",
                license_notes=(
                    "Commercial activation is blocked until license_status is explicitly verified "
                    "as commercial_allowed in the server-side registry manifest."
                ),
            ),
            preprocessing=ModelPreprocessConfig(
                color_space="RGB",
                input_width=224,
                input_height=224,
                mean=[0.485, 0.456, 0.406],
                std=[0.229, 0.224, 0.225],
                scale_to_unit=True,
                output_convention="single_logit_fake",
            ),
            calibration=ModelCalibrationConfig(method="sigmoid", temperature=1.0),
            evaluation=None,
            commercial_activation_allowed=False,
            commercial_block_reason="Blocked: license_unclear status requires verified commercial rights.",
        )


class SafeTensorsDetectorAdapter(BaseDetectorAdapter):
    """Safe tensor format slot preferring .safetensors to eliminate pickle risks."""

    adapter_type = "safetensors_binary"
    display_name = "SafeTensors Binary Detector"

    def build_default_entry(self) -> ModelRegistryEntry:
        return ModelRegistryEntry(
            model_id="safetensors-detector-v1",
            adapter_type=self.adapter_type,
            name="SafeTensors Pretrained Detector Slot",
            version="unconfigured",
            description=(
                "Zero-pickle weight slot for .safetensors checkpoints paired with a registered "
                "architecture factory and verified license manifest."
            ),
            preferred_format="safetensors",
            provenance=ModelProvenance(
                source_repository="Internal / Hugging Face (Verify Model Card License)",
                reference_benchmark="DeepfakeBench cross-dataset evaluation protocol",
                training_datasets_note="Must document dataset licensing and independent evaluation results.",
                license_name="Unverified — Verify Model Card Before Activation",
                license_status="license_unclear",
                license_notes=(
                    "Many public pretrained deepfake checkpoints are non-commercial or unclear. "
                    "Commercial activation stays blocked until verified as commercial_allowed."
                ),
            ),
            preprocessing=ModelPreprocessConfig(
                color_space="RGB",
                input_width=224,
                input_height=224,
                mean=[0.485, 0.456, 0.406],
                std=[0.229, 0.224, 0.225],
                scale_to_unit=True,
                output_convention="binary_logits_real_fake",
            ),
            calibration=ModelCalibrationConfig(method="sigmoid", temperature=1.0),
            evaluation=None,
            commercial_activation_allowed=False,
            commercial_block_reason="Blocked: license_unclear status requires verified commercial rights.",
        )


ADAPTER_MAP: dict[str, BaseDetectorAdapter] = {
    DeepfakeBenchXceptionAdapter.adapter_type: DeepfakeBenchXceptionAdapter(),
    DeepfakeBenchEfficientNetB4Adapter.adapter_type: DeepfakeBenchEfficientNetB4Adapter(),
    CustomTorchScriptAdapter.adapter_type: CustomTorchScriptAdapter(),
    SafeTensorsDetectorAdapter.adapter_type: SafeTensorsDetectorAdapter(),
}


def get_adapter(adapter_type: str) -> BaseDetectorAdapter | None:
    """Lookup registered detector adapter implementation by type."""
    return ADAPTER_MAP.get(adapter_type)


def get_default_catalog() -> list[ModelRegistryEntry]:
    """Return built-in unconfigured adapter reference entries (no fake weights/metrics)."""
    return [adapter.build_default_entry() for adapter in ADAPTER_MAP.values()]


def attach_evaluation_metadata(entry: ModelRegistryEntry, metrics: EvaluationMetrics) -> ModelRegistryEntry:
    """Return copy of registry entry with verified independent evaluation metrics attached."""
    return entry.model_copy(update={"evaluation": metrics})
