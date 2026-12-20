"""Model metadata, provenance, licensing, and evaluation data models."""

from typing import Literal

from pydantic import BaseModel, Field

LicenseStatus = Literal["commercial_allowed", "research_only", "license_unclear"]
CheckpointStatus = Literal[
    "missing",
    "present_unverified",
    "checksum_mismatch",
    "unsupported_format",
    "invalid_checkpoint",
    "verified",
]
DeploymentMode = Literal["commercial", "research"]
AdapterFormat = Literal["torchscript", "safetensors"]


class ModelPreprocessConfig(BaseModel):
    """Model-specific preprocessing matching the original architecture config."""

    color_space: Literal["RGB"] = "RGB"
    input_width: int = Field(default=224, ge=32, le=1024)
    input_height: int = Field(default=224, ge=32, le=1024)
    mean: list[float] = Field(default_factory=lambda: [0.485, 0.456, 0.406], min_length=3, max_length=3)
    std: list[float] = Field(default_factory=lambda: [0.229, 0.224, 0.225], min_length=3, max_length=3)
    scale_to_unit: bool = True
    output_convention: Literal["single_logit_fake", "binary_logits_real_fake"] = "single_logit_fake"


class ModelProvenance(BaseModel):
    """Origin and governance metadata for a model checkpoint."""

    source_repository: str
    reference_benchmark: str = "DeepfakeBench (research & evaluation reference only)"
    training_datasets_note: str
    license_name: str
    license_url: str | None = None
    license_status: LicenseStatus = "license_unclear"
    license_notes: str
    added_at: str | None = None


class EvaluationMetrics(BaseModel):
    """Measured evaluation metrics from an independent test dataset.

    Never populated with assumed or synthetic accuracy figures.
    """

    dataset_name: str
    is_cross_dataset: bool = False
    sample_count: int = Field(ge=2)
    positive_count: int = Field(ge=1)
    negative_count: int = Field(ge=1)
    threshold: float = Field(ge=0.0, le=1.0)
    roc_auc: float = Field(ge=0.0, le=1.0)
    precision: float = Field(ge=0.0, le=1.0)
    recall: float = Field(ge=0.0, le=1.0)
    f1_score: float = Field(ge=0.0, le=1.0)
    false_positive_rate: float = Field(ge=0.0, le=1.0)
    false_negative_rate: float = Field(ge=0.0, le=1.0)
    evaluated_at: str
    notes: str = ""


class ModelCalibrationConfig(BaseModel):
    method: Literal["sigmoid", "temperature_scaling", "platt_scaling"] = "sigmoid"
    temperature: float = Field(default=1.0, gt=0.0)
    platt_slope: float | None = None
    platt_intercept: float | None = None
    threshold_note: str | None = None


class ModelRegistryEntry(BaseModel):
    """Catalog record for a pretrained or custom deepfake detector adapter."""

    model_id: str
    adapter_type: str
    name: str
    version: str
    description: str
    preferred_format: AdapterFormat = "torchscript"
    checkpoint_path: str = ""
    expected_sha256: str = ""
    actual_sha256: str | None = None
    checkpoint_status: CheckpointStatus = "missing"
    compatibility_status: Literal["untested", "compatible", "incompatible"] = "untested"
    compatibility_note: str = "Checkpoint not yet mounted or verified."
    provenance: ModelProvenance
    preprocessing: ModelPreprocessConfig = Field(default_factory=ModelPreprocessConfig)
    calibration: ModelCalibrationConfig = Field(default_factory=ModelCalibrationConfig)
    evaluation: EvaluationMetrics | None = None
    active: bool = False
    commercial_activation_allowed: bool = False
    commercial_block_reason: str | None = None
