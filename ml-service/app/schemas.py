"""Pydantic request/response schemas for the CyberGuard AI ML Service."""

from typing import Any, Literal

from pydantic import BaseModel, Field

DetectorStatus = Literal[
    "not_configured",
    "ready",
    "checkpoint_error",
    "inference_error",
]


class HealthResponse(BaseModel):
    ok: bool = True
    service: str
    version: str
    detector_status: DetectorStatus
    model_version: str | None = None


class DetectorStatusResponse(BaseModel):
    detector_status: DetectorStatus
    model_loaded: bool
    model_version: str | None = None
    device: str
    supported_formats: list[str]
    max_upload_bytes: int
    max_image_pixels: int
    calibration_enabled: bool
    message: str
    production_ready: bool = False


class ImageMetadataInfo(BaseModel):
    format: str
    mime_type: str
    mode: str
    width: int
    height: int
    megapixels: float
    file_size_bytes: int
    has_exif: bool
    exif_tag_count: int
    exif_software_hint: str | None = None
    exif_camera_hint: str | None = None
    has_icc_profile: bool
    sha256: str


class CompressionIndicators(BaseModel):
    bits_per_pixel: float
    format_lossy: bool
    jpeg_quality_estimate_note: str
    ela_mean_diff: float | None = None
    ela_std_diff: float | None = None
    ela_max_diff: float | None = None
    ela_summary: str


class IntegrityChecks(BaseModel):
    magic_bytes_valid: bool
    pillow_verify_passed: bool
    full_decode_passed: bool
    truncation_detected: bool
    decompression_guard_passed: bool


class FaceRegionSummary(BaseModel):
    face_detector_available: bool
    detected_face_count: int
    bounding_boxes: list[dict[str, int]] = Field(default_factory=list)
    note: str


class ArtifactIndicators(BaseModel):
    laplacian_sharpness: float
    high_frequency_energy_ratio: float
    noise_sigma_estimate: float
    channel_correlation_rg: float | None = None
    channel_correlation_rb: float | None = None
    channel_correlation_gb: float | None = None
    aspect_ratio: float
    summary: str


class ForensicIndicators(BaseModel):
    """Measurable preliminary image forensic signals (NOT verified deepfake detection)."""

    classification_note: str = (
        "Measurable preliminary image forensics only. These indicators cannot verify "
        "whether an image is authentic or AI-generated."
    )
    metadata: ImageMetadataInfo
    compression: CompressionIndicators
    integrity: IntegrityChecks
    face_regions: FaceRegionSummary
    artifacts: ArtifactIndicators


class ModelInferenceResult(BaseModel):
    executed: bool
    raw_logit: float | None = None
    calibrated_probability: float | None = None
    calibration_method: str | None = None
    threshold_note: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class ImageDetectionResponse(BaseModel):
    analysis_id: str
    detector_status: DetectorStatus
    model_version: str | None = None
    forensic_indicators: ForensicIndicators
    confidence_score: float | None = None
    model_inference: ModelInferenceResult
    limitations: list[str]
    recommendations: list[str]
