"""Tests for missing model checkpoint handling, calibration math, and error safety."""

from io import BytesIO
from pathlib import Path

from PIL import Image

from app.config import Settings
from app.model.detector import DeepfakeImageDetector
from app.model.inference import InferenceEngine
from app.preprocessing import decode_and_validate_image


def _sample_jpeg_bytes() -> bytes:
    img = Image.new("RGB", (96, 96), color=(120, 130, 140))
    buf = BytesIO()
    img.save(buf, format="JPEG", quality=85)
    return buf.getvalue()


def test_missing_checkpoint_returns_not_configured_and_null_score() -> None:
    settings = Settings(
        app_env="development",
        ml_service_api_key="unit-key",
        model_checkpoint_path="",
    )
    detector = DeepfakeImageDetector(settings)
    assert detector.status == "not_configured"
    assert detector.model_loaded is False

    raw = _sample_jpeg_bytes()
    bundle = decode_and_validate_image(raw, expected_mime="image/jpeg", settings=settings)
    engine = InferenceEngine(detector, settings)
    response = engine.analyze(bundle, file_size_bytes=len(raw), sha256="0" * 64)

    assert response.detector_status == "not_configured"
    assert response.confidence_score is None
    assert response.model_inference.executed is False
    assert response.forensic_indicators.compression.ela_mean_diff is not None
    assert len(response.limitations) >= 2
    assert len(response.recommendations) >= 2


def test_nonexistent_checkpoint_path_returns_not_configured(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.pt"
    settings = Settings(
        app_env="development",
        ml_service_api_key="unit-key",
        model_checkpoint_path=str(missing),
    )
    detector = DeepfakeImageDetector(settings)
    assert detector.status == "not_configured"
    assert detector.model_loaded is False


def test_invalid_checkpoint_file_reports_checkpoint_error(tmp_path: Path) -> None:
    bad_file = tmp_path / "corrupt.pt"
    bad_file.write_bytes(b"not a valid torchscript archive")
    settings = Settings(
        app_env="development",
        ml_service_api_key="unit-key",
        model_checkpoint_path=str(bad_file),
    )
    detector = DeepfakeImageDetector(settings)
    assert detector.status in {"checkpoint_error"}
    assert detector.model_loaded is False


def test_temperature_calibration_math() -> None:
    settings = Settings(
        app_env="development",
        ml_service_api_key="unit-key",
        model_checkpoint_path="",
        calibration_temperature=2.0,
    )
    detector = DeepfakeImageDetector(settings)
    prob_zero, method = detector.calibrate_logit(0.0)
    assert prob_zero == 0.5
    assert method in {"sigmoid", "temperature_scaling"}
