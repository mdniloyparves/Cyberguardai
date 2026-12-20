"""Phase 3.2 tests: model registry, checksum verification, pickle rejection, licensing, evaluation, and APIs."""

from io import BytesIO
import os
from pathlib import Path

from fastapi.testclient import TestClient
import numpy as np
from PIL import Image
import pytest

from app.config import Settings, get_settings
from app.evaluation import evaluate_predictions
from app.main import create_app, get_detector, get_inference_engine, get_registry
from app.model.loader import compute_file_sha256, verify_checkpoint_file
from app.model.metadata import ModelProvenance, ModelRegistryEntry
from app.model.registry import ModelRegistry
from app.preprocessing import preprocess_with_config

API_KEY = "phase32-test-secret"


def _reset_app(app_env: str = "development", deployment_mode: str = "commercial") -> TestClient:
    os.environ["APP_ENV"] = app_env
    os.environ["ML_SERVICE_API_KEY"] = API_KEY
    os.environ["DEPLOYMENT_MODE"] = deployment_mode
    os.environ["MODEL_CHECKPOINT_PATH"] = ""
    os.environ["MODEL_REGISTRY_PATH"] = ""
    os.environ["ALLOWED_MODEL_DIR"] = ""
    get_settings.cache_clear()
    get_registry.cache_clear()
    get_detector.cache_clear()
    get_inference_engine.cache_clear()
    return TestClient(create_app())


def test_models_endpoints_require_auth() -> None:
    client = _reset_app()
    assert client.get("/api/v1/models").status_code == 401
    assert client.get("/api/v1/models/status").status_code == 401
    assert client.get("/api/v1/detector/health").status_code == 401
    assert client.post("/api/v1/models/activate", json={"model_id": "xception-deepfakebench-ref"}).status_code == 401


def test_list_models_and_status_default_not_configured() -> None:
    client = _reset_app()
    headers = {"X-ML-Service-Key": API_KEY}

    models_res = client.get("/api/v1/models", headers=headers)
    assert models_res.status_code == 200
    body = models_res.json()
    assert body["detector_status"] == "not_configured"
    assert body["active_model_id"] is None
    assert len(body["models"]) >= 4

    status_res = client.get("/api/v1/models/status", headers=headers)
    assert status_res.status_code == 200
    st = status_res.json()
    assert st["model_loaded"] is False
    assert st["active_model"] is None
    assert st["production_ready"] is False

    health_res = client.get("/api/v1/detector/health", headers=headers)
    assert health_res.status_code == 200
    assert health_res.json()["ok"] is True


def test_commercial_mode_blocks_research_and_unclear_licenses() -> None:
    client = _reset_app(app_env="production", deployment_mode="commercial")
    headers = {"X-ML-Service-Key": API_KEY}

    r1 = client.post(
        "/api/v1/models/activate",
        headers=headers,
        json={"model_id": "xception-deepfakebench-ref", "deployment_mode": "research"},
    )
    # Production overrides request deployment_mode to commercial
    assert r1.status_code == 403
    assert r1.json()["activated"] is False
    assert "license_status" in r1.json()["message"]

    r2 = client.post(
        "/api/v1/models/activate",
        headers=headers,
        json={"model_id": "custom-torchscript-v1"},
    )
    assert r2.status_code == 403
    assert r2.json()["activated"] is False


def test_rejects_untrusted_pickle_and_checksum_mismatch(tmp_path: Path) -> None:
    settings = Settings(
        app_env="development",
        ml_service_api_key=API_KEY,
        allowed_model_dir=str(tmp_path),
        require_checkpoint_checksum=True,
    )
    base_provenance = ModelProvenance(
        source_repository="internal-test",
        training_datasets_note="unit test",
        license_name="MIT",
        license_status="commercial_allowed",
        license_notes="unit test only",
    )

    # 1. Pickle extension blocked
    pkl_file = tmp_path / "model.pkl"
    pkl_file.write_bytes(b"pickle-data")
    pkl_entry = ModelRegistryEntry(
        model_id="pkl-test",
        adapter_type="custom_torchscript",
        name="Pickle Test",
        version="0.0.1",
        description="Should be blocked",
        checkpoint_path=str(pkl_file),
        provenance=base_provenance,
    )
    ckpt_status, _, msg, _ = verify_checkpoint_file(pkl_entry, settings)
    assert ckpt_status == "unsupported_format"
    assert "pickle" in msg.lower()

    # 2. Checksum mismatch blocked
    pt_file = tmp_path / "good.pt"
    pt_file.write_bytes(b"dummy-bytes")
    real_sha = compute_file_sha256(pt_file)
    wrong_entry = pkl_entry.model_copy(
        update={
            "model_id": "sha-test",
            "checkpoint_path": str(pt_file),
            "expected_sha256": "0" * 64 if real_sha != "0" * 64 else "1" * 64,
        }
    )
    st_bad, got_sha, msg_bad, _ = verify_checkpoint_file(wrong_entry, settings)
    assert st_bad == "checksum_mismatch"
    assert got_sha == real_sha
    assert "mismatch" in msg_bad.lower()

    # 3. Path traversal outside ALLOWED_MODEL_DIR blocked
    outside_entry = pkl_entry.model_copy(
        update={"checkpoint_path": str(tmp_path.parent / "outside.pt")}
    )
    st_out, _, msg_out, _ = verify_checkpoint_file(outside_entry, settings)
    assert st_out == "invalid_checkpoint"
    assert "outside" in msg_out.lower()


def test_missing_checkpoint_keeps_not_configured() -> None:
    settings = Settings(
        app_env="development",
        ml_service_api_key=API_KEY,
        deployment_mode="research",
    )
    registry = ModelRegistry(settings)
    ok, _, entry = registry.activate_model("xception-deepfakebench-ref", deployment_mode="research")
    assert ok is False
    assert entry is not None and entry.checkpoint_status == "missing"
    assert registry.detector_status == "not_configured"


def test_preprocess_with_model_specific_config() -> None:
    img = Image.new("RGBA", (120, 80), color=(255, 128, 0, 255))
    tensor = preprocess_with_config(
        img,
        input_width=299,
        input_height=299,
        mean=[0.5, 0.5, 0.5],
        std=[0.5, 0.5, 0.5],
        scale_to_unit=True,
    )
    assert tensor.shape == (1, 3, 299, 299)
    assert tensor.dtype == np.float32
    assert np.isclose(tensor[0, 0, 0, 0], 1.0, atol=1e-3)
    assert np.isclose(tensor[0, 2, 0, 0], -1.0, atol=1e-3)


def test_evaluation_metrics_exact_and_requires_both_classes() -> None:
    metrics = evaluate_predictions(
        y_true=[0, 0, 1, 1],
        y_scores=[0.1, 0.4, 0.6, 0.9],
        dataset_name="independent-holdout-v1",
        is_cross_dataset=True,
        threshold=0.5,
    )
    assert metrics.roc_auc == 1.0
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.f1_score == 1.0
    assert metrics.false_positive_rate == 0.0
    assert metrics.false_negative_rate == 0.0
    assert metrics.is_cross_dataset is True

    with pytest.raises(ValueError):
        evaluate_predictions([1, 1, 1], [0.8, 0.9, 0.7], dataset_name="single-class")


def test_detect_image_reports_not_configured_without_checkpoint() -> None:
    client = _reset_app()
    img = Image.new("RGB", (64, 64), color=(10, 20, 30))
    buf = BytesIO()
    img.save(buf, format="PNG")
    res = client.post(
        "/api/v1/detect/image",
        headers={"X-ML-Service-Key": API_KEY},
        files={"file": ("check.png", buf.getvalue(), "image/png")},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["detector_status"] == "not_configured"
    assert body["confidence_score"] is None


def test_registry_confines_manifest_path_and_handles_legacy_config(tmp_path: Path) -> None:
    import json

    allowed_dir = tmp_path / "models"
    allowed_dir.mkdir()
    outside_manifest = tmp_path / "outside-manifest.json"
    outside_manifest.write_text(json.dumps({"models": []}), encoding="utf-8")

    settings_out = Settings(
        app_env="development",
        ml_service_api_key=API_KEY,
        allowed_model_dir=str(allowed_dir),
        model_registry_path=str(outside_manifest),
    )
    reg_out = ModelRegistry(settings_out)
    assert any("MODEL_REGISTRY_PATH" in w for w in reg_out.get_manifest_warnings())

    # Legacy MODEL_CHECKPOINT_PATH with MODEL_INPUT_SIZE, CALIBRATION_TEMPERATURE, and MODEL_METADATA_PATH
    ckpt = allowed_dir / "legacy.pt"
    ckpt.write_bytes(b"not-a-real-torchscript")
    meta = allowed_dir / "legacy-meta.json"
    meta.write_text(
        json.dumps({"version": "2.1.0-test", "license_status": "research_only"}),
        encoding="utf-8",
    )
    settings_legacy = Settings(
        app_env="development",
        ml_service_api_key=API_KEY,
        deployment_mode="commercial",
        allowed_model_dir=str(allowed_dir),
        model_checkpoint_path=str(ckpt),
        model_metadata_path=str(meta),
        model_input_size=299,
        calibration_temperature=1.5,
        require_checkpoint_checksum=True,
    )
    reg_legacy = ModelRegistry(settings_legacy)
    entry = reg_legacy.get_entry("custom-torchscript-v1")
    assert entry is not None
    assert entry.version == "2.1.0-test"
    assert entry.preprocessing.input_width == 299
    assert entry.calibration.method == "temperature_scaling"
    assert entry.calibration.temperature == 1.5
    assert entry.provenance.license_status == "research_only"
    assert entry.active is False
    warnings_joined = " ".join(reg_legacy.get_manifest_warnings())
    assert "expected_sha256" in warnings_joined


def test_malformed_sha256_and_manifest_validator(tmp_path: Path) -> None:
    from app.model.manifest_validator import validate_manifest_dict

    pt_file = tmp_path / "model.pt"
    pt_file.write_bytes(b"content")
    settings = Settings(
        app_env="development",
        ml_service_api_key=API_KEY,
        allowed_model_dir=str(tmp_path),
        require_checkpoint_checksum=True,
    )
    bad_sha_entry = ModelRegistryEntry(
        model_id="bad-sha",
        adapter_type="custom_torchscript",
        name="Bad SHA",
        version="0.1.0",
        description="Malformed checksum test",
        checkpoint_path=str(pt_file),
        expected_sha256="not-a-hex-digest",
        provenance=ModelProvenance(
            source_repository="internal",
            training_datasets_note="test",
            license_name="MIT",
            license_status="commercial_allowed",
            license_notes="test",
        ),
    )
    st, _, msg, _ = verify_checkpoint_file(bad_sha_entry, settings)
    assert st == "invalid_checkpoint"
    assert "64" in msg

    manifest_bad = {
        "models": [
            {
                "model_id": "dup-id",
                "adapter_type": "custom_torchscript",
                "name": "First",
                "version": "1.0",
                "description": "Unsafe pickle",
                "checkpoint_path": str(tmp_path / "evil.pkl"),
                "expected_sha256": "xyz",
                "provenance": {
                    "source_repository": "internal",
                    "training_datasets_note": "test",
                    "license_name": "Research",
                    "license_status": "research_only",
                    "license_notes": "test",
                },
            },
            {
                "model_id": "dup-id",
                "adapter_type": "custom_torchscript",
                "name": "Second",
                "version": "1.0",
                "description": "Duplicate ID",
                "checkpoint_path": "",
                "expected_sha256": "",
                "provenance": {
                    "source_repository": "internal",
                    "training_datasets_note": "test",
                    "license_name": "Research",
                    "license_status": "research_only",
                    "license_notes": "test",
                },
            },
        ]
    }
    report = validate_manifest_dict(manifest_bad, allowed_model_dir=str(tmp_path), require_checksum=True, deployment_mode="commercial")
    assert report["valid"] is False
    codes = {item["code"] for item in report["errors"]}
    assert "UNSAFE_CHECKPOINT_FORMAT" in codes
    assert "MALFORMED_SHA256" in codes
    assert "DUPLICATE_MODEL_ID" in codes


def test_registry_strict_path_and_fallback_protections(tmp_path: Path) -> None:
    import json

    allowed_dir = tmp_path / "models"
    allowed_dir.mkdir()

    # 1. Symlink manifest rejected
    real_manifest = allowed_dir / "real.json"
    real_manifest.write_text(json.dumps({"models": []}), encoding="utf-8")
    symlink_manifest = allowed_dir / "link.json"
    symlink_manifest.symlink_to(real_manifest)
    reg_sym = ModelRegistry(
        Settings(
            app_env="development",
            ml_service_api_key=API_KEY,
            allowed_model_dir=str(allowed_dir),
            model_registry_path=str(symlink_manifest),
        )
    )
    assert any("symlink" in w.lower() for w in reg_sym.get_manifest_warnings())
    assert reg_sym.detector_status == "not_configured"
    assert reg_sym.model_loaded is False

    # 2. Oversized manifest (> 1 MB) rejected cleanly
    big_manifest = allowed_dir / "big.json"
    big_manifest.write_text(" " * (1024 * 1024 + 64), encoding="utf-8")
    reg_big = ModelRegistry(
        Settings(
            app_env="development",
            ml_service_api_key=API_KEY,
            allowed_model_dir=str(allowed_dir),
            model_registry_path=str(big_manifest),
        )
    )
    assert any("safety limit" in w.lower() for w in reg_big.get_manifest_warnings())
    assert reg_big.detector_status == "not_configured"

    # 3. Manifest takes precedence over legacy MODEL_CHECKPOINT_PATH
    ckpt = allowed_dir / "legacy.pt"
    ckpt.write_bytes(b"placeholder")
    valid_manifest = allowed_dir / "manifest.json"
    valid_manifest.write_text(
        json.dumps(
            {
                "models": [
                    {
                        "model_id": "custom-torchscript-v1",
                        "adapter_type": "custom_torchscript",
                        "name": "Manifest Custom",
                        "version": "9.9.9",
                        "description": "Manifest entry should win",
                        "preferred_format": "torchscript",
                        "checkpoint_path": "",
                        "expected_sha256": "",
                        "provenance": {
                            "source_repository": "internal",
                            "training_datasets_note": "test",
                            "license_name": "Unverified",
                            "license_status": "license_unclear",
                            "license_notes": "test",
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    reg_prec = ModelRegistry(
        Settings(
            app_env="development",
            ml_service_api_key=API_KEY,
            allowed_model_dir=str(allowed_dir),
            model_registry_path=str(valid_manifest),
            model_checkpoint_path=str(ckpt),
        )
    )
    entry_prec = reg_prec.get_entry("custom-torchscript-v1")
    assert entry_prec is not None
    assert entry_prec.version == "9.9.9"
    assert entry_prec.checkpoint_path == ""
    assert any("takes precedence" in w.lower() for w in reg_prec.get_manifest_warnings())

    # 4. Non-finite calibration temperature falls back safely to 1.0
    reg_nan = ModelRegistry(
        Settings(
            app_env="development",
            ml_service_api_key=API_KEY,
            allowed_model_dir=str(allowed_dir),
            model_checkpoint_path=str(ckpt),
            calibration_temperature=float("nan"),
        )
    )
    entry_nan = reg_nan.get_entry("custom-torchscript-v1")
    assert entry_nan is not None
    assert entry_nan.calibration.temperature == 1.0
    assert any("calibration_temperature" in w.lower() for w in reg_nan.get_manifest_warnings())

    # 5. Direct activate_model(..., deployment_mode="research") in production still enforces commercial
    reg_prod = ModelRegistry(
        Settings(
            app_env="production",
            ml_service_api_key=API_KEY,
            deployment_mode="research",
        )
    )
    ok, msg, _ = reg_prod.activate_model("xception-deepfakebench-ref", deployment_mode="research", strict=True)
    assert ok is False
    assert "commercial" in msg.lower()


