"""Tests for health and authenticated detector status endpoints."""

import os

from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import create_app, get_detector, get_inference_engine


def _reset_caches() -> None:
    get_settings.cache_clear()
    get_detector.cache_clear()
    get_inference_engine.cache_clear()


def _make_client(api_key: str = "test-shared-secret") -> TestClient:
    os.environ["APP_ENV"] = "development"
    os.environ["ML_SERVICE_API_KEY"] = api_key
    os.environ["MODEL_CHECKPOINT_PATH"] = ""
    _reset_caches()
    return TestClient(create_app())


def test_health_endpoint_ok_and_unconfigured() -> None:
    client = _make_client()
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["ok"] is True
    assert body["detector_status"] == "not_configured"
    assert body["model_version"] is None


def test_detector_status_requires_auth() -> None:
    client = _make_client(api_key="strong-test-key")
    res = client.get("/api/v1/detector/status")
    assert res.status_code == 401

    bad = client.get("/api/v1/detector/status", headers={"X-ML-Service-Key": "wrong"})
    assert bad.status_code == 401


def test_detector_status_reports_not_configured_when_no_checkpoint() -> None:
    key = "strong-test-key"
    client = _make_client(api_key=key)
    res = client.get("/api/v1/detector/status", headers={"X-ML-Service-Key": key})
    assert res.status_code == 200
    body = res.json()
    assert body["detector_status"] == "not_configured"
    assert body["model_loaded"] is False
    assert body["production_ready"] is False


def test_auth_fails_closed_when_api_key_missing() -> None:
    os.environ["APP_ENV"] = "production"
    os.environ["ML_SERVICE_API_KEY"] = ""
    os.environ["ALLOW_INSECURE_DEV_NO_AUTH"] = "false"
    _reset_caches()
    client = TestClient(create_app())
    res = client.get("/api/v1/detector/status")
    assert res.status_code == 503
