"""Tests for image validation, magic bytes, size limits, corruption, and decompression bombs."""

from io import BytesIO
import os

from fastapi.testclient import TestClient
from PIL import Image

from app.config import get_settings
from app.main import create_app, get_detector, get_inference_engine

TEST_KEY = "validation-test-key"


def _client(max_pixels: int = 25_000_000, max_bytes: int = 10 * 1024 * 1024) -> TestClient:
    os.environ["APP_ENV"] = "development"
    os.environ["ML_SERVICE_API_KEY"] = TEST_KEY
    os.environ["MODEL_CHECKPOINT_PATH"] = ""
    os.environ["MAX_IMAGE_PIXELS"] = str(max_pixels)
    os.environ["MAX_UPLOAD_BYTES"] = str(max_bytes)
    get_settings.cache_clear()
    get_detector.cache_clear()
    get_inference_engine.cache_clear()
    return TestClient(create_app())


def _encode_image(fmt: str, size: tuple[int, int] = (64, 64)) -> bytes:
    img = Image.new("RGB", size, color=(42, 108, 196))
    buf = BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def test_accepts_valid_jpeg_png_webp() -> None:
    client = _client()
    for fmt, mime, ext in [
        ("JPEG", "image/jpeg", "jpg"),
        ("PNG", "image/png", "png"),
        ("WEBP", "image/webp", "webp"),
    ]:
        data = _encode_image(fmt)
        res = client.post(
            "/api/v1/detect/image",
            headers={"X-ML-Service-Key": TEST_KEY},
            files={"file": (f"sample.{ext}", data, mime)},
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["analysis_id"]
        assert body["detector_status"] == "not_configured"
        assert body["confidence_score"] is None
        assert body["forensic_indicators"]["metadata"]["width"] == 64
        assert body["forensic_indicators"]["integrity"]["full_decode_passed"] is True


def test_rejects_spoofed_non_image_bytes() -> None:
    client = _client()
    res = client.post(
        "/api/v1/detect/image",
        headers={"X-ML-Service-Key": TEST_KEY},
        files={"file": ("fake.jpg", b"not actually a jpeg payload at all", "image/jpeg")},
    )
    assert res.status_code == 400


def test_rejects_mime_mismatch() -> None:
    client = _client()
    png_bytes = _encode_image("PNG")
    res = client.post(
        "/api/v1/detect/image",
        headers={"X-ML-Service-Key": TEST_KEY},
        files={"file": ("mismatch.jpg", png_bytes, "image/jpeg")},
    )
    assert res.status_code == 400


def test_rejects_corrupted_jpeg_header() -> None:
    client = _client()
    corrupted = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01corrupted-bytes"
    res = client.post(
        "/api/v1/detect/image",
        headers={"X-ML-Service-Key": TEST_KEY},
        files={"file": ("broken.jpg", corrupted, "image/jpeg")},
    )
    assert res.status_code == 400


def test_rejects_oversized_upload() -> None:
    client = _client(max_bytes=1024)
    big_png = _encode_image("PNG", size=(512, 512))
    assert len(big_png) > 1024
    res = client.post(
        "/api/v1/detect/image",
        headers={"X-ML-Service-Key": TEST_KEY},
        files={"file": ("big.png", big_png, "image/png")},
    )
    assert res.status_code == 413


def test_decompression_bomb_pixel_limit_enforced() -> None:
    client = _client(max_pixels=1000)
    data = _encode_image("PNG", size=(100, 100))  # 10,000 pixels > 1,000 limit
    res = client.post(
        "/api/v1/detect/image",
        headers={"X-ML-Service-Key": TEST_KEY},
        files={"file": ("bomb.png", data, "image/png")},
    )
    assert res.status_code == 400
    assert "pixel" in res.json()["detail"].lower() or "bomb" in res.json()["detail"].lower()
