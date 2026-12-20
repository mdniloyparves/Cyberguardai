"""Security controls: service-to-service auth, magic-byte validation, and safe temp files."""

from collections.abc import Iterator
from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import tempfile

from fastapi import Depends, Header, HTTPException, status

from app.config import Settings, get_settings

ALLOWED_MIME_TYPES: dict[str, str] = {
    "image/jpeg": "JPEG",
    "image/png": "PNG",
    "image/webp": "WebP",
}

ALLOWED_PIL_FORMATS: dict[str, str] = {
    "JPEG": "image/jpeg",
    "PNG": "image/png",
    "WEBP": "image/webp",
}


def compute_sha256(data: bytes) -> str:
    """Compute hex SHA-256 digest of uploaded bytes."""
    return hashlib.sha256(data).hexdigest()


def verify_magic_bytes(data: bytes, declared_mime: str | None = None) -> str:
    """Inspect file header signature and return detected MIME type.

    Raises HTTPException(400) if bytes do not match JPEG, PNG, or WebP signatures
    or if a declared MIME type disagrees with actual file content.
    """
    if len(data) < 12:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is too small or corrupted to be a valid image.",
        )

    detected: str | None = None
    if data[:3] == b"\xff\xd8\xff":
        detected = "image/jpeg"
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        detected = "image/png"
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        detected = "image/webp"

    if detected is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported or invalid image file signature. Allowed formats: JPEG, PNG, WebP.",
        )

    if declared_mime:
        normalized = declared_mime.strip().lower()
        # Treat image/jpg alias as JPEG if magic bytes match JPEG.
        if normalized == "image/jpg":
            normalized = "image/jpeg"
        if normalized != "application/octet-stream" and normalized != detected:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File content does not match the declared image MIME type.",
            )

    return detected


def sanitize_filename(name: str | None) -> str:
    """Strip directory components and limit length for safe logging/metadata."""
    if not name:
        return "uploaded-image"
    base = os.path.basename(name.replace("\\", "/")).strip()
    return (base or "uploaded-image")[:128]


def require_service_auth(
    x_ml_service_key: str | None = Header(default=None, alias="X-ML-Service-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
    settings: Settings = Depends(get_settings),
) -> None:
    """Authenticate requests coming from the CyberGuard AI Node.js backend.

    Accepts either `X-ML-Service-Key: <key>` or `Authorization: Bearer <key>`.
    Uses constant-time comparison and fails closed when unconfigured.
    """
    expected = settings.ml_service_api_key.strip()
    if not expected:
        if settings.app_env == "development" and settings.allow_insecure_dev_no_auth:
            return
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "ML service authentication key is not configured. "
                "Set ML_SERVICE_API_KEY on the Python service."
            ),
        )

    provided = ""
    if x_ml_service_key:
        provided = x_ml_service_key.strip()
    elif authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()

    if not provided or not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing ML service authentication credentials.",
        )


def _resolve_base_temp_dir(settings: Settings) -> Path:
    base = Path(settings.temp_dir).resolve() if settings.temp_dir.strip() else Path(tempfile.gettempdir()).resolve()
    isolated = (base / "cyberguard_ml_uploads").resolve()
    # Ensure isolated directory stays strictly inside base.
    if isolated != base and not str(isolated).startswith(str(base) + os.sep):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Temporary upload storage path configuration is invalid.",
        )
    isolated.mkdir(parents=True, exist_ok=True)
    return isolated


@contextmanager
def safe_temp_image_file(data: bytes, extension: str, settings: Settings) -> Iterator[Path]:
    """Write validated image bytes to an isolated temporary file and always clean it up.

    Never executes the file and verifies path confinement before deletion.
    """
    allowed_exts = {".jpg", ".png", ".webp"}
    safe_ext = extension if extension in allowed_exts else ".bin"
    base_dir = _resolve_base_temp_dir(settings)

    fd, raw_path = tempfile.mkstemp(prefix="cg_", suffix=safe_ext, dir=str(base_dir))
    temp_path = Path(raw_path).resolve()
    try:
        # Enforce strict directory confinement.
        if not str(temp_path).startswith(str(base_dir) + os.sep):
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Temporary file confinement check failed.",
            )
        with os.fdopen(fd, "wb") as handle:
            os.chmod(temp_path, 0o600)
            handle.write(data)
            handle.flush()
        yield temp_path
    finally:
        try:
            if temp_path.exists() and str(temp_path).startswith(str(base_dir) + os.sep):
                temp_path.unlink()
        except OSError:
            pass
