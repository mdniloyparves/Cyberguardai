"""Configuration settings for the CyberGuard AI Deepfake Image ML Service."""

from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded strictly from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = "CyberGuard AI Deepfake Image ML Service"
    service_version: str = "0.1.0"
    app_env: Literal["development", "staging", "production"] = "production"

    # Server-to-server authentication key shared exclusively with Node.js backend.
    ml_service_api_key: str = Field(default="", repr=False)
    allow_insecure_dev_no_auth: bool = False

    # Optional comma-separated list of trusted origins (never wildcard in production).
    allowed_origins: str = ""

    # Upload & image safety limits
    max_upload_bytes: int = 10 * 1024 * 1024  # 10 MB
    max_image_pixels: int = 25_000_000  # Decompression bomb guard (~5000x5000)
    max_image_dimension: int = 8192
    request_timeout_seconds: float = 30.0
    max_faces_to_report: int = 20

    # Optional external PyTorch checkpoint & calibration metadata (kept outside source code).
    deployment_mode: Literal["commercial", "research"] = "commercial"
    allowed_model_dir: str = ""
    model_registry_path: str = ""
    require_checkpoint_checksum: bool = True
    max_batch_size: int = 8
    inference_timeout_seconds: float = 15.0

    model_checkpoint_path: str = ""
    model_metadata_path: str = ""
    model_version_override: str = ""
    model_input_size: int = 224
    # Optional temperature scaling parameter (> 0) for probability calibration.
    calibration_temperature: float = 1.0
    torch_device: str = "cpu"

    # Optional directory for temporary file handling (defaults to OS temp dir).
    temp_dir: str = ""


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached service settings."""
    return Settings()
