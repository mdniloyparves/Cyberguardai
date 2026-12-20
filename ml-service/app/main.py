"""FastAPI entrypoint for CyberGuard AI Deepfake Image Detection Engine (Phase 3.2)."""

from functools import lru_cache

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.config import Settings, get_settings
from app.model.inference import InferenceEngine
from app.model.metadata import DeploymentMode, ModelRegistryEntry
from app.model.registry import ModelRegistry
from app.preprocessing import decode_and_validate_image
from app.schemas import DetectorStatusResponse, HealthResponse, ImageDetectionResponse
from app.security import (
    ALLOWED_MIME_TYPES,
    compute_sha256,
    require_service_auth,
    safe_temp_image_file,
    sanitize_filename,
    verify_magic_bytes,
)

MIME_TO_EXT = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
}


class ActivateModelRequest(BaseModel):
    model_id: str
    deployment_mode: DeploymentMode | None = None


@lru_cache(maxsize=1)
def get_registry() -> ModelRegistry:
    return ModelRegistry(get_settings())


@lru_cache(maxsize=1)
def get_detector() -> ModelRegistry:
    """Backwards-compatible dependency alias returning the active ModelRegistry."""
    return get_registry()


@lru_cache(maxsize=1)
def get_inference_engine() -> InferenceEngine:
    return InferenceEngine(get_registry(), get_settings())


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.service_name,
        version=settings.service_version,
        docs_url="/docs" if settings.app_env == "development" else None,
        redoc_url=None,
    )

    # Strict CORS: never wildcard origins for authenticated ML endpoints.
    origins = [o.strip() for o in settings.allowed_origins.split(",") if o.strip()]
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type", "X-ML-Service-Key"],
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected internal error occurred while processing the request."},
        )

    @app.get("/health", response_model=HealthResponse)
    async def health(
        registry: ModelRegistry = Depends(get_registry),
        cfg: Settings = Depends(get_settings),
    ) -> HealthResponse:
        return HealthResponse(
            ok=True,
            service=cfg.service_name,
            version=cfg.service_version,
            detector_status=registry.detector_status,
            model_version=registry.model_version,
        )

    @app.get(
        "/api/v1/detector/health",
        dependencies=[Depends(require_service_auth)],
    )
    async def detector_health(
        registry: ModelRegistry = Depends(get_registry),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, object]:
        active = registry.get_active_entry()
        return {
            "ok": True,
            "service": cfg.service_name,
            "detector_status": registry.detector_status,
            "deployment_mode": cfg.deployment_mode,
            "model_loaded": registry.model_loaded,
            "active_model_id": active.model_id if active else None,
            "model_version": active.version if active else None,
            "device": registry.device,
            "message": registry.status_message,
            "production_ready": False,
        }

    @app.get(
        "/api/v1/detector/status",
        response_model=DetectorStatusResponse,
        dependencies=[Depends(require_service_auth)],
    )
    async def detector_status(
        registry: ModelRegistry = Depends(get_registry),
        cfg: Settings = Depends(get_settings),
    ) -> DetectorStatusResponse:
        active = registry.get_active_entry()
        cal_enabled = bool(
            active is not None
            and (
                active.calibration.method != "sigmoid"
                or active.calibration.temperature != 1.0
                or active.calibration.platt_slope is not None
            )
        )
        return DetectorStatusResponse(
            detector_status=registry.detector_status,
            model_loaded=registry.model_loaded,
            model_version=registry.model_version,
            device=registry.device,
            supported_formats=list(ALLOWED_MIME_TYPES.keys()),
            max_upload_bytes=cfg.max_upload_bytes,
            max_image_pixels=cfg.max_image_pixels,
            calibration_enabled=cal_enabled,
            message=registry.status_message,
            production_ready=False,
        )

    @app.get(
        "/api/v1/models",
        dependencies=[Depends(require_service_auth)],
    )
    async def list_models(
        registry: ModelRegistry = Depends(get_registry),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, object]:
        models: list[ModelRegistryEntry] = registry.list_models()
        active = registry.get_active_entry()
        return {
            "deployment_mode": cfg.deployment_mode,
            "detector_status": registry.detector_status,
            "active_model_id": active.model_id if active else None,
            "models": [m.model_dump(mode="json") for m in models],
        }

    @app.get(
        "/api/v1/models/status",
        dependencies=[Depends(require_service_auth)],
    )
    async def models_status(
        registry: ModelRegistry = Depends(get_registry),
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, object]:
        active = registry.get_active_entry()
        return {
            "detector_status": registry.detector_status,
            "deployment_mode": cfg.deployment_mode,
            "device": registry.device,
            "model_loaded": registry.model_loaded,
            "active_model": active.model_dump(mode="json") if active else None,
            "message": registry.status_message,
            "registered_count": len(registry.list_models()),
            "require_checkpoint_checksum": cfg.require_checkpoint_checksum,
            "manifest_warnings": registry.get_manifest_warnings(),
            "production_ready": False,
        }

    @app.post(
        "/api/v1/models/validate-manifest",
        dependencies=[Depends(require_service_auth)],
    )
    async def validate_manifest(
        payload: dict[str, object],
        cfg: Settings = Depends(get_settings),
    ) -> dict[str, object]:
        from app.model.manifest_validator import validate_manifest_dict

        effective_mode: DeploymentMode = (
            "commercial" if cfg.app_env == "production" else cfg.deployment_mode
        )
        return validate_manifest_dict(
            payload,
            allowed_model_dir=cfg.allowed_model_dir,
            require_checksum=cfg.require_checkpoint_checksum,
            deployment_mode=effective_mode,
        )

    @app.post(
        "/api/v1/models/activate",
        dependencies=[Depends(require_service_auth)],
    )
    async def activate_model(
        payload: ActivateModelRequest,
        registry: ModelRegistry = Depends(get_registry),
        cfg: Settings = Depends(get_settings),
    ) -> JSONResponse:
        # Never allow a request to weaken production commercial licensing enforcement.
        effective_mode: DeploymentMode = (
            "commercial" if cfg.app_env == "production" else (payload.deployment_mode or cfg.deployment_mode)
        )
        ok, message, entry = registry.activate_model(
            payload.model_id.strip(),
            deployment_mode=effective_mode,
            strict=True,
        )
        if not ok:
            status_code = (
                status.HTTP_404_NOT_FOUND
                if entry is None
                else status.HTTP_403_FORBIDDEN
                if "license_status" in message
                else status.HTTP_400_BAD_REQUEST
            )
            return JSONResponse(
                status_code=status_code,
                content={
                    "activated": False,
                    "detector_status": registry.detector_status,
                    "message": message,
                    "model": entry.model_dump(mode="json") if entry else None,
                },
            )
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={
                "activated": True,
                "detector_status": registry.detector_status,
                "message": message,
                "model": entry.model_dump(mode="json") if entry else None,
            },
        )

    @app.post(
        "/api/v1/detect/image",
        response_model=ImageDetectionResponse,
        dependencies=[Depends(require_service_auth)],
    )
    async def detect_image(
        request: Request,
        file: UploadFile = File(...),
        cfg: Settings = Depends(get_settings),
        engine: InferenceEngine = Depends(get_inference_engine),
    ) -> ImageDetectionResponse:
        content_length_hdr = request.headers.get("content-length")
        if content_length_hdr and content_length_hdr.isdigit():
            if int(content_length_hdr) > cfg.max_upload_bytes + (128 * 1024):
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="Uploaded request exceeds the 10 MB image size limit.",
                )

        raw_bytes = await file.read(cfg.max_upload_bytes + 1)
        if not raw_bytes:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded image file is empty.",
            )
        if len(raw_bytes) > cfg.max_upload_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Uploaded image exceeds the 10 MB limit.",
            )

        _ = sanitize_filename(file.filename)
        detected_mime = verify_magic_bytes(raw_bytes, declared_mime=file.content_type)
        sha256 = compute_sha256(raw_bytes)

        with safe_temp_image_file(raw_bytes, MIME_TO_EXT.get(detected_mime, ".bin"), cfg) as temp_path:
            file_bytes = temp_path.read_bytes()
            bundle = decode_and_validate_image(file_bytes, expected_mime=detected_mime, settings=cfg)
            return engine.analyze(
                bundle=bundle,
                file_size_bytes=len(file_bytes),
                sha256=sha256,
            )

    return app


app = create_app()
