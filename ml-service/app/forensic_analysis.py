"""Measurable preliminary image forensic analysis using Pillow, NumPy, and OpenCV.

NOTE: These metrics quantify image properties (metadata, compression, integrity,
sharpness, noise, face regions). They do NOT prove an image is authentic or deepfake.
"""

from io import BytesIO
from pathlib import Path

import cv2
import numpy as np
from PIL import ExifTags, Image

from app.preprocessing import DecodedImageBundle
from app.schemas import (
    ArtifactIndicators,
    CompressionIndicators,
    FaceRegionSummary,
    ForensicIndicators,
    ImageMetadataInfo,
    IntegrityChecks,
)

EXIF_TAG_NAMES = {k: v for k, v in ExifTags.TAGS.items()}


def _extract_exif_summary(bundle: DecodedImageBundle) -> tuple[bool, int, str | None, str | None]:
    if not bundle.exif_bytes:
        return False, 0, None, None
    try:
        exif = Image.Exif()
        exif.load(bundle.exif_bytes)
        if not exif:
            return False, 0, None, None
        software_hint: str | None = None
        make_val: str | None = None
        model_val: str | None = None
        for tag_id, value in exif.items():
            tag_name = EXIF_TAG_NAMES.get(tag_id, "")
            if tag_name == "Software" and value:
                software_hint = str(value).strip()[:120]
            elif tag_name == "Make" and value:
                make_val = str(value).strip()[:60]
            elif tag_name == "Model" and value:
                model_val = str(value).strip()[:60]
        camera_hint = " ".join(v for v in (make_val, model_val) if v).strip() or None
        return True, len(exif), software_hint, camera_hint
    except Exception:
        return True, 0, None, None


def _compute_compression_indicators(
    bundle: DecodedImageBundle,
    file_size_bytes: int,
) -> CompressionIndicators:
    pixel_count = max(1, bundle.width * bundle.height)
    bits_per_pixel = round((file_size_bytes * 8.0) / pixel_count, 3)
    format_lossy = bundle.pil_format in {"JPEG", "WEBP"}

    if bundle.pil_format == "JPEG":
        buf = BytesIO()
        bundle.pil_image.save(buf, format="JPEG", quality=90)
        buf.seek(0)
        with Image.open(buf) as recompressed:
            recomp_arr = np.asarray(recompressed.convert("RGB"), dtype=np.float32)
        orig_arr = bundle.rgb_array.astype(np.float32)
        diff = np.abs(orig_arr - recomp_arr)
        ela_mean = round(float(np.mean(diff)), 3)
        ela_std = round(float(np.std(diff)), 3)
        ela_max = round(float(np.max(diff)), 3)
        ela_summary = (
            "Error Level Analysis (JPEG q=90 recompression delta) computed. "
            "Localized differences can reflect editing, re-saving, or normal compression variance."
        )
        quality_note = (
            f"JPEG file averaging {bits_per_pixel} bits/pixel "
            "(heuristic size density only; not an authenticity signal)."
        )
        return CompressionIndicators(
            bits_per_pixel=bits_per_pixel,
            format_lossy=format_lossy,
            jpeg_quality_estimate_note=quality_note,
            ela_mean_diff=ela_mean,
            ela_std_diff=ela_std,
            ela_max_diff=ela_max,
            ela_summary=ela_summary,
        )

    return CompressionIndicators(
        bits_per_pixel=bits_per_pixel,
        format_lossy=format_lossy,
        jpeg_quality_estimate_note=(
            f"{bundle.pil_format} file averaging {bits_per_pixel} bits/pixel. "
            "JPEG Error Level Analysis is skipped for non-JPEG containers."
        ),
        ela_mean_diff=None,
        ela_std_diff=None,
        ela_max_diff=None,
        ela_summary="ELA applies strictly to JPEG images and was not run for this format.",
    )


def _detect_face_regions(rgb_array: np.ndarray, max_faces: int) -> FaceRegionSummary:
    try:
        cascade_dir = getattr(cv2, "data", None)
        if cascade_dir is None or not hasattr(cascade_dir, "haarcascades"):
            return FaceRegionSummary(
                face_detector_available=False,
                detected_face_count=0,
                bounding_boxes=[],
                note="OpenCV Haar cascade data unavailable in this runtime.",
            )
        cascade_path = Path(cascade_dir.haarcascades) / "haarcascade_frontalface_default.xml"
        if not cascade_path.exists():
            return FaceRegionSummary(
                face_detector_available=False,
                detected_face_count=0,
                bounding_boxes=[],
                note="Haar cascade XML asset not found; face-region localization skipped.",
            )
        classifier = cv2.CascadeClassifier(str(cascade_path))
        if classifier.empty():
            return FaceRegionSummary(
                face_detector_available=False,
                detected_face_count=0,
                bounding_boxes=[],
                note="OpenCV face cascade failed to initialize.",
            )

        gray = cv2.cvtColor(rgb_array, cv2.COLOR_RGB2GRAY)
        # Cap longest side for fast, bounded CPU face localization.
        h, w = gray.shape[:2]
        scale = 1.0
        longest = max(h, w)
        if longest > 1280:
            scale = 1280.0 / float(longest)
            gray_small = cv2.resize(
                gray,
                (max(1, int(w * scale)), max(1, int(h * scale))),
                interpolation=cv2.INTER_AREA,
            )
        else:
            gray_small = gray

        faces = classifier.detectMultiScale(
            gray_small,
            scaleFactor=1.1,
            minNeighbors=5,
            minSize=(32, 32),
        )
        inv_scale = 1.0 / scale
        boxes: list[dict[str, int]] = []
        for x, y, fw, fh in list(faces)[:max_faces]:
            boxes.append(
                {
                    "x": int(round(x * inv_scale)),
                    "y": int(round(y * inv_scale)),
                    "width": int(round(fw * inv_scale)),
                    "height": int(round(fh * inv_scale)),
                }
            )
        return FaceRegionSummary(
            face_detector_available=True,
            detected_face_count=len(boxes),
            bounding_boxes=boxes,
            note=(
                f"Detected {len(boxes)} frontal face region(s) via OpenCV Haar cascade "
                "(preliminary region localization only; not a manipulation score)."
            ),
        )
    except Exception:
        return FaceRegionSummary(
            face_detector_available=False,
            detected_face_count=0,
            bounding_boxes=[],
            note="Face-region localization encountered a runtime error and was skipped.",
        )


def _safe_corrcoef(a: np.ndarray, b: np.ndarray) -> float | None:
    if a.size == 0 or float(np.std(a)) < 1e-6 or float(np.std(b)) < 1e-6:
        return None
    val = float(np.corrcoef(a, b)[0, 1])
    if not np.isfinite(val):
        return None
    return round(val, 4)


def _compute_artifact_indicators(bundle: DecodedImageBundle) -> ArtifactIndicators:
    rgb = bundle.rgb_array
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY).astype(np.float32)

    # 1. Laplacian variance sharpness metric
    laplacian = cv2.Laplacian(gray, cv2.CV_32F)
    sharpness = round(float(np.var(laplacian)), 2)

    # 2. High-frequency FFT energy ratio (bounded downsample for predictable CPU latency)
    h, w = gray.shape[:2]
    max_fft_side = 512
    if max(h, w) > max_fft_side:
        scale = max_fft_side / float(max(h, w))
        gray_fft = cv2.resize(
            gray,
            (max(8, int(w * scale)), max(8, int(h * scale))),
            interpolation=cv2.INTER_AREA,
        )
    else:
        gray_fft = gray
    fft_shift = np.fft.fftshift(np.fft.fft2(gray_fft))
    mag = np.abs(fft_shift) ** 2
    total_energy = float(np.sum(mag)) + 1e-9
    fh, fw = gray_fft.shape[:2]
    cy, cx = fh // 2, fw // 2
    yy, xx = np.ogrid[:fh, :fw]
    radius = min(fh, fw) * 0.25
    high_mask = ((yy - cy) ** 2 + (xx - cx) ** 2) > (radius**2)
    high_ratio = round(float(np.sum(mag[high_mask]) / total_energy), 4)

    # 3. Robust median absolute deviation noise sigma on high-pass Laplacian residual
    noise_sigma = round(float(np.median(np.abs(laplacian)) / 0.6745), 3)

    # 4. RGB inter-channel correlation on strided flat views
    step = max(1, int(np.sqrt((h * w) / 50000))) if h * w > 50000 else 1
    sub = rgb[::step, ::step, :].astype(np.float32)
    r_ch = sub[:, :, 0].ravel()
    g_ch = sub[:, :, 1].ravel()
    b_ch = sub[:, :, 2].ravel()

    corr_rg = _safe_corrcoef(r_ch, g_ch)
    corr_rb = _safe_corrcoef(r_ch, b_ch)
    corr_gb = _safe_corrcoef(g_ch, b_ch)
    aspect_ratio = round(bundle.width / max(1, bundle.height), 3)

    return ArtifactIndicators(
        laplacian_sharpness=sharpness,
        high_frequency_energy_ratio=high_ratio,
        noise_sigma_estimate=noise_sigma,
        channel_correlation_rg=corr_rg,
        channel_correlation_rb=corr_rb,
        channel_correlation_gb=corr_gb,
        aspect_ratio=aspect_ratio,
        summary=(
            f"Measured sharpness={sharpness}, high-freq FFT ratio={high_ratio}, "
            f"noise sigma={noise_sigma}. Statistical descriptors vary widely across "
            "normal cameras, resizers, and filters."
        ),
    )


def run_forensic_analysis(
    bundle: DecodedImageBundle,
    file_size_bytes: int,
    sha256: str,
    max_faces: int = 20,
) -> ForensicIndicators:
    """Compute preliminary, non-definitive image forensic metrics."""
    has_exif, exif_tag_count, software_hint, camera_hint = _extract_exif_summary(bundle)

    metadata = ImageMetadataInfo(
        format=bundle.pil_format,
        mime_type=bundle.mime_type,
        mode=bundle.mode,
        width=bundle.width,
        height=bundle.height,
        megapixels=round((bundle.width * bundle.height) / 1_000_000.0, 3),
        file_size_bytes=file_size_bytes,
        has_exif=has_exif,
        exif_tag_count=exif_tag_count,
        exif_software_hint=software_hint,
        exif_camera_hint=camera_hint,
        has_icc_profile=bundle.icc_profile_present,
        sha256=sha256,
    )

    compression = _compute_compression_indicators(bundle, file_size_bytes)

    integrity = IntegrityChecks(
        magic_bytes_valid=True,
        pillow_verify_passed=bundle.pillow_verify_passed,
        full_decode_passed=bundle.full_decode_passed,
        truncation_detected=False,
        decompression_guard_passed=True,
    )

    face_regions = _detect_face_regions(bundle.rgb_array, max_faces=max_faces)
    artifacts = _compute_artifact_indicators(bundle)

    return ForensicIndicators(
        metadata=metadata,
        compression=compression,
        integrity=integrity,
        face_regions=face_regions,
        artifacts=artifacts,
    )
