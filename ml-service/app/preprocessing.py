"""Safe image decoding, decompression bomb protection, and tensor preprocessing."""

from dataclasses import dataclass
from io import BytesIO
import warnings

from fastapi import HTTPException, status
import numpy as np
from PIL import Image, ImageFile, ImageOps, UnidentifiedImageError

from app.config import Settings
from app.security import ALLOWED_PIL_FORMATS

# Reject truncated images instead of silently decoding partial bytes.
ImageFile.LOAD_TRUNCATED_IMAGES = False

IMAGENET_MEAN = np.array([0.485, 0.456, 0.406], dtype=np.float32)
IMAGENET_STD = np.array([0.229, 0.224, 0.225], dtype=np.float32)


@dataclass(frozen=True)
class DecodedImageBundle:
    """Validated image representation shared between forensics and PyTorch inference."""

    pil_image: Image.Image
    rgb_array: np.ndarray  # H x W x 3 uint8
    pil_format: str
    mime_type: str
    mode: str
    width: int
    height: int
    exif_bytes: bytes | None
    icc_profile_present: bool
    pillow_verify_passed: bool
    full_decode_passed: bool


def decode_and_validate_image(data: bytes, expected_mime: str, settings: Settings) -> DecodedImageBundle:
    """Verify image integrity with strict decompression bomb and dimension limits."""
    Image.MAX_IMAGE_PIXELS = settings.max_image_pixels

    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)

        # Pass 1: header & structural verification without loading full pixel buffer.
        try:
            with Image.open(BytesIO(data)) as header_img:
                pil_format = (header_img.format or "").upper()
                if pil_format not in ALLOWED_PIL_FORMATS:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Image format is not supported. Allowed formats: JPEG, PNG, WebP.",
                    )
                if ALLOWED_PIL_FORMATS[pil_format] != expected_mime:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Decoded image format does not match file signature.",
                    )

                width, height = header_img.size
                if width <= 0 or height <= 0:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Image dimensions are invalid.",
                    )
                if width > settings.max_image_dimension or height > settings.max_image_dimension:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=(
                            f"Image dimensions exceed the maximum allowed limit of "
                            f"{settings.max_image_dimension}x{settings.max_image_dimension} pixels."
                        ),
                    )
                if width * height > settings.max_image_pixels:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=(
                            f"Image pixel count exceeds the safety limit of "
                            f"{settings.max_image_pixels:,} pixels."
                        ),
                    )

                exif_bytes = header_img.info.get("exif")
                icc_profile_present = bool(header_img.info.get("icc_profile"))
                mode = header_img.mode
                header_img.verify()
        except HTTPException:
            raise
        except (Image.DecompressionBombError, Image.DecompressionBombWarning):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Image rejected by decompression bomb protection.",
            ) from None
        except (UnidentifiedImageError, SyntaxError, ValueError, OSError):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded image is invalid, truncated, or corrupted.",
            ) from None

        # Pass 2: full decode into RGB array with EXIF orientation applied.
        try:
            with Image.open(BytesIO(data)) as full_img:
                full_img.load()
                oriented = ImageOps.exif_transpose(full_img)
                rgb_image = oriented.convert("RGB")
                rgb_array = np.asarray(rgb_image, dtype=np.uint8)
        except (Image.DecompressionBombError, Image.DecompressionBombWarning):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Image rejected by decompression bomb protection during decoding.",
            ) from None
        except (UnidentifiedImageError, SyntaxError, ValueError, OSError):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded image failed full pixel integrity decoding.",
            ) from None

    return DecodedImageBundle(
        pil_image=rgb_image,
        rgb_array=rgb_array,
        pil_format=pil_format,
        mime_type=ALLOWED_PIL_FORMATS[pil_format],
        mode=mode,
        width=int(rgb_image.width),
        height=int(rgb_image.height),
        exif_bytes=exif_bytes if isinstance(exif_bytes, (bytes, bytearray)) else None,
        icc_profile_present=icc_profile_present,
        pillow_verify_passed=True,
        full_decode_passed=True,
    )


def preprocess_for_model(pil_image: Image.Image, input_size: int) -> np.ndarray:
    """Resize and normalize an RGB image into a float32 NCHW batch array (1, 3, H, W)."""
    resized = pil_image.resize((input_size, input_size), Image.Resampling.BILINEAR)
    arr = np.asarray(resized, dtype=np.float32) / 255.0
    normalized = (arr - IMAGENET_MEAN) / IMAGENET_STD
    chw = np.transpose(normalized, (2, 0, 1))
    return np.expand_dims(chw, axis=0).astype(np.float32)


def preprocess_with_config(
    pil_image: Image.Image,
    *,
    input_width: int,
    input_height: int,
    mean: list[float],
    std: list[float],
    scale_to_unit: bool = True,
) -> np.ndarray:
    """Preprocess an image using the selected model's exact original configuration."""
    if input_width < 32 or input_height < 32 or input_width > 1024 or input_height > 1024:
        raise ValueError(f"Invalid model input dimensions: {input_width}x{input_height}.")
    if len(mean) != 3 or len(std) != 3:
        raise ValueError("Normalization mean and std must each have exactly 3 RGB channel values.")
    if any(s <= 0 for s in std):
        raise ValueError("Normalization std values must all be strictly positive.")

    rgb = pil_image.convert("RGB")
    resized = rgb.resize((input_width, input_height), Image.Resampling.BILINEAR)
    arr = np.asarray(resized, dtype=np.float32)
    if scale_to_unit:
        arr = arr / 255.0
    mean_arr = np.asarray(mean, dtype=np.float32).reshape((1, 1, 3))
    std_arr = np.asarray(std, dtype=np.float32).reshape((1, 1, 3))
    normalized = (arr - mean_arr) / std_arr
    chw = np.transpose(normalized, (2, 0, 1))
    batch = np.expand_dims(chw, axis=0).astype(np.float32)
    if batch.shape != (1, 3, input_height, input_width):
        raise ValueError(f"Unexpected preprocessed tensor shape: {batch.shape}.")
    return batch

