# CPU-friendly Google Cloud Run container for CyberGuard AI Deepfake Image ML Service.
# Model weights are intentionally kept OUTSIDE the image and mounted at runtime via
# MODEL_CHECKPOINT_PATH (for example from Cloud Storage volume mount or read-only volume).

FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8080 \
    APP_ENV=production \
    TORCH_DEVICE=cpu

# Minimal native runtime libraries required by OpenCV headless & Pillow
RUN apt-get update && apt-get install -y --no-install-recommends \
    libglib2.0-0 \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

# Non-root service user
RUN useradd --create-home --shell /usr/sbin/nologin appuser

WORKDIR /app

COPY requirements.txt ./
# Install CPU-only PyTorch wheel to keep container size & memory compact on Cloud Run
RUN pip install --upgrade pip && \
    pip install --index-url https://download.pytorch.org/whl/cpu torch==2.5.1 && \
    grep -v '^torch==' requirements.txt > /tmp/reqs.txt && \
    pip install -r /tmp/reqs.txt && \
    rm /tmp/reqs.txt

COPY app ./app

RUN mkdir -p /tmp/cyberguard_ml_uploads && chown -R appuser:appuser /app /tmp/cyberguard_ml_uploads
USER appuser

EXPOSE 8080

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1 --timeout-keep-alive 15"]
