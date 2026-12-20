# CyberGuard AI — Deepfake Image Detection ML Service

Modular Python 3 / FastAPI service providing strict image validation, measurable preliminary image forensics (Pillow, NumPy, OpenCV), and a PyTorch TorchScript checkpoint loader with confidence calibration.

> **Important Honesty Notice:** No trained model weights are bundled, and no synthetic placeholder training is included. Until you mount a validated TorchScript checkpoint via `MODEL_CHECKPOINT_PATH` and benchmark it on representative real and manipulated datasets, this service reports `detector_status: "not_configured"`, returns `confidence_score: null`, and is **not** production-ready for definitive deepfake verdicts.

## Endpoints

- `GET /health` — Lightweight liveness & detector configuration status.
- `GET /api/v1/detector/status` — Authenticated detector metadata, limits, and checkpoint readiness.
- `POST /api/v1/detect/image` — Authenticated multipart image inspection (`file` field). Returns measurable forensic indicators and calibrated ML score (`null` when model is not configured).

## Authentication Between Node.js and Python

Protected routes require either:
- `X-ML-Service-Key: <ML_SERVICE_API_KEY>`
- `Authorization: Bearer <ML_SERVICE_API_KEY>`

In the CyberGuard AI Node.js backend, set:
```
DEEPFAKE_IMAGE_DETECTOR_URL="http://127.0.0.1:8080"
DEEPFAKE_IMAGE_DETECTOR_KEY="<same value as ML_SERVICE_API_KEY>"
```

## Local Setup

```bash
cd ml-service
python3 -m venv .venv
source .venv/bin/activate
pip install --index-url https://download.pytorch.org/whl/cpu torch==2.5.1
grep -v '^torch==' requirements.txt | xargs pip install
cp .env.example .env
# Set ML_SERVICE_API_KEY in .env
uvicorn app.main:app --host 127.0.0.1 --port 8080 --reload
```

## Running Tests

```bash
cd ml-service
pytest -v
```

## Mounting a Validated PyTorch Checkpoint

Export your trained binary classifier as a TorchScript archive (`torch.jit.script` or `torch.jit.trace`) accepting `(1, 3, H, W)` ImageNet-normalized float32 tensors and returning either 1 logit (manipulated class) or 2 logits (`[real, manipulated]`).

Keep weights **outside** source control and mount them at runtime:

```bash
MODEL_CHECKPOINT_PATH=/models/deepfake_detector_v1.pt
MODEL_METADATA_PATH=/models/deepfake_detector_v1.json
```

Optional metadata JSON schema:
```json
{
  "model_version": "efficientnet-b0-ffpp-v1",
  "input_size": 224,
  "calibration": {
    "temperature": 1.35
  },
  "threshold_note": "Benchmarked on internal validation split only; calibrate per deployment domain."
}
```

## Google Cloud Run Deployment (CPU)

Recommended starting sizing (no GPU required):
- **CPU**: 2 vCPU (minimum 1 vCPU for light traffic)
- **Memory**: 2 GiB RAM (PyTorch CPU runtime + OpenCV + 10 MB bounded uploads)
- **Concurrency**: 4–8 per instance
- **Timeout**: 60 seconds
- **Ingress**: Restrict to internal/authenticated callers (do not expose unrestricted public ML traffic)

```bash
cd ml-service
gcloud builds submit --tag gcr.io/YOUR_PROJECT/cyberguard-ml-service .
gcloud run deploy cyberguard-ml-service \
  --image gcr.io/YOUR_PROJECT/cyberguard-ml-service \
  --region us-central1 \
  --cpu 2 \
  --memory 2Gi \
  --concurrency 4 \
  --no-allow-unauthenticated \
  --set-secrets ML_SERVICE_API_KEY=ml-service-api-key:latest
```
