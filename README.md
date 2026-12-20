# CyberGuard AI

Detect Threats. Verify Reality. Protect Digital Identity.

## Environment Variables
All optional third-party integrations can be left unset; CyberGuard AI starts and runs without them.

- `GEMINI_API_KEY` — Required **only** for Gemini AI features (phishing language analysis, AI Security Assistant, and preliminary image visual notes). If missing, AI endpoints show a clear configuration notice while URL triage, IOC tracking, reporting, and upload validation continue working.
- `APP_URL` — Hosted service URL injected at runtime.
- `DEEPFAKE_IMAGE_DETECTOR_URL` / `DEEPFAKE_IMAGE_DETECTOR_KEY` — Optional Python/PyTorch image deepfake microservice adapter.
- `DEEPFAKE_VIDEO_DETECTOR_URL` / `DEEPFAKE_VIDEO_DETECTOR_KEY` — Optional Python/OpenCV/FFmpeg/PyTorch video forensics microservice adapter.
- `THREAT_INTEL_PROVIDER_URL` / `THREAT_INTEL_API_KEY` — Optional external threat intelligence reputation API. When either is missing, live threat intelligence is disabled and no fake threat results are generated.
- `PAYMENT_PROVIDER_SECRET_KEY` / `PAYMENT_PROVIDER_WEBHOOK_SECRET` — Optional payment processor keys. When missing, billing/upgrade buttons are disabled during development and payments are never simulated.
- `ADMIN_EMAILS` — Optional server-side comma-separated list of additional verified admin emails. Evaluated exclusively on the backend and never exposed to browsers.

## Firebase Setup Notes
- Google Sign-In works immediately with the provisioned `firebase-applet-config.json`.
- To enable Email/Password registration and login, open Firebase Console -> Authentication -> Sign-in method -> Enable **Email/Password**.
- Firestore security rules live in `firestore.rules` and match `firebase-blueprint.json`. Please review and test them before broad production rollout.

## Scripts
- `npm run dev` — Starts the Express + Vite development server on port 3000.
- `npm run build` — Builds the client production bundle to `dist/`.
- `npm run lint` — Runs TypeScript checks (`tsc --noEmit`).
- `npm run start` — Starts the server entry point (`node server.ts`).
