# CyberGuard AI — Cloudflare & Production Deployment Checklist

> **Status**: Prepared locally only. **Do not deploy** without explicit approval.

## 1. Domain & DNS
1. Add your production domain (e.g., `app.yourdomain.com`) to Cloudflare.
2. Point DNS record (`CNAME` or `A`) to your backend origin (Cloud Run / containerized Node.js origin or Cloudflare Tunnel target) with **Proxy Status: Proxied (Orange Cloud)**.
3. Set `ALLOWED_ORIGINS="https://app.yourdomain.com"` on the backend so CORS permits only your exact production origin.
4. Set `APP_URL="https://app.yourdomain.com"` on the backend.

## 2. SSL/TLS & Edge Security
1. **SSL/TLS mode**: **Full (strict)** with a valid origin TLS certificate (or Cloudflare Origin CA certificate / Cloud Run managed TLS).
2. Enable **Always Use HTTPS**, **Automatic HTTPS Rewrites**, **TLS 1.3**, and **HSTS** (`max-age=31536000; includeSubDomains`).
3. Set `CLOUDFLARE_PROXY_ENABLED="true"` and `TRUST_PROXY="1"` **only after** locking down the origin to accept traffic exclusively from Cloudflare IP ranges or Cloudflare Tunnel (prevents header spoofing of `CF-Connecting-IP`).

## 3. Cloudflare WAF & Rate-Limiting Rules
Recommended edge rules complementing Express rate limiters:
- `/api/admin/auth/*` — max 10 requests / 1 min per IP (Block / Managed Challenge).
- `/api/contact/validate` and `/api/contact/notify` — max 5 requests / 15 min per IP (Managed Challenge).
- `/api/scan/*` — max 20 requests / 1 min per IP.
- `/api/billing/webhook` — allow only your payment provider's documented IPs or bypass bot challenge while relying on mandatory HMAC-SHA256 signature verification (`PAYMENT_PROVIDER_WEBHOOK_SECRET`).
- Block common scanner paths (`/.env`, `/.git`, `/wp-admin`, `/phpMyAdmin`).

## 4. Environment Variables & Secrets Checklist
Set these exclusively in your host's encrypted Secret Manager (never in Git, `wrangler.toml`, or `VITE_*` client vars):

| Variable | Required | Purpose |
|---|---|---|
| `NODE_ENV` | Yes (`production`) | Enables HSTS, CSP, immutable asset caching, production static serving |
| `PORT` | Yes (`3000`) | HTTP listen port |
| `APP_URL` | Yes | Public HTTPS app URL |
| `ALLOWED_ORIGINS` | Yes | Exact comma-separated CORS origins |
| `TRUST_PROXY` | Yes (`1`) | Reverse proxy hop count |
| `CLOUDFLARE_PROXY_ENABLED` | Yes (`true` behind CF) | Enables validated `CF-Connecting-IP` rate-limit keying |
| `LOG_LEVEL` | Recommended (`info`) | Structured JSON log threshold |
| `GEMINI_API_KEY` | For AI features | Server-only Gemini key |
| `ADMIN_PANEL_PASSWORD` | Optional (≥12 chars) | Disables `/admin` passcode login when unset or weak |
| `MFA_ENCRYPTION_KEY` | Recommended (≥16 chars) | Seals TOTP secrets at rest with AES-256-GCM |
| `PAYMENT_PROVIDER_WEBHOOK_SECRET` | For automated billing | Mandatory HMAC-SHA256 webhook verification (≥16 chars) |
| `TURNSTILE_SITE_KEY` / `TURNSTILE_SECRET_KEY` / `VITE_TURNSTILE_SITE_KEY` | Recommended | Cloudflare Turnstile bot protection on contact form |
| `VIRUSTOTAL_API_KEY` / `GOOGLE_SAFE_BROWSING_API_KEY` / `ABUSEIPDB_API_KEY` / `URLHAUS_AUTH_KEY` / `MALWAREBAZAAR_AUTH_KEY` | Optional | Enables live threat intelligence reputation lookups |
| `RESEND_API_KEY` / `CONTACT_WEBHOOK_URL` | Optional | Post-storage admin inbox notifications |

## 5. Firestore Security, Indexes & Backups
Database: `ai-studio-52e7ab0a-f708-422e-9bb5-56a9ad05d096`
1. **Deploy rules & composite indexes (only after approval)**:
   - `firebase.json` maps both `firestore.rules` and `firestore.indexes.json` to the named database.
   - Review `firestore.rules` and run `npx firebase-tools deploy --only firestore:rules,firestore:indexes`.
   - Note: `src/services/firestoreService.ts` automatically falls back gracefully if indexes are not yet deployed, and switches to indexed `orderBy('createdAt', 'desc')` queries once deployed.
2. **Backups & Disaster Recovery**:
   - Enable **Cloud Firestore Point-in-Time Recovery (PITR)** (7-day window) in Google Cloud Console.
   - Schedule daily automated exports (`gcloud firestore export gs://<backup-bucket>/cyberguard-daily --database=ai-studio-52e7ab0a-f708-422e-9bb5-56a9ad05d096`) to a versioned, encrypted Cloud Storage bucket with a 30–90 day retention policy.
   - Document and test quarterly restore drills into a staging database ID.

## 6. Monitoring, Probes & Error Tracking
- **Liveness probe**: `GET /api/health/live` (returns `200` when event loop is responsive).
- **Readiness probe**: `GET /api/health/ready` (checks Firebase config, background jobs, webhook config, provider flags).
- **Metrics & error tracking** (admin-authenticated only): `GET /api/admin/metrics` (request counts, `2xx`/`4xx`/`5xx`/`429`, latency `p50`/`p95`/`p99`, RSS/heap memory, background job stats, last 100 deduplicated secret-scrubbed server errors).
- **Structured logs**: Every `/api/*` request emits a single JSON line with `timestamp`, `level`, `requestId`, `method`, `route`, `statusCode`, `durationMs`, and `clientIp` (secrets automatically redacted). Forward stdout/stderr to Cloudflare Logpush, Cloud Logging, or Datadog/Loki.

## 7. Pre-Deployment Verification & Rollback
1. Run `npx tsx scripts/check-prod-readiness.ts`
2. Run all automated test suites (`tests/*.test.ts`)
3. Run `npm run lint && npm run build`
4. Verify rollback image tag / previous Cloud Run revision is pinned before shifting traffic (`--to-revisions=PREV=100` for instant rollback).
