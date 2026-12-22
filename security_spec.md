# CyberGuard AI — Firestore Security Specification

## 1. Data Invariants
1. **Strict Ownership**: Every document in `scans`, `deepfake_results`, `video_analyses`, `url_scans`, `phishing_scans`, `threat_indicators`, `reports`, `subscriptions`, `usage_logs`, and `audit_logs` belongs to a single `ownerId` matching `request.auth.uid`.
2. **PII Isolation**: User emails and profiles in `/users/{userId}` can only be read by the owner or a verified admin. Blanket reads across authenticated users are denied.
3. **No Self-Assigned Admin or Plan Escalation**: On `/users/{userId}` create, `role` must equal `'user'` and `plan` must equal `'free'`. On `/subscriptions/{userId}` create, `planId` must equal `'free'` and `monthlyScanLimit` must equal `25`. Users cannot modify `role`, `plan`, `planId`, or `monthlyScanLimit`.
4. **Admin Verification**: Admin access requires either `request.auth.token.email_verified == true && request.auth.token.email.lower() in ['growbizaiautomation@gmail.com', 'niloyparves69@gmail.com']` or membership in `/admins/{uid}` (which denies all client writes).
5. **Immutable Records**: `usage_logs` and `audit_logs` are append-only (`allow update, delete: if false` for non-admins; audit logs immutable even for admins on update).
6. **Temporal Integrity**: All `createdAt` and `updatedAt` timestamps must match `request.time`.
7. **Strict Validation**: Every `create` and `update` invokes an entity-specific `isValid*()` helper checking keys, types, enums, regexes, and string/list size limits.
8. **Query Enforcement**: Every `allow list` validates `resource.data.ownerId == request.auth.uid` (or `isAdmin()`), never delegating filtering to client queries.
9. **Cross-Tenant Parent & Atomic Batch Binding**: Scan details (`deepfake_results`, `video_analyses`, `url_scans`, `phishing_scans`) and `reports` verify the referenced parent `scans/{scanId}` exists and belongs to `request.auth.uid`. One-time free trial locks and Airtm transaction ID claims verify matching `ownerId`, `emailHash`, `paymentId`, and `txHash` via `getAfter(...)`.
10. **Server-Enforced Quota & Email Binding**: `scans` create checks `scansUsedThisPeriod < monthlyScanLimit` on the caller's active subscription; `users` create and non-admin `audit_logs` create bind email fields to `request.auth.token.email`.

## 2. Adversarial ("Dirty Dozen") Payloads Blocked by Rules
1. Creating `/users/alice` with `role: "admin"` -> DENIED (`role == 'user'`).
2. Updating `/users/alice` adding ghost field `isVerified: true` -> DENIED (`affectedKeys().hasOnly(...)`).
3. Reading `/users/bob` as `alice` -> DENIED (PII isolation).
4. Spoofing admin email with `email_verified: false` -> DENIED (`email_verified == true`).
5. Creating `/scans/bad` with `ownerId: "bob"` as `alice` -> DENIED (`ownerId == request.auth.uid`).
6. Creating `/scans/id_with_1500_chars` -> DENIED (`isValidId` <= 128 chars, regex).
7. Listing `/scans` without `where('ownerId', '==', uid)` -> DENIED (`resource.data.ownerId == request.auth.uid`).
8. Updating `/subscriptions/alice` to `planId: "business"` or `monthlyScanLimit: 99999` -> DENIED (tiered action allowlist).
9. Creating `/deepfake_results/r1` with fake score or unexpected field `confidenceScore: 99` -> DENIED (`hasOnly`).
10. Modifying `/audit_logs/l1` after creation -> DENIED (`allow update: if false`).
11. Reading `/contact_inquiries` as non-admin user -> DENIED (`isAdmin()`).
12. Writing `/provider_settings/vt` as non-admin user -> DENIED (`isAdmin()`).
13. Creating `/contact_inquiries/{id}` with forged `status: "replied"`, non-empty `adminNotes`, or without matching atomic `/contact_dedup_locks/{dedupKey}` -> DENIED.
14. Replaying a duplicate contact inquiry within the same day (same `dedupKey`) -> DENIED (`!exists(...)` on `/contact_dedup_locks/{dedupKey}`).
15. Reading `/contact_dedup_locks/{dedupKey}` as non-admin or anonymous user -> DENIED (`isAdmin()`, zero PII stored).
16. Updating `/contact_inquiries/{id}` content fields (`name`, `email`, `message`) even as admin -> DENIED (only `status`, `adminNotes`, `reviewedBy`, `updatedAt` are mutable).
17. Creating `/scans/{scanId}` without atomically incrementing `subscriptions/{uid}.scansUsedThisPeriod` by `+1`, setting `lastScanId == scanId`, and creating `usage_logs/{scanId}` -> DENIED (`getAfter`/`existsAfter` atomic lock).
18. Batch-stuffing multiple `/scans/{id}` creates against a single `+1` increment on `subscriptions/{uid}` -> DENIED (`lastScanId` can match only one `scanId` per transaction).
19. Replaying an existing `scanId` as `lastScanId` or setting fractional `scansUsedThisPeriod` (e.g. `0.5`) -> DENIED (`!exists(/scans/lastScanId)` and `is int`).
20. Deleting `/scans/{scanId}` to reset quota -> DENIED (counter only increments on new scan; only admin approval/reset changes `scansUsedThisPeriod` or `periodKey`).
21. Running concurrent parallel scan API requests from the same UID -> BLOCKED (`HTTP 429` via server-side per-UID concurrency guard and sliding-window rate limiter).
22. Forging `/api/billing/webhook` without a valid HMAC-SHA256 signature within the 5-minute replay window (or while `PAYMENT_PROVIDER_WEBHOOK_SECRET` is unset/weak) -> DENIED (`HTTP 503`/`401`).
23. Replaying an already-processed webhook event ID or Airtm/provider transaction reference -> DENIED (idempotent no-op or `HTTP 409`).
24. Refunding a `pending_verification` or `rejected` payment or modifying immutable `billing_events` -> DENIED (lifecycle state machine + Firestore rules).
25. Uploading a decompression-bomb image (>8192px/side or >50M pixels) or executing uploaded malware samples -> DENIED (header dimension guard + memory-only static parsing, zero disk writes).
26. Sending private, loopback, link-local, RFC 5737, or `.invalid` targets to external threat-intel APIs -> DENIED (SSRF classifier blocks outbound fetch; `redirect: 'error'`).
27. Reading or mutating another user's `api_key_records` or storing plaintext `cg_live_*` keys -> DENIED (SHA-256 hash stored only; immutable `keyHash`/`prefix`, owner-only `active -> revoked`).
28. Escalating organization member role to `owner` or removing the last `owner` -> DENIED (RBAC policy enforcement on both server and Firestore rules).
