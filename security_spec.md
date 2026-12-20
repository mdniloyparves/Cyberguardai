# CyberGuard AI — Firestore Security Specification

## 1. Data Invariants
1. **Strict Ownership**: Every document in `scans`, `deepfake_results`, `video_analyses`, `url_scans`, `phishing_scans`, `threat_indicators`, `reports`, `subscriptions`, `usage_logs`, and `audit_logs` belongs to a single `ownerId` matching `request.auth.uid`.
2. **PII Isolation**: User emails and profiles in `/users/{userId}` can only be read by the owner or a verified admin. Blanket reads across authenticated users are denied.
3. **No Self-Assigned Admin or Plan Escalation**: On `/users/{userId}` create, `role` must equal `'user'` and `plan` must equal `'free'`. On `/subscriptions/{userId}` create, `planId` must equal `'free'` and `monthlyScanLimit` must equal `25`. Users cannot modify `role`, `plan`, `planId`, or `monthlyScanLimit`.
4. **Admin Verification**: Admin access requires either `request.auth.token.email_verified == true && request.auth.token.email == 'niloyparves69@gmail.com'` or membership in `/admins/{uid}` (which denies all client writes).
5. **Immutable Records**: `usage_logs` and `audit_logs` are append-only (`allow update, delete: if false` for non-admins; audit logs immutable even for admins on update).
6. **Temporal Integrity**: All `createdAt` and `updatedAt` timestamps must match `request.time`.
7. **Strict Validation**: Every `create` and `update` invokes an entity-specific `isValid*()` helper checking keys, types, enums, regexes, and string/list size limits.
8. **Query Enforcement**: Every `allow list` validates `resource.data.ownerId == request.auth.uid` (or `isAdmin()`), never delegating filtering to client queries.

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
