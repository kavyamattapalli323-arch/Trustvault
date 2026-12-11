# TrustVault Security Threat Model (`THREATS.md`)

This document describes the security threats addressed by TrustVault, the exact implementation protecting against each threat, the exact automated tests currently in the repository, and any remaining limitations or unverified areas.

> **Verification Transparency:**
> - All tests listed under `tests/foundation.test.js`, `tests/auth.test.js`, `tests/audit.test.js`, `tests/documents.test.js`, `tests/sharing.test.js`, `tests/attack.test.js`, and `tests/deploy.test.js` run against **in-memory database and session adapters** (`npm test`).
> - Live PostgreSQL behavior (`tests/postgres.attack.test.js`, `npm run test:pg`)—including live execution of PL/pgSQL triggers (`UPDATE`/`DELETE`/`TRUNCATE` blocking), `LOCK TABLE audit_log IN EXCLUSIVE MODE`, `pg_advisory_lock`, and `connect-pg-simple`—has **not yet been executed** against a live PostgreSQL server in this environment.
> - Render deployment (`render.yaml`) is configured and tested locally (`tests/deploy.test.js`), **not yet deployed** on Render.

---

## 1. IDOR and Document ID Guessing

* **Threat Description:** An attacker enumerates sequential document IDs (`/documents/1/view`, `/documents/2/download`, `/documents/2/manage`, `/documents/2/logs`) to access another user's documents or infer which IDs exist.
* **Example Attack Scenario:** An authenticated user (`outsider@example.com`) or an unauthenticated client iterates `id = 1, 2, 3, ...` or sends malformed IDs (`0`, `-1`, `1;DROP`) to `/documents/:id/view`, `/download`, `/manage`, or `/logs`.
* **Implemented Protection:** Every document endpoint delegates to `authorizeDocument` (deny-by-default), which validates positive integer IDs (`/^[1-9]\d*$/`) and checks ownership, active shares, or admin rights (where permitted) on the server. All unauthorized or invalid-ID requests return HTTP `404` without writing audit entries.
* **Source Files:**
  * `src/services/permissions.js` (`isValidId`, `authorizeDocument`)
  * `src/routes/documents.js` (`renderNotFound` on `/documents/:id/view`, `/download`, `/manage`, `/share`, `/revoke`, `/delete`, `/logs`)
* **Automated Tests:**
  * `tests/attack.test.js` — `Attack 1 (IDOR / ID Guessing): outsiders get 404 on view, download, manage, and logs while owner succeeds`
  * `tests/documents.test.js` — `owner can view/download with no-store and nosniff headers; unauthorized users get 404 and no audit entry`
  * `tests/postgres.attack.test.js` *(not yet executed against live DB)* — `Live PostgreSQL integration: all 6 attack scenarios and audit_log immutability triggers`
* **Remaining Limitations:** Sequential `BIGSERIAL` IDs are used internally; returning `404` prevents existence disclosure to unauthorized users, though UUIDs could further obscure document volume for authorized users.

---

## 2. Unauthorized Document Viewing

* **Threat Description:** A user who is neither the document owner nor an active share recipient tries to view a private or soft-deleted document.
* **Example Attack Scenario:** A user navigates directly to `/documents/1/view` without being shared on document `1`, or tries to view a document after the owner soft-deleted it.
* **Implemented Protection:** `authorizeDocument({ user, documentId, requiredRight: 'view' })` filters `deleted_at IS NULL` and requires either `doc.owner_id === user.id` or an active row in `document_shares` (`revoked_at IS NULL`) with `permission IN ('view', 'download')`. Responses send `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`.
* **Source Files:**
  * `src/services/permissions.js` (`authorizeDocument`)
  * `src/routes/documents.js` (`GET /documents/:id/view`, `sendProtectedFileHeaders`)
* **Automated Tests:**
  * `tests/documents.test.js` — `owner can view/download with no-store and nosniff headers; unauthorized users get 404 and no audit entry`
  * `tests/sharing.test.js` — `sharing, immediate revocation, Shared with me, and owner/admin logs work end to end`
  * `tests/attack.test.js` — `Attack 1 (IDOR / ID Guessing): outsiders get 404 on view, download, manage, and logs while owner succeeds`
* **Remaining Limitations:** A user with view rights can still capture rendered content client-side (screenshots/browser save); server headers prevent browser caching (`no-store`), not client-side screen capture.

---

## 3. Unauthorized Document Downloads

* **Threat Description:** A user granted `view`-only access attempts to bypass UI restrictions and call the download route directly.
* **Example Attack Scenario:** `viewer@example.com` has a `view`-only share on document `1`, copies the URL pattern `/documents/1/download`, and requests it directly.
* **Implemented Protection:** `authorizeDocument` separates `'view'` and `'download'` rights. A share with `permission = 'view'` only satisfies `requiredRight === 'view'` and is denied (`404`) for `requiredRight === 'download'`, without writing any `'download'` audit event.
* **Source Files:**
  * `src/services/permissions.js` (`authorizeDocument`)
  * `src/routes/documents.js` (`GET /documents/:id/download`)
* **Automated Tests:**
  * `tests/attack.test.js` — `Attack 2 (Viewer Download Attack): view-only recipient can view (200) but cannot download (404)`
  * `tests/sharing.test.js` — `sharing, immediate revocation, Shared with me, and owner/admin logs work end to end`
* **Remaining Limitations:** As with any web-rendered content, `view` delivers the file bytes to the user's browser with `Content-Disposition: inline`; `download` enforces `Content-Disposition: attachment` and restricts that endpoint to `owner` and `download`-level shares.

---

## 4. Privilege Escalation and Admin Role Manipulation

* **Threat Description:** An attacker submits `role=admin` during signup to gain administrative privileges (`manage` and `logs` access across documents).
* **Example Attack Scenario:** An attacker intercepts the `POST /signup` request and adds `role=admin` to the form body.
* **Implemented Protection:** `createUser` ignores any `role` field in input and executes an `INSERT` query with `'user'` hardcoded (`VALUES ($1, $2, 'user')`). Additionally, `migrations/001_users_sessions.sql` constrains `role CHECK (role IN ('user', 'admin')) DEFAULT 'user'`.
* **Source Files:**
  * `src/services/users.js` (`createUser`)
  * `src/routes/auth.js` (`POST /signup`)
  * `migrations/001_users_sessions.sql`
* **Automated Tests:**
  * `tests/auth.test.js` — `signup hashes password with bcrypt, ignores admin role, sets HttpOnly cookie, and prevents CSRF`
* **Remaining Limitations:** If an existing user's role is manually updated in PostgreSQL (e.g., demoting an admin to `'user'`), their active session retains the cached `req.session.user.role` until logout or the 8-hour session expires.

---

## 5. Unauthorized Sharing

* **Threat Description:** A non-owner (either an outsider or an existing `view`/`download` recipient) attempts to share a document with themselves or a third party.
* **Example Attack Scenario:** `viewer@example.com` (who has `view` access) or `attacker@example.com` submits `POST /documents/1/share` with a valid CSRF token from their own session to grant `attacker@example.com` `download` permission.
* **Implemented Protection:** `POST /documents/:id/share` calls `authorizeDocument({ user, documentId, requiredRight: 'manage' })`, which allows only the document `owner` or an `admin`. All non-owners receive `404`.
* **Source Files:**
  * `src/services/permissions.js` (`authorizeDocument` for `'manage'`)
  * `src/routes/documents.js` (`POST /documents/:id/share`, `GET /documents/:id/manage`)
* **Automated Tests:**
  * `tests/attack.test.js` — `Attack 3 (Non-owner Sharing Attack): outsider and shared recipient are denied (404) when attempting to share`
  * `tests/sharing.test.js` — `sharing, immediate revocation, Shared with me, and owner/admin logs work end to end`
* **Remaining Limitations:** Admin accounts can manage/revoke/delete any active document by design; admin actions are recorded in `audit_log`.

---

## 6. Unauthorized Revocation

* **Threat Description:** A non-owner attempts to revoke another user's legitimate share access (denial-of-service / authorization bypass).
* **Example Attack Scenario:** `attacker@example.com` guesses `userId` and sends `POST /documents/1/revoke` targeting `victim@example.com`.
* **Implemented Protection:** `POST /documents/:id/revoke` checks `authorizeDocument(..., requiredRight: 'manage')` before reading `req.body.userId`, returning `404` to non-owners/non-admins and leaving the victim's share untouched.
* **Source Files:**
  * `src/services/permissions.js` (`authorizeDocument` for `'manage'`)
  * `src/routes/documents.js` (`POST /documents/:id/revoke`)
* **Automated Tests:**
  * `tests/attack.test.js` — `Attack 4 (Non-owner Revocation Attack): non-owner cannot revoke another share and victim retains access`
* **Remaining Limitations:** None identified beyond admin scope noted above.

---

## 7. Reuse of Revoked Document Links

* **Threat Description:** A previously authorized user bookmarks `/documents/:id/view` or `/documents/:id/download` and attempts to reuse it after their share is revoked (or after the document is deleted).
* **Example Attack Scenario:** `guest@example.com` downloads document `1`, the owner revokes their share, and `guest@example.com` immediately replays `GET /documents/1/view` and `GET /documents/1/download` using their active session.
* **Implemented Protection:** Permissions are never cached in the user session. On every request, `authorizeDocument` queries `documents WHERE deleted_at IS NULL` and `document_shares WHERE revoked_at IS NULL`. Once `revokeShare` (or `softDeleteDocument`) commits, the very next request returns `404`.
* **Source Files:**
  * `src/services/permissions.js` (`authorizeDocument`)
  * `src/services/documents.js` (`revokeShare`, `softDeleteDocument`)
* **Automated Tests:**
  * `tests/attack.test.js` — `Attack 5 (Revoked Link Attack): revoked user loses view and download on the very next request`
  * `tests/sharing.test.js` — `sharing, immediate revocation, Shared with me, and owner/admin logs work end to end`
* **Remaining Limitations:** A user who already downloaded a file before revocation still possesses their local copy.

---

## 8. CSRF Attacks

* **Threat Description:** A malicious third-party site tricks an authenticated user's browser into submitting a hidden form `POST` to `/logout`, `/documents/upload`, `/documents/:id/share`, `/revoke`, or `/delete`.
* **Example Attack Scenario:** An attacker embeds `<form method="POST" action="https://trustvault/documents/1/delete">` on an external page visited by a logged-in owner.
* **Implemented Protection:** Every session receives a 32-byte random `csrfToken` (`ensureCsrfToken`), rotated on signup/login (`rotateCsrfToken`). All state-changing routes run `verifyCsrf`, comparing `req.body._csrf` (or `x-csrf-token`) with `crypto.timingSafeEqual` and returning `403` on mismatch. Session cookies also set `SameSite=Lax`. For `POST /documents/upload`, `requireAuth` runs first, `multer` parses the multipart body, and `verifyCsrf` validates `_csrf` immediately afterward.
* **Source Files:**
  * `src/middleware/csrf.js` (`ensureCsrfToken`, `verifyCsrf`, `rotateCsrfToken`)
  * `src/routes/auth.js` (`verifyCsrf` on `/signup`, `/login`, `/logout`)
  * `src/routes/documents.js` (`verifyCsrf` on `/documents/upload`, `/share`, `/revoke`, `/delete`)
  * `src/app.js` (fallback `app.use(verifyCsrf)`)
* **Automated Tests:**
  * `tests/auth.test.js` — `signup hashes password with bcrypt, ignores admin role, sets HttpOnly cookie, and prevents CSRF`
  * `tests/auth.test.js` — `login verifies bcrypt password, rotates session, supports logout, and enforces rate limit`
  * `tests/documents.test.js` — `upload validates magic bytes and 5 MB limit, enforces CSRF, and stores in DB`
* **Remaining Limitations:** On oversized (`> 5 MB`) multipart uploads where `multer` aborts before reading fields placed after the file input, `_csrf` is positioned first in `src/views/documents.ejs`; if an automated client sends the file before `_csrf` and exceeds 5 MB, `verifyCsrf` rejects with `403` rather than `400`.

---

## 9. Brute-Force Login Attempts

* **Threat Description:** An attacker automates repeated password guesses against `POST /login` or probes whether an email address is registered via response timing or error messages.
* **Example Attack Scenario:** A script sends rapid `POST /login` requests trying common passwords against `bob@example.com`.
* **Implemented Protection:** `POST /login` is protected by `createLoginRateLimiter` (`express-rate-limit`, `10` requests per `15` minutes per IP, returning `429`). `authenticateUser` verifies `bcrypt` hashes (cost `12`), performs a dummy `bcrypt.compare` when an email is not found to reduce timing differences, and always returns the generic message `"Invalid email or password."` (`401`).
* **Source Files:**
  * `src/middleware/auth.js` (`createLoginRateLimiter`)
  * `src/services/users.js` (`authenticateUser`, `DUMMY_PASSWORD_HASH`)
  * `src/routes/auth.js` (`POST /login`)
* **Automated Tests:**
  * `tests/auth.test.js` — `login verifies bcrypt password, rotates session, supports logout, and enforces rate limit`
* **Remaining Limitations:** `express-rate-limit` uses an in-memory store (resets on restart and does not share counts across multiple web instances). `/signup` and `/documents/upload` do not currently have dedicated rate limiters.

---

## 10. Session Security and Session Hijacking

* **Threat Description:** Attackers steal session cookies via XSS (`document.cookie`), intercept cookies over plain HTTP, or perform session fixation by pre-setting a session ID prior to login.
* **Example Attack Scenario:** A user logs in using a pre-issued session cookie, or an unencrypted connection exposes `trustvault.sid`.
* **Implemented Protection:** Sessions are stored server-side in PostgreSQL (`session` table via `connect-pg-simple`), using custom cookie name `trustvault.sid` with `httpOnly: true`, `sameSite: 'lax'`, `maxAge: 8 hours`, and `secure: true` in production (`NODE_ENV=production`, paired with `trust proxy: 1` behind Render TLS). Both signup and login call `req.session.regenerate` (`establishSession`), and logout calls `req.session.destroy` + `res.clearCookie`.
* **Source Files:**
  * `src/middleware/session.js` (`createSessionMiddleware`, `getCookieOptions`)
  * `src/routes/auth.js` (`establishSession`, `POST /logout`)
  * `src/app.js` (`trust proxy`)
* **Automated Tests:**
  * `tests/auth.test.js` — `signup hashes password with bcrypt, ignores admin role, sets HttpOnly cookie, and prevents CSRF`
  * `tests/auth.test.js` — `login verifies bcrypt password, rotates session, supports logout, and enforces rate limit`
  * `tests/auth.test.js` — `production mode sets Secure cookie attribute`
  * `tests/deploy.test.js` — `production config enables Postgres SSL, trust proxy, and Secure cookies`
* **Remaining Limitations:** `PgSession` persistence has not yet been executed against a live PostgreSQL database in this environment.

---

## 11. Malicious File Uploads

* **Threat Description:** An attacker uploads disguised HTML/JS/executable files as `.pdf` or `.jpg` to trigger stored XSS or MIME-sniffing execution, or uploads huge payloads to exhaust memory/storage.
* **Example Attack Scenario:** An attacker uploads `evil.pdf` with `Content-Type: application/pdf` containing `<html><script>alert(1)</script></html>`, or uploads a file exceeding 5 MB.
* **Implemented Protection:** `multer.memoryStorage()` enforces `fileSize <= 5 MB` (`5242880` bytes) and `files: 1`. `detectAllowedFileType` inspects actual magic bytes (`%PDF-`, PNG 8-byte signature, JPEG `FF D8 FF >=C0`) and derives the canonical `mime_type` solely from those magic bytes. PostgreSQL enforces `CHECK (mime_type IN ('application/pdf', 'image/png', 'image/jpeg'))` and `size_bytes <= 5242880`. Serving routes sanitize `Content-Disposition` filenames (`buildContentDisposition`) and always send `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
* **Source Files:**
  * `src/middleware/upload.js` (`detectAllowedFileType`, `sanitizeFilename`, `buildContentDisposition`, `parseDocumentUpload`)
  * `migrations/003_documents.sql`
  * `src/routes/documents.js` (`POST /documents/upload`, `sendProtectedFileHeaders`)
* **Automated Tests:**
  * `tests/documents.test.js` — `upload validates magic bytes and 5 MB limit, enforces CSRF, and stores in DB`
* **Remaining Limitations:** Magic-byte validation checks file headers rather than parsing/re-encoding the full PDF/image structure (e.g., polyglot files with valid PDF/JPEG headers could still pass).

---

## 12. Audit Log `UPDATE`, `DELETE`, and `TRUNCATE` Attacks

* **Threat Description:** An attacker or compromised application code attempts to erase or alter historical records in `audit_log`.
* **Example Attack Scenario:** Someone executes `UPDATE audit_log SET action = 'tampered'`, `DELETE FROM audit_log`, or `TRUNCATE TABLE audit_log`.
* **Implemented Protection:** `migrations/002_audit_log.sql` defines `forbid_audit_log_mutation()` and trigger `audit_log_no_mutation` (`BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_log FOR EACH STATEMENT`), raising an exception on any mutation attempt.
* **Source Files:**
  * `migrations/002_audit_log.sql`
* **Automated Tests:**
  * `tests/audit.test.js` — `migration 002 defines trigger blocking UPDATE, DELETE, and TRUNCATE on audit_log`
  * `tests/attack.test.js` — `Attack 6 (Audit Log Tampering): UPDATE, DELETE, and TRUNCATE are blocked and hash-chain verifies cleanly`
  * `tests/postgres.attack.test.js` *(not yet executed against live DB)* — `Live PostgreSQL integration: all 6 attack scenarios and audit_log immutability triggers`
* **Remaining Limitations:** **Trigger execution has not yet been tested against a live PostgreSQL server** (verified via migration SQL inspection and mock adapter in `npm test`). Additionally, a PostgreSQL superuser or table owner with DDL privileges could alter/drop the trigger directly if compromised, which is why hash-chaining is used as a second layer.

---

## 13. Audit Hash-Chain Tampering

* **Threat Description:** A privileged database user bypasses triggers or edits/deletes rows out-of-band, or concurrent writers race and fork the hash chain.
* **Example Attack Scenario:** Two concurrent requests read the same latest `hash`, or someone alters a historical row's `action`, `actor_id`, or `prev_hash` in PostgreSQL.
* **Implemented Protection:** `createAuditService` runs inside a transaction (`withTransaction` or caller's transaction `client`), acquires `LOCK TABLE audit_log IN EXCLUSIVE MODE`, reads the latest `hash`, computes SHA-256 over `JSON.stringify([prevHash, actorId, action, documentId, createdAtIso])`, and inserts the row. `scripts/verify-audit.js` (`npm run verify-audit`) walks all rows in `id ASC` order from the genesis hash (`'0'.repeat(64)`) and verifies every `prev_hash` and `hash`. Share, revoke, upload, and soft-delete operations commit their data change and audit entry atomically in one transaction.
* **Source Files:**
  * `src/services/audit.js` (`computeAuditHash`, `createAuditService`)
  * `src/services/documents.js` (`uploadDocument`, `shareDocument`, `revokeShare`, `softDeleteDocument`)
  * `scripts/verify-audit.js` (`verifyAuditLog`)
* **Automated Tests:**
  * `tests/audit.test.js` — `audit service locks table, chains hashes from genesis, and verifyAuditLog validates chain`
  * `tests/audit.test.js` — `verifyAuditLog detects tampered action, actor, or broken prev_hash`
  * `tests/attack.test.js` — `Attack 6 (Audit Log Tampering): UPDATE, DELETE, and TRUNCATE are blocked and hash-chain verifies cleanly`
  * `tests/sharing.test.js` — `share, revoke, and softDelete roll back completely if audit logging fails inside transaction`
* **Remaining Limitations:** An attacker with full DB write access who drops triggers could recompute the entire chain from the tampered row onward unless the latest root hash is periodically anchored outside the database.

---

## 14. SQL Injection

* **Threat Description:** Attacker-controlled input (emails, document IDs, filenames, share targets) alters SQL query structure to read or modify unauthorized data.
* **Example Attack Scenario:** Sending `' OR 1=1 --` in login email or `1;DROP` in `/documents/:id/view`.
* **Implemented Protection:** All database queries across `users.js`, `audit.js`, `permissions.js`, `documents.js`, and `migrate.js` use PostgreSQL parameterized placeholders (`$1, $2, ...`), and `isValidId` rejects non-numeric route parameters before querying.
* **Source Files:**
  * `src/db/pool.js`, `src/db/migrate.js`, `src/services/users.js`, `src/services/audit.js`, `src/services/permissions.js`, `src/services/documents.js`
* **Automated Tests:**
  * `tests/attack.test.js` — `Attack 1 (IDOR / ID Guessing): outsiders get 404 on view, download, manage, and logs while owner succeeds` (tests malformed ID `'1;DROP'` returning `404`)
* **Remaining Limitations:** Parameterized queries are enforced by code structure across all service files, though there is no dedicated SQL-injection payload fuzz test targeting form fields against live PostgreSQL yet.

---

## 15. Secret Leakage

* **Threat Description:** Database credentials, `SESSION_SECRET`, session IDs, passwords, or `.env` files leak into Git history or application logs.
* **Example Attack Scenario:** `.env` or a `.dump` file is accidentally committed to Git, or a failed PostgreSQL connection logs the full `postgres://user:pass@host/db` URL.
* **Implemented Protection:** `.gitignore` excludes `.env`, `.env.*` (except `.env.example`), `*.pem`, `*.key`, `*.crt`, `secrets/`, `credentials/`, and DB dumps (`*.dump`, `*.bak`, `*.sql.gz`, `dump.sql`). `.env.example` contains placeholders only. `src/config/logger.js` (`redactSensitiveText`, `logError`) redacts `postgres://...` URLs and `password=`/`secret=`/`token=`/`cookie=`/`sid=` values before writing error logs.
* **Source Files:**
  * `.gitignore`, `.env.example`, `src/config/logger.js`, `src/app.js`, `src/server.js`, `src/db/migrate.js`, `scripts/verify-audit.js`
* **Automated Tests:**
  * `tests/deploy.test.js` — `production error pages hide stack traces, SQL errors, file paths, and secrets, and logs redact secrets`
  * `tests/foundation.test.js` — `env config rejects missing DATABASE_URL or short SESSION_SECRET`
* **Remaining Limitations:** Redaction covers `postgres://` URLs and common `key=value` secret patterns in error messages; developers must continue avoiding logging raw `req.body` or `req.headers`.

---

## 16. Production Error Information Disclosure

* **Threat Description:** Unhandled exceptions or database failures render stack traces, SQL error codes/table names, or server file paths to end users.
* **Example Attack Scenario:** A database outage causes `POST /login` or `GET /health` to fail and return a stack trace containing `/opt/render/...` or `SQLSTATE 42P01`.
* **Implemented Protection:** In `NODE_ENV=production` (and for any `>= 500` error), the Express error handler in `src/app.js` renders `error.ejs` with the generic message `"An unexpected error occurred. Please try again later."` and `Cache-Control: no-store`. `GET /health` catches DB errors and returns `503 {"status":"error"}` without details. `app.disable('x-powered-by')` removes framework headers.
* **Source Files:**
  * `src/app.js` (`/health` and global error middleware)
  * `src/views/error.ejs`
* **Automated Tests:**
  * `tests/deploy.test.js` — `GET /health checks DB without creating sessions and hides internal errors on failure`
  * `tests/deploy.test.js` — `production error pages hide stack traces, SQL errors, file paths, and secrets, and logs redact secrets`
  * `tests/foundation.test.js` — `app serves GET / with security headers and 404 for unknown routes`
* **Remaining Limitations:** None identified in Express error rendering.

---

## 17. Database Migration Concurrency and Safety

* **Threat Description:** Simultaneous deployment processes execute migrations concurrently (causing duplicate DDL races), re-run old migrations, or wipe production tables.
* **Example Attack Scenario:** Two Render deploy/startup workers run `npm run migrate` at the same time during rollout.
* **Implemented Protection:** `runMigrations` in `src/db/migrate.js` acquires a PostgreSQL session advisory lock (`SELECT pg_advisory_lock(724910382)`), inspects `schema_migrations`, executes each unapplied `.sql` file in its own `BEGIN ... COMMIT` transaction, records it in `schema_migrations`, and always releases `pg_advisory_unlock` in `finally`. Existing migration files are strictly additive and never drop or truncate tables.
* **Source Files:**
  * `src/db/migrate.js` (`MIGRATION_LOCK_KEY`, `runMigrations`)
  * `render.yaml` (`startCommand: npm run migrate && npm start`)
* **Automated Tests:**
  * `tests/deploy.test.js` — `runMigrations uses advisory lock, skips already-applied migrations, and never drops data`
* **Remaining Limitations:** `pg_advisory_lock` behavior and actual DDL execution have been tested with a mock pool (`fakePool`), not yet against concurrent live PostgreSQL connections.
