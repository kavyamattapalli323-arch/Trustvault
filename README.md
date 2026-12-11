# TrustVault

TrustVault is a security-focused, server-rendered document sharing web application built with Node.js, Express, PostgreSQL, and EJS. Every authorization check runs on the server and denies access by default, returning `404` to unauthorized users so document IDs cannot be enumerated.

> **Current Verification & Deployment Status:**
> - **Automated Suite (`npm test`):** 22/22 tests pass using in-memory database and session adapters.
> - **Live PostgreSQL Integration (`npm run test:pg`):** Written in `tests/postgres.attack.test.js`, **not yet executed** because no PostgreSQL instance is connected in the current environment.
> - **Render Deployment:** Configured via `render.yaml`, **not yet deployed or verified** on a live Render service.

---

## 1. Project Objectives

* Enforce strict **deny-by-default, server-side authorization** for document ownership, viewing, downloading, sharing, revocation, soft deletion, and audit inspection.
* Prevent **IDOR / ID enumeration** by returning HTTP `404` whenever an unauthenticated or unauthorized user requests a document endpoint.
* Maintain an **append-only, tamper-evident audit log** in PostgreSQL using database triggers (`UPDATE`, `DELETE`, `TRUNCATE` blocked) and SHA-256 hash chaining.
* Validate file uploads by inspecting **file magic bytes** (not client-supplied filenames or MIME headers) and storing binaries safely in PostgreSQL.
* Keep the architecture simple, inspectable, and ready for deployment on Render with safe, advisory-locked migrations.

---

## 2. Technology Stack

* **Runtime:** Node.js (tested on Node v24.12.0)
* **Web Framework:** Express (`express`, `ejs` server-rendered templates)
* **Database:** PostgreSQL (`pg` with parameterized `$1, $2, ...` queries)
* **Security Middleware:** `helmet`, `bcrypt`, `express-session`, `connect-pg-simple`, `express-rate-limit`, `multer`, custom synchronizer-token CSRF (`node:crypto`)
* **Testing:** Node.js built-in test runner (`node --test`)

---

## 3. Implemented Features

* **Authentication & Sessions (`Step 2`):**
  * User signup (`GET/POST /signup`), login (`GET/POST /login`), and logout (`POST /logout`).
  * Passwords hashed with `bcrypt` (cost factor `12`), enforcing 10–72 byte passwords.
  * Signup hardcodes `role = 'user'` in SQL and ignores any client-supplied `role`.
  * Server-side sessions stored in PostgreSQL (`session` table via `connect-pg-simple`), cookie `trustvault.sid` (`HttpOnly`, `SameSite=Lax`, 8-hour `maxAge`, `Secure` in production), with session regeneration on signup/login.
  * Synchronizer-token CSRF protection (`_csrf`) using `crypto.timingSafeEqual` on all state-changing routes.
  * Login rate limiting (`10` attempts per `15` minutes per IP).
* **Tamper-Evident Audit Log (`Step 3`):**
  * Append-only `audit_log` table (`actor_id`, `action`, `document_id`, `created_at`, `prev_hash`, `hash`).
  * PostgreSQL trigger `forbid_audit_log_mutation` blocking `UPDATE`, `DELETE`, and `TRUNCATE`.
  * `LOCK TABLE audit_log IN EXCLUSIVE MODE` inside transactions while chaining SHA-256 hashes from the 64-zero genesis hash.
  * CLI verification script (`npm run verify-audit` / `scripts/verify-audit.js`).
  * Logs each successful login exactly once.
* **Upload & Access Control (`Step 4`):**
  * Upload endpoint (`POST /documents/upload`) capped at 5 MB (`multer.memoryStorage()`), checking magic bytes for **PDF** (`%PDF-`), **PNG** (`89 50 4E 47 0D 0A 1A 0A`), and **JPG** (`FF D8 FF ...`).
  * Files stored in PostgreSQL `documents.content` (`BYTEA`) with DB `CHECK` constraints.
  * Single centralized authorization function (`authorizeDocument` in `src/services/permissions.js`) governing `owner`, `manage`, `logs`, `view`, and `download`.
  * `GET /documents` ("My documents"), `GET /documents/:id/view` (`inline`), and `GET /documents/:id/download` (`attachment`) sending `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, returning `404` when unauthorized, and logging `upload`, `view`, and `download` once each.
* **Sharing, Revocation & Soft Delete (`Step 5`):**
  * `GET /shared` ("Shared with me"), `GET /documents/:id/manage`, `POST /documents/:id/share` (`view` or `download`), `POST /documents/:id/revoke`, `POST /documents/:id/delete` (soft delete via `deleted_at`), and `GET /documents/:id/logs`.
  * Only the document owner or an `admin` may share, revoke, delete, or view document logs.
  * Revocation and soft-delete take effect immediately on the very next request (`authorizeDocument` checks `deleted_at IS NULL` and `revoked_at IS NULL` in DB per request).
  * Every upload, share, revoke, and soft-delete writes its state change and `audit_log` row in a single PostgreSQL transaction.
* **Render Production Readiness (`Step 7`):**
  * `render.yaml` Blueprint for Render Web Service + PostgreSQL.
  * Advisory-locked, idempotent migration runner (`src/db/migrate.js`).
  * Stateless `GET /health` endpoint (runs before session/CSRF middleware).
  * Secret-redacting error logger (`src/config/logger.js`) and sanitized production error pages.

---

## 4. Project Folder Structure

```text
trustvault/
├── migrations/
│   ├── 001_users_sessions.sql          # users and session tables
│   ├── 002_audit_log.sql               # append-only audit_log table & immutability trigger
│   ├── 003_documents.sql               # documents table (BYTEA) & audit FK
│   └── 004_sharing_and_soft_delete.sql # deleted_at column & document_shares table
├── scripts/
│   └── verify-audit.js                 # CLI & module verifying SHA-256 audit hash chain
├── src/
│   ├── config/
│   │   ├── env.js                      # Validates required environment variables
│   │   └── logger.js                   # Redacts DB URLs and secrets from error logs
│   ├── db/
│   │   ├── migrate.js                  # Advisory-locked SQL migration runner
│   │   └── pool.js                     # pg Pool (with TLS config) & withTransaction helper
│   ├── middleware/
│   │   ├── auth.js                     # requireAuth, redirectIfAuthenticated, login rate limiter
│   │   ├── csrf.js                     # Per-session CSRF token generation & timing-safe check
│   │   ├── session.js                  # express-session + connect-pg-simple configuration
│   │   └── upload.js                   # multer memory upload, magic-byte check, filename sanitizing
│   ├── routes/
│   │   ├── auth.js                     # /signup, /login, /logout routes
│   │   └── documents.js                # /documents, /shared, upload, view, download, share, revoke, delete, logs
│   ├── services/
│   │   ├── audit.js                    # Hash-chained audit writer & document log queries
│   │   ├── documents.js                # Transactional document & share CRUD
│   │   ├── permissions.js              # Centralized authorizeDocument function
│   │   └── users.js                    # Signup (hardcoded 'user' role) & bcrypt authentication
│   ├── views/                          # Server-rendered EJS templates
│   ├── app.js                          # Express app factory & security/error middleware
│   └── server.js                       # HTTP server entrypoint bound to 0.0.0.0
├── tests/
│   ├── attack.test.js                  # 6 security attack scenarios (HTTP + mock DB)
│   ├── audit.test.js                   # Hash chaining, locking, tamper detection, trigger SQL
│   ├── auth.test.js                    # Signup, login, logout, CSRF, cookies, rate limiting
│   ├── deploy.test.js                  # Production config, /health, error sanitization, migrations
│   ├── documents.test.js               # Upload magic bytes, 5 MB cap, view/download headers
│   ├── foundation.test.js              # Env validation & base app headers
│   ├── postgres.attack.test.js         # Live PostgreSQL integration & attack suite
│   └── sharing.test.js                 # Sharing, revocation, soft delete, tx rollback
├── .env.example                        # Placeholder environment variables
├── .gitignore                          # Excludes .env*, keys, certs, and DB dumps
├── package.json
├── render.yaml                         # Render Blueprint (web service + Postgres)
├── README.md
└── THREATS.md
```

---

## 5. Prerequisites

* **Node.js** 20+ (developed/tested on Node `v24.12.0`) and **npm**
* **PostgreSQL** 14+ (local installation, Docker container, or managed PostgreSQL such as Render PostgreSQL)

---

## 6. Local Installation and Setup

1. Clone or open the repository directory:
   ```bash
   cd trustvault
   npm install
   ```
2. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
3. Generate a strong random `SESSION_SECRET` (at least 32 characters):
   ```bash
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
4. Update `.env` with your PostgreSQL `DATABASE_URL` and generated `SESSION_SECRET`.

---

## 7. PostgreSQL Database Configuration

Create a local PostgreSQL database (example using `psql`):

```sql
CREATE DATABASE trustvault;
```

Set `DATABASE_URL` in `.env`:

```env
DATABASE_URL=postgres://postgres:your_local_password@localhost:5432/trustvault
DATABASE_SSL=false
DATABASE_SSL_REJECT_UNAUTHORIZED=true
```

For hosted PostgreSQL requiring TLS (such as Render), set `DATABASE_SSL=true` (and `DATABASE_SSL_REJECT_UNAUTHORIZED=false` if using Render's default managed certificate without a custom CA file).

---

## 8. Environment Variable Configuration

See `.env.example` for placeholders. Never commit `.env` or real secrets to Git.

| Variable | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `PORT` | No | `3000` | HTTP server port (`1`–`65535`). Render sets this automatically. |
| `NODE_ENV` | No | `development` | Set to `production` in production (`Secure` cookies, generic error pages, JSON error logs). |
| `TRUST_PROXY` | No | `1` in prod, `0` otherwise | Express `trust proxy` hop count behind Render's TLS proxy. |
| `DATABASE_URL` | Yes | — | PostgreSQL connection string. |
| `DATABASE_SSL` | No | `true` in prod, `false` otherwise | Enables TLS on the `pg` connection pool. |
| `DATABASE_SSL_REJECT_UNAUTHORIZED` | No | `false` in prod, `true` otherwise | Controls TLS certificate verification when `DATABASE_SSL=true`. |
| `SESSION_SECRET` | Yes | — | Session signing secret (minimum 32 characters). |

---

## 9. Database Migration Instructions

Run pending SQL migrations safely under a PostgreSQL advisory lock (`pg_advisory_lock(724910382)`):

```bash
npm run migrate
```

Migrations are tracked in `schema_migrations`, executed once in alphabetical order (`001` through `004`), and never drop or reset existing data.

---

## 10. Starting the Application

```bash
npm start
```

Verify the server and database connection via:

```bash
curl http://localhost:3000/health
```

Expected response: `{"status":"ok"}`.

---

## 11. Running Automated Tests

Run the unit and HTTP security suite (uses in-memory DB/session adapters and does not require a running PostgreSQL server):

```bash
npm test
```

Verify the audit log hash chain against a configured `DATABASE_URL`:

```bash
npm run verify-audit
```

---

## 12. Running Live PostgreSQL Integration Tests

When a PostgreSQL database is available, point `TEST_DATABASE_URL` (or `DATABASE_URL`) at a dedicated test database and run:

```bash
TEST_DATABASE_URL="postgres://postgres:password@localhost:5432/trustvault_test" npm run test:pg
```

This executes `tests/postgres.attack.test.js`, applying all migrations and testing `PgSession`, all 6 attack scenarios, `UPDATE`/`DELETE`/`TRUNCATE` blocks on `audit_log`, and `verifyAuditLog(pool)` against real PostgreSQL.

*(Note: `npm run test:pg` has not been executed in the current environment because no live PostgreSQL server was present.)*

---

## 13. Render Deployment Instructions (`render.yaml`)

This repository includes `render.yaml` (not yet deployed to Render):

1. Push the repository to GitHub or GitLab (ensure `git status` shows no `.env` or secret files).
2. In the Render Dashboard, choose **New + -> Blueprint** and select the repository.
3. Render provisions:
   * **PostgreSQL database:** `trustvault-db`
   * **Web Service:** `trustvault` (`runtime: node`, `buildCommand: npm ci`, `startCommand: npm run migrate && npm start`, `healthCheckPath: /health`)
   * Environment variables (`NODE_ENV=production`, `TRUST_PROXY=1`, `DATABASE_SSL=true`, `DATABASE_SSL_REJECT_UNAUTHORIZED=false`, auto-generated `SESSION_SECRET`, and linked `DATABASE_URL`).
4. *(Paid Render plans)* Move `npm run migrate` to `preDeployCommand` and use `npm start` for `startCommand`.
5. After deployment completes, confirm `https://<your-app>.onrender.com/health` returns `{"status":"ok"}` and optionally run `npm run verify-audit` in the Render Shell.

---

## 14. Demo Workflow

1. **Signup:** Visit `/signup` and create two accounts (`owner@example.com` and `viewer@example.com`) with 10+ character passwords. Both receive role `'user'`.
2. **Logout & Login:** Click **Log out** (`POST /logout`), then sign back in at `/login` as `owner@example.com` (creates one `'login'` entry in `audit_log`).
3. **Upload:** Visit `/documents` ("My documents") and upload a valid PDF, PNG, or JPG file (`<= 5 MB`).
4. **View & Download:** Click **View** (`/documents/:id/view`) and **Download** (`/documents/:id/download`), observing `upload`, `view`, and `download` entries under **Audit log** (`/documents/:id/logs`).
5. **Share:** Click **Share / Delete** (`/documents/:id/manage`), enter `viewer@example.com`, choose `View only`, and click **Share**.
6. **Verify Recipient Rights:** Log in as `viewer@example.com`, open **Shared with me** (`/shared`), click **View** (`200`), and test navigating directly to `/documents/:id/download` (returns `404`).
7. **Revoke:** Log back in as `owner@example.com`, open `/documents/:id/manage`, and click **Revoke** next to `viewer@example.com`. On the very next request, `viewer@example.com` receives `404` on `/documents/:id/view`.
8. **Soft Delete:** As `owner@example.com`, click **Delete document** on `/documents/:id/manage`. The document disappears from `/documents` and `/shared` and returns `404` on `/view` and `/download`, while `audit_log` retains the `delete` entry.

---

## 15. Test Account Creation Instructions

TrustVault does **not** ship with hard-coded or pre-seeded user accounts.

* **Standard (`user`) test accounts:** Register directly via `GET /signup` -> `POST /signup` (role is always `'user'`).
* **Admin test account (optional):** First sign up normally via `/signup`, then promote that specific account directly in PostgreSQL using `psql`:
  ```sql
  UPDATE users SET role = 'admin' WHERE email = 'admin@example.com';
  ```

---

## 16. Known Limitations and Future Improvements

* **Live PostgreSQL Integration Pending:** `npm run test:pg` has not yet been run against a real PostgreSQL instance in this environment; triggers, `LOCK TABLE`, and `connect-pg-simple` have only been verified by code inspection and in-memory stubs in `npm test`.
* **Not Yet Deployed:** Render configuration is tested locally (`tests/deploy.test.js`), but no live Render deployment has been performed.
* **In-Memory Login Rate Limiter:** `express-rate-limit` uses its default in-memory store, which resets on restart and is per-instance if scaled horizontally; a PostgreSQL or Redis rate-limit store is recommended for multi-instance production scaling.
* **Rate Limiting Scope:** Login (`POST /login`) is rate-limited, whereas `/signup` and `/documents/upload` do not currently have dedicated rate limiters.
* **Session Role Caching:** `req.session.user` stores `{ id, email, role }` for the 8-hour session lifetime; role changes in Postgres do not propagate to an existing session until re-login or session expiry.
* **PostgreSQL `BYTEA` File Storage:** Storing files up to 5 MB in PostgreSQL avoids Render's ephemeral disk limitations and keeps deletes/transactions simple, but would not scale to large media files without moving to encrypted object storage (e.g., S3/R2).
* **No Password Reset / Email Verification:** Account recovery and email ownership verification are not implemented.
* **TLS Certificate Verification Option:** `render.yaml` sets `DATABASE_SSL_REJECT_UNAUTHORIZED=false` for Render managed Postgres compatibility; pinning Render's root CA certificate with `rejectUnauthorized: true` would provide stronger MITM protection.
