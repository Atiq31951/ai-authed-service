# Auth Service — Implementation Plan (v2)

> **Scope:** a single, self-contained auth microservice for the B2B OTA platform. **Every** auth/authz concern lives here: registration, email verification (secure link), login/logout, token refresh with rotation, multi-device sessions, forgot/reset password, roles & permissions, rate-limit tiers, public-key distribution (JWKS).
> **Own database** — no other service reads or writes the auth DB. Other services only verify JWTs with the public key.
> **Stack:** Node.js (**JavaScript only**, ES modules) · Express · PostgreSQL · Drizzle ORM · Redis (rate limiting) · message queue · Resend (email).
> This is a living document — see §16 (Changelog) and §15 (Future upgrades).

---

## 0. Decisions Locked In (v2)

| Topic | Decision |
|---|---|
| Language / framework | JavaScript (ESM) + Express. No TypeScript. |
| Database | Dedicated PostgreSQL DB for auth only. |
| Access token | JWT, **RS256**, TTL **5 min**. |
| Refresh token | Opaque `crypto.randomBytes(32)`, SHA-256 hash in DB, TTL **30 days**, rotation + reuse detection by `family_id`. |
| Token delivery (browser) | **Option B**: AT in response body → kept in memory; RT in `HttpOnly; Secure; SameSite=Strict; Path=/auth/refresh` cookie. |
| Email verification | **Secure link** (random token, hashed, single-use, 30 min). |
| Unverified users | Cannot log in → never receive an AT → cannot reach any private API. |
| Authorization | Role-based (RBAC): roles + permissions in auth DB; `roles` claim in AT. |
| Rate limiting | Default limits from `.env`; per-user override via **rate-limit tier** (e.g. `premium`) stored in DB and carried in the AT. |
| API types | **Public** (no token), **private** (valid AT + verified + active), **role-protected** (private + role/permission). |
| Repo hygiene | `.env` never committed; `.env.example` committed; full `.gitignore`. |

---

## 1. Token Strategy

### 1.1 Access Token (AT)
- Format: **JWT**, TTL **5 min** (`ACCESS_TOKEN_TTL=5m`).
- Signing: **RS256** (asymmetric).
  - Private key: only in auth service (`.env` / secret store).
  - Public key: published at `GET /auth/.well-known/jwks.json` and/or shared via env, so other services verify **without calling auth service**.
  - JWT header carries `kid` → enables key rotation (old + new public key published side by side during rotation).
- Claims (minimal, nothing sensitive — JWT is only base64url, not encrypted):

| Claim | Meaning |
|---|---|
| `sub` | userId |
| `sid` | session id (= refresh token `family_id`) |
| `roles` | e.g. `["agent"]`, `["admin"]` |
| `tier` | rate-limit tier, e.g. `default` / `premium` |
| `iss`, `aud`, `iat`, `exp` | standard |

- Because the AT lives 5 min, a change to roles / tier / status takes effect at the next refresh (max ~5 min delay). Refresh always re-reads user from DB.

### 1.2 Refresh Token (RT)
- Format: **opaque random string**, not JWT: `crypto.randomBytes(32).toString('base64url')`.
  - Do NOT use UUID as a secret; base64 is encoding, not randomness.
- DB stores **only SHA-256 hash** + `user_id`, `family_id`, `expires_at`, `used_at`, `revoked_at`. A DB leak gives nothing usable.
- TTL: **30 days** (`REFRESH_TOKEN_TTL=30d`). Absolute — rotation does not extend the family beyond the original login + 30d *(decision: sliding vs absolute — default absolute; see §14)*.
- **Rotation:** every `/auth/refresh` marks the old RT `used_at = now()` and issues a new RT + AT in the same family.
- **Reuse detection:** if an RT that is already used/revoked is presented → treat as theft → revoke the **whole family** (`revoked_at` on every row with that `family_id`) → `REFRESH_TOKEN_INVALID`, user must log in again on that device. Log a security event.
- **Concurrency grace window:** two tabs refreshing at the same time can look like reuse. Allow a short grace (`REFRESH_REUSE_GRACE_MS`, e.g. 10s): if the old RT was rotated within the window, return `REFRESH_TOKEN_INVALID` for that request only *without* revoking the family. Frontend should also de-duplicate refresh calls (single in-flight promise).
- **Multi-device:** one family per login/device. `GET /auth/sessions` lists families; `logout` revokes one, `logout-all` revokes all.

### 1.3 Why not "JWT refresh token signed with a per-user secret stored in DB"?
- Verifying it needs a DB lookup anyway → JWT's stateless benefit is lost.
- Secret stored in plaintext → DB leak lets an attacker forge tokens.
- Opaque token + hashed storage is simpler and more secure.

---

## 2. Token Delivery

### 2.1 Browser clients (Next.js web app) — Option B (chosen)
1. `POST /auth/login` → AT in **response body**, RT in **httpOnly cookie**.
2. Frontend keeps AT **only in memory** (React state / Zustand / module variable). **Never** localStorage / sessionStorage.
3. Every API call: `Authorization: Bearer <AT>`.
4. Page reload → AT is gone → on app load call `POST /auth/refresh` (cookie is sent automatically) → new AT.
5. API returns `401 ACCESS_TOKEN_EXPIRED` → call refresh once → retry the original request. If refresh fails → go to login.

RT cookie:
```
refresh_token=<RT>; HttpOnly; Secure; SameSite=Strict; Path=/auth/refresh; Max-Age=2592000
```
- `Path=/auth/refresh` → browser sends the RT **only** to the refresh endpoint.
  ⚠ If the service sits behind a gateway with a prefix (e.g. `/api/auth/refresh`), the cookie path must match the **public** path.
  ⚠ `res.clearCookie()` must use the same `path` (and `domain`) or the cookie won't be cleared on logout.
- Logout uses the AT (`sid` claim) to find the family, revokes it, and clears the cookie.

### 2.2 CSRF
- Private APIs use the `Authorization` header, not cookies → **not CSRF-able**.
- `/auth/refresh` is cookie-based, so CSRF is theoretically possible, but the risk is low: an attacker can trigger a refresh but cannot read the new AT from the response (CORS blocks it).
- Defences on `/auth/refresh`:
  - `SameSite=Strict` + `Path=/auth/refresh` on the RT cookie.
  - CORS allows only own origins (`CORS_ORIGINS`), `credentials: true`.
  - Cheap extra layer: check `Origin` header against `CORS_ORIGINS` on `/auth/refresh` and `/auth/logout`; reject otherwise (`CSRF_INVALID`).
- No double-submit CSRF token needed with Option B.

### 2.3 XSS note
- httpOnly only prevents RT **theft**; the in-memory AT can still be used by XSS while the page is open. Real defence: CSP, output encoding, input validation, careful dependency choice, short AT TTL (5 min).

### 2.4 Non-browser clients (mobile, B2B API clients)
- `POST /auth/login` with header `X-Client-Type: mobile` (or `api`) → both AT and RT in the response body; client sends RT in body to `POST /auth/refresh`.
- Refresh endpoint accepts RT from cookie **or** body (body only for non-browser client types).

---

## 3. Authorization Model (Roles & Permissions)

### 3.1 Concepts
- **Role:** named bundle of permissions, e.g. `user`, `agent`, `agency_admin`, `support`, `admin`. *(Final role list: §14.)*
- **Permission:** fine-grained action string, `resource:action` — e.g. `booking:read`, `booking:create`, `user:manage`, `payment:refund`.
- A user can have **multiple roles**. Default role on registration: `user` (configurable `DEFAULT_ROLE`).

### 3.2 What goes in the token
- Only `roles` go in the AT (small, stable). Each service maps role → permissions itself **or** uses a shared role→permission map from the `@ota/auth-client` package (§10). This avoids huge tokens and avoids a call to auth service per request.
- Role changes are effective within one AT lifetime (≤ 5 min). For an emergency (ban), set `status = 'disabled'` + revoke all families → user is locked out at next refresh.

### 3.3 Endpoint access levels

| Level | Requirement | Middleware chain |
|---|---|---|
| Public | none | `rateLimit` |
| Private | valid AT (signature, `exp`, `iss`, `aud`) | `authenticate` → `rateLimit` |
| Role/permission | private + role or permission | `authenticate` → `rateLimit` → `authorize('admin')` / `requirePermission('booking:refund')` |

### 3.4 "Unverified users can't reach private APIs"
- Login for an unverified user returns `EMAIL_NOT_VERIFIED` (403) and issues **no tokens**.
- Refresh re-checks `email_verified_at` and `status = 'active'`; if not → revoke family + `REFRESH_TOKEN_INVALID` / `ACCOUNT_DISABLED`.
- Therefore every valid AT belongs to a verified, active user. No extra per-request DB check needed in other services.

### 3.5 Admin endpoints (auth service)
- `GET /auth/admin/users`, `PATCH /auth/admin/users/:id/roles`, `PATCH /auth/admin/users/:id/tier`, `PATCH /auth/admin/users/:id/status` — all `authorize('admin')`.
- Changing roles/tier/status writes an `audit_log` row.

---

## 4. Rate Limiting (Redis)

### 4.1 Two layers
1. **Auth-endpoint limits** (brute-force protection, keyed by IP / IP+email, same for everyone).
2. **User API limits** (per authenticated user, depends on **tier**).

### 4.2 Auth-endpoint limits (from `.env`)

| Endpoint | Key | Default |
|---|---|---|
| `POST /auth/register` | IP | 5 / 15 min |
| `POST /auth/resend-verification` | IP + email | 3 / 15 min |
| `POST /auth/verify-email` | IP | 10 / 15 min |
| `POST /auth/login` | IP + email | 5 / 15 min (+ IP-only 20 / 15 min) |
| `POST /auth/refresh` | session (`family_id`) | 30 / 15 min |
| `POST /auth/forgot-password` | IP + email | 3 / 15 min |
| `POST /auth/reset-password` | IP | 10 / 15 min |

### 4.3 Tiered user limits
- `.env` holds the **default** tier: `RATE_LIMIT_DEFAULT_POINTS=100`, `RATE_LIMIT_DEFAULT_WINDOW=60` (100 req/min).
- DB table `rate_limit_tiers` holds named tiers (`default`, `premium`, `enterprise`, …) with `points` + `window_seconds`.
- Per-user override: `users.rate_limit_tier` (FK to tier name) and optional `users.rate_limit_override` (custom points for one special user).
- The AT carries `tier` → any service (or the API gateway) can apply the right limit with **no DB/auth call**: key `rl:user:<sub>`, limit from tier map.
- Tier map distribution: auth service exposes `GET /auth/.well-known/rate-limit-tiers` (public, cacheable) or the shared package reads it from Redis key `rl:tiers` that auth service keeps updated.
- Anonymous/public requests → keyed by IP with `RATE_LIMIT_PUBLIC_POINTS`.

### 4.4 Implementation
- `rate-limiter-flexible` with `RateLimiterRedis` (sliding/fixed window, atomic in Redis).
- Exceeded → `TOO_MANY_REQUESTS` (429) + `Retry-After` header; also send `RateLimit-Limit` / `RateLimit-Remaining`.
- If Redis is down: auth endpoints **fail closed** for login/reset (safer), user API limits **fail open** with a log alert *(decision §14)*.
- Behind a proxy: `app.set('trust proxy', 1)` so `req.ip` is the real client IP.

---

## 5. Registration Flow

### 5.1 Endpoint
```
POST /auth/register
Body: { name, email, password, ...extra fields }
```

### 5.2 Steps
1. **Validate** with zod (name, email, password policy, extra fields).
2. **Normalize email**: `trim()` + `toLowerCase()` (column is also `citext`).
3. **Email enumeration protection** — always the same generic `201` response:
   *"If this email can be used, a verification email has been sent."*
   - New email → create user (unverified) + send verification link.
   - Exists, unverified → issue a new verification token + resend.
   - Exists, verified → send an "you already have an account — log in or reset password" email.
   - *(Alternative for B2B: return `EMAIL_ALREADY_EXISTS`. Decision §14.)*
4. **Hash password**: `argon2id` (fallback: bcrypt cost 12).
5. **Insert user** in a transaction: `email_verified_at = NULL`, `status = 'pending'`, default role `user`, tier `default`.
   - Uniqueness via the **DB unique index** (no check-then-insert race).
   - Catch Postgres `23505` on `users_email_key` **inside the service** → treat as "exists" branch above.
6. **Create verification token** (same transaction) — §6.
7. **Write outbox event** `email.verification_requested` (same transaction) — §8.
8. **Respond `201`** with generic message. **No tokens issued at registration.**

### 5.3 Password Policy
Original idea (min 6 + upper + lower + special) is **too weak**: 6 chars cracks fast offline; composition rules produce predictable passwords like `Abc@12`.

Recommended (NIST SP 800-63B):
- Min length **10–12** (never below 8). Max **128** (must allow ≥ 64).
- Check against breached/common list (HaveIBeenPwned k-anonymity API or top-10k list).
- Composition rules optional; if required, **in addition to** min length ≥ 8.
- Configurable: `PASSWORD_MIN_LENGTH`, `PASSWORD_REQUIRE_UPPER`, `PASSWORD_REQUIRE_LOWER`, `PASSWORD_REQUIRE_SPECIAL`, `PASSWORD_CHECK_BREACHED`.

**Final decision: §14.**

---

## 6. Email Verification (Secure Link)

### 6.1 Token
- `crypto.randomBytes(32).toString('base64url')` → sent in the link, **only SHA-256 hash** stored.
- TTL **30 min** (`VERIFICATION_TTL=30m`), **single-use**.
- Issuing a new token invalidates older unused tokens of the same user.
- Link: `${APP_URL}/verify-email?token=<raw>` → this is a **frontend page**, which then calls the API with `POST`.
  - Reason: email scanners / link previewers do `GET` on links — a `GET` that verifies would be consumed by the scanner. The page does the `POST`.
- Pages that receive the token should set `Referrer-Policy: no-referrer` so the token doesn't leak via `Referer`.

### 6.2 Endpoints
```
POST /auth/verify-email          { token }
POST /auth/resend-verification   { email }   → rate-limited, generic response
```

### 6.3 Verify logic
hash input → lookup by `token_hash` → check not expired, `used_at IS NULL` → in one transaction: `users.email_verified_at = now()`, `status = 'active'`, `email_verifications.used_at = now()` → respond success.
Any failure → `TOKEN_INVALID` (never say *why*).

After verification → redirect to login *(auto-login: decision §14)*.

### 6.4 Login guard
- Unverified + correct password → `EMAIL_NOT_VERIFIED` (403), no tokens. (OK to reveal — password was correct.)
- Wrong email **or** password → always `INVALID_CREDENTIALS`. Run a dummy argon2 verify when user doesn't exist so response time doesn't leak existence.
- `status = 'disabled'` → `ACCOUNT_DISABLED` (403).

---

## 7. Forgot / Reset Password

### 7.1 Endpoints
```
POST /auth/forgot-password   { email }                 → always generic 200
POST /auth/reset-password    { token, newPassword }
```

### 7.2 Flow
1. `forgot-password`: normalize email → if a verified user exists, create reset token (`randomBytes(32)`, hash stored, TTL **15 min**, single-use, invalidate older) + outbox `email.password_reset_requested`. Always return the same generic message.
2. Link: `${APP_URL}/reset-password?token=<raw>` → frontend page → `POST /auth/reset-password`.
3. `reset-password`: validate token (hash lookup, not expired/used) → validate new password policy → in one transaction: update `password_hash`, mark token used, **revoke all refresh token families** of the user → outbox `email.password_changed` (notice email).
4. If the user was unverified but resets successfully via email link → also set `email_verified_at` (they proved inbox ownership) *(optional, decision §14)*.

### 7.3 Change password (logged-in)
```
POST /auth/change-password   { currentPassword, newPassword }   (private)
```
Verify current → update hash → revoke all **other** families (keep current session) → notice email.

---

## 8. Email Sending (Resend)

### 8.1 Provider
- **Production / staging:** Resend (Node SDK). Free tier: 3,000/month, 100/day.
- **Local dev:** **Mailpit** in Docker (SMTP `localhost:1025`, web UI). Never hit real inboxes in dev.
- Future: Amazon SES if volume grows.

### 8.2 Provider abstraction
```js
// src/email/providers/index.js
import { ResendProvider } from './resend.js';
import { SmtpProvider } from './smtp.js';

const providers = { resend: ResendProvider, smtp: SmtpProvider };
export const emailProvider = new providers[config.email.provider]();

// Common interface:
// send({ to, subject, html, text }) => Promise<{ messageId }>
```
Switch provider via `EMAIL_PROVIDER` only.

### 8.3 Reliable delivery — Outbox pattern
1. Same DB transaction as user/token creation → insert into `outbox` (`type`, `payload`, `status`).
2. Outbox worker publishes pending rows to the queue (`SELECT … FOR UPDATE SKIP LOCKED`), marks `published`.
3. Email worker consumes → renders template → sends via provider.
4. Retries with exponential backoff; after N failures → dead-letter queue + log/alert.
5. Email worker is idempotent (dedupe on outbox `id`).

Never send email directly inside the HTTP request. **Never put raw tokens in logs.** (Raw token lives in outbox payload only until sent; purge payload after publish.)

### 8.4 Templates
Verification link, already-registered notice, password reset link, password changed notice, new-device login notice *(optional)*. Always `html` + plain `text`.

### 8.5 Domain / DNS (Namecheap)
- Send from subdomain: `noreply@mail.atqrhmn.site`.
- Resend records: **SPF**, **DKIM**.
- **DMARC**: start `p=none` → later `p=quarantine`.

---

## 9. Central Error Handling & Response Format

### 9.1 Rules
- **Every** response uses one envelope (success or error).
- All errors go through one catalog + one `AppError` + one global middleware.
- Frontend branches on `error.code`, never on message text.
- Error codes are **stable** (other services/clients depend on them).
- Never leak stack traces or DB messages.

### 9.2 Envelope
```json
// Success
{ "success": true, "data": { ... }, "meta": { ... } }

// Error
{
  "success": false,
  "error": {
    "code": "VALIDATION_ERROR",
    "message": "Invalid request data",
    "details": [{ "field": "email", "message": "Invalid email" }],
    "requestId": "c1f4..."
  }
}
```

### 9.3 Error catalog — `src/errors/errorCodes.js`
```js
export const ErrorCodes = {
  VALIDATION_ERROR:      { status: 400, message: 'Invalid request data' },
  TOKEN_INVALID:         { status: 400, message: 'Link is invalid or expired' },
  UNAUTHORIZED:          { status: 401, message: 'Authentication required' },
  INVALID_CREDENTIALS:   { status: 401, message: 'Email or password is incorrect' },
  ACCESS_TOKEN_EXPIRED:  { status: 401, message: 'Access token expired' },
  ACCESS_TOKEN_INVALID:  { status: 401, message: 'Access token is invalid' },
  REFRESH_TOKEN_INVALID: { status: 401, message: 'Session expired, please log in again' },
  EMAIL_NOT_VERIFIED:    { status: 403, message: 'Please verify your email first' },
  ACCOUNT_DISABLED:      { status: 403, message: 'Your account is disabled' },
  CSRF_INVALID:          { status: 403, message: 'Request origin not allowed' },
  FORBIDDEN:             { status: 403, message: 'You do not have permission' },
  NOT_FOUND:             { status: 404, message: 'Resource not found' },
  EMAIL_ALREADY_EXISTS:  { status: 409, message: 'Email is already registered' },
  TOO_MANY_REQUESTS:     { status: 429, message: 'Too many attempts, try again later' },
  INTERNAL_ERROR:        { status: 500, message: 'Something went wrong' },
};
```

### 9.4 `AppError` — `src/errors/AppError.js`
```js
import { ErrorCodes } from './errorCodes.js';

export class AppError extends Error {
  constructor(code, { message, details } = {}) {
    const known = Object.hasOwn(ErrorCodes, code);
    const def = known ? ErrorCodes[code] : ErrorCodes.INTERNAL_ERROR;
    super(message ?? def.message);
    this.code = known ? code : 'INTERNAL_ERROR';
    this.status = def.status;
    this.details = details;
  }
}
// Usage: throw new AppError('EMAIL_NOT_VERIFIED');
```

### 9.5 Global error middleware — `src/middlewares/errorHandler.js`
```js
import { ZodError } from 'zod';
import { AppError } from '../errors/AppError.js';

export function errorHandler(err, req, res, _next) {
  let appErr = err;

  if (err instanceof ZodError) {
    appErr = new AppError('VALIDATION_ERROR', {
      details: err.issues.map(i => ({ field: i.path.join('.'), message: i.message })),
    });
  } else if (!(err instanceof AppError)) {
    // Includes Postgres errors (e.g. 23505). Services must translate expected
    // DB errors themselves — a generic unique violation is NOT always "email exists".
    req.log?.error({ err }, 'unhandled error');
    appErr = new AppError('INTERNAL_ERROR');
  }

  if (appErr.status === 429 && appErr.details?.retryAfter) {
    res.set('Retry-After', String(appErr.details.retryAfter));
  }

  res.status(appErr.status).json({
    success: false,
    error: {
      code: appErr.code,
      message: appErr.message,
      details: appErr.details,
      requestId: req.id,
    },
  });
}
```

### 9.6 Success helper — `src/utils/response.js`
```js
export const ok = (res, data, status = 200, meta) =>
  res.status(status).json({ success: true, data, meta });
```

### 9.7 Supporting pieces
- `requestId` middleware (`X-Request-Id` incoming or `crypto.randomUUID()`), echoed in response header, used in logs across services.
- 404 fallback → `throw new AppError('NOT_FOUND')`.
- **Express 5** (forwards async errors automatically). On Express 4 use an `asyncHandler` wrapper.
- Structured logging (pino + pino-http) with `requestId`; redact `authorization`, `cookie`, `password`, `token` fields.
- `helmet()` for security headers; `express.json({ limit: '100kb' })`.

---

## 10. Using Auth From Other Services (`auth-client`)

Small shared JS package (in a monorepo `packages/auth-client` or a private npm package) so every service verifies the same way:

```js
// packages/auth-client/index.js
import { createRemoteJWKSet, jwtVerify } from 'jose';

export function createAuth({ jwksUrl, issuer, audience }) {
  const JWKS = createRemoteJWKSet(new URL(jwksUrl)); // cached, refetches on unknown kid

  const authenticate = async (req, _res, next) => {
    const header = req.get('authorization') ?? '';
    const [scheme, token] = header.split(' ');
    if (scheme !== 'Bearer' || !token) return next(new AppError('UNAUTHORIZED'));
    try {
      const { payload } = await jwtVerify(token, JWKS, { issuer, audience, algorithms: ['RS256'] });
      req.user = { id: payload.sub, sessionId: payload.sid, roles: payload.roles ?? [], tier: payload.tier };
      next();
    } catch (e) {
      next(new AppError(e.code === 'ERR_JWT_EXPIRED' ? 'ACCESS_TOKEN_EXPIRED' : 'ACCESS_TOKEN_INVALID'));
    }
  };

  const authorize = (...allowed) => (req, _res, next) =>
    req.user?.roles.some(r => allowed.includes(r)) ? next() : next(new AppError('FORBIDDEN'));

  return { authenticate, authorize };
}
```

Usage in any service:
```js
router.get('/flights/search', publicLimiter, searchFlights);                       // public
router.get('/bookings', authenticate, userLimiter, listBookings);                  // private
router.post('/bookings/:id/refund', authenticate, userLimiter, authorize('admin'), refund); // role
```

---

## 11. Database Schema (auth DB only)

```sql
CREATE EXTENSION IF NOT EXISTS citext;

-- Rate-limit tiers -----------------------------------------------------------
CREATE TABLE rate_limit_tiers (
  name            text PRIMARY KEY,               -- default | premium | enterprise
  points          int  NOT NULL,                  -- requests allowed
  window_seconds  int  NOT NULL,                  -- per window
  description     text,
  created_at      timestamptz NOT NULL DEFAULT now()
);
INSERT INTO rate_limit_tiers (name, points, window_seconds)
VALUES ('default', 100, 60), ('premium', 1000, 60);

-- Users ----------------------------------------------------------------------
CREATE TABLE users (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name                 text NOT NULL,
  email                citext NOT NULL,
  password_hash        text NOT NULL,
  email_verified_at    timestamptz,
  status               text NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending','active','disabled')),
  rate_limit_tier      text NOT NULL DEFAULT 'default' REFERENCES rate_limit_tiers(name),
  rate_limit_override  int,                       -- optional custom points for one user
  password_changed_at  timestamptz,
  last_login_at        timestamptz,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT users_email_key UNIQUE (email)
);

-- RBAC -----------------------------------------------------------------------
CREATE TABLE roles (
  id          serial PRIMARY KEY,
  name        text NOT NULL UNIQUE,               -- user | agent | agency_admin | support | admin
  description text
);

CREATE TABLE permissions (
  id          serial PRIMARY KEY,
  name        text NOT NULL UNIQUE,               -- booking:read, user:manage, ...
  description text
);

CREATE TABLE role_permissions (
  role_id       int NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id int NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE user_roles (
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id    int  NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  granted_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, role_id)
);

-- Email verification + password reset ---------------------------------------
CREATE TABLE email_verifications (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  text NOT NULL UNIQUE,
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON email_verifications (user_id);

CREATE TABLE password_resets (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  text NOT NULL UNIQUE,
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz,
  requested_ip inet,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON password_resets (user_id);

-- Refresh tokens (sessions) --------------------------------------------------
CREATE TABLE refresh_tokens (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  family_id     uuid NOT NULL,                    -- one family per device login (= AT sid)
  token_hash    text NOT NULL UNIQUE,
  expires_at    timestamptz NOT NULL,
  used_at       timestamptz,                      -- set when rotated
  revoked_at    timestamptz,                      -- set on logout / reuse / reset
  revoke_reason text,                             -- logout | logout_all | reuse_detected | password_reset | admin
  user_agent    text,
  ip            inet,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON refresh_tokens (user_id);
CREATE INDEX ON refresh_tokens (family_id);

-- Outbox ---------------------------------------------------------------------
CREATE TABLE outbox (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  type          text NOT NULL,
  payload       jsonb NOT NULL,
  status        text NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','published','failed')),
  attempts      int NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now(),
  published_at  timestamptz
);
CREATE INDEX ON outbox (status, created_at);

-- Audit log ------------------------------------------------------------------
CREATE TABLE audit_log (
  id          bigserial PRIMARY KEY,
  actor_id    uuid,                               -- null = system
  user_id     uuid,                               -- affected user
  action      text NOT NULL,                      -- login_success, login_failed, role_granted, reuse_detected, ...
  ip          inet,
  user_agent  text,
  metadata    jsonb,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON audit_log (user_id, created_at);
```

Seed: roles (`user`, `admin`, …), permissions, role↔permission map, tiers, first admin user (via a one-off `npm run seed:admin` script, never hardcoded).

---

## 12. Endpoint Summary

| Method | Path | Access | Purpose |
|---|---|---|---|
| POST | `/auth/register` | Public | Create unverified user, send verification link |
| POST | `/auth/verify-email` | Public | Verify email via link token |
| POST | `/auth/resend-verification` | Public | Resend link (generic response) |
| POST | `/auth/login` | Public | Issue AT (body) + RT (cookie) → new family |
| POST | `/auth/refresh` | RT cookie | Rotate RT, issue new AT |
| POST | `/auth/logout` | Private | Revoke current family, clear cookie |
| POST | `/auth/logout-all` | Private | Revoke all families of the user |
| GET | `/auth/sessions` | Private | List active devices/sessions |
| DELETE | `/auth/sessions/:id` | Private | Revoke one specific device |
| GET | `/auth/me` | Private | Current user profile, roles, tier |
| POST | `/auth/change-password` | Private | Change password, revoke other sessions |
| POST | `/auth/forgot-password` | Public | Send reset link (generic response) |
| POST | `/auth/reset-password` | Public | Reset with token, revoke all sessions |
| GET | `/auth/admin/users` | Role: admin | List/search users |
| PATCH | `/auth/admin/users/:id/roles` | Role: admin | Set roles |
| PATCH | `/auth/admin/users/:id/tier` | Role: admin | Set rate-limit tier / override |
| PATCH | `/auth/admin/users/:id/status` | Role: admin | Disable/enable (disable → revoke all) |
| GET | `/auth/.well-known/jwks.json` | Public | Public key(s) for other services |
| GET | `/auth/.well-known/rate-limit-tiers` | Public | Tier map for other services |
| GET | `/health`, `/ready` | Public | Liveness / readiness (DB + Redis) |

---

## 13. Project Setup

### 13.1 Folder structure
```
auth-service/
  src/
    config/            index.js — load + validate env with zod (fail fast on boot)
    db/                drizzle schema, migrations, client, seed/
    errors/            errorCodes.js, AppError.js
    middlewares/       errorHandler, requestId, rateLimit, originCheck,
                       authenticate, authorize, validate
    modules/
      auth/            routes, controller, service, validators (zod)
      tokens/          jwt sign/verify (RS256 + kid), refresh rotation, reuse detection
      verification/    email verification tokens
      password/        forgot / reset / change
      sessions/        list / revoke
      rbac/            roles, permissions, admin endpoints
      rateLimit/       tiers service, limiter factory
    email/
      providers/       resend.js, smtp.js, index.js
      templates/
      worker.js        queue consumer
    outbox/            writer + publisher worker
    jobs/              housekeeping (cron)
    utils/             response.js, crypto.js, logger.js, cookies.js
    tests/
      setup/           global setup (test DB, Redis flush, env), factories, helpers
      unit/            pure logic — mirrors src/ structure (e.g. unit/modules/tokens/…)
      integration/     HTTP-level tests with supertest against real Postgres + Redis
    app.js
    server.js
  packages/auth-client/  (or separate repo) — shared verify/authorize middleware
  scripts/             generate-keys.js, seed-admin.js
  docker-compose.yml   postgres, redis, mailpit, queue
  docker-compose.test.yml  isolated Postgres + Redis for tests
  docs/auth-service-plan.md  this file
  AGENTS.md            rules + current state for any agent / new thread (see §16)
  docs/IMPLEMENTATION_LOG.md   append-only log of every feature change (§16.5)
  docs/reviews/        one review file per step (§16.6)
  .env.example
  .env.test.example
  .gitignore
  package.json         "type": "module"
```

### 13.2 `.env.example` (committed; real `.env` is NOT)
```dotenv
# --- App ---
NODE_ENV=development
PORT=4000
APP_URL=http://localhost:3000          # frontend, used in email links
TRUST_PROXY=1

# --- Database (auth-only DB) ---
DATABASE_URL=postgres://auth:auth@localhost:5432/auth_db

# --- Redis / Queue ---
REDIS_URL=redis://localhost:6379
QUEUE_URL=amqp://localhost:5672

# --- JWT (RS256) ---
JWT_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
JWT_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
JWT_KEY_ID=auth-key-2026-12
JWT_ISSUER=auth.atqrhmn.site
JWT_AUDIENCE=ota-platform
ACCESS_TOKEN_TTL=5m
REFRESH_TOKEN_TTL=30d
REFRESH_REUSE_GRACE_MS=10000

# --- Cookies / CORS ---
COOKIE_DOMAIN=
REFRESH_COOKIE_NAME=refresh_token
REFRESH_COOKIE_PATH=/auth/refresh
CORS_ORIGINS=http://localhost:3000

# --- Password ---
PASSWORD_MIN_LENGTH=10
PASSWORD_REQUIRE_UPPER=false
PASSWORD_REQUIRE_LOWER=false
PASSWORD_REQUIRE_SPECIAL=false
PASSWORD_CHECK_BREACHED=true

# --- Verification / Reset ---
VERIFICATION_TTL=30m
PASSWORD_RESET_TTL=15m
UNVERIFIED_ACCOUNT_TTL=7d

# --- Roles ---
DEFAULT_ROLE=user

# --- Rate limiting: default tier (per authenticated user) ---
RATE_LIMIT_DEFAULT_POINTS=100
RATE_LIMIT_DEFAULT_WINDOW=60
RATE_LIMIT_PUBLIC_POINTS=60
RATE_LIMIT_PUBLIC_WINDOW=60

# --- Rate limiting: auth endpoints (points / window seconds) ---
RL_REGISTER=5/900
RL_LOGIN=5/900
RL_LOGIN_IP=20/900
RL_RESEND_VERIFICATION=3/900
RL_VERIFY_EMAIL=10/900
RL_REFRESH=30/900
RL_FORGOT_PASSWORD=3/900
RL_RESET_PASSWORD=10/900

# --- Email ---
EMAIL_PROVIDER=smtp                    # resend | smtp (Mailpit in dev)
RESEND_API_KEY=
EMAIL_FROM=noreply@mail.atqrhmn.site
SMTP_HOST=localhost
SMTP_PORT=1025

# --- Logging ---
LOG_LEVEL=info
```
- `src/config/index.js` validates all of this with zod on boot and exports a frozen `config` object. App code never reads `process.env` directly.
- Keys: `node scripts/generate-keys.js` → writes PEMs (`crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })`). In production, store keys in the VPS secret store / Docker secrets, not in the repo.

### 13.3 `.gitignore`
```gitignore
# deps
node_modules/

# env & secrets
.env
.env.*
!.env.example
*.pem
*.key
keys/
secrets/

# logs
logs/
*.log
npm-debug.log*

# build / coverage / tests
dist/
coverage/
.nyc_output/

# OS / editor
.DS_Store
Thumbs.db
.vscode/
.idea/

# docker local data
docker-data/
pgdata/
```

### 13.4 Key packages
`express` (v5), `zod`, `drizzle-orm` + `pg`, `drizzle-kit`, `argon2`, `jose`, `cookie-parser`, `cors`, `helmet`, `ioredis`, `rate-limiter-flexible`, `pino`, `pino-http`, `resend`, `nodemailer`, `node-cron`, queue client (`amqplib` or similar). Dev: `vitest`, `@vitest/coverage-v8`, `supertest`, `nodemon`, `eslint`, `eslint-plugin-security`, `eslint-plugin-n`, `prettier`.

### 13.4.1 Testing strategy
- **Location:** all tests live in `src/tests/` (unit, integration, setup). Excluded from the production Docker image via `.dockerignore`.
- **Runner: Vitest.** Native ESM support (Jest still needs experimental flags for ESM), fast, Jest-compatible API.
- **Unit tests:** pure functions and services with dependencies injected/mocked (token hashing, JWT sign/verify, password policy, AppError, rate-limit tier resolution).
- **Integration tests:** real Express app via `supertest`, **real Postgres + Redis** from `docker-compose.test.yml` (no mocking the DB — races, unique constraints and transactions must be tested for real). Email provider is replaced with an in-memory fake that records sent mails.
- **Isolation:** separate test DB (`auth_db_test`), migrations run once in global setup, tables truncated between test files, Redis `FLUSHDB` between tests.
- **What every feature must cover:** happy path, every error code it can return, security edge cases (expired/used tokens, reuse detection, unverified user, wrong role, rate-limit exceeded), and the response envelope shape.
- **Naming:** `<thing>.test.js`, `describe` per endpoint/function, `it('returns 401 INVALID_CREDENTIALS when password is wrong')` style.
- **Scripts:** `npm test` (all), `npm run test:unit`, `npm run test:integration`, `npm run test:coverage`. Coverage target ≥ 85% on `src/modules`.

### 13.5 Housekeeping jobs
- Delete unverified accounts older than **7 days** (prevents email squatting).
- Purge expired/used verification & reset tokens.
- Purge expired/revoked refresh tokens older than N days.
- Purge published outbox rows older than N days.

---

## 14. Open Decisions

- [x] ~~Token delivery~~ → **Option B** (AT in memory, RT httpOnly cookie).
- [x] ~~Verification method~~ → **secure link**.
- [x] ~~AT / RT TTL~~ → **5 min / 30 days**.
- [ ] Final password policy (min length, composition rules, breached-password check).
- [ ] Enumeration protection vs explicit `EMAIL_ALREADY_EXISTS` (B2B trade-off).
- [ ] Auto-login after verification or redirect to login.
- [ ] Final role list + permission matrix (user / agent / agency_admin / support / admin?).
- [ ] Tier names + limits (`default`, `premium`, `enterprise`) — where the user-API limiter runs (gateway vs each service).
- [ ] RT expiry: absolute 30 days from login (default) vs sliding.
- [ ] Redis-down behaviour (fail closed for auth endpoints, fail open for user API?).
- [ ] Reset password on an unverified account also verifies email?
- [ ] Extra registration fields (company name, phone, etc. — merge from other requirements).

---

## 15. Build Order

1. Project setup: `package.json` (`"type": "module"`), `.gitignore`, `.env.example`, config validation (zod), logger, `requestId`, helmet, CORS, error catalog + `AppError` + global handler + response helper, `/health`.
2. `docker-compose.yml` (Postgres, Redis, Mailpit, queue). DB schema + migrations (Drizzle) + seed (roles, permissions, tiers, admin).
3. Registration (validation, argon2, unique handling, generic response).
4. Verification link tokens + verify / resend endpoints.
5. Outbox table + publisher worker + queue.
6. Email worker + provider abstraction (Mailpit first, then Resend) + templates.
7. RS256 key generation, JWT sign (with `kid`), JWKS endpoint.
8. Login → AT (body) + RT (cookie, `Path=/auth/refresh`).
9. Refresh with rotation + reuse detection + grace window; logout / logout-all / sessions / me.
10. `authenticate` + `authorize` middleware; `auth-client` package; admin RBAC endpoints + audit log.
11. Rate limiting (Redis): auth-endpoint limits + tiered user limits + tier endpoint.
12. Origin check on cookie endpoints.
13. Forgot / reset / change password.
14. Housekeeping jobs.
15. Final test pass: coverage report, cross-feature end-to-end flows (register → verify → login → refresh → logout), security regression suite.

> Tests are **not** saved for the end: every step 1–14 ships with its own unit + integration tests in `src/tests/` (see §13.4.1).

### Future upgrades (not in v2)
- Google OAuth / social login (account linking by verified email).
- 2FA (TOTP) for admins first.
- Key rotation automation (scheduled new `kid`, old key kept until all ATs expire).
- Account lockout / CAPTCHA after repeated failed logins.
- Org / tenant model for B2B agencies (users belong to an agency, agency-scoped roles).
- New-device login email + suspicious login detection.
- Service-to-service auth (client-credentials tokens for internal services).

---

## 16. Working Agreement (rules for every build phase)

> Any agent / new thread working on this repo **must read and follow this section first**.
> These rules apply in **every** chat thread and every session, not only the one where they were written.

### 16.1 Golden rule — consent gates
**Nothing moves to the next stage without Atiq's explicit consent.** No `git commit`, no starting the Claude Code review, no starting the next feature, no deciding an open item in §14 — until Atiq says so in the chat. "Silence" or "looks fine" from a tool is not consent; only Atiq's message is.

### 16.2 Roles

| Role | Where | Model | Context | Writes | Never does |
|---|---|---|---|---|---|
| **Builder** | Main thread | Sonnet 5.5 (Opus for hard steps — §16.9) | Full: AGENTS.md, plan, code, chat | Code, tests, `IMPLEMENTATION_LOG.md`, fixes, commits (after consent) | Review its own work as the final check |
| **Reviewer** | Subagent, **fresh context** | Sonnet 5.5 (Opus optional for steps 7–10, 13) | Only files: AGENTS.md, plan, log entry, diff | `docs/reviews/step-XX-review.md`, extra tests in `src/tests/` | Edit production code, commit, explain in Bangla |
| **Explainer** | Subagent, fresh context | Sonnet 5.5 (Haiku 5.5 allowed if Bangla quality is fine) | Only files: log entry, final diff, review file | Bangla explanation to Atiq (chat) | Invent reasons not in the log; edit any file |
| **External reviewer** *(optional)* | Fresh Claude Code session in Atiq's terminal | Sonnet / Opus | Repo only | Same review file format | Same as Reviewer |

Why separate Reviewer and Explainer: the reviewer must hunt for faults; the explainer presents the code — one agent doing both tends to soften the review. Review output is English (cheap); the Bangla explanation is produced **once**, on the final code after fixes.

### 16.3 Per-feature pipeline (✋ = wait for Atiq's explicit consent)

| # | Stage | Who | Output | Gate |
|---|---|---|---|---|
| 1 | **Implement** one small feature + proper tests (§13.4.1); tests green; lint clean; `npm audit` clean. | Builder | Code + tests | — |
| 2 | **Log** — append English entry to `docs/IMPLEMENTATION_LOG.md` (§16.5) with What / **Why** / **Alternatives**. This is the single source the explainer uses. | Builder | Log entry | — |
| 3 | **Short Bangla summary** (5–10 lines): feature, files touched, test files added, test result. | Builder | Chat message | ✋ **Atiq approves starting review** |
| 4 | **Review** — reviewer subagent reads AGENTS.md, plan (§16.8 standards), log entry, diff; runs tests; adds tests for gaps; writes review file (§16.6) with severities. | Reviewer subagent | Review file | — |
| 4b | *(Optional, steps 7–10 and 13, or whenever Atiq asks)* External review in a fresh Claude Code terminal session with the prompt in §16.7; findings appended to the same review file. | Atiq starts it | Review file | — |
| 5 | **Resolve** findings until the threshold (§16.4) is met; re-run tests; reviewer subagent re-checks; update log's Review line. | Builder + Reviewer | Fixed code, updated review | — |
| 6 | **Detailed Bangla explanation** — explainer subagent reads log + final diff + review file and explains: every file, what, why, why best, alternatives and why not chosen, review findings and how they were resolved, what was left and why. Multiple messages if long. | Explainer subagent | Chat explanation | — |
| 7 | **Q&A** — Atiq's deeper questions go to the **builder** (main thread), which holds the full context. Builder proposes **one concise commit message**. | Builder | Answers + commit message | ✋ **Atiq approves the commit** |
| 8 | **Commit** code + tests + log + review together; update §17 and `AGENTS.md` "Current State". | Builder | Commit | ✋ **Atiq approves the next feature** |

**Token hygiene:** start a **new thread per step** (or every 2–3 steps) after the commit — AGENTS.md + plan + log carry the state. Long threads cost more than Bangla does.

### 16.4 Resolution threshold
- At least **80% of review findings resolved** before a commit can be proposed.
- Every **critical** or **high** finding (security bug, data loss, broken auth flow, failing test) must be **100% resolved** — never part of the 20% that may stay open. *(Safety rule on top of the 80%; Atiq may override.)*
- Every unresolved finding has a written reason in the review file and is copied to "Known follow-ups" in the log entry.
- All tests pass at commit time — a failing test is never "won't fix".

### 16.5 `docs/IMPLEMENTATION_LOG.md` entry template
```md
## Step XX — <feature name>  (YYYY-MM-DD)
**Status:** implemented · in review · resolved · committed (<hash>)

### What changed
| File | Change |
|---|---|
| src/... | ... |

### Why
- ... (enough detail for the explainer to explain without guessing)

### Alternatives considered
- <alternative> — not chosen because ...

### Tests added
- src/tests/unit/... — what it covers
- src/tests/integration/... — what it covers
- Result: N passed / 0 failed, coverage X%

### Review
- File: docs/reviews/step-XX-review.md
- Findings: N total · N resolved · N won't fix · resolution X% · critical/high open: 0

### Known follow-ups
- ...
```
Append-only (newest at the bottom); entries are edited only to update Status / Review lines.

### 16.6 `docs/reviews/step-XX-review.md` template
```md
# Review — Step XX <feature name>
Reviewer: reviewer subagent (fresh) [+ external Claude Code] · Date: YYYY-MM-DD · Base: <hash or "uncommitted">

## Test run
`npm test` → N passed / N failed · coverage X%
Extra tests added by reviewer: ...

## Findings
| # | Severity | File:line | Finding | Status | Resolution / reason |
|---|---|---|---|---|---|
| 1 | critical/high/medium/low | src/... | ... | open/resolved/won't fix | ... |

## Summary
Resolved X / N (X%) · critical/high open: 0
```

### 16.7 Subagent prompts (used only after the relevant consent)

**Reviewer** (subagent, or external Claude Code session):
```
You are an independent reviewer for this repo. You have NOT seen how the code was written.
Read AGENTS.md, docs/auth-service-plan.md (§16 and §16.8 standards) and the latest entry
in docs/IMPLEMENTATION_LOG.md. Review the uncommitted changes for Step XX (git diff).
Check correctness, security, consistency with the plan, error codes/envelope, test quality,
and compliance with §16.8. Run `npm test`. Add tests for gaps you find (in src/tests/).
Write findings to docs/reviews/step-XX-review.md using the template in plan §16.6, each with
a severity. Do NOT modify production code. Do NOT commit. Output in English.
```

**Explainer** (subagent):
```
Explain Step XX of this repo to Atiq in Bangla (natural everyday Bangla, Bangla script,
technical terms and code identifiers in English). Use ONLY: the Step XX entry in
docs/IMPLEMENTATION_LOG.md, the final diff, and docs/reviews/step-XX-review.md.
Cover: every file created/changed and what changed; what was done; why; why it is the best
fit; the alternatives and why they were not chosen; review findings and how each was
resolved; anything left open and why. If the log does not give a reason, say so — never
invent one. Split into multiple parts if long. Do not edit any file.
```

### 16.8 Standards & best practices (every step, every file)
Code and architecture must follow established standards and best practice — not just "work". If a shortcut is ever needed, it is called out to Atiq and logged as a follow-up.

**Architecture**
- Layered modules: `routes → controller → service → repository (db)`. Controllers handle HTTP only; services hold business logic; only repositories touch the DB.
- Single responsibility, small functions, no hidden global state; dependencies passed in (easy to test and mock).
- 12-Factor App: config only from env (validated), stateless processes, logs to stdout, dev/prod parity via Docker.
- Microservice boundaries: auth owns its DB; other services integrate only via JWT/JWKS and events.
- Transactions for multi-row changes; outbox for side effects; idempotent workers.

**Security**
- OWASP ASVS (auth, session, access control sections) and OWASP Top 10 as the checklist.
- NIST SP 800-63B for passwords; RFC 7519 (JWT), RFC 7517 (JWK), RFC 6749/6819 + OAuth 2.0 Security BCP for token handling; RFC 6265 cookies.
- Least privilege, deny by default, generic error messages, no secrets/tokens/PII in logs, parameterized queries only.
- `npm audit` clean (no high/critical) before every commit; pin dependency versions with a lockfile.

**HTTP / API**
- Correct HTTP methods and status codes; consistent response envelope (§9); stable error codes.
- RFC 9110 semantics; `Retry-After` and `RateLimit-*` headers on 429.

**Code quality**
- ESLint (recommended + `eslint-plugin-security` + `eslint-plugin-n`) and Prettier; zero lint errors before review.
- Conventional Commits; clear names; JSDoc on public functions and module boundaries.
- Async/await only, no unhandled promises; graceful shutdown (close server, DB pool, Redis, queue on SIGTERM).

**Testing**
- §13.4.1: unit + integration with real Postgres/Redis, every error path covered, coverage ≥ 85% on `src/modules`.

**Review check**
- The reviewer (§16.7) must check the diff against this section and report violations as findings with a severity.

### 16.9 Model per task

| Task | Model | Why |
|---|---|---|
| Builder — low-risk steps (1 setup, 2 docker/schema, 5 outbox, 6 email templates, 12 origin check, 14 housekeeping) | Sonnet 5.5 | Good code quality at low cost |
| Builder — security-critical steps (3 register, 4 verification, 7 JWT/JWKS, 8 login, 9 refresh rotation + reuse, 10 RBAC, 11 rate limiting, 13 password reset) | Sonnet 5.5; switch to Opus 5.5 if the step struggles | Mistakes here are security holes |
| Reviewer | Sonnet 5.5; Opus 5.5 optional for steps 7–10, 13 | Must be at least as strong as the builder |
| Explainer (Bangla) | Sonnet 5.5; Haiku 5.5 if its Bangla reads well | Writing from a good log is easy; Bangla quality matters |
| Small chores (lint fixes, `.env.example`, boilerplate, commit message drafts) | Haiku 5.5 | Cheapest; low risk |
| Never | Haiku as builder for security-critical code | Review can't fix wrong design cheaply |

### 16.10 Other standing rules
- **Small steps** — one feature at a time; never batch several steps into one commit.
- **Proper tests with every feature** (§13.4.1). A feature is not done until its tests pass.
- **Keep `AGENTS.md` up to date** — it is the short entry point for any agent / new thread. Update it whenever a step finishes, a §14 decision is made, or a convention changes. This plan stays the detailed source of truth.
- **Languages** — code, comments, docs, log, reviews, commit messages: English. Explanations to Atiq: Bangla.
- **Standards first** — every step follows §16.8.

---

## 17. Progress Tracker

Status: `todo` · `in-progress` · `awaiting-explanation-ok` · `in-review` · `awaiting-commit-ok` · `committed`

Each row links to its `docs/IMPLEMENTATION_LOG.md` entry and `docs/reviews/step-XX-review.md` once they exist.

| # | Build step (§15) | Status | Commit | Notes |
|---|---|---|---|---|
| 0 | `AGENTS.md` + plan file + `IMPLEMENTATION_LOG.md` in repo | committed | (hash) | Docs only — no review needed |
| 1 | Project setup (config, logger, requestId, errors, `/health`) + Vitest setup | todo | — | |
| 2 | docker-compose + schema + migrations + seed | todo | — | |
| 3 | Registration | todo | — | |
| 4 | Verification link + verify / resend | todo | — | |
| 5 | Outbox + publisher + queue | todo | — | |
| 6 | Email worker + providers + templates | todo | — | |
| 7 | RS256 keys + JWT sign + JWKS | todo | — | |
| 8 | Login (AT body + RT cookie) | todo | — | |
| 9 | Refresh rotation + reuse detection; logout / sessions / me | todo | — | |
| 10 | authenticate / authorize + auth-client + admin RBAC + audit log | todo | — | |
| 11 | Rate limiting (auth endpoints + tiers) | todo | — | |
| 12 | Origin check on cookie endpoints | todo | — | |
| 13 | Forgot / reset / change password | todo | — | |
| 14 | Housekeeping jobs | todo | — | |
| 15 | Final test pass (coverage, e2e flows, security regression) | todo | — | |

---

## 18. Changelog

| Version | Date | Changes |
|---|---|---|
| v1 | 2026-12 | Initial plan: token strategy, delivery options, registration, verification options, rate limiting, email/outbox, error handling, schema. |
| v2 | 2026-12-04 | Locked: JS + Express only, separate auth DB, AT 5 min RS256, RT 30 days, Option B delivery, secure-link verification. Added: RBAC (roles/permissions/admin endpoints), public/private/role API levels, unverified-user lockout, tiered per-user rate limiting (premium), forgot/reset/change password detail, `auth-client` package for other services, refresh grace window, origin check, full `.env.example` + `.gitignore`, password_resets / roles / tiers / audit_log tables. Fixed: generic `23505` no longer mapped to `EMAIL_ALREADY_EXISTS`. |
| v2.1 | 2026-12-04 | Added §16 Working Agreement (no auto-commit, Bangla what/why/alternatives explanation per phase, verify before done) and §17 Progress Tracker. |
| v2.2 | 2026-12-04 | Tests live in `src/tests/` (unit / integration / setup), Vitest + supertest + real Postgres/Redis, tests ship with every feature (§13.4.1). Added `AGENTS.md` as agent entry point, kept up to date per §16 rule 7. |
| v2.3 | 2026-12-04 | §16 rewritten: consent gates across all threads; per-feature pipeline (implement → log → explain → independent Claude Code review → resolve ≥80% with all critical/high fixed → report → commit); `docs/IMPLEMENTATION_LOG.md` and `docs/reviews/` templates; reviewer prompt; new tracker statuses. |
| v2.4 | 2026-12-04 | Added §16.8 Standards & best practices (architecture, security, HTTP/API, code quality, testing) — mandatory for every step and checked by the reviewer. Added ESLint/Prettier to tooling. |
| v2.5 | 2026-12-05 | §16 reworked: roles (builder = main thread, reviewer subagent, explainer subagent, optional external Claude Code); pipeline reordered — short Bangla summary before review, detailed Bangla explanation once after fixes; explainer works only from log/diff/review; subagent prompts; §16.9 model-per-task table; new thread per step for token hygiene. |
