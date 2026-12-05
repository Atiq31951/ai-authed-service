# AGENTS.md — auth-service

> Entry point for any coding agent or new chat thread. Read this file first, then `docs/auth-service-plan.md` (the detailed source of truth).
> **Keep this file up to date** — update "Current State" and "Decisions" whenever a step finishes or a decision changes.

_Last updated: 2026-12-05 · Plan version: v2.5_

---

## 1. What this project is
A standalone **auth microservice** for a B2B OTA (online travel agency) platform built as microservices.
It owns **everything** auth/authz: registration, email verification (secure link), login/logout, refresh-token rotation, multi-device sessions, forgot/reset/change password, roles & permissions (RBAC), rate-limit tiers, and the JWKS public-key endpoint.
It has its **own PostgreSQL database**. Other services never touch it; they only verify JWTs with the public key.

## 2. Stack (do not change without approval)
- **JavaScript only** (ES modules, `"type": "module"`). **No TypeScript.**
- Node.js + **Express 5**
- PostgreSQL + Drizzle ORM
- Redis (`ioredis` + `rate-limiter-flexible`)
- Message queue + outbox pattern for email
- Email: Resend (prod) / Mailpit via SMTP (dev)
- Validation: zod · Hashing: argon2id · JWT: `jose` (RS256)
- Tests: **Vitest** + supertest, real Postgres + Redis

## 3. Working rules (MUST follow — full version in plan §16)

**Golden rule: nothing moves to the next stage without Atiq's explicit consent in chat** — no commit, no starting the Claude Code review, no next feature, no deciding open items. This applies in **every thread and session**.

Roles (plan §16.2):
- **Builder** = main thread (Sonnet 5.5; Opus for hard steps). Writes code, tests, log, fixes, commits after consent.
- **Reviewer** = subagent with fresh context (Sonnet 5.5). Writes `docs/reviews/step-XX-review.md`, may add tests. Never edits production code, never commits.
- **Explainer** = subagent (Sonnet 5.5, Haiku if Bangla is fine). Explains in Bangla using ONLY log entry + final diff + review file. Never invents reasons.
- **External reviewer** (optional, steps 7–10, 13): fresh Claude Code session in Atiq's terminal.

Per-feature pipeline (✋ = wait for Atiq's consent; full table plan §16.3):
1. Builder implements one small feature + tests (green, lint clean, `npm audit` clean).
2. Builder appends English entry to `docs/IMPLEMENTATION_LOG.md` (What / Why / Alternatives).
3. Builder sends a **short Bangla summary** (5–10 lines). ✋ start review
4. Reviewer subagent reviews diff vs plan + §16.8, runs tests, writes review file. (Optional external review.)
5. Builder resolves findings: **≥ 80% resolved, all critical/high resolved**, reasons for the rest, all tests pass.
6. Explainer subagent gives the **detailed Bangla explanation** (what, why, why best, alternatives, review results) — once, on final code.
7. Atiq's questions → builder. Builder proposes one concise Conventional Commit message. ✋ commit
8. Commit code + tests + log + review; update plan §17 and "Current State". ✋ next feature

Model per task: plan §16.9. Never use Haiku as builder for security-critical code.
Token hygiene: start a **new thread per step** after commit — this file + plan + log carry the state.

**Standards & best practices are mandatory in every step** (plan §16.8): layered modules (routes → controller → service → repository), 12-Factor config, OWASP ASVS / Top 10, NIST 800-63B, JWT/OAuth RFCs, correct HTTP semantics, ESLint + Prettier clean, `npm audit` clean, graceful shutdown, tests per §13.4.1. Any shortcut is raised with Atiq and logged. The reviewer checks every diff against §16.8.

Languages: code, comments, docs, log, reviews, commits → **English**. Explanations to Atiq → **Bangla**.

## 4. Key decisions (locked)
| Topic | Decision |
|---|---|
| Access token | JWT, RS256, **5 min**, claims: `sub, sid, roles, tier, iss, aud, iat, exp`, header `kid` |
| Refresh token | Opaque `randomBytes(32)`, only **SHA-256 hash** in DB, **30 days**, rotation on every refresh, reuse → revoke whole `family_id`, 10s grace window for concurrent refresh |
| Browser delivery | AT in response body → frontend memory only. RT in `HttpOnly; Secure; SameSite=Strict; Path=/auth/refresh` cookie |
| Non-browser clients | Both tokens in body (`X-Client-Type: mobile|api`) |
| CSRF | No CSRF token; SameSite=Strict + path + strict CORS + `Origin` check on cookie endpoints |
| Email verification | Secure single-use link, 30 min, frontend page does the `POST` |
| Unverified users | Login returns `EMAIL_NOT_VERIFIED`, no tokens → no private API access |
| Authorization | RBAC: roles + permissions tables; `roles` claim in AT; `authenticate` / `authorize` middleware |
| Rate limiting | Auth endpoints limited by IP / IP+email from `.env`; user APIs by tier (`default` from `.env`, `premium` etc. from DB), `tier` claim in AT |
| Errors | One envelope `{ success, data | error{code,message,details,requestId} }`, one catalog, `AppError`, global handler |

Open decisions: see plan §14. **Do not decide them silently — ask Atiq.**

## 5. Project layout
```
src/
  config/  db/  errors/  middlewares/  modules/{auth,tokens,verification,password,sessions,rbac,rateLimit}/
  email/  outbox/  jobs/  utils/
  tests/{setup,unit,integration}/
  app.js  server.js
scripts/   AGENTS.md
docs/auth-service-plan.md   docs/IMPLEMENTATION_LOG.md   docs/reviews/step-XX-review.md
CLAUDE.md (contains only `@AGENTS.md`)
```

## 6. Commands
_(fill in as they are created)_
```bash
npm run dev                # start with nodemon
npm test                   # all tests
npm run test:unit
npm run test:integration
npm run test:coverage
npm run db:migrate
npm run db:seed
docker compose up -d       # postgres, redis, mailpit, queue
docker compose -f docker-compose.test.yml up -d
```

## 7. Conventions
- App code never reads `process.env` directly — only via `src/config`.
- Never log passwords, raw tokens, cookies or `Authorization` headers.
- Never store raw tokens — only SHA-256 hashes.
- Expected DB errors (e.g. unique violation) are translated **inside the service**, not in the global handler.
- Never send email inside an HTTP request — always outbox → queue → worker.
- Error codes are stable; add new ones to the catalog, never rename existing ones.
- `.env` is never committed; update `.env.example` whenever a new variable is added.

## 8. Current State
| Step | Status |
|---|---|
| 0. AGENTS.md + plan + IMPLEMENTATION_LOG.md | committed (v2.4); v2.5 docs update pending commit |
| 1. Project setup + Vitest | todo — starts only after Atiq's go-ahead |
| 2–15 | todo |

**Next action (after consent):** Step 1 — project setup (package.json, .gitignore, .env.example, config validation, logger, requestId, error catalog + AppError + handler, `/health`, Vitest setup with first tests).

## 9. Changelog of this file
- 2026-12-04 — Initial version (plan v2.2).
- 2026-12-04 — Consent gates, per-feature pipeline with Claude Code review, implementation log (plan v2.3).
- 2026-12-04 — Standards & best practices rule (plan v2.4).
- 2026-12-05 — Roles (builder / reviewer subagent / explainer subagent), reordered pipeline, model per task (plan v2.5).
