# Security controls

This page describes what the system does to protect itself. What it does **not**
guarantee is in `docs/SECURITY_AND_LIMITATIONS.md`, and that page takes precedence
where the two meet.

## Exposure

* The server binds to 127.0.0.1 only; there is no host option.
* The `Host` header must be `127.0.0.1` or `localhost`, which guards against DNS
  rebinding.
* No cross-origin access by default (stage B8): `THREAT_API_CORS_ORIGINS` is empty.
  * The dashboard is served from the API's own origin.
  * In development, the Vite proxy keeps the browser same-origin.
  * Why this matters: before B8 the default allowed `http://localhost:5173`, which any
    other local Vite project could have used to read API responses as the signed-in
    user.

## Authentication and sessions

* **Passwords.**
  * Hashed with Argon2id, with at most 2 hashes in parallel.
  * Policy: at least 12 characters, not common, not based on the username.
  * Never accepted as a command-line argument; the CLI prompts twice.
* **Sign-in.**
  * Lockout after 5 consecutive failures (15 minutes) and per-address rate limits.
  * A refused sign-in does not reveal which part was wrong.
* **Tokens and sessions.**
  * Access tokens last 15 minutes and are kept only in the dashboard's memory.
  * The refresh token is an HttpOnly, SameSite=Strict cookie scoped to `/api/v1/auth`.
    It rotates on every use, and reusing an old one revokes the whole session family.
  * Each user has at most 20 sessions; the oldest is evicted, with an audit entry.
  * A password change or reset ends the other sessions. Tokens issued before it stop
    working.
  * Every request reloads the user. A deactivation, a role change or a password change
    takes effect on the next request.
* **Origin checks.** Every cookie-carrying route (login, refresh, logout, change
  password) refuses a browser `Origin` other than the API's own.

## Authorisation

* **Roles.** `viewer < analyst < admin`, checked on every route (`require_role`).
  * A test pins every route's minimum role and the set of routes that exist.
  * A refused request writes an `authz.denied` audit entry.
* **Assignment.** Analysts can assign alerts only to active analysts or admins.
* **No account administration over the web.** Accounts are changed only from the CLI,
  with the server stopped.

## Input and files

* **Body limits.** Request bodies are limited to 1 MiB, and uploads to 25 MiB (streamed
  to a spool file).
  * The multipart stream accepts exactly one `file` field and an optional
    `allow_duplicate`.
  * CSV rows are validated column by column, and a file with more than 10% invalid
    rows is refused.
* **Queries.** All SQL is parameterised (SQLAlchemy). Raw statements are fixed
  PRAGMAs with integers or names from the code.
* **Dashboard files** are served only from `frontend\dist`:
  * no `..`, backslashes, NUL bytes, drive letters or hidden segments;
  * symbolic links that point outside the folder are refused;
  * only a fixed list of file types, each with a fixed content type.
* **Results files** are opened read-only and checked by digest. Doubtful files are
  quarantined, never deleted.

## Browser protections

* **API responses:** `Content-Security-Policy: default-src 'none'`.
* **Dashboard:** `script-src 'self'`, `style-src 'self'`, `connect-src 'self'`,
  `frame-ancestors 'none'`.
  * No inline scripts and no `eval`. A real-browser test recorded no CSP violations.
* **All responses:** `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy`, `Cache-Control: no-store`.
* **Rendering.** The dashboard renders API values as text, never as HTML. An ESLint
  rule forbids `dangerouslySetInnerHTML`.

## Audit and integrity

* **Audit log.** Append-only (database triggers). Each security change is written in
  the same transaction as its audit entry.
  * Detail keys that look secret (password, token, session, cookie, ...) are stored as
    `[REDACTED]`.
* **Alerts and policies.** Alerts cannot be deleted, and their grouping fields cannot
  change. Alert events and policies are append-only. The alert policy hash is checked
  at start-up; on a mismatch, uploads stop.
* **Writes.** Every database write is admitted (`docs/STORAGE_ACCOUNTING.md`).
  * A commit guard and a SQLite authorizer refuse writes outside admission.
  * Storage exhaustion leads to refusal (507), not corruption.
* **Model files.** Checked by digest before loading. The active model changes only
  through the evaluation gate (`docs/ML_EVALUATION.md`).

## Secrets and logs

* `backend\.env` holds the signing key. It is created by `init-secret`, never printed,
  and never committed (`.gitignore`).
* Logs never contain passwords, tokens, cookies, password hashes or query strings.
* The verification and health scripts read passwords as secure strings, and never
  print or log tokens.

## Reporting a problem

This is a personal project. Report security problems to the repository owner
privately rather than in a public issue.
