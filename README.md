# RideShare – AppSec CA3 (S-SDLC)

Uber-style ride booking web app built with AI assistance for DFCS H4013 Application Security CA3.

- **Stack:** Node.js, Express, EJS (server-rendered views), SQLite (`better-sqlite3`), `express-session`
- **Roles:** `rider` (request/edit/cancel/delete rides), `driver` (manage vehicle, accept/complete rides), `admin` (manage users and roles, view/delete all rides)
- **Data:** synthetic only, local hosting only

## Versions

| Branch | State |
|---|---|
| `v0` | AI-developed baseline, no dedicated security hardening |
| `v1` | AI-implemented security requirements |
| `v2` | Verified and remediated after testing |

## Run locally

```bash
npm install
cp .env.example .env   # then set SESSION_SECRET (see the comment in the file)
npm run seed     # resets the database and prints the synthetic test accounts
npm start        # http://localhost:3000
npm test         # SEC-01 / SEC-02 verification and regression tests
```

Seeded accounts (synthetic):

| Role | Email | Password |
|---|---|---|
| admin | admin@rideshare.local | Harbour-Lamp-2026 |
| rider | rider@rideshare.local | Copper-Kettle-2026 |
| rider | rider2@rideshare.local | Velvet-River-2026 |
| driver | driver@rideshare.local | Granite-Fox-2026 |

The admin is asked to set up MFA (any TOTP authenticator app) on first login.

## Security controls (v1)

| ID | Area | Controls |
|---|---|---|
| SEC-01 | Authentication | Argon2id password hashing (legacy SHA-256 hashes upgraded on login), 12–128 character password policy with common/personal password checks, generic login errors with timing equalisation, account lockout after 5 failures for 15 minutes, per-IP rate limiting on login/MFA/registration, TOTP MFA (mandatory for admins) |
| SEC-02 | Session management | Secret loaded from `.env` (app refuses to start without a strong one), SQLite-backed server-side sessions, `HttpOnly` + `SameSite=Strict` (+ `Secure` with `COOKIE_SECURE=true`) cookie, session ID regenerated on login/MFA/password change, 15-minute idle and 8-hour absolute timeouts enforced server-side, logout destroys the session and clears the cookie, server-side revocation of all sessions on password/role/MFA change and "log out of all devices", `Cache-Control: no-store` on authenticated pages |
| SEC-03 | Authorisation | Central ride policy (`src/security/access.js`) for view/edit/cancel/delete/accept/complete, fixing the `GET /rides/:id` IDOR; denied and missing rides both return `404`; ownership/status also enforced in SQL `WHERE` clauses; drivers see only the rider's first name on open requests; admin role change and user deletion require the admin's password (failures count towards lockout, lockout revokes all sessions); the last admin cannot be demoted or deleted (single atomic SQL statement) |
| SEC-04 | CSRF protection | Per-session synchroniser token (`src/security/csrf.js`) required on every state-changing request (hidden `_csrf` field or `X-CSRF-Token` header, constant-time comparison); login and registration protected via a short-lived anonymous session (rate-limited to 50 per IP per 15 minutes); token replaced when the session ID is regenerated; `Origin`/`Referer` must match the app's origin (`APP_ORIGIN` or the `Host` header), which also blocks other ports on the same host; `X-Frame-Options: DENY` and `frame-ancestors 'none'` against clickjacking; `X-Powered-By` removed; rejections logged as `CSRF_REJECTED` |
| SEC-05 | Input validation | Centralised allowlist-based schema validation (`src/security/validation.js`) enforcing type, Unicode NFC normalisation, length and format rules on ride fields, notes, vehicle details, registration/login fields and role updates; positive safe-integer validation on all `:id` route parameters; HTTP Parameter Pollution (duplicated query/body keys) and unexpected body fields rejected with HTTP `400`; URL-encoded request size (`16kb`) and parameter count (`20`) bounded; parameterised SQLite queries (`?`) and HTML-escaped EJS templates (`<%= %>`) with `X-Content-Type-Options: nosniff` |
| SEC-06 | Error handling & logging | Global error handler in `src/app.js` suppresses stack traces and internal details, returning a generic `views/error.ejs` page with a server-logged correlation reference ID (`413`/`400` handled cleanly); tamper-evident SHA-256 hash-chained `security_events` SQLite audit table + structured JSON logger (`src/security/logger.js`) recording login success/failure, MFA failures, account lockouts, `403` access denials, input tampering, role changes and user/ride/vehicle deletions; automatic redaction of passwords, MFA codes/secrets and session cookies, plus CR/LF and control-character stripping against log injection |

## Changes in v2 (SEC-01, SEC-02)

| Test | Weakness shown in v1 | v2 change |
|---|---|---|
| T-03 | Variants of common passwords accepted (e.g. `Password1234!`) | Base-word and character-variety checks |
| T-06 | Parallel guesses bypassed account lockout | Attempt counted atomically before the credential is checked |
| T-09 | Correct password reset the MFA failure counter | Separate password and MFA counters |
| T-10 | A TOTP code could be reused | Last used time step stored; older or equal steps rejected |
| T-11 | Unlimited current-password guesses from a logged-in session | Shared lockout; all sessions revoked when the limit is hit |
| T-13 | MFA could be enrolled without the password | Password required to enrol |
| T-23 | A request in flight during logout restored the session | Destroyed session IDs can no longer be saved |

Details and evidence: [docs/verification-SEC01-SEC02.md](docs/verification-SEC01-SEC02.md)
