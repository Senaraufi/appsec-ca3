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
npm test         # SEC-01 to SEC-06 verification and regression tests (61 tests)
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

## Changes in v2

Each change below fixes an AI security claim that failed verification. Every fix has a regression test that fails before the change and passes after it.

| Test | Req | Weakness shown in v1 | v2 change |
|---|---|---|---|
| T-03 | SEC-01 | Variants of common passwords accepted (e.g. `Password1234!`) | Base-word and character-variety checks |
| T-06 | SEC-01 | Parallel guesses bypassed account lockout | Attempt counted atomically before the credential is checked |
| T-09 | SEC-01 | Correct password reset the MFA failure counter | Separate password and MFA counters |
| T-10 | SEC-01 | A TOTP code could be reused | Last used time step stored; older or equal steps rejected |
| T-11 | SEC-01 | Unlimited current-password guesses from a logged-in session | Shared lockout; all sessions revoked when the limit is hit |
| T-13 | SEC-01 | MFA could be enrolled without the password | Password required to enrol |
| T-23 | SEC-02 | A request in flight during logout restored the session | Destroyed session IDs can no longer be saved |
| M-01, M-02 | SEC-03 | After the v1 → v2 merge, admin re-authentication crashed (`500`) and wrong passwords were never counted | `reauth.js` uses `claimAttempt` (merge `333c006`) |
| T-39 | SEC-03 / SEC-01 | An admin who had not completed MFA could still view every ride | `isAdmin` also requires `mfa_enabled` (`ecd5cfb`) |
|SEC-04 (CSRF): no failed claims; T-40 to T-47 passed on v1 and v2. Six early v2 failures were caused by the tests using the wrong helper (fixed in `4905153`); no application change was needed.
| T-56 | SEC-05 | Zero-width and Unicode control characters passed input validation | Unicode `\p{Cc}`, `\p{Cf}`, U+2028/U+2029 rejected (`f40c17c`) |
| T-65 | SEC-06 | Unicode controls and nested secrets got past the log sanitiser | Unicode stripping and recursive redaction (`f40c17c`) |
| T-66 | SEC-06 | Blocked attempts to remove the last admin were not logged | `ADMIN_LAST_ADMIN_PROTECTED` event (`f40c17c`) |
| T-67 | SEC-06 | Unkeyed hash chain could be recomputed, and the newest rows deleted, without detection | Keyed HMAC-SHA256 chain plus a signed head seal (`6c023b6`) |
| T-68 | SEC-06 | Repeated unauthenticated probes flooded the audit log | Probe events throttled per IP and event type (`6c023b6`) |

## Verification and evidence

| What | Where |
|---|---|
| Verification notes and matrices | [SEC-01/02](docs/verification-SEC01-SEC02.md) · [SEC-03/04](docs/verification-SEC03-SEC04.md) · [SEC-05/06](docs/verification-SEC05-SEC06.md) |
| Full regression run on v2 (61 / 61) | [`docs/evidence/EV-v2-full-run.txt`](docs/evidence/EV-v2-full-run.txt) |
| Test runs against v1 | `docs/evidence/EV-v1-test-run.txt`, `docs/evidence/EV-sec05-sec06-v1-run.txt` |
| Manual tests (screenshots) | `docs/evidence/manual/`, `docs/evidence/` |
| SAST (Semgrep, v0 / v1 / v2) | `docs/evidence/semgrep/` |
| DAST (OWASP ZAP) | `docs/evidence/zap/` |
| Dependency audit | `docs/evidence/EV-npm-audit.txt` |

`docs/evidence/EV-v2-regression-run.txt` is an earlier run (24 tests, SEC-01/02 only), kept for history; the current result is `EV-v2-full-run.txt`.

## Third-party components

| Package | Version | Licence |
|---|---|---|
| express | ^4.22.3 | MIT |
| express-session | ^1.19.0 | MIT |
| ejs | ^7.0.2 | Apache-2.0 |
| better-sqlite3 | ^13.2.0 | MIT |
| better-sqlite3-session-store | ^0.1.0 | GPL-3.0-only |
| argon2 | ^0.45.2 | MIT |
| otplib | ^12.0.1 | MIT |
| qrcode | ^1.5.4 | MIT |
| express-rate-limit | ^8.7.5 | MIT |
| dotenv | ^18.0.10 | BSD-2-Clause |