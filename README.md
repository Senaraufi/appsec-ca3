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
