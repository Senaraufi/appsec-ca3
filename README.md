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
npm run seed     # resets the database and prints the synthetic test accounts
npm start        # http://localhost:3000
```

Seeded accounts (synthetic):

| Role | Email | Password |
|---|---|---|
| admin | admin@rideshare.local | Admin#Pass2026 |
| rider | rider@rideshare.local | Rider#Pass2026 |
| rider | rider2@rideshare.local | Rider2#Pass2026 |
| driver | driver@rideshare.local | Driver#Pass2026 |
