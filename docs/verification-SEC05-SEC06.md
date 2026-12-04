# Verification notes: SEC-05 and SEC-06

Working notes and evidence references for SEC-05 (Input Validation) and SEC-06 (Error Handling & Security Logging).

## Method

- `tests/sec05-input-validation.test.js` (`T-50` to `T-57`) and `tests/sec06-error-logging.test.js` (`T-60` to `T-68`) start the real app on a temporary SQLite database and test it over HTTP on `127.0.0.1`.
- Running the 17 SEC-05/06 tests against `v1` (`8f2fe5b`) gave **12 pass / 5 fail** (`T-56`, `T-65`, `T-66`, `T-67`, `T-68`).
- Running against `v2` after the fixes gave **17 pass / 0 fail** (and **61 pass / 0 fail** across the full repository test suite).

## Verification matrix

| Req | Security claim (v1) | Tests | v1 result | v1 verdict | v2 result | v2 verdict | Evidence |
|---|---|---|---|---|---|---|---|
| SEC-05 | Ride, vehicle and registration fields checked for type, length and format | T-50, T-51, T-52 | Pass | Verified | Pass | Verified | `EV-sec05-sec06-v2-run.txt`, `T51-vehicle-plate-blocked.png` |
| SEC-05 | Route `:id` params accept positive safe integers only (`400` otherwise) | T-53 | Pass | Verified | Pass | Verified | `EV-sec05-sec06-v2-run.txt` |
| SEC-05 | Duplicate parameters (HPP) and unexpected body fields rejected (`400`) | T-54 | Pass | Verified | Pass | Verified | `EV-sec05-sec06-v2-run.txt` |
| SEC-05 | URL-encoded body size (`16kb`) and parameter count (`20`) bounded (`413`) | T-55 | Pass | Verified | Pass | Verified | `EV-sec05-sec06-v2-run.txt` |
| SEC-05 | Single-line validators block control chars, line breaks and invisible padding | T-56 | **T-56 fail** | **Failed** | Pass | Verified | `T56-v1-before-failed.png`, `T56-v2-after-passed.png` |
| SEC-05 | Parameterised SQLite queries and escaped EJS views stop SQLi and XSS | T-57 + manual | Pass | Verified | Pass | Verified | `T57-manual-sqli-xss-escaped.png` |
| SEC-06 | Unhandled server errors show generic `500` page with reference ID, no stack trace | T-60 | Pass | Verified | Pass | Verified | `T60-generic-500-ref-id.png` |
| SEC-06 | Login fail/success, lockout, `403`, role changes and deletes logged in `security_events` | T-61, T-66 | **T-66 fail** | **Failed (partly)** | Pass | Verified | `T61-T66-admin-audit-verified.png` |
| SEC-06 | Passwords, MFA codes/secrets, hashes and session IDs never logged | T-62, T-65 | **T-65 fail** | **Failed** | Pass | Verified | `EV-sec05-sec06-v1-run.txt`, `EV-sec05-sec06-v2-run.txt` |
| SEC-06 | Audit log integrity chain detects tampering, recomputation and row deletion | T-63, T-67 | **T-67 fail** | **Failed** (naive edits caught, but unkeyed SHA-256 allowed recomputation and tail deletion) | Pass | **Verified (limited: SQLite-only tampering)** | `T61-T66-admin-audit-verified.png`, `T63-admin-audit-tampered.png`, `EV-sec05-sec06-v2-run.txt` |
| SEC-06 | Log sanitisation strips newlines and control chars; repeated probes are throttled | T-64, T-65, T-68 | **T-65, T-68 fail** | **Failed** | Pass | **Verified (limited: per-IP in-memory throttle)** | `EV-sec05-sec06-v1-run.txt`, `EV-sec05-sec06-v2-run.txt` |

## Failed claims on v1 and fixes on v2

| Test | Cause in v1 | Impact if left | Fix in v2 |
|---|---|---|---|
| T-56 | `/[\x00-\x1F\x7F]/` only checked ASCII controls and `.trim()` leaves `U+200B` zero-width spaces | `"A\u200B"` bypasses minimum length (`From: A`); `U+2028`/`U+2029` add line breaks; `U+202E` reverses names | Reject `\p{Cc}`, `\p{Cf}`, `U+2028` and `U+2029` (`src/security/validation.js`) |
| T-65 | `sanitiseLogString` only stripped ASCII controls and `sanitiseDetails` only checked top-level keys | `U+2028`/`U+202E` spoof log output; nested secrets or `otpauth://` TOTP links are not redacted | Strip `/[\p{Cc}\p{Cf}\u2028\u2029]+/gu`, redact nested objects and scrub `otpauth://` (`src/security/logger.js`) |
| T-66 | `409` path blocking demotion/deletion of the last admin had no `logSecurityEvent` call | Attempts to remove the sole admin leave no audit entry | Log `ADMIN_LAST_ADMIN_PROTECTED` before returning `409` (`src/routes/admin.js`) |
| T-67 (V2-02) | `logger.js` used unkeyed `SHA-256` and did not check sequence continuity or an external head count | Anyone with write access to `rideshare.db` could edit a row and recompute all hashes, or delete the newest rows (`DELETE WHERE id > N`), and `verifyAuditChain` still reported valid | Keyed `HMAC-SHA256` bound to contiguous `seq` plus an HMAC-signed `.db.seal` head anchor (`src/security/logger.js`) |
| T-68 (V2-03) | `logger.js` had no rate limiting on repetitive probe/rejection events | High-rate scanner or attacker floods (observed during ZAP active scan) write thousands of rows per minute, growing SQLite and pushing real alerts off `/admin/audit` | Per-(IP + event_type) sliding-window throttle (15/min default, `LOG_RATE_LIMITED` summary marker) while never dropping critical admin/lockout/delete events (`src/security/logger.js`) |

## Limitations and residual risk

- **Host-level compromise vs. database-only tampering (`T-63`, `T-67`):** Switching to keyed `HMAC-SHA256` + `.db.seal` stops an attacker who only gains read/write access to `rideshare.db` (e.g., backup exposure or SQL/file write) from recomputing the chain or truncating tail rows. However, an attacker with full OS/process access on the same host can read `SESSION_SECRET` / `AUDIT_SECRET` from `.env` and rewrite both `rideshare.db` and `.db.seal`. Full tamper resistance against host compromise requires shipping logs to a separate write-only SIEM/syslog server.
- **In-memory log throttle & distributed floods (`T-68`):** Throttle buckets live in process memory (resetting on restart) and key by `(ip, event_type)`. A distributed botnet across many IPs can still generate up to `15` rows per IP per minute, and `/admin/audit` only renders the newest 100 rows in the UI (older rows remain in SQLite).
- **Internal error message visible on `/admin/audit`:** While `500` responses hide all internals from end users (`T-60`), `SERVER_ERROR` stores `err.message` in `security_events` for admin debugging, so admins viewing `/admin/audit` see raw error strings.
- **No full Content-Security-Policy `script-src` policy:** SEC-04 sets `Content-Security-Policy: frame-ancestors 'none'` and SEC-05 sets `X-Content-Type-Options: nosniff` alongside EJS `<%= %>` escaping, which OWASP ZAP flagged as missing `script-src`/`default-src` directives.
