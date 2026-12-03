# Verification notes: SEC-05 and SEC-06

Working notes and evidence references for SEC-05 (Input Validation) and SEC-06 (Error Handling & Security Logging).

## Method

- `tests/sec05-input-validation.test.js` (`T-50` to `T-57`) and `tests/sec06-error-logging.test.js` (`T-60` to `T-66`) start the real app on a temporary SQLite database and test it over HTTP on `127.0.0.1`.
- Running the suite against `v1` (`15d10ae`) gave **12 pass / 3 fail** (`T-56`, `T-65`, `T-66`).
- Running against `v2` after the fixes gave **15 pass / 0 fail** (and **41 pass / 0 fail** with SEC-01, SEC-02 and merge regression included).

## Verification matrix

| Req | Security claim (v1) | Tests | v1 result | v1 verdict | v2 result | Evidence |
|---|---|---|---|---|---|---|
| SEC-05 | Ride, vehicle and registration fields checked for type, length and format | T-50, T-51, T-52 | Pass | Verified | Pass | `EV-sec05-sec06-v2-run.txt`, `T51-vehicle-plate-blocked.png` |
| SEC-05 | Route `:id` params accept positive safe integers only (`400` otherwise) | T-53 | Pass | Verified | Pass | `EV-sec05-sec06-v2-run.txt` |
| SEC-05 | Duplicate parameters (HPP) and unexpected body fields rejected (`400`) | T-54 | Pass | Verified | Pass | `EV-sec05-sec06-v2-run.txt` |
| SEC-05 | URL-encoded body size (`16kb`) and parameter count (`20`) bounded (`413`) | T-55 | Pass | Verified | Pass | `EV-sec05-sec06-v2-run.txt` |
| SEC-05 | Single-line validators block control chars, line breaks and invisible padding | T-56 | **T-56 fail** | **Failed** | Pass | `T56-v1-before-failed.png`, `T56-v2-after-passed.png` |
| SEC-05 | Parameterised SQLite queries and escaped EJS views stop SQLi and XSS | T-57 + manual | Pass | Verified | Pass | `T57-manual-sqli-xss-escaped.png` |
| SEC-06 | Unhandled server errors show generic `500` page with reference ID, no stack trace | T-60 | Pass | Verified | Pass | `T60-generic-500-ref-id.png` |
| SEC-06 | Login fail/success, lockout, `403`, role changes and deletes logged in `security_events` | T-61, T-66 | **T-66 fail** | **Failed (partly)** | Pass | `T61-T66-admin-audit-verified.png` |
| SEC-06 | Passwords, MFA codes/secrets, hashes and session IDs never logged | T-62, T-65 | **T-65 fail** | **Failed** | Pass | `EV-sec05-sec06-v1-run.txt`, `EV-sec05-sec06-v2-run.txt` |
| SEC-06 | SHA-256 hash chain detects tampering of `security_events` rows | T-63 | Pass | Verified | Pass | `T61-T66-admin-audit-verified.png`, `T63-admin-audit-tampered.png` |
| SEC-06 | Log sanitisation strips newlines and control chars to block log injection | T-64, T-65 | **T-65 fail** | **Failed** | Pass | `EV-sec05-sec06-v1-run.txt`, `EV-sec05-sec06-v2-run.txt` |

## Failed claims on v1 and fixes on v2

| Test | Cause in v1 | Impact if left | Fix in v2 |
|---|---|---|---|
| T-56 | `/[\x00-\x1F\x7F]/` only checked ASCII controls and `.trim()` leaves `U+200B` zero-width spaces | `"A\u200B"` bypasses minimum length (`From: A`); `U+2028`/`U+2029` add line breaks; `U+202E` reverses names | Reject `\p{Cc}`, `\p{Cf}`, `U+2028` and `U+2029` (`src/security/validation.js`) |
| T-65 | `sanitiseLogString` only stripped ASCII controls and `sanitiseDetails` only checked top-level keys | `U+2028`/`U+202E` spoof log output; nested secrets or `otpauth://` TOTP links are not redacted | Strip `/[\p{Cc}\p{Cf}\u2028\u2029]+/gu`, redact nested objects and scrub `otpauth://` (`src/security/logger.js`) |
| T-66 | `409` path blocking demotion/deletion of the last admin had no `logSecurityEvent` call | Attempts to remove the sole admin leave no audit entry | Log `ADMIN_LAST_ADMIN_PROTECTED` before returning `409` (`src/routes/admin.js`) |
