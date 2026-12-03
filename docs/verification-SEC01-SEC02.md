# Independent verification: SEC-01 and SEC-02

Working notes for the report. The test runs below were written and executed with AI assistance. The brief requires the group to rerun them, check them against the code and explain the evidence before presenting them as verified. **Verdicts are proposed until the owner has done that.**

## Method

- `tests/` starts the real application as a separate process on a temporary database and attacks it over HTTP. Data is synthetic and traffic stays on 127.0.0.1.
- The same test files were run against `v1` (unmodified) and `v2`. v1 gave 17 pass / 7 fail in 3 of 3 runs. v2 gave 24 pass / 0 fail in 5 of 5 runs.
- Environment: Node v25.2.1, macOS.

Reproduce:

```bash
npm test                              # current checkout (v2)
git worktree add ../rideshare-v1 origin/v1
(cd ../rideshare-v1 && npm ci)
APP_DIR=../rideshare-v1 npm test      # same tests against v1
```

## Verification matrix

| Req | AI security claim (v1) | Tests | v1 result | Proposed v1 verdict | v2 result |
|---|---|---|---|---|---|
| SEC-01 | Argon2id password hashing | T-01 | Pass | Verified (legacy SHA-256 upgrade not tested) | Pass |
| SEC-01 | Password policy blocks common and personal passwords | T-02, T-03 | T-03 fail | Failed | Pass |
| SEC-01 | Generic login errors | T-04 | Pass | Verified for status and body; timing not measured | Pass |
| SEC-01 | Lockout after 5 failures | T-05, T-06, T-11 | T-06, T-11 fail | Failed | Pass |
| SEC-01 | Per-IP rate limiting | T-14 | Pass | Verified for login only; MFA and registration limiters not tested | Pass |
| SEC-01 | TOTP MFA, mandatory for admins | T-07, T-08, T-09, T-10, T-13 | T-09, T-10, T-13 fail | Failed | Pass |
| SEC-02 | Strong secret required | T-29 | Pass | Verified | Pass |
| SEC-02 | Cookie flags and no-store | T-20, T-28 | Pass | Verified; `Secure` flag not tested (needs HTTPS) | Pass |
| SEC-02 | Session ID regeneration | T-21 | Pass | Verified for MFA login and password change | Pass |
| SEC-02 | Idle and absolute timeouts | T-24, T-25 | Pass | Verified with shortened timeouts | Pass |
| SEC-02 | Logout destroys the session | T-22, T-23 | T-23 fail | Failed | Pass |
| SEC-02 | Revocation on password or role change and log out everywhere | T-26, T-27 | Pass | Verified; revocation on MFA change not tested directly | Pass |

Evidence: [v1 run](evidence/EV-v1-test-run.txt), [v2 run](evidence/EV-v2-regression-run.txt), [npm audit](evidence/EV-npm-audit.txt). Local folder paths in the logs were replaced with placeholders.

## Failed claims: cause, consequence, fix

| Test | Cause in the AI-generated code | Consequence if left | Fix (file) |
|---|---|---|---|
| T-03 | Exact-match list of about 30 passwords | Guessable passwords accepted | Base-word normalisation (`password-policy.js`) |
| T-06 | Lock checked on a user row read before the slow Argon2 verify; failures recorded afterwards | Parallel guessing exceeds the limit | `claimAttempt` single UPDATE before verifying (`lockout.js`) |
| T-09 | Password success cleared the counter that also held MFA failures | Someone with the password can keep guessing codes, limited only by the IP limiter | Separate counters (`lockout.js`, `auth.js`) |
| T-10 | `authenticator.verify` is stateless | An observed code can be replayed within its window | Store last used step (`mfa.js`) |
| T-11 | Lockout applied to the login route only | A hijacked session can brute force the password and take over the account | `confirmPassword` and `rejectReauth` (`auth.js`) |
| T-13 | No re-authentication on MFA enrolment | A hijacked session can add the attacker's authenticator and lock the owner out | Password required (`auth.js`, `mfa.ejs`) |
| T-23 | Session store saves with `INSERT OR REPLACE` | A stolen cookie can survive logout | `RevocableStore` (`session.js`) |

## Limitations and residual risk

- The tests were written by the same AI session that wrote the fixes, so passing them is not independent assurance. Manual testing, SAST and DAST are still needed.
- T-06 and T-23 depend on request timing. They were consistent on this machine only.
- The password check is rule based, not a breached-password corpus (ASVS 5.0 6.2.4 and 6.2.12 are not met).
- Account lockout lets anyone who knows an email address lock that account for 15 minutes.
- Rate limiter counters are in memory and reset on restart.
- TOTP secrets are stored unencrypted in SQLite.
- The accepted TOTP window is one step either side, which is longer than the 30 seconds in ASVS 6.5.5.
- `npm audit` reported no known vulnerable dependencies. This is dependency scanning only, not SAST or DAST.

## Still to do by hand

| Item | Owner | Done |
|---|---|---|
| Rerun both test runs and read each fix | | |
| Manual test 1 (for example, replay a cookie after logout in Burp) | | |
| Manual test 2 (for example, send parallel logins with Burp Intruder against v1 and v2) | | |
| SAST (for example Semgrep) and triage | | |
| DAST (for example OWASP ZAP) and triage | | |
