# Verification notes: SEC-03 and SEC-04

Working notes and evidence references for SEC-03 (Authorisation) and SEC-04 (CSRF protection) created by Pixie, however the tests were written with ai assistance from Claude, which is published alongside myself as an author on our repo.

## Method

- `tests/sec03-authorisation.test.js` (`T-30` to `T-38`), `tests/sec03-admin-mfa.test.js` (`T-39`) and `tests/sec04-csrf.test.js` (`T-40` to `T-47`) start the real app on a temporary SQLite database and test it over HTTP on `127.0.0.1`. Negative tests also check that the database did not change.
- v1 before SEC-03 (`435aee3`): SEC-03 tests **2 pass / 7 fail**. v1 before SEC-04 (`0152171`): SEC-04 tests **0 pass / 7 fail**. v1 final (`8f2fe5b`): **17 pass / 0 fail**. (v1 tests were done by claude with strict supervison).
- v2 (f40c17c): T-39 fails. After the fix (ecd5cfb), run by Pixie: SEC-03/04 18 pass / 0 fail (EV-sec03-sec04-v2-run.txt), full suite 59 pass / 0 fail (EV-v2-full-run.txt).
- Manual tests (done by me): MT-IDOR and MT-T39, each on the old and the new version.

## Verification matrix

| Req | Security claim (v1) | Tests | v1 result | v1 verdict | v2 result | Evidence |
|---|---|---|---|---|---|---|
| SEC-03 | Riders can only view, edit, cancel or delete their own rides; drivers only their assigned rides and open requests (fixes the `/rides/:id` IDOR) | T-30, T-31, T-33, T-34, MT-IDOR | Pass | Verified | Pass | `manual-idor-test-p1..p3.png`, `MT-IDOR-v2-cant-view-rita-from-another-account.png` |
| SEC-03 | Admin role change and user deletion need the admin's password; failures count towards lockout | T-35, T-37, M-01, M-02 | Pass | Verified | **Failed after merge**, fixed in `333c006` | `merge-regression.test.js` |
| SEC-03 | The last admin cannot be removed, even by two admins at once; non-admins are refused on admin routes | T-36, T-38 | Pass | Verified | Pass | test run |
| SEC-03 | Admin rights need completed MFA | T-39, MT-T39 | not tested | — | **Failed** on `f40c17c`, Pass after `ecd5cfb` | `T39_before.png`, `t39-passing-after-fix.png` |
| SEC-04 | State-changing requests need the session's CSRF token; missing, wrong, other-session and duplicated tokens are rejected | T-40, T-41, T-44 | Pass | Verified | Pass | test run |
| SEC-04 | Foreign `Origin`/`Referer`, including the same host on another port, is rejected; login and registration cannot be forged | T-42, T-43 | Pass | Verified | Pass | test run |
| SEC-04 | Anti-framing headers, anonymous-session limit, CSRF rejections logged without the token | T-45, T-46, T-47 | Pass | Verified | Pass | test run |

## Failed claims and fixes

| Test | Cause | Impact if left | Fix |
|---|---|---|---|
| T-39 | `isAdmin` only checked the role; MFA was only enforced on `/admin`, not on `/rides/:id` | Admin password alone exposes every ride, breaking "MFA mandatory for admins" | `ecd5cfb`: `isAdmin` also requires `mfa_enabled` |
| M-01, M-02 | After the v1→v2 merge, `reauth.js` still called `recordFailedAttempt`, which v2 removed | Wrong admin password gave `500` and was never counted: unlimited guessing | Merge `333c006` uses `claimAttempt` |

Not vulnerabilities: 6 SEC-04 failures after the tests were added to v2 were caused by the wrong test helper (`helper.js` instead of `helper-csrf.js`), fixed in `4905153`. On v1 before SEC-03, `T-33`/`T-34` failed on status code only; the data was not changed.

## Limitations

- Tests use Node `fetch`, not a browser, so SameSite and framing behaviour in a browser was not tested.
- Requests with no `Origin` or `Referer` still pass the origin check, but need a valid token.
- Rate and anonymous-session limits are in memory and reset on restart.
- Anyone who knows the admin's email can lock the admin out for 15 minutes.
- Tests were written with AI assistance (Claude) and rerun and changed by Pixie on v2.
