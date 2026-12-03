# AI usage record

## v2 verification and remediation of SEC-01 / SEC-02 (2026-12-03)

| Field | Detail |
|---|---|
| Tool / model | Claude Code (desktop). Claude Opus 5.5, then Claude Sonnet 5.5 for the write-up |
| Purpose | Read the brief and repository, write verification tests, remediate failures, draft notes |
| Representative prompt | "check the brief in this folder and understand what it asks to do next then i need you to help me continue this project from where it was left" |
| Output | `tests/`, changes to `src/`, `views/mfa.ejs`, `package.json`, `README.md`, `docs/` |
| Commits | `5b7270d` (tests), `c152765` (fixes), followed by the commit adding these notes |
| Independently checked by the group | Nothing yet. Fill in what was rerun, inspected and tested by hand |

Records for v0 and v1 need to be added by whoever generated them.
