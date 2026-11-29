# seedscrub — Release Checklist

`v0.1.0` exists (published 2026-11-28) and must not be overwritten. These are backward-compatible safety and integrity repairs, so the release is **v0.1.1**.

| Gate | Status | Evidence |
|---|---|---|
| Clean baseline tree / no destructive Git operations | PASS | Phase Zero inventory |
| Implementation audit | PASS | ENGINEERING_AUDIT.md |
| 26 tests pass | PASS | `python -m unittest discover -q` |
| Lint / SAST / dependency audit | PASS | ruff 0; bandit 0 high; pip-audit clean |
| Mutation testing | PASS | 2/2 mutants killed |
| Clean install from built wheel + FK check | PASS | fresh venv, independent `PRAGMA foreign_key_check` |
| Documentation set complete | PASS | audit, security, test, validation, README, CHANGELOG, CONTRIBUTING, SECURITY |
| CI green on release commit | PASS | run `46221820788`, all 5 matrix jobs success on `b671287b48f67fe50a4dbc8c0f9717204a406985` |
| Tag and Release v0.1.1 with artifacts/checksums | PASS | https://github.com/kitkit60/seedscrub/releases/tag/v0.1.1 (wheel, sdist, SHA256SUMS) |
| Clean install from published artifact | PASS | fresh venv, downloaded wheel scrubbed fixture with no fixture PII remaining; checksums verified |

Status: **PRODUCTION READY** — all functional, security, packaging, CI and published-artifact gates pass. Pseudonymization (not anonymization) and salt handling are documented.
