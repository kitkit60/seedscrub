# seedscrub — Test Report

2026-11-29; Python 3.14.9, Linux 6.8.0-124-generic.

| Command | Result |
|---|---|
| `python -m unittest discover -q` (baseline) | 18 tests, OK |
| `python -m unittest discover -q` (final) | **26 tests, OK** in 0.5 s |
| `ruff check .` | 0 findings |
| `bandit -r seedscrub.py` | 0 high; 2 medium assessed (parameterized values, escaped identifiers) |
| `pip-audit -r requirements-audit.txt` | No known vulnerabilities |
| `python -m build` | wheel + sdist built |
| Fresh-venv wheel install | `seedscrub 0.1.1`; SQL fixture scrub removed all fixture PII (28 values changed); SQLite scrub preserved FK (`PRAGMA foreign_key_check` empty), source untouched, dry-run source untouched |

Adversarial coverage: dry-run write attempts, missing output path, simulated mid-scrub OSError, pre-existing output preservation, repeated scrubs, malformed JSON PII, Unicode/NULL handling, salt leakage into reports.

Mutation testing (scratch copies): restoring pass-through for malformed JSON killed 2 tests; removing the dry-run write guard killed a test (read-only connection rejected the UPDATE). **2/2 mutants killed**.

Fixed: SS-1..SS-5. No unresolved functional defect.
