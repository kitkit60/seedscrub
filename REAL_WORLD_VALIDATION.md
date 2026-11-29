# seedscrub — Real-World Validation

2026-11-29.

- Fresh venv, installed `seedscrub-0.1.1-py3-none-any.whl`.
- `seedscrub --version` → `seedscrub 0.1.1`.
- `scrub tests/fixtures/sample.sql -o clean.sql --json` with a fixed salt: exit 0, 28 values changed, `alice@real.com` absent from output.
- SQLite fixture with `users(id PRIMARY KEY)` → `orders(user_id REFERENCES users(id))`: scrubbed copy had matching pseudonymized IDs and **zero** `PRAGMA foreign_key_check` violations; the source DB retained its original PII; a subsequent `--dry-run` also left it unchanged.
- Locally verified Python 3.10.12 and 3.14.9; CI covers 3.9-3.13 but those interpreters were not locally available. No network calls were made.
