# seedscrub

Fast, deterministic PII anonymizer for SQL dumps and staging databases—keeps foreign keys intact.

Pull a production snapshot, scrub it locally in one command, and hand it to a developer. The same real value always becomes the same fake value across every table in a run, so joins and unique constraints still work.

## Security and privacy guarantees

- **Local-only by design.** The implementation imports no HTTP client, socket or telemetry library. Nothing is uploaded, and no network call is made.
- **HMAC-SHA256 with a local salt.** All mapping is one-way pseudonymisation: `HMAC(salt, kind + value)`. The salt never appears in output, reports, logs, or error messages.
- **Deterministic.** Same salt + same input = byte-identical output, run after run. With no salt configured, a random local `.seedscrub-salt` file is created with mode `0600`.
- **No raw PII in output or reports.** Reports contain counts and *fake* sample values only; unparseable JSON cells are fail-closed redacted.
- **Unique-safe.** Candidate collisions on unique columns get deterministic suffixes/counters, so 50k-row imports do not fail on duplicate keys.
- **Audit-friendly, not anonymous.** Deterministic pseudonyms are reversible by anyone holding the salt. Protect the salt like a credential and add it to `.gitignore`.

Verify the no-network claim yourself: `grep -nE 'import (requests|urllib|http|socket)' seedscrub.py` returns nothing.

## Install

```bash
pipx install .                 # isolated CLI
uvx --from . seedscrub --help  # no install (also works from a Git URL)
python3 -m pip install .
python3 seedscrub.py --help    # single-script mode
```

Python 3.9+, standard library only.

## Usage

```bash
# See what would be detected
seedscrub detect dump.sql --json

# Preview (writes nothing, uses an ephemeral salt unless SEEDSCRUB_SALT is set)
seedscrub scrub dump.sql --dry-run

# Scrub a PostgreSQL/MySQL/SQLite .sql dump
SEEDSCRUB_SALT="$(cat .seedscrub-salt)" seedscrub scrub dump.sql -o clean.sql --json

# Add a custom JSON path to mask inside JSONB metadata
seedscrub scrub dump.sql -o clean.sql --json-path 'customer.nid'

# Direct local SQLite database mode (copies first; original is untouched)
seedscrub db inspect app.db --json
seedscrub db scrub app.db -o clean.db --json
```

Example detect output:

```text
seedscrub: sample.sql
  users.email -> email (unique)
  users.first_name -> first_name
  users.phone -> phone
  orders.user_id -> id
  events.ip_address -> ip
```

Example scrub output:

```text
 (2430158, 'user-9913e0947e55@example.invalid', '+1-555-6159279', 'Sam', 'Haddad', '{"phone":"+1-555-6159279","address":{"line1":"redacted-ed21404d","city":"redacted-7324b9c7"},"note":"keep me"}'),
 (9714010, 'user-8db5cbcfa1c7@example.invalid', '+1-555-4180669', 'Alex', 'Haddad', '{"phone":"+1-555-4180669","address":{"line1":"redacted-08d19bd9","city":"redacted-144c6972"},"note":"keep me"}');
```

Notice `orders.user_id` and `events.user_id` receive exactly the same fake ids as `users.id`, and the JSON `note` field is preserved while `phone` and nested address fields are masked.

## What gets detected

Auto-detected column names include `email`, `phone`, `first_name`, `last_name`, `ssn`, `ip_address`, `token`, and `id`/`*_id`. Column declarations in `CREATE TABLE` supply `UNIQUE`/`PRIMARY KEY` and `JSON`/`JSONB` type hints. Default JSON paths masked inside JSON blobs: `phone`, `email`, `ssn`, `token`, `ip_address`, `first_name`, `last_name`, `address.line1`, `address.city`. Add your own with `--json-path` (wildcards like `*` are supported).

Supported input forms: standard `INSERT INTO ... VALUES (...)` statements and PostgreSQL `COPY ... FROM stdin;` streams. Dumps are processed statement-by-statement or line-by-line; the file is never loaded whole into memory.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scrub/detect completed |
| `2` | Runtime error (missing input, unreadable file, database error) |

## For teams

Solo developers can scrub local dumps for free forever. The hosted layer that teams pay for — PR preview databases, shared compliance rulebooks, and audit logs — is intentionally not part of this open-source CLI. This tool stays local, boring and auditable.

## Limitations

- Column detection is name-based; renamed PII columns need explicit handling in a future config layer (not present in v0.1.0).
- SQL support covers common `INSERT` and `COPY` forms, not stored procedures, `INSERT ... SELECT`, or dialect-specific procedural blocks. Those statements pass through unchanged and are counted as `unparsed_inserts` where detected.
- Deterministic pseudonyms are **not** encryption or irreversible anonymisation.
- The SQLite mode expects rowid tables and rewrites values in place on a copy; very large databases take correspondingly longer.
- Malformed JSON cells are replaced with a deterministic `redacted-json-...` token and counted as `json_parse_failed` — they are never copied through unchanged.
- `db scrub` requires `-o`; `--dry-run` is read-only and never modifies the source database.

## Tests

```bash
python3 -m pip install -e '.[dev]'
python3 -m unittest discover -v     # 26 tests: deterministic mapping, cross-table
                                    # integrity, JSON fail-closed masking, atomic output,
                                    # SQLite read-only dry-run, adversarial cases
python3 -m ruff check .)
```

## Project documentation

- [Engineering audit](ENGINEERING_AUDIT.md), [Security audit](SECURITY_AUDIT.md), [Test report](TEST_REPORT.md), [Real-world validation](REAL_WORLD_VALIDATION.md)
- [Changelog](CHANGELOG.md), [Release checklist](RELEASE_CHECKLIST.md), [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
