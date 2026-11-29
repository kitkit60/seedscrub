# seedscrub — Engineering Audit

Baseline commit `d99475ba7539e1e93f4579a98054d134f88ec453`; audit 2026-11-29.

## Feature inventory

| Capability | Implementation | Verification | Classification |
|---|---|---|---|
| Deterministic HMAC pseudonymization | `generate`, `Scrubber.fake` | salt/idempotence tests | IMPLEMENTED_AND_VERIFIED |
| Cross-table FK preservation | `kind_for_column`, `Scrubber` mapping | SQL + SQLite fixtures; independent `PRAGMA foreign_key_check` | IMPLEMENTED_AND_VERIFIED |
| Unique/PK collision handling | `Scrubber.fake` `_used`, DDL learning | collision test | IMPLEMENTED_AND_VERIFIED |
| SQL INSERT/COPY parsing | `INSERT_RE`, `COPY_RE`, `scan_value_spans`, `iter_dump_units` | fixture + 3000-row streaming test | IMPLEMENTED_AND_VERIFIED |
| JSON path masking | `scrub_json` | nested fixture + adversarial Unicode test | IMPLEMENTED_AND_VERIFIED (after fix) |
| Salt handling (env/file/local 0600) | `resolve_salt` | permissions/reuse test | IMPLEMENTED_AND_VERIFIED |
| Atomic output, streaming, dry run | `scrub_dump` | adversarial partial-failure tests | IMPLEMENTED_AND_VERIFIED (after fix) |
| SQLite copy mode | `scrub_sqlite` | FK integrity, untouched source, dry-run read-only | IMPLEMENTED_AND_VERIFIED (after fix) |
| No network/telemetry | source imports | grep-style test | IMPLEMENTED_AND_VERIFIED |

## Confirmed defects and repairs

1. **SS-1 (critical, data loss):** `scrub_sqlite(..., dry_run=True)` opened the **source database for writing** and committed pseudonymized values. Fixed by opening a read-only SQLite URI and skipping all UPDATE/COMMIT in dry-run mode. Regression: `test_sqlite_dry_run_never_modifies_source`.
2. **SS-2 (critical, data integrity):** `scrub_dump` published the temporary output with `os.replace` in `finally` even when processing failed, leaving a partial scrubbed dump (potentially with PII present). Fixed with a success flag and temp-file cleanup on failure. Regressions: `test_failed_sql_scrub_does_not_publish_partial_output`, `test_interrupted_run_leaves_existing_output_untouched`.
3. **SS-3 (high, privacy):** unparseable JSON cells were copied verbatim into the output while only incrementing `json_parse_failed`, contradicting the "no raw PII in output" claim. Fixed fail-closed: the cell becomes a deterministic `redacted-json-<hex>` token. Regressions: `test_invalid_json_is_fail_closed_with_counter`, `test_malformed_json_pii_is_not_copied_to_output`.
4. **SS-4 (medium):** `db scrub` without `-o` raised an uncaught `TypeError` (exit 1, traceback). Now a clear `ScrubError` requiring an output path; in-place modification is explicitly unsupported. Regression: `test_sqlite_scrub_requires_output_path`.
5. **SS-5 (low):** CI covered only 3.11-3.13 despite a 3.9+ claim; matrix extended to 3.9-3.13 with lint, dependency audit and wheel install.

## Limitations

Pseudonymization is reversible by anyone holding the salt; it is not anonymization or encryption. Column detection is name-based and does not cover renamed PII columns or `INSERT ... SELECT`. Only common `INSERT`/`COPY` forms are transformed; unsupported statements pass through unchanged and are counted where detectable. SQL identifiers are escaped by doubling quotes, but source dumps must be trusted. The SQLite mode expects rowid tables.
