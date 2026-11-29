# Changelog

## 0.1.1 — 2026-11-29

### Fixed
- SQLite `--dry-run` no longer modifies the source database; it opens read-only and skips writes.
- `db scrub` now requires `-o`; in-place modification is never performed.
- Failed SQL scrubs no longer publish partial output; temporary files are cleaned up.
- Unparseable JSON cells are fail-closed redacted instead of copying original PII to output.
- CI covers Python 3.9-3.13 with lint, dependency audit and wheel install.

### Added
- 8 adversarial regression tests (26 total).

## 0.1.0 — 2026-11-28

- Initial release: deterministic SQL/SQLite PII pseudonymization with FK preservation.
