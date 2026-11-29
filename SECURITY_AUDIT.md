# seedscrub — Security Audit

2026-11-29.

## Automated checks

- Bandit: 0 high severity. 2 medium B608 (SQL string construction): table/column identifiers come from `PRAGMA`/DDL and are escaped by doubling quotes; **values are always parameterized**. 4 low B105 false positives on the literal `token` column name. Assessed and documented, not silently waived.
- Ruff (`E4,E7,E9,F,W`, py39): 0 findings after removing seven unused test imports and two `E702` statements.
- pip-audit: no known vulnerabilities (stdlib-only runtime).
- Secret scan: no credentials in source/history; fixtures use documentation domains/IPs and obvious test salts.
- Source-level no-network test: no `requests`/`urllib`/`http`/`socket` imports in `seedscrub.py`.
- Workflow: `permissions: contents: read`; first-party tag-pinned actions; no untrusted `run:` interpolation.

## Controls

| Threat | Control | Evidence |
|---|---|---|
| PII leak through malformed JSON | fail-closed deterministic redaction | 2 regression tests |
| PII leak through sample reports/report fields | only counts and fake values emitted; salt asserted absent | existing + adversarial test |
| Salt exposure | env/file/local salt; local file created `0600`; salt never in output | permissions test |
| Partial/corrupt output on failure | temp file + atomic replace only on success; cleanup on failure | 2 regression tests |
| Accidental in-place DB modification | read-only dry-run URI; output path required for write mode | 2 regression tests |
| FK/unique integrity loss | single HMAC mapping per value/kind; collision suffixes on unique columns | FK check on installed wheel + collision test |

## Residual risks

- Medium: a malicious SQL dump can use unusual identifiers; identifier escaping is quote-doubling only. Process trusted dumps.
- Low: `--salt` on the command line can be observed in process listings; prefer `SEEDSCRUB_SALT` or a salt file.
- Informational: pseudonymization is not irreversible; treat salt as a credential. No unresolved critical or high-severity security issue.
