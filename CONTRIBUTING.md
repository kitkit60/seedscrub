# Contributing

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e '.[dev]'
python -m ruff check .
python -m unittest discover -v
```

Any change to output writing must preserve atomic publication and add a failure-path test. Any change to masking must be fail-closed: original PII must never survive in output. Never add a network dependency. Report vulnerabilities privately per SECURITY.md.
