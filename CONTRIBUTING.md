# Contributing

Use Python 3.11 or newer. Install with `python -m pip install -e .`, then run:

```bash
python -m unittest discover -s tests -v
python -m compileall -q src tests
```

Every rule change needs a positive fixture, a negative fixture, and an assertion that sensitive values do not appear in JSON or SARIF. Keep runtime code standard-library only, read-only, cross-platform, and conservative about warnings versus errors.
