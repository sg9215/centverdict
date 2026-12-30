# Contributing

Thanks for looking at centverdict. The project has hard boundaries that
keep it auditable:

1. **Zero dependencies, stdlib only.** `decimal`, `json`, `csv`, `re`,
   `argparse`, `unicodedata`, `dataclasses`. No exceptions.
2. **Decimal-only money math.** Floats may appear only as written text
   flagged by CV-004; never in arithmetic.
3. **Fail-closed ambiguity.** A value with two plausible readings is a
   finding, not a guess. New auto-resolutions need a structural argument
   (like the zero-minor-unit currency rule) and tests for both sides.
4. **Every finding code ships with clean + hostile tests.** New codes
   need a row in `references/finding-codes.md` and entries in
   `ADVERSARIAL-TESTS.md`.
5. **Every bug fix lands with a regression test** that fails without the
   fix.
6. **No new I/O surface.** No network, no environment reads, no temp
   files, no subprocess. The engine reads files the caller names and
   nothing else.

Run the full gate before opening a PR:

```bash
python -m pytest tests/ -q
python centverdict.py selfcheck
python centverdict.py demo
```

Report security issues privately via GitHub Security Advisories rather
than public issues.
