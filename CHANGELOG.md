# Changelog

## [1.0.0] — 2026-12-30

First release.

- `parse`: money-string parser with separator evidence, 53-currency
  minor-unit table, Unicode digit/separator normalization, fail-closed
  ambiguity (both readings cited), magnitude guard.
- `calc`: sum / mul / pct / split / prorate / tax (exclusive+inclusive) /
  discount with rounding receipts; largest-remainder allocation with a
  proven sum invariant; three rounding modes.
- `audit`: CSV / JSON / JSONL / Markdown table auditor with 14
  evidence-cited finding codes (CV-001..CV-013, CV-099), column role
  auto-mapping with `--map` override, stated-figure footer detection,
  CLEAR/FLAGGED/DRIFT verdicts and CI-safe exit codes.
- Card-run masking in labels (CV-011), injection-as-data labels,
  fail-closed budgets (rows/cells/file).
- 201 pytest cases including 30 adversarial cases; engine selfcheck.
