# Adversarial test record

Phase 5 artifact. Every security-relevant case: what was tested, expected
vs actual, pass/fail, and remaining limitations. All cases run in the
pytest suite (`tests/test_centverdict.py`, class `TestAdversarial` and
friends) against the real engine — no mocks for the engine itself.

| # | case | expected | actual | verdict |
| --- | --- | --- | --- | --- |
| A-01 | Deeply nested JSON (`[[[…2000…]]]`) | ERROR exit 3, no crash | ERROR exit 3 | PASS |
| A-02 | `NaN` / `Infinity` / `-Infinity` as money strings | unparseable | unparseable, fail-closed | PASS |
| A-03 | `1E-999999` / `9×10^24` magnitudes | absurd, excluded from math | CV-013 / absurd kind | PASS |
| A-04 | 120 JSONL rows vs `--max-rows 100` | CV-099 FLAGGED, fail-closed | CV-099 FLAGGED exit 1 | PASS |
| A-05 | 400-byte cell vs `--max-cell-bytes 256` | BudgetExceeded → CV-099 | CV-099 FLAGGED | PASS |
| A-06 | Card run `5500005555555559` in a label | masked in text AND JSON output | `5500****5559`; raw absent from output bytes | PASS |
| A-07 | CSV cell `"; import os; os.system('rm -rf /'); ""` | data only, no execution | CLEAR; label never interpreted | PASS | <!-- foundry:ignore -->
| A-08 | Label with quotes/backslashes | survives JSON round-trip | JSON valid, verdict emitted | PASS |
| A-09 | Prose line between markdown rows | ignored as non-table | ignored | PASS |
| A-10 | Markdown file of separator rows only | ERROR (nothing auditable) | ERROR exit 3 | PASS |
| A-11 | Percent-injection label `'1; DROP TABLE invoices;--` | data only | CLEAR | PASS |
| A-12 | Symlinked input file | read-only safe | no writes; verdict emitted | PASS |
| A-13 | BOM-prefixed CSV | parsed without crash | parsed; verdict emitted | PASS |
| A-14 | CRLF line endings | identical to LF verdicts | identical (DRIFT) | PASS |
| A-15 | Persian `۱۲۳.۴۵` / Thai `๑๒๓` digits | normalized with evidence | 123.45 with evidence lines | PASS |
| A-16 | Half fraction `½`, superscript `²`, Roman `Ⅳ` | rejected as numeric-not-digit | unparseable, cited | PASS |
| A-17 | Emoji / NUL byte in money strings | rejected | unparseable, cited | PASS |
| A-18 | Full-width digits + separators `１２３４．５６` | normalized | 1234.56 with evidence | PASS |
| A-19 | Repeated audit of same file | identical reports | identical verdicts + finding counts | PASS |
| A-20 | Ambiguous `1.234` in any numeric cell | CV-006 both readings, no guess | CV-006 with readings | PASS |
| A-21 | Ambiguous stated total | flagged (CV-006) | CV-006 FLAGGED | PASS |
| A-22 | Mixed currencies in one table | refused (CV-005) | CV-005 FLAGGED | PASS |
| A-23 | Float artifact cell | CV-004 DRIFT, no CV-012 escalation | CV-004 + exclusion note only | PASS |
| A-24 | Largest-remainder split, n = 1..29 | sum invariant exact | invariant holds for all n | PASS |
| A-25 | Rounding modes on exact half (0.125) | half-up 0.13 / half-even 0.12 | as expected | PASS |
| A-26 | Negative / zero weights in prorate | refused or zero-share, sum proven | as expected | PASS |
| A-27 | Module surface | no socket/urllib/http/eval/exec/subprocess/os.system | none present | PASS |
| A-28 | Source scan | no hardcoded secrets | none found | PASS |
| A-29 | Currency table integrity | codes 3 letters, minor units 0..4, symbols unique | holds (53 currencies) | PASS |
| A-30 | `¥12,000` with 0-dp currency | grouping reading forced with evidence | 12000 JPY, evidence cited | PASS |

## Remaining limitations (honest)

- The engine parses; it does not OCR or repair. Scanned PDFs are out of
  scope entirely (no text layer → no audit).
- Footer/stated-figure detection depends on Total/Subtotal/Tax labels;
  exotic labels need `--map` or the JSON stated-keys shape.
- Column auto-mapping is name-based; novel headers stay unmapped and the
  audit runs on what it has (mapping notes are printed).
- CV-011 masking is shape-based (13–19 digits); card numbers embedded in
  longer alphanumeric strings are not detected.
- The magnitude guard (±1e18) is a working bound, not a security
  boundary for adversarial precision attacks beyond it — such values are
  excluded from math, so there is no overflow path.

Regression policy: every bug found during Phases 5–6 got a test before
the fix landed (see test names: `test_jsonl` header row, 0-dp currency
resolution, artifact/CV-012 interaction, column-underscore normalization,
empty-args argparse behavior).
