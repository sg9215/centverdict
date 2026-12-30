# Finding codes

Every centverdict finding cites evidence. Severity: **FLAGGED** breaks the
arithmetic story (mismatch, ambiguity, mix); **DRIFT** is arithmetic
residue or contamination that keeps the story but needs review.

| code | name | severity | what it means |
| --- | --- | --- | --- |
| CV-001 | LINE_MATH | FLAGGED | row `amount` equals neither `qty * unit_price` exactly nor that product rounded to the currency minor unit |
| CV-002 | TAX_MISMATCH | FLAGGED | stated tax ≠ `subtotal * rate / 100` rounded to the minor unit (base SUBTOTAL, rate row cited) |
| CV-003 | PERCENT_DRIFT | DRIFT | a percentage column does not sum to 100; drift ≤ 0.01pp is rounding residue (DRIFT), a wider gap means a share is actually missing (escalates to FLAGGED) |
| CV-004 | FLOAT_ARTIFACT | DRIFT | the value as written matches float-contamination shapes (long zero/nine runs, e-notation far from 1, 15+ significant digits); accepted as written but excluded from arithmetic when unparseable |
| CV-005 | CURRENCY_MIX | FLAGGED | more than one currency in one table; centverdict never converts |
| CV-006 | SEPARATOR_AMBIGUITY | FLAGGED | a money value parses differently under two separator readings; both readings cited, no guess (fail-closed). Auto-resolved only for zero-minor-unit currencies (JPY/KRW/CLP/VND), where the decimal reading is structurally impossible |
| CV-007 | DUPLICATE_LINE_KEY | FLAGGED | the same line id appears on two rows |
| CV-008 | CENT_RESIDUE | DRIFT | line items and the stated total/subtotal differ by exactly one minor unit; the balancing entry is cited |
| CV-009 | TOTAL_MISMATCH | FLAGGED | line items and a stated figure differ by more than one minor unit |
| CV-010 | MINOR_UNIT_VIOLATION | FLAGGED | the value carries more decimals than the currency's minor unit allows (e.g. `100.50` in JPY) |
| CV-011 | CARD_MASKED | DRIFT | a 13–19 digit run in a label matches card-number shape; it is masked (`1234****5678`) and the raw value never appears in any output |
| CV-012 | UNPARSEABLE_VALUE | FLAGGED | the cell is not a money value the engine can parse honestly |
| CV-013 | ABSURD_MAGNITUDE | FLAGGED | magnitude beyond ±1e18 or exponent outside ±18; excluded from all arithmetic |
| CV-099 | BUDGET_EXCEEDED | FLAGGED | a size budget was hit (`--max-rows`, `--max-cell-bytes`, `--max-file-bytes`); fail-closed, never silent truncation |

## Verdicts

- **CLEAR** — no findings (exit 0)
- **FLAGGED** — at least one FLAGGED finding (exit 1)
- **DRIFT** — only DRIFT findings (exit 2)
- **ERROR** — the audit could not run (empty table, unreadable file,
  malformed JSON; exit 3)

An empty table is an ERROR, not a CLEAR: an audit must see rows before it
can clear anything.
