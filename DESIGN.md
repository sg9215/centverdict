# centverdict — Design Document

Phase 2 artifact of the 9-phase skill process. Locked before implementation.

## 1. Name

**centverdict** — the money-math verdict engine for AI agents: every total
proven to the cent.

Name uniqueness verified at design time (2026-12-30): GitHub repository name
search `centverdict in:name` → **0 hits**; PyPI slot `/pypi/centverdict/json`
→ **404 (free)**.

## 2. Problem

AI agents do money arithmetic in float or in their heads, and finance
workflows amplify every error:

- Float artifacts: `0.1 + 0.2 = 0.30000000000000004` leaking into invoices.
- Wrong rounding: half-even vs half-up silently chosen by the model, or
  rounding applied twice (per line and on the total).
- Tax on the wrong base: exclusive vs inclusive (tax-included) prices.
- Line items that do not sum to the stated subtotal or total.
- Locale separator misparses: `1,234.56` (US) vs `1.234,56` (EU); the
  ambiguous single-separator case `1.234` (1234 dollars? or 1.234?).
- Mixed currencies summed into one number.
- Percentage columns that do not reach 100% (rounding drift).
- Off-by-a-cent ledger residue nobody can explain.

There are many invoice *parsers* and JS/float calculators. What an agent
does not have is a deterministic, evidence-first money-math *verdict
engine*: parse with separator evidence, compute with an explicit rounding
policy, and audit a whole table for arithmetic integrity — offline,
zero-dependency, with citations for every figure.

## 3. Users & triggering

- AI agents processing invoices, expense reports, quotes, budgets, bills.
- Developers embedding a money-math guard in agent pipelines.
- Trigger: the task involves currency amounts, totals, tax, splits,
  percentage shares — or a table of money values that must add up.

## 4. Capabilities (three modes)

1. **parse** — money-string → currency + exact Decimal, with separator
   evidence. Handles `€1.234,56`, `$1,234.56`, `USD 1000`, `(123.45)`,
   trailing-minus negatives, ~30 common currencies with minor-unit table,
   Unicode full-width digit normalization, and fail-closed ambiguity
   (`1.234` → AMBIGUOUS with both readings, never a silent guess).
2. **calc** — deterministic ops with an explicit rounding policy receipt:
   `sum`, `mul`, `pct`, `split` (largest-remainder, no lost cents),
   `prorate`, `tax` (EXCLUSIVE or INCLUSIVE base, explicit), `discount`.
   Decimal-only; float is never used for arithmetic.
3. **audit** — CSV / JSON / JSONL / Markdown-table integrity audit with
   evidence-cited finding codes CV-001..CV-013 (see
   `references/finding-codes.md`), verdict CLEAR / FLAGGED / DRIFT, and
   CI-safe exit codes (0 / 1 / 2; 3 = ERROR).

## 5. Unique selling point

The rounding receipt: every computed value carries the policy line that
produced it (`half-up, 2 dp per USD minor unit`), the exact pre-rounding
Decimal, and the minimal balancing entry for a cent residue. Agents must
call the engine instead of doing money math mentally — and the receipt
makes the arithmetic auditable after the fact.

## 6. Inputs / outputs

- Inputs: money strings; op arguments; a table file (auto-detect
  csv/json/jsonl/md) with auto-mapped columns (`--map` to override).
- Outputs: human report and `--json` machine report; every finding cites
  cell coordinates, the recomputed expression, and both sides of a
  mismatch. Verdict + exit code at the end.

## 7. Security boundaries (Phase 3 lock-in)

- Pure stdlib (`decimal`, `json`, `csv`, `re`, `argparse`, `unicodedata`,
  `dataclasses`); **no network, ever**; read-only; stateless; single file.
- Decimal only for arithmetic; floats are accepted as written text (the
  document says what it says) but flagged CV-004 FLOAT_ARTIFACT.
- Injection-as-data: labels and descriptions are never parsed as
  instructions; they are echoed JSON-encoded. Injection text in labels is
  not executed and not scored — it is data.
- Credential hygiene: 13–19 digit runs in labels are masked (CV-011) and
  never echoed raw; no secrets are read from the environment.
- Bounded inputs: `--max-rows` (5000), `--max-cell-bytes` (256),
  `--max-file-bytes` (2 MiB); exceeding a budget is fail-closed
  CV-099, not silent truncation. Magnitude guard: |value| > 10^18 or
  exponent outside ±18 → CV-013, excluded from math.
- No `eval`/`exec`/`shell`; no temp files; regexes are linear (no
  catastrophic backtracking).
- Fail-closed: ambiguous parse (CV-006), unparseable value (CV-012) and
  budget overflow (CV-099) never guess silently.

## 8. Failure scenarios handled

Empty file → CLEAR-with-no-rows is **refused**: an audit of an empty table
is an ERROR (you cannot clear what you did not see). Missing required
columns → ERROR with the mapping tried. NaN/Infinity strings →
unparseable (CV-012). `-0.00` → normalized with evidence. Duplicate JSON
keys → last-wins is refused in audit JSON (flagged as data hazard note).

## 9. Testing strategy

~200 pytest cases: parser (per-currency, separators, negatives, Unicode
digits, ambiguity), calc (rounding modes, largest-remainder invariants,
tax bases), audit (each code hostile + clean), CLI (exit codes, --json),
and adversarial (budget bombs, deep/malformed JSON, injection labels,
card masking, e-notation, absurd magnitudes, duplicate keys, markdown
pathologies). Every security test records expected vs actual.

## 10. Accent color

`#561ec7` — deep blue-violet (hue 260), chosen by constrained max-min
distance sampling across the full hue wheel against all 34 recorded
family accents; min distance 80.1 to nearest ultramarine `#173bef`. Bright
text tint `#9b7ef0` (lum ≈ 155) for the stats line. Banner motif: a
ledger card whose line-item rows sum into a highlighted total row, with a
struck-out float artifact `0.30000000000000004` beside the clean `0.30`.
