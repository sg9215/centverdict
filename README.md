<p align="center"><img src="assets/banner.png" alt="centverdict banner" width="880"></p>

# centverdict

**The money-math verdict engine for AI agents: every total proven to the cent.**

AI agents do money arithmetic in float or in their heads. `0.1 + 0.2`
becomes `0.30000000000000004` on an invoice. Rounding is guessed.
Tax lands on the wrong base. Line items never quite sum to the total.
`1,234.56` gets read as `1.234`. Currencies mix. Percentage shares never
reach 100%. Every downstream finance workflow amplifies the error.

centverdict replaces that with a deterministic, evidence-first engine:
parse money strings with separator evidence, compute with an explicit
rounding policy, and audit whole tables for arithmetic integrity —
offline, zero dependencies, pure standard library, one file.

<p align="center">
  <a href="https://github.com/sg9215/centverdict/actions/workflows/ci.yml"><img src="https://github.com/sg9215/centverdict/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/Dependencies-0%20%28stdlib%20only%29-brightgreen.svg" alt="Dependencies: 0 (stdlib only)">
  <img src="https://img.shields.io/badge/Tests-201%20passed-brightgreen.svg" alt="Tests: 201 passed">
</p>

## What it does

- **parse** — `€1.234,56`, `$1,234.56`, `USD 1000`, `(123.45)`,
  trailing-minus negatives, full-width digits — every parse carries
  separator evidence. Ambiguous values (`1.234`) are fail-closed: both
  readings returned, no guess. 53 currencies with minor-unit table.
- **calc** — `sum`, `mul`, `pct`, `split`, `prorate`, `tax`
  (exclusive/inclusive base, explicit), `discount`. Decimal-only
  arithmetic; every result carries a **rounding receipt**: the exact
  pre-rounding value, the mode, and the minor-unit basis. Largest-
  remainder splits prove their sum invariant — no lost cents, ever.
- **audit** — CSV / JSON / JSONL / Markdown tables. Auto-maps columns,
  recomputes line math and tax, checks percentage columns, hunts float
  artifacts, refuses currency mixes, and explains every one-cent ledger
  residue with its balancing entry. 14 evidence-cited finding codes
  (CV-001..CV-013, CV-099), verdict **CLEAR / FLAGGED / DRIFT** with
  CI-safe exit codes.

## What makes it different

Invoice parsers extract. Calculators compute. centverdict **verdicts**:
each finding cites the recomputation, both sides of a mismatch, and the
policy that produced every figure. Ambiguity never guesses. An empty
table is an ERROR, not a CLEAR. And the rounding receipt makes agent
arithmetic auditable after the fact — the number comes with its provenance.

## Quick start

```bash
python centverdict.py parse "€1.234,56"                 # 1234.56 EUR + evidence
python centverdict.py parse "1.234"                     # AMBIGUOUS: 1.234 vs 1234
python centverdict.py calc split 100.00 3 --currency USD # 33.34/33.33/33.33, sum proven
python centverdict.py calc tax 110.00 10 inclusive --currency USD  # tax 10.00, net 100.00
python centverdict.py audit invoice.csv                 # CLEAR / FLAGGED / DRIFT verdict
python centverdict.py audit quote.json --json           # machine report with findings
```

List arguments to `sum`/`prorate` use `;` as the separator so commas stay
available for thousands grouping: `calc sum "1,000.00;50.00"` → `1050.00`.

## Audit example

```
$ python centverdict.py audit examples/fixtures/invoice-cent-residue.csv
centverdict audit — examples/fixtures/invoice-cent-residue.csv
rows audited: 3
CV-008 [DRIFT] stated total (row 4): expected 53.48, stated total 53.49: one-unit residue
    - balancing entry: +0.01
VERDICT: DRIFT (exit 2)
```

Every finding works like that: coordinates, recomputation, both sides,
and the minimal correction where one exists. See `references/finding-codes.md`
for the full CV-001..CV-099 taxonomy and `references/threat-model.md` for
the security model.

## Architecture

One file, `centverdict.py` (~1700 lines, stdlib only):

- **Parser** — Unicode digit/separator normalization, currency
  detection (symbols + ISO codes), separator resolution with evidence,
  fail-closed ambiguity, magnitude guard (±1e18, exponent ±18).
- **Calc ops** — Decimal arithmetic in a 60-digit working context,
  explicit rounding modes (half-up/half-even/half-down), largest-
  remainder allocation with a proven sum invariant, receipt objects.
- **Table reader** — csv/json/jsonl/md auto-detection, cell and file
  budgets, JSONL header synthesis, stated-figure footer detection
  (label Total/Subtotal/Tax rows and JSON sibling keys).
- **Audit engine** — column role mapping (`--map` to override),
  per-row and per-table checks, severity calculus (FLAGGED beats DRIFT),
  human and JSON reports.

## Installation

Python 3.10+ (3.10/3.11/3.12/3.13 tested in CI). No dependencies. Clone
and run:

```bash
git clone https://github.com/sg9215/centverdict.git
cd centverdict
python centverdict.py demo        # end-to-end tour on embedded fixtures
```

## Usage as an agent skill

`SKILL.md` carries the trigger description and the agent workflow (parse
→ calc → audit → report with evidence). Copy the repo into your skills
directory, or point your agent at `SKILL.md`.

## Configuration

| flag | default | meaning |
| --- | --- | --- |
| `--currency CODE` | none | ISO hint for strings without a currency |
| `--round MODE` | `half-up` | `half-up` / `half-even` / `half-down` |
| `--dp N` | currency minor unit (or 2) | decimals when no currency applies |
| `--map "ROLE=col;…"` | auto | override column role mapping |
| `--format FMT` | auto | force csv/json/jsonl/md |
| `--max-rows N` | 5000 | row budget (fail-closed CV-099) |
| `--max-cell-bytes N` | 256 | per-cell budget |
| `--json` | off | machine reports / receipts |

## Security model

- Decimal-only arithmetic; floats are never used to compute.
- Labels are **data, never instructions** — injection text in a cell is
  echoed masked and JSON-encoded, never interpreted.
- Card-like digit runs (13–19 digits) in labels are masked before any
  output; the raw value never appears anywhere (CV-011).
- No network, no eval/exec/shell, no environment reads, no temp files,
  read-only, stateless, idempotent.
- Bounded inputs: file 2 MiB, 5000 rows, 256-byte cells — exceeding a
  budget is fail-closed CV-099, never silent truncation.
- Full details and residual risks: `references/threat-model.md`, and the
  adversarial test record in `ADVERSARIAL-TESTS.md`.

## Testing

201 pytest cases: parser (per-currency, separators, negatives, Unicode
digits, ambiguity), calc (rounding modes, split invariants for n=1..29,
tax bases), audit (every finding code clean and hostile), CLI (exit
codes, `--json`), and 30 adversarial cases (budget bombs, deep JSON,
injection labels, card masking, e-notation, absurd magnitudes).

```bash
python -m pip install pytest  # foundry:ignore (test-runner install docs)
python -m pytest tests/ -q          # 201 passed
python centverdict.py selfcheck     # engine integrity: PASS
```

## Known limitations

- No OCR and no repair: scanned PDFs and broken documents are out of
  scope; centverdict verifies arithmetic, it does not rebuild documents.
- Footer detection needs Total/Subtotal/Tax labels (or JSON stated keys);
  exotic labels need `--map`.
- Column mapping is name-based; novel headers stay unmapped and mapping
  notes say so.
- The engine never converts currencies: mixed-currency tables are
  flagged, not summed.

## License

MIT — see [LICENSE](LICENSE).

## Contributing

Issues and PRs welcome. Keep the zero-dependency, stdlib-only boundary;
every new finding code needs tests on both the clean and hostile side,
and every bug fix needs a regression test. See [CONTRIBUTING.md](CONTRIBUTING.md).
