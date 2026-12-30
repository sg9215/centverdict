# centverdict — examples

Run any of these from the repository root:

```bash
python centverdict.py audit examples/fixtures/invoice-clean.csv            # CLEAR (exit 0)
python centverdict.py audit examples/fixtures/invoice-cent-residue.csv     # DRIFT (exit 2)
python centverdict.py audit examples/fixtures/quote-float-artifact.json    # DRIFT (exit 2)
python centverdict.py audit examples/fixtures/split-mixed-currency.csv     # FLAGGED (exit 1)
python centverdict.py audit examples/fixtures/ambiguous-eu.csv             # FLAGGED (exit 1)
python centverdict.py parse "€1.234,56"                                    # 1234.56 EUR with evidence
python centverdict.py calc split 100.00 3 --currency USD                   # 33.34 + 33.33 + 33.33
```

## Fixtures

| fixture | what it shows | verdict |
| --- | --- | --- |
| `invoice-clean.csv` | line items that sum exactly to the stated total | CLEAR |
| `invoice-cent-residue.csv` | the classic off-by-one-cent ledger residue, with the balancing entry cited | DRIFT |
| `quote-float-artifact.json` | a JSON quote carrying `0.30000000000000004` from float math; the contaminated cell is excluded from arithmetic | DRIFT |
| `split-mixed-currency.csv` | two currencies in one table — summing across them is refused | FLAGGED |
| `ambiguous-eu.csv` | `1.234` without a locale hint: both readings shown, no guess | FLAGGED |

The matching `examples/reports/*.report.txt` / `.report.json` files are the
exact outputs the engine produced for these fixtures, kept for
diffing and regression review.
