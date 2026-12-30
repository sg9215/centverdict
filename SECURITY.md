# Security policy

## Scope

centverdict is an offline, single-file arithmetic engine. It has no
network surface, no execution surface (no eval/exec/subprocess), reads
no environment variables, and writes nothing. Its threat model and
residual risks are documented in `references/threat-model.md`.

## Reporting a vulnerability

Use GitHub Security Advisories ("Report a vulnerability") on this
repository. Do not open a public issue for anything exploitable.

## What is in scope

- Arithmetic correctness (wrong results, silent rounding, invariant
  breaks).
- The parser's fail-closed guarantees (silent guessing is a bug).
- Credential handling: any path where a card-like digit run appears
  unmasked in output.
- Budget enforcement: any input that escapes the row/cell/file budgets.

## What is out of scope

- Hostile file *contents* causing denial of service beyond the documented
  budgets (budgets are fail-closed by design).
- Attacks on the Python runtime itself.

## Hard guarantees

1. Labels are data: cell content is never parsed as instructions.
2. Card-like runs (13–19 digits) in labels are masked in every output.
3. Mixed currencies are never summed.
4. An empty audit is an ERROR, never a CLEAR.
5. All computed values carry their rounding policy receipt.
