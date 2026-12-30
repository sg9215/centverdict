#!/usr/bin/env python3
"""centverdict — the money-math verdict engine for AI agents.

Every total proven to the cent. Parse money strings with separator
evidence, compute with an explicit rounding policy, and audit money
tables for arithmetic integrity — offline, zero dependencies, pure
standard library.

Modes:
    parse   money string -> currency + exact Decimal + separator evidence
    calc    sum | mul | pct | split | prorate | tax | discount (receipts)
    audit   CSV / JSON / JSONL / Markdown table -> CV-001..CV-013 findings
    currencies, demo, selfcheck, version

Security model (see SECURITY.md): Decimal-only arithmetic (float is
never used), labels are data and never instructions, card-like digit
runs masked, bounded budgets, fail-closed on ambiguity, no network,
no eval/exec/shell, read-only, stateless.

Verdicts: CLEAR (exit 0) / FLAGGED (1) / DRIFT (2) / ERROR (exit 3).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import unicodedata
from dataclasses import dataclass, field
from decimal import (
    Decimal,
    InvalidOperation,
    ROUND_HALF_UP,
    ROUND_HALF_EVEN,
    ROUND_HALF_DOWN,
    localcontext,
)

VERSION = "1.0.0"

EXIT_CLEAR, EXIT_FLAGGED, EXIT_DRIFT, EXIT_ERROR = 0, 1, 2, 3

# --------------------------------------------------------------------------
# Budgets (fail-closed; exceeding is CV-099, never silent truncation)
# --------------------------------------------------------------------------

MAX_ROWS_DEFAULT = 5000
MAX_CELL_BYTES_DEFAULT = 256
MAX_FILE_BYTES_DEFAULT = 2 * 1024 * 1024  # 2 MiB
MAX_DECIMALS_AFTER_SEP = 12       # more decimals than this after one sep -> unparseable
MAX_ABS_VALUE = Decimal("1e18")   # magnitude guard
MAX_EXPONENT_ABS = 18
MAX_WEIGHTS = 1000

ROUNDING_MODES = {
    "half-up": ROUND_HALF_UP,
    "half-even": ROUND_HALF_EVEN,
    "half-down": ROUND_HALF_DOWN,
}

# --------------------------------------------------------------------------
# Currency table: ISO code -> (symbol or "", minor units)
# Symbols map to exactly one default currency to stay unambiguous.
# --------------------------------------------------------------------------

CURRENCIES = {
    "USD": ("$", 2), "EUR": ("\u20ac", 2), "GBP": ("\u00a3", 2),
    "JPY": ("\u00a5", 0), "CNY": ("", 2), "INR": ("\u20b9", 2),
    "KRW": ("\u20a9", 0), "AUD": ("A$", 2), "CAD": ("C$", 2),
    "CHF": ("", 2), "NZD": ("NZ$", 2), "HKD": ("HK$", 2),
    "SGD": ("S$", 2), "SEK": ("", 2), "NOK": ("", 2),
    "DKK": ("", 2), "PLN": ("z\u0142", 2), "CZK": ("", 2),
    "HUF": ("", 2), "RON": ("", 2), "BGN": ("", 2),
    "TRY": ("\u20ba", 2), "RUB": ("\u20bd", 2), "UAH": ("", 2),
    "BRL": ("R$", 2), "MXN": ("", 2), "ARS": ("", 2),
    "CLP": ("", 0), "COP": ("", 2), "PEN": ("", 2),
    "THB": ("\u0e3f", 2), "IDR": ("", 2), "MYR": ("", 2),
    "PHP": ("\u20b1", 2), "VND": ("\u20ab", 0), "ZAR": ("", 2),
    "NGN": ("\u20a6", 2), "EGP": ("", 2), "KES": ("", 2),
    "MAD": ("", 2), "SAR": ("", 2), "AED": ("", 2),
    "QAR": ("", 2), "KWD": ("", 3), "BHD": ("", 3),
    "OMR": ("", 3), "TND": ("", 3), "JOD": ("", 3),
    "ILS": ("\u20aa", 2), "PKR": ("", 2), "BDT": ("", 2),
    "LKR": ("", 2), "NPR": ("", 2),
}

SYMBOL_TO_CODE = {}
for _code, (_sym, _mu) in CURRENCIES.items():
    if _sym:
        SYMBOL_TO_CODE[_sym] = _code
# longest symbols first when scanning ("NZ$" before "$")
SYMBOLS_BY_LENGTH = sorted(SYMBOL_TO_CODE, key=len, reverse=True)

_ISO_CODE_RE = re.compile(r"\b([A-Z]{3})\b")

# --------------------------------------------------------------------------
# Finding codes
# --------------------------------------------------------------------------

SEVERITY_FLAGGED = "FLAGGED"
SEVERITY_DRIFT = "DRIFT"

FINDING_SEVERITY = {
    "CV-001": SEVERITY_FLAGGED,  # line math: amount != qty * unit_price
    "CV-002": SEVERITY_FLAGGED,  # tax recomputation mismatch
    "CV-003": SEVERITY_DRIFT,    # percent column drift (escalates > 0.01)
    "CV-004": SEVERITY_DRIFT,    # float artifact (accepted as written)
    "CV-005": SEVERITY_FLAGGED,  # currencies mixed in a summed column
    "CV-006": SEVERITY_FLAGGED,  # separator ambiguity (fail-closed)
    "CV-007": SEVERITY_FLAGGED,  # duplicate line key
    "CV-008": SEVERITY_DRIFT,    # clean one-cent residue + balancing entry
    "CV-009": SEVERITY_FLAGGED,  # total/subtotal mismatch (not a cent)
    "CV-010": SEVERITY_FLAGGED,  # more decimals than the minor unit allows
    "CV-011": SEVERITY_DRIFT,    # card-like run masked in a label
    "CV-012": SEVERITY_FLAGGED,  # unparseable numeric value
    "CV-013": SEVERITY_FLAGGED,  # absurd magnitude, excluded from math
    "CV-099": SEVERITY_FLAGGED,  # budget exceeded (fail-closed)
}

# --------------------------------------------------------------------------
# Result containers
# --------------------------------------------------------------------------


@dataclass
class Evidence:
    """One evidence line: the receipt cites what was observed and why."""

    fact: str


@dataclass
class ParseResult:
    ok: bool
    value: Decimal | None
    currency: str | None
    kind: str            # decimal | thousands | integer | ambiguous | unparseable | absurd | empty
    readings: list = field(default_factory=list)      # for ambiguous: both strings
    evidence: list = field(default_factory=list)      # list[Evidence]
    error: str | None = None

    def add(self, fact: str) -> None:
        self.evidence.append(Evidence(fact))


@dataclass
class Finding:
    code: str
    severity: str
    where: str
    message: str
    evidence: list = field(default_factory=list)      # list[Evidence]


@dataclass
class AuditReport:
    verdict: str                     # CLEAR | FLAGGED | DRIFT | ERROR
    exit_code: int
    rows_seen: int = 0
    findings: list = field(default_factory=list)
    error: str | None = None

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def finalize(self) -> None:
        if self.error:
            self.verdict, self.exit_code = "ERROR", EXIT_ERROR
            return
        sevs = {f.severity for f in self.findings}
        if SEVERITY_FLAGGED in sevs:
            self.verdict, self.exit_code = "FLAGGED", EXIT_FLAGGED
        elif SEVERITY_DRIFT in sevs:
            self.verdict, self.exit_code = "DRIFT", EXIT_DRIFT
        else:
            self.verdict, self.exit_code = "CLEAR", EXIT_CLEAR


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _q(value: Decimal, dp: int, rounding: str) -> Decimal:
    """Quantize with a generous working context; raise InvalidOperation if
    the value cannot be represented at this many decimals."""
    with localcontext() as ctx:
        ctx.prec = 60
        exp = Decimal(1).scaleb(-dp)
        return value.quantize(exp, rounding=ROUNDING_MODES[rounding])


def _dp_of(value: Decimal) -> int:
    return max(0, -value.as_tuple().exponent)


def _sig_digits(text: str) -> int:
    """Count significant digits in a numeric-looking string."""
    digits = re.sub(r"[^0-9]", "", text.split("e")[0].split("E")[0])
    stripped = digits.lstrip("0")
    return len(stripped) if stripped else 1


_FLOAT_ARTIFACT_RE = re.compile(
    r"(?:\d\.\d*0000000[1-9]\d*|\d\.\d*9999999\d{2,})"
    r"|0\.300000000000000\d{2}|2\.675000000000000\d"
    r"|1\.000000000000000[2-9]"
)

_E_NOTATION_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?[eE][+-]?\d+$")


def is_float_artifact(raw: str) -> bool:
    """Heuristic for float contamination as-written: classic artifacts,
    long zero-nine runs, e-notation far from 1, or 15+ significant digits."""
    s = raw.strip()
    if not s:
        return False
    if _FLOAT_ARTIFACT_RE.search(s):
        return True
    if _E_NOTATION_RE.match(s):
        try:
            v = Decimal(s)
        except InvalidOperation:
            return False
        av = abs(v)
        if av != 0 and (av < Decimal("1e-6") or av >= Decimal("1e15")):
            return True
    digits = re.sub(r"[^0-9]", "", s.split("e")[0].split("E")[0])
    if _sig_digits(s) >= 15 and ("." in s or "e" in s.lower()):
        return True
    if re.search(r"\.\d{10,}$", s):
        return True
    return False


_CARD_RE = re.compile(r"(?<!\d)(\d{13,19})(?!\d)")


def mask_cards(text: str) -> tuple[str, int]:
    """Mask 13-19 digit runs. Returns (masked_text, count). Never echoes
    the raw run anywhere."""
    count = 0

    def repl(match: re.Match) -> str:
        nonlocal count
        count += 1
        run = match.group(1)
        return run[:4] + "****" + run[-4:] if len(run) > 8 else "****"

    return _CARD_RE.sub(repl, text), count


def _normalize_digits(s: str) -> tuple[str, list, str | None]:
    """Map Unicode decimal digits (Nd category) to ASCII and the common
    full-width separators (U+FF0E full stop, U+FF0C comma) to ASCII
    separators — both are common in CJK documents. Returns (normalized,
    notes, bad_char) where bad_char is a numeric-but-not-decimal-digit
    character (e.g. half fractions) that the caller must reject."""
    out = []
    notes = []
    bad_char = None
    separator_map = {"\uff0e": ".", "\uff0c": ","}
    for i, ch in enumerate(s):
        if ch.isascii():
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat == "Nd":
            digit = str(unicodedata.digit(ch))
            out.append(digit)
            notes.append(f"position {i + 1}: '{ch}' (U+{ord(ch):04X}) normalized to '{digit}'")
        elif ch in separator_map:
            repl = separator_map[ch]
            out.append(repl)
            notes.append(f"position {i + 1}: full-width separator '{ch}' (U+{ord(ch):04X}) "
                         f"normalized to '{repl}'")
        elif cat.startswith("N"):
            if bad_char is None:
                bad_char = ch
            out.append("?")
        else:
            out.append(ch)
    return "".join(out), notes, bad_char


# --------------------------------------------------------------------------
# Money string parsing
# --------------------------------------------------------------------------


@dataclass
class _Pre:
    sign: str
    body: str
    currency: str | None
    notes: list
    evidence: list


def _pre_scan(raw: str, currency_hint: str | None) -> ParseResult | _Pre:
    """Shared front half of parsing: digits, sign, currency detection.
    Returns _Pre on success or a failed ParseResult."""
    res_evidence: list[Evidence] = []
    s = raw.strip()
    if not s:
        return ParseResult(False, None, None, "empty", [], res_evidence, "empty input")

    norm, notes, bad_char = _normalize_digits(s)
    if bad_char is not None:
        return ParseResult(
            False, None, None, "unparseable", [], res_evidence,
            f"'{bad_char}' (U+{ord(bad_char):04X}) is numeric but not a decimal digit",
        )
    for n in notes:
        res_evidence.append(Evidence(n))
    s = norm

    # accounting negative: (123.45)
    sign = ""
    m = re.match(r"^\((.*)\)$", s.strip())
    if m:
        sign = "-"
        s = m.group(1).strip()
        res_evidence.append(Evidence("accounting negative: parentheses mean negative"))

    # currency: symbol scan (longest first), then ISO code token
    currency = None
    for sym in SYMBOLS_BY_LENGTH:
        idx = s.find(sym)
        if idx != -1:
            currency = SYMBOL_TO_CODE[sym]
            res_evidence.append(
                Evidence(f"currency symbol '{sym}' -> {currency} (removed)")
            )
            s = (s[:idx] + s[idx + len(sym):]).strip()
            break
    if currency is None:
        m = _ISO_CODE_RE.search(s)
        if m and m.group(1) in CURRENCIES:
            currency = m.group(1)
            s = (s[: m.start()] + s[m.end():]).strip()
            res_evidence.append(Evidence(f"currency code {currency} (removed)"))
        elif m:
            res_evidence.append(
                Evidence(f"token '{m.group(1)}' looks like a currency code but is unknown; treated as text")
            )

    if currency_hint and currency and currency_hint != currency:
        return ParseResult(
            False, None, currency, "unparseable", [], res_evidence,
            f"string carries {currency} but --currency hint says {currency_hint}",
        )
    if currency is None and currency_hint:
        currency = currency_hint
        res_evidence.append(Evidence(f"no currency in string; hint {currency_hint} applied"))

    # sign: leading or trailing minus
    if s.startswith("-"):
        sign = "-" if sign != "-" else ""
        s = s[1:].strip()
    elif s.startswith("+"):
        s = s[1:].strip()
    elif s.endswith("-"):
        sign = "-" if sign != "-" else ""
        s = s[:-1].strip()
        res_evidence.append(Evidence("trailing minus means negative"))
    if sign:
        res_evidence.append(Evidence("amount is negative"))

    # strip spaces (incl. NBSP variants) used as thousands grouping
    s2 = re.sub(r"[\s\u00a0\u202f]", "", s)
    if s2 != s:
        res_evidence.append(Evidence("spaces removed (grouping or padding)"))
    s = s2

    if not s:
        return ParseResult(False, None, currency, "unparseable", [], res_evidence,
                           "no digits after currency/sign extraction")

    if not re.fullmatch(r"[0-9.,]+", s):
        # scientific notation is legitimate in exported data: validate
        # strictly, then apply the magnitude guard
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?[eE][+\-]?[0-9]+", s):
            with localcontext() as ctx:
                ctx.prec = 80
                val = Decimal(s)
            return _finish_enotation(val, sign, currency, res_evidence)
        return ParseResult(False, None, currency, "unparseable", [], res_evidence,
                           f"unexpected characters in amount body: '{s}'")

    return _Pre(sign, s, currency, notes, res_evidence)


def _body_to_decimal(body: str, decimal_sep: str) -> Decimal:
    """Build a Decimal from a body whose decimal separator is '.' by
    replacing the given decimal separator and dropping thousands seps."""
    if decimal_sep == ",":
        cleaned = body.replace(".", "").replace(",", ".")
    else:
        cleaned = body.replace(",", "")
    with localcontext() as ctx:
        ctx.prec = 80
        return Decimal(cleaned)


def _finish_enotation(value: Decimal, sign: str, currency: str | None,
                      evidence: list) -> ParseResult:
    """Terminal path for scientific-notation inputs (same guards as finish)."""
    if sign == "-":
        value = -value
    evidence.append(Evidence("scientific notation accepted as written"))
    if currency:
        mu = CURRENCIES[currency][1]
        if _dp_of(abs(value)) > mu:
            evidence.append(Evidence(
                f"{currency} minor unit is {mu} decimal(s); value carries "
                f"{_dp_of(abs(value))} — CV-010 territory"))
    if abs(value) > MAX_ABS_VALUE or abs(value.as_tuple().exponent) > MAX_EXPONENT_ABS:
        return ParseResult(False, None, currency, "absurd", [], evidence,
                           f"magnitude beyond the ±1e18 working guard: {value}")
    return ParseResult(True, value, currency, "decimal", [], evidence, None)


def parse_money(raw: str, currency_hint: str | None = None) -> ParseResult:
    """Parse a money string with full separator evidence. Ambiguity never
    guesses: kind='ambiguous' with both readings is fail-closed."""
    pre = _pre_scan(raw, currency_hint)
    if isinstance(pre, ParseResult):
        return pre

    sign, body, currency = pre.sign, pre.body, pre.currency
    res = ParseResult(True, None, currency, "integer", [],
                      [Evidence(ev.fact) for ev in pre.evidence], None)

    dots = body.count(".")
    commas = body.count(",")

    def finish(value: Decimal, kind: str, sep_fact: str) -> ParseResult:
        res.value = value
        res.kind = kind
        res.add(sep_fact)
        if sign == "-":
            res.value = -res.value
        if currency:
            mu = CURRENCIES[currency][1]
            if _dp_of(abs(res.value)) > mu:
                res.add(
                    f"{currency} minor unit is {mu} decimal(s); value carries "
                    f"{_dp_of(abs(res.value))} — CV-010 territory"
                )
        if abs(res.value) > MAX_ABS_VALUE or abs(res.value.as_tuple().exponent) > MAX_EXPONENT_ABS:
            return ParseResult(
                False, None, currency, "absurd", [], res.evidence,
                f"magnitude beyond the ±1e18 working guard: {res.value}",
            )
        return res

    if dots == 0 and commas == 0:
        return finish(Decimal(body), "integer", "no separators; plain integer")

    if dots and commas:
        # rightmost separator is the decimal one (evidence-cited rule)
        last_dot, last_comma = body.rfind("."), body.rfind(",")
        dec = "." if last_dot > last_comma else ","
        thou = "," if dec == "." else "."
        groups = body.split(dec)
        dec_part = groups[-1]
        int_part = dec.join(groups[:-1]) if len(groups) > 2 else groups[0]
        ok_grouping = all(len(g) == 3 for g in int_part.split(thou)[1:]) and \
            1 <= len(int_part.split(thou)[0]) <= 3
        reading = _body_to_decimal(body, dec)
        res.readings = []
        if not ok_grouping:
            # irregular grouping: both readings possible
            alt = _body_to_decimal(body, thou)
            res.ok = False
            res.kind = "ambiguous"
            res.readings = [
                f"decimal='{dec}': {sign}{reading}",
                f"decimal='{thou}': {sign}{alt}",
            ]
            res.error = "irregular thousands grouping; both readings shown (fail-closed)"
            res.add(f"both '{dec}' and '{thou}' present; rightmost '{dec}' would be decimal")
            res.add(f"grouping '{int_part}' does not follow strict 3-digit groups")
            return res
        return finish(
            reading, "decimal",
            f"both separators present; rightmost '{dec}' is decimal, '{thou}' is thousands; "
            f"decimal part '{dec_part}'",
        )

    sep = "." if dots else ","
    count = dots + commas
    if count == 1:
        left, _, right = body.partition(sep)
        if len(right) == 0:
            res.ok = False
            res.kind = "unparseable"
            res.error = "trailing separator with no digits"
            return res
        if len(right) == 3:
            # Zero-minor-unit currencies (JPY, KRW, CLP, VND) make the
            # decimal reading structurally impossible (3 dp > 0 dp), so
            # the grouping reading is safe and cited; every other case
            # stays fail-closed ambiguous.
            if currency and CURRENCIES[currency][1] == 0:
                alt_val = _body_to_decimal(body, "." if sep == "," else ",")
                res.add(f"single '{sep}' followed by 3 digits; {currency} minor "
                        "unit is 0 so the decimal reading is impossible — "
                        "thousands separator")
                return finish(alt_val, "thousands",
                              f"'{sep}' treated as thousands grouping "
                              f"({currency} has no decimals)")
            alt_val = _body_to_decimal(body, "." if sep == "," else ",")
            main_val = _body_to_decimal(body, sep)
            res.ok = False
            res.kind = "ambiguous"
            res.readings = [
                f"decimal='{sep}': {sign}{main_val}",
                f"thousands='{sep}': {sign}{alt_val}",
            ]
            res.error = (
                f"single '{sep}' followed by exactly 3 digits: decimal or grouping? "
                "both readings shown (fail-closed)"
            )
            res.add(f"single '{sep}' followed by 3 digits — cannot decide without a hint")
            return res
        if len(right) > MAX_DECIMALS_AFTER_SEP:
            res.ok = False
            res.kind = "unparseable"
            res.error = f"{len(right)} decimals exceeds the {MAX_DECIMALS_AFTER_SEP}-decimal cap"
            return res
        val = _body_to_decimal(body, sep)
        return finish(
            val, "decimal",
            f"single '{sep}' followed by {len(right)} digit(s); treated as decimal separator",
        )

    # multiple occurrences of one separator: strict thousands grouping
    parts = body.split(sep)
    if all(len(p) == 3 for p in parts[1:]) and 1 <= len(parts[0]) <= 3:
        val = _body_to_decimal(body, "." if sep == "," else ",")
        return finish(
            val, "thousands",
            f"'{sep}' appears {count} times with strict 3-digit groups; thousands separator",
        )
    res.ok = False
    res.kind = "unparseable"
    res.error = f"irregular grouping with '{sep}': '{body}'"
    return res


# --------------------------------------------------------------------------
# Calc operations — every op returns a receipt
# --------------------------------------------------------------------------


@dataclass
class Receipt:
    op: str
    inputs: dict
    policy: dict
    exact: str | None
    result: list            # list of result figures (strings), or single-item list
    lines: list             # human receipt lines
    note: str | None = None


def _policy(currency: str | None, dp: int | None, rounding: str) -> dict:
    if currency:
        mu = CURRENCIES[currency][1]
        return {
            "rounding": rounding,
            "dp": mu,
            "currency": currency,
            "minor_units": mu,
            "basis": f"{currency} minor unit is {mu} decimal(s)",
        }
    return {
        "rounding": rounding,
        "dp": dp if dp is not None else 2,
        "currency": None,
        "minor_units": None,
        "basis": "no currency given; default 2 decimals" if dp is None else f"--dp {dp} override",
    }


def _money_list(raw: str, currency_hint: str | None) -> tuple[list[Decimal], list[str], str | None]:
    """Parse a SEMICOLON-separated list of money strings. The semicolon is
    the list separator so commas inside items stay available for thousands
    grouping ("1,234.56;50.00"). Raises ValueError on any bad item."""
    values, facts, currencies = [], [], set()
    for token in raw.split(";"):
        token = token.strip()
        if not token:
            continue
        r = parse_money(token, currency_hint)
        if not r.ok:
            raise ValueError(f"cannot parse '{token}': {r.error}")
        for ev in r.evidence:
            facts.append(f"'{token}': {ev.fact}")
        values.append(r.value)
        if r.currency:
            currencies.add(r.currency)
    if len(currencies) > 1:
        raise ValueError(
            "mixed currencies in one sum (" + ", ".join(sorted(currencies)) + ") — "
            "convert first with explicit rates; centverdict never invents FX"
        )
    return values, facts, (currencies.pop() if currencies else None)


def op_sum(raw_items: str, currency_hint: str | None, rounding: str, dp: int | None) -> Receipt:
    values, facts, currency = _money_list(raw_items, currency_hint)
    if not values:
        raise ValueError("no values to sum")
    pol = _policy(currency, dp, rounding)
    with localcontext() as ctx:
        ctx.prec = 60
        exact = sum(values, Decimal(0))
    final = _q(exact, pol["dp"], rounding)
    lines = [f"exact sum: {exact}"] + facts
    lines.append(f"policy: {pol['rounding']}, {pol['dp']} dp — {pol['basis']}")
    lines.append(f"final: {final}")
    return Receipt("sum", {"items": raw_items}, pol, str(exact), [str(final)], lines)


def op_mul(qty_raw: str, price_raw: str, currency_hint: str | None,
           rounding: str, dp: int | None) -> Receipt:
    q = parse_money(qty_raw, None)
    p = parse_money(price_raw, currency_hint)
    if not q.ok:
        raise ValueError(f"quantity '{qty_raw}': {q.error}")
    if not p.ok:
        raise ValueError(f"unit price '{price_raw}': {p.error}")
    pol = _policy(p.currency, dp, rounding)
    with localcontext() as ctx:
        ctx.prec = 60
        exact = q.value * p.value
    final = _q(exact, pol["dp"], rounding)
    lines = [
        f"quantity: {q.value} (exact decimal)",
        f"unit price: {p.value}" + (f" [{p.currency}]" if p.currency else ""),
        f"exact product: {exact}",
        f"policy: {pol['rounding']}, {pol['dp']} dp — {pol['basis']}",
        f"final: {final}",
    ]
    return Receipt("mul", {"qty": qty_raw, "unit_price": price_raw}, pol,
                   str(exact), [str(final)], lines)


def op_pct(rate_raw: str, base_raw: str, currency_hint: str | None,
           rounding: str, dp: int | None) -> Receipt:
    rate = parse_money(rate_raw, None)
    base = parse_money(base_raw, currency_hint)
    if not rate.ok:
        raise ValueError(f"rate '{rate_raw}': {rate.error}")
    if not base.ok:
        raise ValueError(f"base '{base_raw}': {base.error}")
    pol = _policy(base.currency, dp, rounding)
    with localcontext() as ctx:
        ctx.prec = 60
        exact = base.value * rate.value / Decimal(100)
    final = _q(exact, pol["dp"], rounding)
    lines = [
        f"rate: {rate.value}% of base {base.value}",
        f"exact: {exact}",
        f"policy: {pol['rounding']}, {pol['dp']} dp — {pol['basis']}",
        f"final: {final}",
    ]
    return Receipt("pct", {"rate": rate_raw, "base": base_raw}, pol,
                   str(exact), [str(final)], lines)


def _largest_remainder(total: Decimal, weights: list[Decimal], dp: int,
                       rounding: str) -> tuple[list[Decimal], list[str]]:
    """Split total across weights with the largest-remainder method:
    floor every share, hand the residual units out by largest remainder,
    stable tie-break by index. Sum of parts == total exactly. Requires
    total >= 0 and weights >= 0."""
    if total < 0:
        raise ValueError("largest-remainder split requires a non-negative total")
    if any(w < 0 for w in weights):
        raise ValueError("weights must be non-negative")
    if sum(weights, Decimal(0)) == 0:
        raise ValueError("weights must not all be zero")
    scale = Decimal(10) ** dp
    with localcontext() as ctx:
        ctx.prec = 60
        exact_shares = [total * w / sum(weights, Decimal(0)) for w in weights]
        step = Decimal(1).scaleb(-dp)
        floored = [((s * scale).to_integral_value(rounding="ROUND_FLOOR") / scale
                    ).quantize(step) for s in exact_shares]
        remainders = [exact - f for exact, f in zip(exact_shares, floored)]
        residual = total - sum(floored, Decimal(0))
        residual_units = int((residual * scale).to_integral_value(rounding="ROUND_HALF_UP"))
        order = sorted(range(len(weights)), key=lambda i: (-remainders[i], i))
        parts = list(floored)
        for i in order[:residual_units]:
            parts[i] += step
        if sum(parts, Decimal(0)) != total:
            raise RuntimeError("split invariant violated — refusing to emit")
        lines = [
            f"exact shares: {[str(s) for s in exact_shares]}",
            f"floored: {[str(f) for f in floored]}; residual units to hand out: {residual_units}",
            f"largest-remainder order: {[i + 1 for i in order[:residual_units]]}",
            f"parts: {[str(p) for p in parts]}; sum == {total} exactly (invariant proven)",
        ]
        return parts, lines


def op_split(total_raw: str, n_raw: str, currency_hint: str | None,
             rounding: str, dp: int | None) -> Receipt:
    total = parse_money(total_raw, currency_hint)
    if not total.ok:
        raise ValueError(f"total '{total_raw}': {total.error}")
    try:
        n = int(n_raw)
    except ValueError:
        raise ValueError(f"number of ways '{n_raw}' is not an integer")
    if n < 1 or n > MAX_WEIGHTS:
        raise ValueError(f"ways must be 1..{MAX_WEIGHTS}")
    pol = _policy(total.currency, dp, rounding)
    weights = [Decimal(1)] * n
    parts, lines = _largest_remainder(total.value, weights, pol["dp"], rounding)
    return Receipt("split", {"total": total_raw, "ways": n_raw}, pol,
                   None, [str(p) for p in parts], lines,
                   note="largest-remainder split; no cent lost, sum proven")


def op_prorate(amount_raw: str, weights_raw: str, currency_hint: str | None,
               rounding: str, dp: int | None) -> Receipt:
    amount = parse_money(amount_raw, currency_hint)
    if not amount.ok:
        raise ValueError(f"amount '{amount_raw}': {amount.error}")
    weights, wfacts, _ = _money_list(weights_raw, None)
    if len(weights) < 2:
        raise ValueError("prorate needs at least two weights")
    if len(weights) > MAX_WEIGHTS:
        raise ValueError(f"at most {MAX_WEIGHTS} weights")
    pol = _policy(amount.currency, dp, rounding)
    parts, lines = _largest_remainder(amount.value, weights, pol["dp"], rounding)
    lines = wfacts + lines
    return Receipt("prorate", {"amount": amount_raw, "weights": weights_raw}, pol,
                   None, [str(p) for p in parts], lines,
                   note="largest-remainder proration; sum proven")


def op_tax(subtotal_raw: str, rate_raw: str, base: str, currency_hint: str | None,
           rounding: str, dp: int | None) -> Receipt:
    amount = parse_money(subtotal_raw, currency_hint)
    if not amount.ok:
        raise ValueError(f"amount '{subtotal_raw}': {amount.error}")
    rate = parse_money(rate_raw, None)
    if not rate.ok:
        raise ValueError(f"rate '{rate_raw}': {rate.error}")
    if base not in ("exclusive", "inclusive"):
        raise ValueError("base must be 'exclusive' or 'inclusive'")
    pol = _policy(amount.currency, dp, rounding)
    with localcontext() as ctx:
        ctx.prec = 60
        if base == "exclusive":
            tax = _q(amount.value * rate.value / Decimal(100), pol["dp"], rounding)
            gross = _q(amount.value + tax, pol["dp"], rounding)
            lines = [
                f"base=EXCLUSIVE: tax computed on the net amount {amount.value}",
                f"tax = round({amount.value} * {rate.value} / 100) = {tax}",
                f"gross = {amount.value} + {tax} = {gross}",
            ]
            result = {"net": str(amount.value), "tax": str(tax), "gross": str(gross)}
            exact = str(amount.value * rate.value / Decimal(100))
        else:
            tax = _q(amount.value * rate.value / (Decimal(100) + rate.value),
                     pol["dp"], rounding)
            net = _q(amount.value - tax, pol["dp"], rounding)
            lines = [
                f"base=INCLUSIVE: the quoted {amount.value} already contains tax",
                f"tax = round({amount.value} * {rate.value} / (100 + {rate.value})) = {tax}",
                f"net = {amount.value} - {tax} = {net}",
            ]
            result = {"gross": str(amount.value), "tax": str(tax), "net": str(net)}
            exact = str(amount.value * rate.value / (Decimal(100) + rate.value))
    lines.append(f"policy: {pol['rounding']}, {pol['dp']} dp — {pol['basis']}")
    return Receipt("tax", {"amount": subtotal_raw, "rate": rate_raw, "base": base},
                   pol, exact, [json.dumps(result)], lines)


def op_discount(price_raw: str, pct_raw: str, currency_hint: str | None,
                rounding: str, dp: int | None) -> Receipt:
    price = parse_money(price_raw, currency_hint)
    if not price.ok:
        raise ValueError(f"price '{price_raw}': {price.error}")
    pct = parse_money(pct_raw, None)
    if not pct.ok:
        raise ValueError(f"percent '{pct_raw}': {pct.error}")
    if pct.value < 0 or pct.value > 100:
        raise ValueError("discount percent must be within 0..100")
    pol = _policy(price.currency, dp, rounding)
    with localcontext() as ctx:
        ctx.prec = 60
        exact = price.value * (Decimal(100) - pct.value) / Decimal(100)
    final = _q(exact, pol["dp"], rounding)
    lines = [
        f"{pct.value}% off {price.value}",
        f"exact: {exact}",
        f"policy: {pol['rounding']}, {pol['dp']} dp — {pol['basis']}",
        f"final: {final}",
    ]
    return Receipt("discount", {"price": price_raw, "percent": pct_raw}, pol,
                   str(exact), [str(final)], lines)


CALC_OPS = {
    "sum": lambda a, cur, r, dp: op_sum(a[0], cur, r, dp),
    "mul": lambda a, cur, r, dp: op_mul(a[0], a[1], cur, r, dp),
    "pct": lambda a, cur, r, dp: op_pct(a[0], a[1], cur, r, dp),
    "split": lambda a, cur, r, dp: op_split(a[0], a[1], cur, r, dp),
    "prorate": lambda a, cur, r, dp: op_prorate(a[0], a[1], cur, r, dp),
    "tax": lambda a, cur, r, dp: op_tax(a[0], a[1], a[2] if len(a) > 2 else "exclusive", cur, r, dp),
    "discount": lambda a, cur, r, dp: op_discount(a[0], a[1], cur, r, dp),
}

CALC_ARG_COUNTS = {"sum": 1, "mul": 2, "pct": 2, "split": 2, "prorate": 2, "tax": (2, 3), "discount": 2}


# --------------------------------------------------------------------------
# Table reading (csv / json / jsonl / markdown auto-detect)
# --------------------------------------------------------------------------


class BudgetExceeded(Exception):
    def __init__(self, what: str):
        super().__init__(what)
        self.what = what


def _cell_guard(cell: str, max_cell: int) -> str:
    if cell is None:
        return ""
    if len(cell.encode("utf-8", "replace")) > max_cell:
        raise BudgetExceeded(f"cell exceeds --max-cell-bytes ({max_cell}): {len(cell)} chars")
    return cell


def detect_format(data: bytes) -> str:
    head = data[:512].lstrip()
    if not head:
        return "csv"
    if head[:1] in (b"{", b"["):
        return "json"
    first = data.split(b"\n", 1)[0].lstrip()
    if first.startswith(b"|"):
        return "md"
    return "csv"


def _read_json_table(stripped: str, max_cell: int) -> tuple[list[list[str]], str]:
    """JSON array of objects, or object with 'rows' + sibling stated keys
    (total/subtotal/tax). Stated figures become footer rows labeled by key
    so the audit's footer detection picks them up as stated, not line items."""
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON: {exc} at line {exc.lineno} col {exc.colno}")
    stated: dict[str, str] = {}
    if isinstance(doc, list):
        rows_raw = doc
    elif isinstance(doc, dict) and "rows" in doc:
        rows_raw = doc["rows"]
        for k in ("subtotal", "tax", "total"):
            if k in doc and not isinstance(doc[k], (dict, list)):
                stated[k] = str(doc[k])
    else:
        raise ValueError("JSON must be an array of objects or an object with a "
                         "'rows' array (sibling total/subtotal/tax become stated figures)")
    if not isinstance(rows_raw, list) or not all(isinstance(r, dict) for r in rows_raw):
        raise ValueError("'rows' must be an array of objects")
    headers = sorted({k for r in rows_raw for k in r})
    out: list[list[str]] = [headers]
    for r in rows_raw:
        out.append([_cell_guard(str(r.get(h, "")) if not isinstance(r.get(h), (dict, list))
                                else json.dumps(r.get(h)), max_cell) for h in headers])
    for key, val in stated.items():
        row = [""] * max(len(headers), 2)
        row[0] = key
        row[1] = _cell_guard(val, max_cell)
        out.append(row)
    return out, "json"


def read_table(data: bytes, fmt: str, max_cell: int) -> tuple[list[list[str]], str]:
    """Return (rows, format-used). Rows are lists of string cells."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"not valid UTF-8: {exc}")
    if fmt == "json":
        stripped = text.strip()
        if not stripped:
            raise ValueError("empty JSON document")
        try:
            return _read_json_table(stripped, max_cell)
        except ValueError as exc:
            # several JSON objects, one per line: that is JSONL — retry
            if "Extra data" in str(exc):
                return read_table(data, "jsonl", max_cell)
            raise
    if fmt == "md":
        rows = []
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("|"):
                continue
            cells = [c.strip() for c in line.strip("|").split("|")]
            rows.append([_cell_guard(c, max_cell) for c in cells])
        # drop separator rows like | --- | :---: |
        def is_sep(r):
            return all(re.fullmatch(r":?-{2,}:?", c or "---") for c in r) and len(r) >= 1
        rows = [r for r in rows if not is_sep(r)]
        return rows, "md"
    if fmt == "jsonl":
        rows = []
        headers: list[str] = []
        for lineno, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSONL at line {lineno}: {exc}")
            if not isinstance(obj, dict):
                raise ValueError(f"JSONL line {lineno} is not an object")
            for k in obj:
                if k not in headers:
                    headers.append(k)
            rows.append([str(obj.get(h, "")) if not isinstance(obj.get(h), (dict, list))
                         else json.dumps(obj.get(h)) for h in headers])
        # backfill earlier rows that missed later keys, then prepend the
        # header row so audit_table's header handling stays uniform
        fixed = []
        for r in rows:
            r = list(r) + [""] * (len(headers) - len(r))
            fixed.append(r)
        return [headers] + fixed, "jsonl"
    # csv
    reader = csv.reader(io.StringIO(text))
    rows = []
    for row in reader:
        rows.append([_cell_guard(c, max_cell) for c in row])
    return rows, "csv"


# --------------------------------------------------------------------------
# Column mapping
# --------------------------------------------------------------------------

ROLE_HEADERS = {
    "LINE_ID": {"id", "line", "line_id", "lineid", "item_id", "itemid", "sku", "no", "item_no", "#"},
    "LABEL": {"label", "description", "desc", "item", "item_name", "name", "memo", "note", "details", "particulars"},
    "QTY": {"qty", "quantity", "units", "count", "pieces", "hours"},
    "UNIT_PRICE": {"unit_price", "unitprice", "unit", "price", "unit_cost", "cost_per_unit", "per_unit"},
    "AMOUNT": {"amount", "line_total", "linetotal", "line_amount", "extended", "extended_price", "charge", "cost", "lineamount"},
    "TAX": {"tax", "vat", "gst", "sales_tax", "tax_amount"},
    "TAX_RATE": {"tax_rate", "taxrate", "vat_rate", "vat%", "gst_rate", "tax_percent", "tax%"},
    "SUBTOTAL": {"subtotal", "sub_total", "net", "net_amount"},
    "TOTAL": {"total", "grand_total", "grandtotal", "total_due", "invoice_total", "gross_total", "amount_due", "sum"},
    "CURRENCY": {"currency", "curr", "ccy", "currency_code"},
    "PCT": {"pct", "percent", "percentage", "share", "weight%", "allocation%", "split%", "share%"},
}

AMBIGUOUS_HEADERS = {"rate"}  # could be unit price or tax rate -> never guessed


def map_columns(headers: list[str], user_map: dict[str, str] | None) -> tuple[dict[str, int], list[str]]:
    """Map roles to column indexes. Returns (role->idx, notes)."""
    mapping: dict[str, int] = {}
    notes: list[str] = []
    norm = [re.sub(r"[\s-]+", "_", h.strip().lower()) for h in headers]
    for role, names in ROLE_HEADERS.items():
        for i, h in enumerate(norm):
            if h in names and role not in mapping:
                if any(h in ROLE_HEADERS[r2] for r2 in ROLE_HEADERS if r2 != role):
                    continue
                mapping[role] = i
    for h in norm:
        if h in AMBIGUOUS_HEADERS:
            notes.append(f"header '{h}' is ambiguous (unit price vs tax rate); "
                         "left unmapped — use --map if needed")
    if user_map:
        for role, col in user_map.items():
            role = role.strip().upper()
            if role not in ROLE_HEADERS:
                notes.append(f"--map role '{role}' is unknown; known roles: "
                             + ", ".join(sorted(ROLE_HEADERS)))
                continue
            try:
                idx = int(col)
            except ValueError:
                idx = norm.index(col.strip().lower()) if col.strip().lower() in norm else -1
                if idx == -1:
                    notes.append(f"--map: column '{col}' not found")
                    continue
            if not (0 <= idx < len(headers)):
                notes.append(f"--map: column index {idx} out of range")
                continue
            mapping[role] = idx
            notes.append(f"--map override: {role} <- column {idx} ('{headers[idx]}')")
    return mapping, notes


# --------------------------------------------------------------------------
# The audit engine
# --------------------------------------------------------------------------

TOTAL_LABEL_RE = re.compile(r"^(grand\s+)?total$", re.I)
SUBTOTAL_LABEL_RE = re.compile(r"^sub[\s_-]?total$", re.I)
TAX_LABEL_RE = re.compile(r"^(tax|vat|gst|sales[\s_-]?tax)$", re.I)


@dataclass
class AuditOptions:
    fmt: str = "auto"
    currency_hint: str | None = None
    rounding: str = "half-up"
    dp: int | None = None
    user_map: dict[str, str] | None = None
    max_rows: int = MAX_ROWS_DEFAULT
    max_cell: int = MAX_CELL_BYTES_DEFAULT
    header: bool = True


def audit_table(rows: list[list[str]], opts: AuditOptions) -> AuditReport:
    """Run all checks over raw table rows; produce findings and verdict."""
    report = AuditReport("CLEAR", EXIT_CLEAR)

    if not rows:
        report.error = "empty table: an audit must see rows before it can clear anything"
        report.finalize()
        return report

    if opts.header:
        headers, body = rows[0], rows[1:]
    else:
        headers = [f"col{i + 1}" for i in range(max(len(r) for r in rows))]
        body = rows
    body = [r for r in body if any(c.strip() for c in r)]
    report.rows_seen = len(body)

    if not body:
        report.error = "header-only table: no data rows to audit"
        report.finalize()
        return report

    if len(body) > opts.max_rows:
        f = Finding("CV-099", SEVERITY_FLAGGED, "table",
                    f"{len(body)} data rows exceed --max-rows {opts.max_rows}; fail-closed",
                    [Evidence("budget exceeded; refusing partial audit")])
        report.add(f)
        report.finalize()
        return report

    mapping, notes = map_columns(headers, opts.user_map)
    for n in notes:
        report.add(Finding("CV-000", SEVERITY_DRIFT, "mapping", n, []))
    # CV-000 is informational; strip it from severity calculus by re-tagging
    for f in report.findings:
        if f.code == "CV-000":
            f.code, f.severity = "NOTE", "INFO"

    col = lambda role: mapping.get(role)

    # --- footer rows: stated figures (label Total/Subtotal/Tax, no full
    #     qty+unit_price+amount triple). When no LABEL column is mapped,
    #     the first cell acts as the label (JSON stated rows rely on this).
    stated = {}
    line_rows = []
    for ridx, row in enumerate(body):

        def _cell(role: str, _row=row) -> str:
            i = col(role)
            if i is None or i >= len(_row):
                return ""
            return _row[i].strip()

        label = _cell("LABEL")
        if not label and col("LABEL") is None:
            label = row[0].strip() if row else ""
        full_line = bool(_cell("QTY")) and bool(_cell("UNIT_PRICE")) and bool(_cell("AMOUNT"))
        is_stated_label = bool(
            TOTAL_LABEL_RE.match(label) or SUBTOTAL_LABEL_RE.match(label)
            or TAX_LABEL_RE.match(label))
        if label and is_stated_label and not full_line:
            money = None
            for role in ("TOTAL", "SUBTOTAL", "TAX"):
                c = _cell(role)
                if c:
                    money = (role, c)
                    break
            if money is None and len(row) > 1:
                # label in first col, figure in the next non-empty cell
                for c in row[1:]:
                    if c.strip():
                        cand = parse_money(c, opts.currency_hint)
                        if cand.ok:
                            money = ("?", c.strip())
                            break
            if money is None:
                line_rows.append((ridx + 2, row))
                continue
            if TOTAL_LABEL_RE.match(label):
                stated["total"] = (money[1], ridx + 2)
            elif SUBTOTAL_LABEL_RE.match(label):
                stated["subtotal"] = (money[1], ridx + 2)
            elif TAX_LABEL_RE.match(label):
                stated["tax"] = (money[1], ridx + 2)
            else:
                line_rows.append((ridx + 2, row))
        else:
            line_rows.append((ridx + 2, row))

    # --- per-row checks
    amounts: list[tuple[int, Decimal, str | None]] = []
    currencies_seen: dict[str, int] = {}
    tax_rate_seen: tuple[str, int] | None = None
    seen_ids: dict[str, int] = {}

    for ridx, row in line_rows:

        def cell(role: str) -> str:
            i = col(role)
            if i is None or i >= len(row):
                return ""
            return row[i].strip()

        label = cell("LABEL")
        if label:
            masked, count = mask_cards(label)
            if count:
                report.add(Finding(
                    "CV-011", SEVERITY_DRIFT, f"row {ridx} label",
                    f"{count} card-like digit run(s) masked; raw never echoed",
                    [Evidence(f"masked label: '{masked}'"),
                     Evidence("13-19 consecutive digits match card-number shape")]))
            li = col("LABEL")
            if li is not None and li < len(row):
                row[li] = masked

        # duplicate line id
        lid = cell("LINE_ID")
        if lid:
            if lid in seen_ids:
                report.add(Finding(
                    "CV-007", SEVERITY_FLAGGED, f"row {ridx} line_id",
                    f"line id '{lid}' already seen on row {seen_ids[lid]}",
                    [Evidence(f"first occurrence: row {seen_ids[lid]}")]))
            else:
                seen_ids[lid] = ridx

        # currency cell
        cur_cell = cell("CURRENCY")
        row_currency = opts.currency_hint
        if cur_cell:
            m = _ISO_CODE_RE.search(cur_cell.upper())
            if m and m.group(1) in CURRENCIES:
                row_currency = m.group(1)
                currencies_seen[row_currency] = currencies_seen.get(row_currency, 0) + 1

        # tax rate capture
        tr = cell("TAX_RATE")
        if tr and tax_rate_seen is None:
            r = parse_money(tr, None)
            if r.ok:
                tax_rate_seen = (tr, ridx)

        # money cells of interest
        money_cells = []
        for role in ("AMOUNT", "UNIT_PRICE", "TAX", "SUBTOTAL", "TOTAL"):
            c = cell(role)
            if c:
                money_cells.append((role, c))

        for role, raw in money_cells:
            # float artifact
            artifact_here = is_float_artifact(raw)
            if artifact_here:
                report.add(Finding(
                    "CV-004", SEVERITY_DRIFT, f"row {ridx} {role}",
                    f"float artifact in '{raw}' — accepted as written, flagged as contamination",
                    [Evidence("matches artifact shapes: long zero/nine runs, e-notation, "
                              "or 15+ significant digits")]))
            r = parse_money(raw, row_currency or opts.currency_hint)
            if not r.ok:
                if r.kind == "ambiguous":
                    report.add(Finding(
                        "CV-006", SEVERITY_FLAGGED, f"row {ridx} {role}",
                        f"ambiguous money value '{raw}': {r.error}",
                        [Evidence(read) for read in r.readings] + [Evidence("fail-closed: no guess")]))
                    continue
                if r.kind == "absurd":
                    report.add(Finding(
                        "CV-013", SEVERITY_FLAGGED, f"row {ridx} {role}",
                        f"absurd magnitude in '{raw}': {r.error}",
                        [Evidence("value excluded from all arithmetic")]))
                    continue
                if artifact_here:
                    # CV-004 already cites the contamination; the value stays
                    # excluded from arithmetic without a second FLAGGED code
                    report.findings[-1].evidence.append(
                        Evidence("value excluded from arithmetic "
                                 f"({r.error})"))
                    continue
                report.add(Finding(
                    "CV-012", SEVERITY_FLAGGED, f"row {ridx} {role}",
                    f"unparseable money value '{raw}': {r.error}",
                    [Evidence(f"underlying reason: {r.error}")]))
                continue
            if r.currency:
                currencies_seen[r.currency] = currencies_seen.get(r.currency, 0) + 1
            if r.currency and r.value is not None and \
                    _dp_of(abs(r.value)) > CURRENCIES[r.currency][1]:
                report.add(Finding(
                    "CV-010", SEVERITY_FLAGGED, f"row {ridx} {role}",
                    f"'{raw}' carries {_dp_of(abs(r.value))} decimals, more than "
                    f"{r.currency}'s minor unit allows "
                    f"({CURRENCIES[r.currency][1]})",
                    [Evidence(f"parsed value: {r.value} [{r.currency}]")]))
            if role == "AMOUNT" and r.ok:
                amounts.append((ridx, r.value, r.currency))

        # line math: amount == qty * unit_price
        qty_s, price_s, amount_s = cell("QTY"), cell("UNIT_PRICE"), cell("AMOUNT")
        if qty_s and price_s and amount_s:
            q = parse_money(qty_s, None)
            p = parse_money(price_s, row_currency or opts.currency_hint)
            a = parse_money(amount_s, row_currency or opts.currency_hint)
            if q.ok and p.ok and a.ok and a.kind in ("decimal", "integer", "thousands"):
                with localcontext() as ctx:
                    ctx.prec = 60
                    exact = q.value * p.value
                amu = CURRENCIES[a.currency][1] if a.currency else 2
                doc_rounded_ok = _q(exact, amu, opts.rounding) == a.value
                if exact != a.value and not doc_rounded_ok:
                    report.add(Finding(
                        "CV-001", SEVERITY_FLAGGED, f"row {ridx} line math",
                        f"amount {a.value} != qty {q.value} * unit_price {p.value} "
                        f"(exact {exact})",
                        [Evidence(f"recomputation: {q.value} * {p.value} = {exact}"),
                         Evidence(f"stated: {a.value}"),
                         Evidence("passes only when the amount equals the exact product, "
                                  "or the product rounded to the currency minor unit")]))

    # --- currency mix
    if len(currencies_seen) > 1:
        report.add(Finding(
            "CV-005", SEVERITY_FLAGGED, "currency column",
            f"{len(currencies_seen)} currencies in one table: "
            + ", ".join(sorted(currencies_seen)),
            [Evidence("summing across currencies is refused; convert first with explicit rates")]))

    # --- percent column
    if col("PCT") is not None:
        pcts = []
        for ridx, row in line_rows:
            i = col("PCT")
            if i < len(row) and row[i].strip():
                r = parse_money(row[i].strip(), None)
                if r.ok:
                    pcts.append((ridx, r.value))
                else:
                    report.add(Finding(
                        "CV-012", SEVERITY_FLAGGED, f"row {ridx} pct",
                        f"unparseable percentage '{row[i].strip()}': {r.error}", []))
        if pcts:
            with localcontext() as ctx:
                ctx.prec = 60
                psum = sum(p for _, p in pcts)
            drift = psum - Decimal(100)
            if drift != 0:
                sev = SEVERITY_DRIFT if abs(drift) <= Decimal("0.01") else SEVERITY_FLAGGED
                report.add(Finding(
                    "CV-003", sev, "pct column",
                    f"percentage column sums to {psum}, not 100 (drift {drift:+.4f}pp)",
                    [Evidence(
                        f"{len(pcts)} percentage rows: "
                        + ", ".join(f"row {ri}: {pv}" for ri, pv in pcts[:12])
                        + (" ..." if len(pcts) > 12 else "")),
                     Evidence("pure rounding residue <= 0.01pp is DRIFT; a wider gap "
                              "means a share is actually missing")]))

    # --- totals
    def stated_value(key):
        if key not in stated:
            return None, None
        raw, ridx = stated[key]
        r = parse_money(raw, opts.currency_hint)
        if not r.ok:
            report.add(Finding(
                "CV-012", SEVERITY_FLAGGED, f"row {ridx} stated {key}",
                f"stated {key} '{raw}' is unparseable: {r.error}", []))
            return None, ridx
        return r.value, ridx

    st_total, t_ridx = stated_value("total")
    st_subtotal, s_ridx = stated_value("subtotal")
    st_tax, x_ridx = stated_value("tax")

    # minor-unit resolution: from the amounts' single currency, else the hint,
    # else the 2-dp default (documented fallback)
    currs = {c for _, _, c in amounts if c}
    if len(currs) == 1:
        mu = CURRENCIES[currs.pop()][1]
    elif opts.currency_hint in CURRENCIES:
        mu = CURRENCIES[opts.currency_hint][1]
    else:
        mu = 2
    residue_unit = Decimal(1).scaleb(-mu)

    if amounts:
        with localcontext() as ctx:
            ctx.prec = 60
            line_sum = sum(v for _, v, _ in amounts)
        if st_subtotal is not None:
            diff = line_sum - st_subtotal
            if diff == 0:
                pass
            elif abs(diff) == residue_unit:
                report.add(Finding(
                    "CV-008", SEVERITY_DRIFT, f"stated subtotal (row {s_ridx})",
                    f"line items sum to {line_sum}, stated subtotal {st_subtotal}: "
                    f"clean one-unit residue",
                    [Evidence(f"sum of {len(amounts)} line amounts: {line_sum}"),
                     Evidence(f"stated: {st_subtotal}"),
                     Evidence(f"balancing entry: {'+' if diff < 0 else '-'}"
                              f"{abs(diff)} on any one line clears the ledger")]))
            else:
                report.add(Finding(
                    "CV-009", SEVERITY_FLAGGED, f"stated subtotal (row {s_ridx})",
                    f"line items sum to {line_sum}, stated subtotal {st_subtotal}: "
                    f"gap {diff} is not a rounding residue",
                    [Evidence(f"sum of {len(amounts)} line amounts: {line_sum}"),
                     Evidence(f"stated: {st_subtotal}")]))
        if st_total is not None:
            expected = st_subtotal if st_subtotal is not None else line_sum
            if st_tax is not None:
                expected = expected + st_tax
            diff = expected - st_total
            if diff != 0:
                if abs(diff) == residue_unit and st_tax is None:
                    report.add(Finding(
                        "CV-008", SEVERITY_DRIFT, f"stated total (row {t_ridx})",
                        f"expected {expected}, stated total {st_total}: one-unit residue",
                        [Evidence(f"balancing entry: {'+' if diff < 0 else '-'}{abs(diff)}")]))
                else:
                    report.add(Finding(
                        "CV-009", SEVERITY_FLAGGED, f"stated total (row {t_ridx})",
                        f"expected {expected} ("
                        + (f"subtotal {st_subtotal} + tax {st_tax}" if st_tax is not None
                           else f"line sum {line_sum}")
                        + f"), stated total {st_total}: gap {diff}",
                        [Evidence("expected = subtotal + stated tax when both present"),
                         Evidence(f"gap: {diff}")]))

    # tax recomputation (independent of line amounts; needs subtotal + rate)
    if st_tax is not None and tax_rate_seen is not None and st_subtotal is not None:
        rate_raw, rate_row = tax_rate_seen
        r = parse_money(rate_raw, None)
        if r.ok:
            with localcontext() as ctx:
                ctx.prec = 60
                expected_tax = _q(st_subtotal * r.value / Decimal(100), mu, opts.rounding)
            if expected_tax != st_tax:
                report.add(Finding(
                    "CV-002", SEVERITY_FLAGGED, f"stated tax (row {x_ridx})",
                    f"stated tax {st_tax} != {st_subtotal} * {r.value}% rounded "
                    f"= {expected_tax} (base SUBTOTAL, rate from row {rate_row})",
                    [Evidence(f"recomputation: {st_subtotal} * {r.value} / 100 "
                              f"-> {expected_tax} at {mu} dp"),
                     Evidence(f"stated: {st_tax}")]))

    report.finalize()
    return report


def audit_file(path: str, opts: AuditOptions) -> AuditReport:
    """Read a file (auto-detect format) and audit it."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_FILE_BYTES_DEFAULT + 1)
    except OSError as exc:
        rep = AuditReport("ERROR", EXIT_ERROR, error=f"cannot read {path}: {exc.strerror}")
        return rep
    if len(data) > MAX_FILE_BYTES_DEFAULT:
        rep = AuditReport("CLEAR", EXIT_CLEAR)
        rep.add(Finding("CV-099", SEVERITY_FLAGGED, "file",
                        f"file exceeds --max-file-bytes ({MAX_FILE_BYTES_DEFAULT}); fail-closed", []))
        rep.finalize()
        return rep
    if not data.strip():
        rep = AuditReport("ERROR", EXIT_ERROR, error="empty file: an audit must see rows")
        return rep
    fmt = opts.fmt
    if fmt == "auto":
        fmt = detect_format(data)
    try:
        rows, used = read_table(data, fmt, opts.max_cell)
    except BudgetExceeded as exc:
        rep = AuditReport("CLEAR", EXIT_CLEAR)
        rep.add(Finding("CV-099", SEVERITY_FLAGGED, "file",
                        f"budget exceeded: {exc.what}", []))
        rep.finalize()
        return rep
    except ValueError as exc:
        rep = AuditReport("ERROR", EXIT_ERROR, error=f"cannot parse {fmt.upper()}: {exc}")
        return rep
    rep = audit_table(rows, opts)
    return rep


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------


def report_text(rep: AuditReport, path: str) -> str:
    out = [f"centverdict audit — {path}"]
    out.append(f"rows audited: {rep.rows_seen}")
    if rep.error:
        out.append(f"ERROR: {rep.error}")
    for f in rep.findings:
        if f.code == "NOTE":
            out.append(f"  note: {f.message}")
            continue
        out.append(f"{f.code} [{f.severity}] {f.where}: {f.message}")
        for ev in f.evidence:
            out.append(f"    - {ev.fact}")
    out.append(f"VERDICT: {rep.verdict} (exit {rep.exit_code})")
    return "\n".join(out)


def report_json(rep: AuditReport, path: str) -> dict:
    return {
        "engine": "centverdict",
        "version": VERSION,
        "file": path,
        "rows_audited": rep.rows_seen,
        "error": rep.error,
        "findings": [
            {
                "code": f.code,
                "severity": f.severity,
                "where": f.where,
                "message": f.message,
                "evidence": [ev.fact for ev in f.evidence],
            }
            for f in rep.findings if f.code != "NOTE"
        ],
        "notes": [f.message for f in rep.findings if f.code == "NOTE"],
        "verdict": rep.verdict,
        "exit_code": rep.exit_code,
    }


def receipt_json(r: Receipt) -> dict:
    return {
        "engine": "centverdict",
        "version": VERSION,
        "op": r.op,
        "inputs": r.inputs,
        "policy": r.policy,
        "exact": r.exact,
        "result": r.result,
        "receipt_lines": r.lines,
        "note": r.note,
    }


# --------------------------------------------------------------------------
# Demo + selfcheck (embedded fixtures; no file dependencies)
# --------------------------------------------------------------------------

_DEMO_CLEAN_CSV = (
    "item,qty,unit_price,amount,currency\n"
    "widget,2,19.99,39.98,USD\n"
    "cable,3,4.50,13.50,USD\n"
    "Total,53.48\n"
)

_DEMO_DRIFT_CSV = (
    "item,qty,unit_price,amount,currency\n"
    "widget,2,19.99,39.98,USD\n"
    "cable,3,4.50,13.50,USD\n"
    "Total,53.49\n"
)


def demo() -> int:
    print("centverdict demo — every figure carries its receipt")
    print()
    print("1) parse '€1.234,56'  (EU format)")
    r = parse_money("\u20ac1.234,56")
    for ev in r.evidence:
        print(f"     - {ev.fact}")
    print(f"     -> {r.value} {r.currency}")
    print()
    print("2) parse '1.234' without a hint — ambiguity is fail-closed")
    r = parse_money("1.234")
    print(f"     kind: {r.kind}; {r.error}")
    for read in r.readings:
        print(f"     reading: {read}")
    print()
    print("3) calc split 100.00 USD three ways (largest remainder)")
    rec = op_split("100.00", "3", "USD", "half-up", None)
    for line in rec.lines:
        print(f"     {line}")
    print()
    print("4) calc tax 100.00 at 8.25% EXCLUSIVE vs INCLUSIVE")
    rec = op_tax("100.00", "8.25", "exclusive", "USD", "half-up", None)
    print(f"     {rec.lines[1]}")
    rec = op_tax("100.00", "8.25", "inclusive", "USD", "half-up", None)
    print(f"     {rec.lines[1]}")
    print()
    print("5) audit a clean embedded invoice")
    rep = audit_table(read_table(_DEMO_CLEAN_CSV.encode(), "csv", 256)[0], AuditOptions())
    print(report_text(rep, "<embedded clean.csv>"))
    print()
    print("6) audit an invoice with a one-cent residue")
    rep = audit_table(read_table(_DEMO_DRIFT_CSV.encode(), "csv", 256)[0], AuditOptions())
    print(report_text(rep, "<embedded drift.csv>"))
    return EXIT_CLEAR


def selfcheck() -> int:
    """Engine integrity: currency table sanity, split/tax invariants,
    verdict stability on embedded fixtures."""
    ok = True

    def check(cond, what):
        nonlocal ok
        if not cond:
            ok = False
            print(f"FAIL: {what}")
        else:
            print(f"ok: {what}")

    check(len(CURRENCIES) >= 45, f"currency table has {len(CURRENCIES)} entries")
    check(all(0 <= mu <= 4 for _, mu in CURRENCIES.values()), "all minor units within 0..4")
    check(all(re.fullmatch(r"[A-Z]{3}", c) for c in CURRENCIES), "all codes are 3 uppercase letters")
    from collections import Counter as _Counter
    sym_counts = _Counter(s for s, _ in CURRENCIES.values() if s)
    check(all(v == 1 for v in sym_counts.values()),
          f"currency symbols unique ({len(sym_counts)} symbols in use)")

    for total_dp, n in ((2, 3), (2, 7), (2, 9), (0, 3), (3, 4)):
        exp = Decimal(1).scaleb(-total_dp)
        total = (Decimal(100) * exp)
        parts, _ = _largest_remainder(total, [Decimal(1)] * n, total_dp, "half-up")
        check(sum(parts, Decimal(0)) == total and all(p >= 0 for p in parts),
              f"split {total} / {n} at {total_dp} dp: sum invariant + non-negative parts")

    r = op_tax("100.00", "8.25", "exclusive", "USD", "half-up", None)
    check(json.loads(r.result[0])["gross"] == "108.25", "tax exclusive 100.00 @8.25% -> 108.25")
    r = op_tax("110.00", "10", "inclusive", "USD", "half-up", None)
    check(json.loads(r.result[0])["tax"] == "10.00" and json.loads(r.result[0])["net"] == "100.00",
          "tax inclusive 110.00 @10% -> tax 10.00 net 100.00")

    rep = audit_table(read_table(_DEMO_CLEAN_CSV.encode(), "csv", 256)[0], AuditOptions())
    check(rep.verdict == "CLEAR" and rep.exit_code == EXIT_CLEAR, "clean fixture -> CLEAR")
    rep = audit_table(read_table(_DEMO_DRIFT_CSV.encode(), "csv", 256)[0], AuditOptions())
    check(rep.verdict == "DRIFT" and rep.exit_code == EXIT_DRIFT,
          "one-cent residue fixture -> DRIFT")

    print("SELFCHECK: " + ("PASS" if ok else "FAIL"))
    return EXIT_CLEAR if ok else EXIT_FLAGGED


def currencies_text() -> str:
    out = [f"centverdict currency table ({len(CURRENCIES)} entries — symbol, minor units)"]
    for code in sorted(CURRENCIES):
        sym, mu = CURRENCIES[code]
        out.append(f"  {code}  {sym or '—'}  {mu} dp")
    return "\n".join(out)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _parse_map(spec: str | None) -> dict[str, str] | None:
    if not spec:
        return None
    out = {}
    for part in spec.split(";"):
        if "=" in part:
            role, col = part.split("=", 1)
            out[role.strip()] = col.strip()
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="centverdict",
        description="The money-math verdict engine for AI agents: "
                    "every total proven to the cent.",
    )
    parser.add_argument("--version", action="version", version=f"centverdict {VERSION}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("parse", help="parse a money string with separator evidence")
    p.add_argument("value")
    p.add_argument("--currency", help="ISO hint when the string carries none")
    p.add_argument("--json", action="store_true")

    c = sub.add_parser("calc", help="deterministic money ops with rounding receipts")
    c.add_argument("op", choices=sorted(CALC_OPS))
    c.add_argument("args", nargs="+", help="op arguments (see README)")
    c.add_argument("--currency", help="ISO hint")
    c.add_argument("--round", default="half-up", choices=sorted(ROUNDING_MODES))
    c.add_argument("--dp", type=int, help="decimal places when no currency is given")
    c.add_argument("--json", action="store_true")

    a = sub.add_parser("audit", help="audit a money table (CSV/JSON/JSONL/Markdown)")
    a.add_argument("file")
    a.add_argument("--format", default="auto", choices=["auto", "csv", "json", "jsonl", "md"])
    a.add_argument("--currency", help="ISO hint for cells without a currency")
    a.add_argument("--round", default="half-up", choices=sorted(ROUNDING_MODES))
    a.add_argument("--dp", type=int)
    a.add_argument("--map", help="role=column overrides, e.g. 'AMOUNT=cost;TOTAL=due'")
    a.add_argument("--max-rows", type=int, default=MAX_ROWS_DEFAULT)
    a.add_argument("--max-cell-bytes", type=int, default=MAX_CELL_BYTES_DEFAULT)
    a.add_argument("--no-header", action="store_true")
    a.add_argument("--json", action="store_true")

    sub.add_parser("currencies", help="print the built-in currency table")
    sub.add_parser("demo", help="end-to-end demo on embedded fixtures")
    sub.add_parser("selfcheck", help="engine integrity checks")
    sub.add_parser("version", help="print version")

    ns = parser.parse_args(argv)

    try:
        if ns.cmd == "parse":
            r = parse_money(ns.value, ns.currency)
            if ns.json:
                print(json.dumps({
                    "value": ns.value,
                    "ok": r.ok,
                    "kind": r.kind,
                    "currency": r.currency,
                    "amount": str(r.value) if r.value is not None else None,
                    "readings": r.readings,
                    "evidence": [e.fact for e in r.evidence],
                    "error": r.error,
                }, indent=2, ensure_ascii=False))
            else:
                for ev in r.evidence:
                    print(f"- {ev.fact}")
                if r.ok:
                    print(f"=> {r.value}" + (f" [{r.currency}]" if r.currency else ""))
                else:
                    print(f"=> {r.kind.upper()}: {r.error}")
                    for read in r.readings:
                        print(f"   reading: {read}")
            return EXIT_CLEAR if r.ok else EXIT_FLAGGED

        if ns.cmd == "calc":
            spec = CALC_ARG_COUNTS[ns.op]
            if isinstance(spec, tuple):
                lo, hi = spec
            else:
                lo = hi = spec
            if not (lo <= len(ns.args) <= hi):
                return _usage_error(f"calc {ns.op} takes {lo}"
                                    + (f"..{hi}" if hi != lo else "") + " argument(s)")
            rec = CALC_OPS[ns.op](ns.args, ns.currency, ns.round, ns.dp)
            if ns.json:
                print(json.dumps(receipt_json(rec), indent=2, ensure_ascii=False))
            else:
                for line in rec.lines:
                    print(line)
            return EXIT_CLEAR

        if ns.cmd == "audit":
            opts = AuditOptions(
                fmt=ns.format, currency_hint=ns.currency, rounding=ns.round, dp=ns.dp,
                user_map=_parse_map(ns.map), max_rows=ns.max_rows,
                max_cell=ns.max_cell_bytes, header=not ns.no_header,
            )
            rep = audit_file(ns.file, opts)
            if ns.json:
                print(json.dumps(report_json(rep, ns.file), indent=2, ensure_ascii=False))
            else:
                print(report_text(rep, ns.file))
            return rep.exit_code

        if ns.cmd == "currencies":
            print(currencies_text())
            return EXIT_CLEAR
        if ns.cmd == "demo":
            return demo()
        if ns.cmd == "selfcheck":
            return selfcheck()
        if ns.cmd == "version":
            print(f"centverdict {VERSION}")
            return EXIT_CLEAR
    except ValueError as exc:
        if getattr(ns, "json", False):
            print(json.dumps({"error": str(exc), "verdict": "ERROR", "exit_code": EXIT_ERROR}))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:  # fail-closed, no trace leaks
        print(f"ERROR: unexpected failure: {type(exc).__name__}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_ERROR


def _usage_error(msg: str) -> int:
    print(f"ERROR: {msg}", file=sys.stderr)
    return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
