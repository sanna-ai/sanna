"""Safe JSON parsing with duplicate key detection and non-standard constant rejection.

Security rationale
------------------
Python's ``json.loads()`` uses last-wins semantics on duplicate keys.
An attacker can craft a JSON document with two ``"status"`` keys -- different
parsers (Python, Go, Java) may interpret the value differently, undermining
cross-platform verification.

Additionally, Python's ``json.loads()`` accepts non-standard ``NaN``,
``Infinity``, and ``-Infinity`` constants.  These cannot be round-tripped
through Sanna Canonical JSON (which rejects non-finite floats), so they
are rejected at parse time to prevent downstream crashes.

This module provides drop-in replacements for ``json.loads()`` and
``json.load()`` that reject duplicate keys and non-standard constants
at *all* nesting levels.

A single receipt file read by ``sanna-verify`` additionally goes through
:func:`load_receipt_json_file`, which decodes strict UTF-8, reads integral
fraction/exponent number tokens exactly and refuses non-integers (spec
section 3.2), so no value is rounded before the verifier decides which bytes
the signature covers.
"""

from __future__ import annotations

import json
import os
from decimal import Decimal, DecimalException
from typing import IO


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    """Object pairs hook that raises on duplicate keys."""
    seen: dict = {}
    for key, value in pairs:
        if key in seen:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        seen[key] = value
    return seen


def _reject_non_standard_constant(constant: str) -> object:
    """Reject non-standard JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(
        f"Non-standard JSON constant not allowed: {constant!r}. "
        f"JSON does not support NaN or Infinity."
    )


def safe_json_loads(s: str) -> dict:
    """Parse JSON string, rejecting duplicate keys and non-standard constants."""
    return json.loads(
        s,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_standard_constant,
    )


def safe_json_load(fp: IO[str]) -> dict:
    """Parse JSON from a file object, rejecting duplicate keys and non-standard constants."""
    return json.load(
        fp,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_standard_constant,
    )


# =============================================================================
# Receipt file admission (spec section 3.2)
# =============================================================================

#: Most decimal digits an integral fraction/exponent token may have. Equal to
#: CPython's default int string-conversion limit, which already bounds plain
#: integer tokens (and canonical serialization), so ``1e4299`` and its
#: 4300-digit spelling are read alike and no exponent is expanded further.
RECEIPT_MAX_INTEGER_DIGITS = 4300


def _exact_receipt_number(token: str):
    """``parse_float`` hook: read a fraction/exponent token without loss.

    ``float(token)`` rounds to binary64 before anyone can tell whether the
    written value was an integer, so the token is first read as a
    ``Decimal``. Construction from a string is exact (the context precision
    does not apply), and neither ``to_integral_value`` nor ``adjusted``
    rounds to the context precision, so no digit is lost before the
    integrality test or the digit bound.

    - Integral value (``1.0``, ``1e2``, ``1.5e1``, ``12345678901234567891.0``):
      returned as the binary64 float when that float is exactly the value
      (unchanged behaviour; canonicalization turns it into the integer), and
      otherwise as the exact ``int``. Values with more than
      ``RECEIPT_MAX_INTEGER_DIGITS`` digits are refused before conversion.
    - Zero in any spelling: returned as the float (``-0.0`` keeps mapping to
      ``0`` in canonical JSON).
    - Non-integral value (``0.5``, ``1.0000000000000000001``, ``1e-400``):
      ``ValueError``. Receipt numbers must be integers (spec section 3.2), so
      it is refused here, before hashing, and never rounded.
    - Exponent beyond what ``decimal`` represents exactly (about ±10**18;
      ``Decimal`` signals ``InvalidOperation``): ``ValueError``.
    """
    shown = token[:40]
    try:
        exact = Decimal(token)
    except DecimalException:
        exact = None
    if exact is None or not exact.is_finite():
        raise ValueError(
            f"Number {shown!r} has an exponent outside the range this reader "
            f"can read exactly"
        )
    if exact.is_zero():
        # Any spelling (0e5000 included); -0.0 maps to 0 in canonical JSON.
        return float(token)
    if exact != exact.to_integral_value():
        raise ValueError(
            f"Non-integer number {shown!r} is not allowed in a receipt "
            f"(spec section 3.2)"
        )
    # adjusted() is the power of ten of the leading digit: digits - 1.
    if exact.adjusted() >= RECEIPT_MAX_INTEGER_DIGITS:
        raise ValueError(
            f"Number {shown!r} has more than {RECEIPT_MAX_INTEGER_DIGITS} "
            f"integer digits"
        )
    value = int(exact)
    as_float = float(token)
    # float == int compares exactly in Python (inf never equals an int).
    return as_float if as_float == value else value


def safe_json_loads_receipt_bytes(data: bytes):
    """Parse receipt file bytes: strict UTF-8, exact integers, no duplicates.

    - Bytes must be well-formed UTF-8 (``UnicodeDecodeError``, a
      ``ValueError``, otherwise). Encoded U+FFFD is ordinary valid text. A
      leading UTF-8 BOM is decoded and then refused by ``json`` exactly as
      before.
    - Duplicate keys and NaN/Infinity are rejected as in
      :func:`safe_json_loads`.
    - Fraction/exponent numbers are read by :func:`_exact_receipt_number`
      (exact integers; non-integers refused); integer tokens keep ``json``'s
      exact ``int`` parsing.
    """
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_standard_constant,
        parse_float=_exact_receipt_number,
    )


def load_receipt_json_file(path: str | os.PathLike) -> dict:
    """Read one receipt JSON file for verification.

    Raises ``FileNotFoundError``/``OSError`` from opening, and
    ``json.JSONDecodeError`` or ``ValueError`` for content that cannot be
    read exactly (see :func:`safe_json_loads_receipt_bytes`).
    """
    with open(path, "rb") as f:
        data = f.read()
    return safe_json_loads_receipt_bytes(data)
