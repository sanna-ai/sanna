"""
Canonical hashing for deterministic receipts across platforms.

Sanna Canonical JSON — see spec/sanna-specification-v1.0.md

Supported types: str, int, bool, None, list, dict.

Since v0.13.2, ``normalize_floats`` converts exact-integer floats
(e.g. 3.0) to int and rejects non-integer floats (e.g. 3.14) and
non-finite floats (NaN, Infinity).  This ensures identical hashes
for ``{"val": 1.0}`` and ``{"val": 1}`` across all platforms.
"""

import hashlib
import json
import math
import unicodedata
from typing import Any


def normalize_floats(obj: Any) -> Any:
    """Normalize floats for canonical hashing.

    - Exact-integer floats (3.0) are converted to int (3)
    - Negative zero (-0.0) is converted to int(0)
    - Non-finite floats (NaN, Infinity) raise TypeError
    - Non-integer floats (3.14) raise ValueError

    This ensures cross-platform determinism: ``{"val": 1.0}`` and
    ``{"val": 1}`` produce identical canonical bytes.

    Applied recursively to nested dicts, lists, and tuples.
    """
    if isinstance(obj, bool):
        # bool is a subclass of int — must check before int
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise TypeError(
                f"Non-finite float not allowed in canonical JSON: {obj!r}"
            )
        if obj == 0.0 and math.copysign(1.0, obj) < 0:
            return 0  # Normalize -0.0 to 0
        if obj.is_integer():
            return int(obj)
        raise ValueError(
            f"Non-integer float not allowed in canonical JSON: {obj!r}"
        )
    if isinstance(obj, dict):
        return {k: normalize_floats(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [normalize_floats(v) for v in obj]
    return obj


def _reject_floats(obj: Any, path: str = "$") -> None:
    """Reject non-finite float values (NaN, Infinity) in a structure.

    Finite floats are now allowed (since v0.12.2).  Only NaN and
    Infinity are rejected because JSON does not support them.

    Prior to v0.12.2 this rejected ALL floats.
    """
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise TypeError(
                f"Non-finite float {obj!r} at {path} — JSON does not "
                f"support NaN or Infinity."
            )
    if isinstance(obj, dict):
        for key, val in obj.items():
            _reject_floats(val, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for idx, val in enumerate(obj):
            _reject_floats(val, f"{path}[{idx}]")


def canonicalize_text(s: str) -> str:
    """Normalize text for consistent hashing across platforms."""
    if s is None:
        return ""
    # Unicode normalization (NFC)
    s = unicodedata.normalize("NFC", s)
    # Normalize line endings
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    # Strip trailing whitespace per line (prevents OS/editor diffs)
    s = "\n".join(line.rstrip() for line in s.split("\n"))
    return s.strip()


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* to Sanna Canonical JSON bytes.

    Sanna Canonical JSON — see spec/sanna-specification-v1.0.md

    Covers str, int, float, bool, None, list, dict.

    Float handling:
    - Exact-integer floats (3.0) are normalized to int (3)
    - Negative zero (-0.0) is normalized to int(0)
    - Non-finite floats (NaN, Infinity) raise TypeError
    - Non-integer floats (3.14) raise ValueError
    """
    obj = normalize_floats(obj)
    canon = json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),  # no spaces
        ensure_ascii=False,
    )
    return canon.encode("utf-8")


def sha256_hex(data: bytes, truncate: int = 64) -> str:
    """SHA256 hash, optionally truncated.

    Default is full 64-hex SHA-256.  Pass ``truncate=16`` for the
    short human-readable form used in ``receipt_fingerprint``.
    """
    full_hash = hashlib.sha256(data).hexdigest()
    return full_hash[:truncate] if truncate else full_hash


#: Sentinel hash for absent fields in the fingerprint formula.
#: SHA-256 of zero bytes: e3b0c44298fc1c149afbf4c8996fb924...
EMPTY_HASH = hashlib.sha256(b"").hexdigest()


def hash_text(s: str, truncate: int = 64) -> str:
    """Hash canonicalized text."""
    return sha256_hex(canonicalize_text(s).encode("utf-8"), truncate)


def hash_obj(obj: Any, truncate: int = 64) -> str:
    """Hash canonicalized JSON object."""
    return sha256_hex(canonical_json_bytes(obj), truncate)


# =============================================================================
# RECEIPT CANONICALIZATION PROFILES
# =============================================================================
#
# Receipt evidence (context_hash / output_hash, the short and full
# fingerprints and the Ed25519 receipt signature) is computed over Sanna
# Canonical JSON (spec section 3.1). Object property names are ordered by the
# byte-wise comparison of their UTF-8 encodings, which for valid Unicode is
# exactly Unicode scalar (code point) order -- Python ``str`` ordering, i.e.
# what ``canonical_json_bytes`` emits. Ordering is lexical for every name,
# including integer-looking names ("10" < "9"), and applies recursively to
# nested objects; array order is preserved. Every new receipt is written in
# this profile.
#
# Historic TypeScript SDK receipts were produced with RFC 8785 JCS, which
# orders property names by UTF-16 code units. The two orders differ only when
# one name has a supplementary-plane character (UTF-16 surrogate pair,
# 0xD800-0xDBFF) where another has a character in U+E000..U+FFFF. That legacy
# profile is recognised for receipt verification. No new receipt is written
# in it: the public receipt signer uses it only to re-sign a copy of existing
# evidence whose stored content hashes and fingerprints require it (see
# ``sanna.crypto._receipt_signing_profile``). It does not apply to
# constitutions, approvals or ``hash_obj``.

#: Spec section 3.1 receipt encoding (UTF-8 byte / code point order).
RECEIPT_PROFILE_CANONICAL = "sanna-canonical-utf8"

#: Historic TypeScript JCS receipt encoding (UTF-16 code-unit order).
RECEIPT_PROFILE_LEGACY_TS_UTF16 = "legacy-ts-jcs-utf16"

RECEIPT_PROFILES = (RECEIPT_PROFILE_CANONICAL, RECEIPT_PROFILE_LEGACY_TS_UTF16)


def _utf16_code_unit_key(name: str) -> bytes:
    # Big-endian UTF-16 bytes compare exactly like UTF-16 code-unit sequences.
    # Raises UnicodeEncodeError (a ValueError) for lone surrogates.
    return name.encode("utf-16-be")


def _order_keys_utf16(obj: Any) -> Any:
    if isinstance(obj, dict):
        for key in obj:
            if not isinstance(key, str):
                raise TypeError(
                    f"Legacy receipt profile requires string property names, got {key!r}"
                )
        return {
            key: _order_keys_utf16(obj[key])
            for key in sorted(obj, key=_utf16_code_unit_key)
        }
    if isinstance(obj, (list, tuple)):
        return [_order_keys_utf16(v) for v in obj]
    return obj


def receipt_canonical_json_bytes(
    obj: Any, profile: str = RECEIPT_PROFILE_CANONICAL,
) -> bytes:
    """Encode receipt material under a receipt canonicalization profile.

    ``RECEIPT_PROFILE_CANONICAL`` is byte-identical to
    :func:`canonical_json_bytes`. ``RECEIPT_PROFILE_LEGACY_TS_UTF16`` differs
    only in property-name order (UTF-16 code units, recursively); scalar,
    string-escaping, float and array semantics are the same.
    """
    if profile == RECEIPT_PROFILE_CANONICAL:
        return canonical_json_bytes(obj)
    if profile != RECEIPT_PROFILE_LEGACY_TS_UTF16:
        raise ValueError(f"Unknown receipt canonicalization profile: {profile!r}")
    ordered = _order_keys_utf16(normalize_floats(obj))
    return json.dumps(
        ordered,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def hash_receipt_obj(
    obj: Any, truncate: int = 64, profile: str = RECEIPT_PROFILE_CANONICAL,
) -> str:
    """``hash_obj`` for receipt evidence under an explicit profile."""
    return sha256_hex(receipt_canonical_json_bytes(obj, profile), truncate)


#: Largest magnitude every receipt reader decodes exactly: JSON parsers that
#: map numbers to IEEE-754 doubles (JavaScript, the TypeScript SDK) round
#: integers beyond 2**53 - 1, so receipt content outside this range cannot be
#: verified with the same bytes across SDKs.
RECEIPT_MAX_INTEGER = 2**53 - 1


def ensure_receipt_integers_interoperable(obj: Any, path: str = "$") -> None:
    """Reject numbers outside -(2**53 - 1)..2**53 - 1 in receipt content.

    Applied by receipt writers (``generate_receipt``, the middleware
    producers ``generate_constitution_receipt`` /
    ``_generate_no_invariants_receipt`` over the full receipt, and receipt
    signing) before anything is signed or returned. Verification does not use
    it, so already-written receipts keep their existing outcome. Booleans are
    not numbers here; NaN, Infinity and in-range non-integer floats keep the
    errors of the existing float rules.

    Raises:
        ValueError: naming the JSON path of the first out-of-range number.
    """
    if isinstance(obj, bool):
        return
    if isinstance(obj, float) and not math.isfinite(obj):
        return  # NaN / Infinity: rejected by the existing float rules
    if isinstance(obj, (int, float)):
        # Python compares int and float exactly, with no overflow.
        if abs(obj) > RECEIPT_MAX_INTEGER:
            raise ValueError(
                f"Number {obj!r} at {path} is outside the interoperable receipt "
                f"integer range -(2**53 - 1)..2**53 - 1. Store it as a string."
            )
        return
    if isinstance(obj, dict):
        for key, val in obj.items():
            ensure_receipt_integers_interoperable(val, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for idx, val in enumerate(obj):
            ensure_receipt_integers_interoperable(val, f"{path}[{idx}]")


def receipt_key_orders_diverge(obj: Any) -> bool:
    """True iff some object in *obj* orders its property names differently
    under the legacy UTF-16 profile than under the canonical UTF-8 profile.

    When this is False both profiles produce identical bytes for *obj* (and
    every sub-tree), so a legacy re-check can never change an outcome.
    Names that are not valid Unicode never select the legacy profile.

    The walk visits each supported container (dict, list, tuple) at most
    once, so it terminates on shared or accidentally cyclic programmatic
    input (which no JSON document can contain).
    """
    stack = [obj]
    seen: set[int] = set()
    while stack:
        cur = stack.pop()
        if isinstance(cur, (dict, list, tuple)):
            if id(cur) in seen:
                continue
            seen.add(id(cur))
        if isinstance(cur, dict):
            names = [k for k in cur if isinstance(k, str)]
            if len(names) > 1 and any(
                ord(ch) > 0xFFFF for name in names for ch in name
            ):
                try:
                    if sorted(names) != sorted(names, key=_utf16_code_unit_key):
                        return True
                except UnicodeEncodeError:
                    pass
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return False
