"""Receipt file admission for ``sanna-verify`` (spec sections 3.2 and 5.1).

A single receipt file is decoded as strict UTF-8. Integral fraction/exponent
number tokens are read exactly and non-integers are refused at read time, so
no value is rounded before the verifier decides which bytes the signature
covers. Integer tokens keep ``json``'s exact ``int`` parsing. Receipt
signatures must be standard padded Base64. ``--receipt-set`` loading is
unchanged.

Unit-level conformance assertions use ordinary data. The only signed
receipt is a genuine one produced by the normal SDK path (positive control).
"""

import decimal
import json
from unittest.mock import patch

import pytest

from sanna.cli import main_verify
from sanna.crypto import (
    _is_standard_padded_b64,
    generate_keypair,
    sign_receipt,
    verify_receipt_signature,
)
from sanna.hashing import (
    RECEIPT_PROFILE_CANONICAL,
    RECEIPT_PROFILE_LEGACY_TS_UTF16,
    receipt_canonical_json_bytes,
)
from sanna.receipt import generate_receipt, receipt_to_dict
from sanna.utils.safe_json import (
    RECEIPT_MAX_INTEGER_DIGITS,
    load_receipt_json_file,
    safe_json_loads,
    safe_json_loads_receipt_bytes,
)

PROFILES = (RECEIPT_PROFILE_CANONICAL, RECEIPT_PROFILE_LEGACY_TS_UTF16)


def _read(text: str):
    return safe_json_loads_receipt_bytes(text.encode("utf-8"))


def _canon(value, profile):
    return receipt_canonical_json_bytes({"v": value}, profile)


# ---------------------------------------------------------------------------
# Numbers
# ---------------------------------------------------------------------------


class TestExactNumbers:
    @pytest.mark.parametrize("token", [
        "0", "-1", "71", "9007199254740991", "-9007199254740991",
        "9007199254740993", "1152921504606846976", "123456789012345678901234567890",
    ])
    def test_integer_tokens_unchanged(self, token):
        assert _read(f'{{"v":{token}}}') == safe_json_loads(f'{{"v":{token}}}')
        assert _read(f'{{"v":{token}}}')["v"] == int(token)

    @pytest.mark.parametrize("spellings, expected", [
        (["100", "100.0", "1e2", "1E+2", "1.00e2", "10e1", "1000e-1", "0.1e3"], b"100"),
        (["-71", "-71.0", "-7.1e1", "-710e-1"], b"-71"),
        (["0", "0.0", "-0.0", "0e5", "-0E-5"], b"0"),
        (["12345678901234567891", "12345678901234567891.0",
          "1.2345678901234567891e19", "123456789012345678910e-1"],
         b"12345678901234567891"),
        (["9007199254740993", "9007199254740993.000", "9.007199254740993e15"],
         b"9007199254740993"),
    ])
    @pytest.mark.parametrize("profile", PROFILES)
    def test_integral_spellings_canonicalize_exactly(self, spellings, expected, profile):
        for token in spellings:
            assert _canon(_read(f'{{"v":{token}}}')["v"], profile) == (
                b'{"v":' + expected + b"}"
            ), token

    def test_exactly_representable_fraction_tokens_keep_float_type(self):
        # Unchanged behaviour where binary64 already holds the exact value.
        assert _read('{"v":1.0}') == {"v": 1.0}
        assert isinstance(_read('{"v":1.0}')["v"], float)
        assert isinstance(_read('{"v":1e2}')["v"], float)

    def test_inexact_integral_token_is_exact_int(self):
        v = _read('{"v":12345678901234567891.0}')["v"]
        assert type(v) is int and v == 12345678901234567891
        # The old path rounded first: float gives a different integer.
        assert int(float("12345678901234567891.0")) != 12345678901234567891

    def test_zero_with_large_exponent_is_zero(self):
        assert _canon(_read('{"v":0e5000}')["v"], RECEIPT_PROFILE_CANONICAL) == b'{"v":0}'

    @pytest.mark.parametrize("token", [
        "0.5", "0.1", "-3.14", "71.43", "1e-1",
        # Non-integers that binary64 would round to an integer.
        "1.0000000000000000001", "-1.0000000000000000001",
        "9007199254740992.5", "123456789012345678901234567890.5",
        "1e-400", "-1e-400", "5e-324000",
    ])
    def test_non_integers_refused_at_read(self, token):
        json.loads(f'{{"v":{token}}}')  # valid JSON
        with pytest.raises(ValueError, match="Non-integer number"):
            _read(f'{{"v":{token}}}')

    def test_context_precision_does_not_round_digits(self):
        with decimal.localcontext() as ctx:
            ctx.prec = 5
            assert _read('{"v":12345678901234567891.0}')["v"] == 12345678901234567891
            assert _read('{"v":1.2345678901234567891e19}')["v"] == 12345678901234567891
            with pytest.raises(ValueError, match="Non-integer number"):
                _read('{"v":1.0000000000000000001}')
            with pytest.raises(ValueError, match="Non-integer number"):
                _read('{"v":123456789012345678901234567890.5}')

    def test_exponent_expansion_is_bounded(self):
        assert _read(f'{{"v":1e{RECEIPT_MAX_INTEGER_DIGITS - 1}}}')["v"] == (
            10 ** (RECEIPT_MAX_INTEGER_DIGITS - 1)
        )
        for token in (f"1e{RECEIPT_MAX_INTEGER_DIGITS}", "1e400000000"):
            with pytest.raises(ValueError, match="integer digits"):
                _read(f'{{"v":{token}}}')

    @pytest.mark.parametrize("token", [
        "1e" + "9" * 40, "1e+" + "0" * 50 + "9" * 30, "1e-" + "9" * 40,
    ])
    def test_exponent_beyond_decimal_range_is_refused(self, token):
        # CPython's C decimal signals InvalidOperation, surfaced as ValueError;
        # the pure-Python fallback reaches the digit/integrality checks instead.
        with pytest.raises(ValueError, match="exponent outside the range|integer digits|Non-integer"):
            _read(f'{{"v":{token}}}')

    def test_nested_numbers_checked(self):
        with pytest.raises(ValueError, match="Non-integer number"):
            _read('{"a":[{"b":{"c":[1,2,1.0000000000000000001]}}]}')


# ---------------------------------------------------------------------------
# Text: strict UTF-8, BOM, replacement character, duplicates
# ---------------------------------------------------------------------------


class TestStrictText:
    @pytest.mark.parametrize("raw", [
        b'{"v":"\xff"}',              # invalid byte
        b'{"v":"\xc3"}',              # truncated sequence
        b'{"v":"\xc0\xaf"}',          # overlong
        b'{"v":"\xed\xa0\x80"}',      # encoded surrogate
        b'{"\xe9":1}',                # Latin-1 in a name
    ])
    def test_malformed_utf8_rejected(self, raw):
        with pytest.raises(UnicodeDecodeError):
            safe_json_loads_receipt_bytes(raw)

    def test_valid_replacement_character_preserved(self):
        assert safe_json_loads_receipt_bytes(b'{"v":"a\xef\xbf\xbdb"}') == {"v": "a�b"}
        assert safe_json_loads_receipt_bytes(b'{"v":"\\ufffd"}') == {"v": "�"}

    def test_valid_unicode_preserved(self):
        text = '{"\U00010400":"é\U0001f600","n":"é"}'
        assert safe_json_loads_receipt_bytes(text.encode("utf-8")) == json.loads(text)

    def test_bom_still_refused(self):
        with pytest.raises(json.JSONDecodeError):
            safe_json_loads_receipt_bytes(b"\xef\xbb\xbf{}")

    def test_duplicates_and_constants_still_refused(self):
        with pytest.raises(ValueError, match="Duplicate JSON key"):
            safe_json_loads_receipt_bytes(b'{"a":{"x":1,"x":1}}')
        with pytest.raises(ValueError, match="Non-standard JSON constant"):
            safe_json_loads_receipt_bytes(b'{"v":NaN}')

    def test_file_reader(self, tmp_path):
        p = tmp_path / "r.json"
        p.write_bytes(b'{"v":1e2,"s":"\xef\xbf\xbd"}')
        assert load_receipt_json_file(p) == {"v": 100.0, "s": "�"}
        p.write_bytes(b'{"s":"\xff"}')
        with pytest.raises(ValueError):
            load_receipt_json_file(p)


# ---------------------------------------------------------------------------
# Signature Base64 format (spec section 5.1)
# ---------------------------------------------------------------------------


class TestSignatureBase64Format:
    @pytest.mark.parametrize("value", [
        "QUJD", "QUI=", "QQ==", "QUJD\nRA==", " QUJD\r\n\tRA== ",
    ])
    def test_accepts_standard_padded(self, value):
        assert _is_standard_padded_b64(value)

    @pytest.mark.parametrize("value", [
        "", " \n", "QQ", "QUI", "QQ=", "QUJD=", "QUJD==", "QQ===", "Q===",
        "QU=D", "QUJ-", "QUJ_", "QUJD\x0bRA==", "QUJD\x0cRA==",
        "QUJD RA==", "QUJD　RA==", "QUJD.RA==", None, 5,
    ])
    def test_rejects_other_forms(self, value):
        assert not _is_standard_padded_b64(value)


# ---------------------------------------------------------------------------
# CLI wiring (ordinary data plus one genuine signed positive control)
# ---------------------------------------------------------------------------


def _run(path, *argv):
    with patch("sys.argv", ["sanna-verify", str(path), *argv]):
        return main_verify()


def test_cli_genuine_signed_receipt_still_verifies(tmp_path, capsys):
    priv, pub = generate_keypair(tmp_path / "keys")
    trace = {
        "correlation_id": "file-admission",
        "observations": [],
        "output": {"final_answer": "Café � \U0001f600 sunny."},
        "input": "Weather?",
    }
    receipt = receipt_to_dict(generate_receipt(
        trace, invariants_scope="full", enforcement_surface="gateway",
        agent_identity={"agent_session_id": "file-admission"},
    ))
    receipt = sign_receipt(receipt, str(priv), signed_by="file-admission")
    assert _is_standard_padded_b64(receipt["receipt_signature"]["signature"])
    assert verify_receipt_signature(receipt, str(pub)) is True

    path = tmp_path / "receipt.json"
    path.write_bytes(json.dumps(receipt, ensure_ascii=False, indent=2).encode("utf-8"))
    assert _run(path, "--strict", "--public-key", str(pub)) == 0


@pytest.mark.parametrize("raw, message", [
    (b'{"receipt_id":"\xff"}', "Invalid JSON in receipt"),
    (b'{"receipt_id":"a","n":1.0000000000000000001}', "Non-integer number"),
    (b'{"receipt_id":"a","n":0.5}', "Non-integer number"),
    (b'{"receipt_id":"a","n":1e999999}', "integer digits"),
])
def test_cli_refuses_unreadable_file(tmp_path, capsys, raw, message):
    path = tmp_path / "bad.json"
    path.write_bytes(raw)
    assert _run(path) == 5
    assert message in capsys.readouterr().err
