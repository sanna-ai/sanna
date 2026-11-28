"""Receipt canonicalization profiles: spec section 3.1 order and historic TS receipts.

New receipts are written in Sanna Canonical JSON: property names ordered by
their UTF-8 bytes (Unicode code point order), recursively, lexical for
integer-looking names, arrays untouched. Historic TypeScript SDK receipts were
produced with RFC 8785 JCS, which orders names by UTF-16 code units. The two
orders differ when a supplementary-plane name (surrogate pair, 0xD83D...)
meets a U+E000..U+FFFF name (e.g. U+FF21).

No TypeScript-produced receipt with such names is checked into this repo and
the TS SDK cannot run here, so ``_ts_jcs`` is an independent model of the
historic TS encoder (``Object.keys().sort()`` order + JSON.stringify scalars)
that deliberately shares no code with ``sanna.hashing``. Receipt bodies come
from the genuine Python producers; only the evidence the TS SDK derived
differently (content hashes, fingerprints, signature bytes) is re-derived with
that model, using the cross-SDK fingerprint formula from ``sanna.fingerprint``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

import sanna.fingerprint as fingerprint_mod
from sanna.bundle import create_bundle, verify_bundle
from sanna.cli import main_sanna, main_verify
from sanna.constitution import (
    constitution_to_receipt_ref,
    load_constitution,
    save_constitution,
    sign_constitution,
)
from sanna.crypto import (
    _verify_receipt_with_key,
    compute_key_id,
    generate_keypair,
    load_private_key,
    load_public_key,
    sanitize_for_signing,
    sign_receipt,
    sign_receipt_from_pem,
    verify_receipt_signature,
)
from sanna.enforcement import configure_checks
from sanna.fingerprint import compute_fingerprints
from sanna.hashing import (
    RECEIPT_PROFILE_CANONICAL,
    RECEIPT_PROFILE_LEGACY_TS_UTF16,
    canonical_json_bytes,
    hash_obj,
    receipt_canonical_json_bytes,
    receipt_key_orders_diverge,
)
from sanna.middleware import build_trace_data, generate_constitution_receipt
from sanna.receipt import generate_receipt, receipt_to_dict
from sanna.verify import (
    LEGACY_TS_UTF16_PROFILE_WARNING,
    load_schema,
    verify_content_hashes,
    verify_fingerprint,
    verify_receipt,
)

EMOJI = "\U0001F600"  # UTF-16 D83D DE00; UTF-8 F0 9F 98 80
FULLWIDTH_A = "Ａ"  # UTF-16 FF21;      UTF-8 EF BC A1
CANONICAL = RECEIPT_PROFILE_CANONICAL
LEGACY = RECEIPT_PROFILE_LEGACY_TS_UTF16
ENTRIES = ("sanna-verify", "sanna verify")
CONSTITUTION = Path(__file__).parent / "constitutions" / "with_authority.yaml"
STRICT_UNSIGNED = "--strict: Receipt is unsigned. Provide a signed receipt."
STRICT_NOT_VERIFIED = (
    "--strict: Receipt signature did not verify against the provided --public-key."
)
SIG_FAILED = "Receipt signature verification FAILED"


# =============================================================================
# Independent model of the historic TypeScript JCS encoder
# =============================================================================

def _utf16_units(name: str) -> list[int]:
    units: list[int] = []
    for ch in name:
        cp = ord(ch)
        if cp > 0xFFFF:
            cp -= 0x10000
            units += [0xD800 | (cp >> 10), 0xDC00 | (cp & 0x3FF)]
        else:
            units.append(cp)
    return units


def _ts_jcs(value) -> bytes:
    def enc(v) -> str:
        if isinstance(v, dict):
            names = sorted(v, key=_utf16_units)
            return "{" + ",".join(
                json.dumps(n, ensure_ascii=False) + ":" + enc(v[n]) for n in names
            ) + "}"
        if isinstance(v, list):
            return "[" + ",".join(enc(x) for x in v) + "]"
        if v is None or isinstance(v, bool):
            return json.dumps(v)
        if isinstance(v, int):
            return str(v)
        if isinstance(v, float) and v.is_integer():
            return str(int(v))  # JS prints 3.0 as 3
        if isinstance(v, str):
            return json.dumps(v, ensure_ascii=False)
        raise TypeError(f"not modelled: {v!r}")
    return enc(value).encode("utf-8")


def _ts_hash_receipt_obj(obj, truncate=64, profile=None) -> str:
    return hashlib.sha256(_ts_jcs(obj)).hexdigest()[:truncate]


def _ts_evidence(receipt: dict) -> dict:
    """Unsigned receipt with content hashes and fingerprints as the TS SDK derived them."""
    r = copy.deepcopy(receipt)
    r.pop("receipt_signature", None)
    r["context_hash"] = _ts_hash_receipt_obj(r["inputs"])
    r["output_hash"] = _ts_hash_receipt_obj(r["outputs"])
    with patch.object(fingerprint_mod, "hash_receipt_obj", _ts_hash_receipt_obj):
        fps = fingerprint_mod.compute_fingerprints(r)
    r["receipt_fingerprint"] = fps.receipt_fingerprint
    r["full_fingerprint"] = fps.full_fingerprint
    return r


def _ts_sign(receipt: dict, private_key_path, encode=_ts_jcs) -> dict:
    """receipt_sig_v1 as the TS SDK signed: JCS bytes of the sanitized signable.

    ``encode=canonical_json_bytes`` forces UTF-8-order signature bytes, to
    build deliberately mixed-profile receipts.
    """
    key = load_private_key(private_key_path)
    block = {
        "signature": "",
        "key_id": compute_key_id(key.public_key()),
        "signed_by": "sanna-ts",
        "signed_at": "2026-03-01T00:00:00+00:00",
        "scheme": "receipt_sig_v1",
    }
    signable = copy.deepcopy(receipt)
    signable["receipt_signature"] = dict(block)
    raw = key.sign(encode(sanitize_for_signing(signable)))
    block["signature"] = base64.b64encode(raw).decode("ascii")
    receipt["receipt_signature"] = block
    return receipt


# =============================================================================
# Receipt content with names whose order differs between the profiles
# =============================================================================

def _set_inputs(r: dict) -> None:
    r["inputs"]["args"] = {
        "10": 1,
        "9": 2,
        EMOJI: {"z": [{FULLWIDTH_A: True, EMOJI: None}], FULLWIDTH_A: "x"},
        FULLWIDTH_A: [3, 1, 2],
    }


def _set_outputs(r: dict) -> None:
    r["outputs"]["content"] = [{EMOJI: "a", FULLWIDTH_A: "b"}]


def _set_extensions(r: dict) -> None:
    ext = r.get("extensions") or {}
    ext["com.example.ts"] = {EMOJI: 1, FULLWIDTH_A: {"10": 1, "9": 2}}
    r["extensions"] = ext


def _set_signature_only(r: dict) -> None:
    # Signed but neither content-hashed nor fingerprinted.
    r["identity_verification"] = {
        "total_claims": 1, "verified": 1, "failed": 0, "unverified": 0,
        "all_verified": True,
        "claims": [{
            "provider": "example", "claim_type": "org", "credential_id": "cred-1",
            "status": "verified", EMOJI: "x", FULLWIDTH_A: "y",
        }],
    }


VARIANTS = {
    "inputs": (_set_inputs,),
    "outputs": (_set_outputs,),
    "extensions": (_set_extensions,),
    "signature-only": (_set_signature_only,),
    "all": (_set_inputs, _set_outputs, _set_extensions, _set_signature_only),
}

# What a canonical-only verifier gets wrong for a genuine TS receipt.
CANONICAL_FAILURES = {
    "inputs": {"content", "signature"},
    "outputs": {"content", "signature"},
    "extensions": {"fingerprint", "signature"},
    "signature-only": {"signature"},
    "all": {"content", "fingerprint", "signature"},
}


def _apply(r: dict, variant: str) -> dict:
    for setter in VARIANTS[variant]:
        setter(r)
    return r


def _base() -> dict:
    """Normal cv=10 gateway emission from the Python producer (unsigned)."""
    trace = {
        "correlation_id": "unicode-profile-test",
        "observations": [],
        "output": {"final_answer": "The weather report is sunny."},
        "input": "What is the weather report?",
    }
    return receipt_to_dict(generate_receipt(
        trace,
        invariants_scope="full",
        enforcement_surface="gateway",
        agent_identity={"agent_session_id": "unicode-profile-session"},
    ))


def _python_evidence(r: dict) -> dict:
    """Rebind content hashes and fingerprints as the Python emitters do."""
    r["context_hash"] = hash_obj(r["inputs"])
    r["output_hash"] = hash_obj(r["outputs"])
    fps = compute_fingerprints(r)
    r["receipt_fingerprint"] = fps.receipt_fingerprint
    r["full_fingerprint"] = fps.full_fingerprint
    return r


def _failures(r: dict, pub, profile: str) -> set:
    fails = set()
    if verify_content_hashes(r, profile=profile)[0]:
        fails.add("content")
    if not verify_fingerprint(r, profile=profile)[0]:
        fails.add("fingerprint")
    if not _verify_receipt_with_key(r, load_public_key(pub), profile):
        fails.add("signature")
    return fails


def _reverse_insertion(v):
    if isinstance(v, dict):
        return {k: _reverse_insertion(v[k]) for k in reversed(list(v))}
    if isinstance(v, list):
        return [_reverse_insertion(x) for x in v]
    return v


@pytest.fixture
def keys(tmp_path):
    pairs = {}
    for label in ("signer", "other"):
        priv, pub = generate_keypair(tmp_path / label)
        pairs[label] = (str(priv), str(pub))
    return pairs


def _write(tmp_path, receipt, name="receipt.json") -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(receipt), encoding="utf-8")
    return path


def _cli(capsys, entry, path, *argv):
    capsys.readouterr()
    if entry == "sanna-verify":
        argv_full = ["sanna-verify", str(path), *argv, "--format", "json"]
        main = main_verify
    else:
        argv_full = ["sanna", "verify", str(path), *argv, "--format", "json"]
        main = main_sanna
    with patch("sys.argv", argv_full):
        rc = main()
    out = json.loads(capsys.readouterr().out)
    assert out["exit_code"] == rc
    assert out["valid"] is (rc == 0)
    return rc, out


# =============================================================================
# Encoding
# =============================================================================

def test_profiles_order_property_names_explicitly():
    obj = {
        EMOJI: 1, FULLWIDTH_A: 2, "9": 3, "10": 4, "b": [3, 1, 2],
        "a": {EMOJI: 0, FULLWIDTH_A: 0},
    }
    canonical = (
        '{"10":4,"9":3,"a":{"Ａ":0,"\U0001f600":0},"b":[3,1,2],'
        '"Ａ":2,"\U0001f600":1}'
    ).encode("utf-8")
    legacy = (
        '{"10":4,"9":3,"a":{"\U0001f600":0,"Ａ":0},"b":[3,1,2],'
        '"\U0001f600":1,"Ａ":2}'
    ).encode("utf-8")
    for o in (obj, _reverse_insertion(obj)):
        assert receipt_canonical_json_bytes(o) == canonical
        assert canonical_json_bytes(o) == canonical  # Python output unchanged
        assert receipt_canonical_json_bytes(o, LEGACY) == legacy
        assert _ts_jcs(o) == legacy  # verifier profile matches the TS model
    assert receipt_key_orders_diverge(obj)


def test_divergence_walk_terminates_on_cyclic_input():
    loop = {"x": [], EMOJI: 1}
    loop["x"].append(loop)
    loop["x"].append(loop["x"])
    assert receipt_key_orders_diverge(loop) is False
    loop["x"].append({EMOJI: 1, FULLWIDTH_A: 2})
    assert receipt_key_orders_diverge(loop) is True


@pytest.mark.parametrize("obj", [
    {EMOJI: 1, "a": 2, "中": 3, "10": 4, "9": 5},
    {FULLWIDTH_A: 1, "é": 2},
    [{"x": {EMOJI: [1]}}],
])
def test_profiles_coincide_without_divergent_names(obj):
    assert not receipt_key_orders_diverge(obj)
    assert receipt_canonical_json_bytes(obj, LEGACY) == canonical_json_bytes(obj)


# =============================================================================
# New (Python) receipts: canonical profile only
# =============================================================================

def test_python_receipt_with_divergent_names_is_canonical(tmp_path, capsys, keys):
    priv, pub = keys["signer"]
    receipt = sign_receipt(_python_evidence(_apply(_base(), "all")), priv)
    assert receipt_key_orders_diverge(receipt)
    assert _failures(receipt, pub, CANONICAL) == set()
    assert _failures(receipt, pub, LEGACY) == {"content", "fingerprint", "signature"}

    path = _write(tmp_path, receipt)
    for entry in ENTRIES:
        rc, out = _cli(capsys, entry, path, "--public-key", pub, "--strict")
        assert rc == 0, out["errors"]
        assert out["signature_verified"] is True
        assert LEGACY_TS_UTF16_PROFILE_WARNING not in out["warnings"]


# =============================================================================
# Historic TypeScript receipts: one legacy profile for all evidence
# =============================================================================

@pytest.mark.parametrize("variant", sorted(VARIANTS))
def test_historic_ts_receipt_verifies_under_legacy_profile(tmp_path, capsys, keys, variant):
    priv, pub = keys["signer"]
    receipt = _ts_sign(_ts_evidence(_apply(_base(), variant)), priv)
    assert _failures(receipt, pub, CANONICAL) == CANONICAL_FAILURES[variant]
    assert _failures(receipt, pub, LEGACY) == set()
    assert verify_receipt_signature(receipt, pub) is True

    for name, stored in (("as-signed", receipt), ("reversed", _reverse_insertion(receipt))):
        path = _write(tmp_path, stored, f"{name}.json")
        for entry in ENTRIES:
            rc, out = _cli(capsys, entry, path, "--public-key", pub, "--strict")
            assert rc == 0, (name, entry, out["errors"])
            assert out["signature_present"] is True
            assert out["signature_verified"] is True
            assert out["fingerprint_match"] is True
            assert LEGACY_TS_UTF16_PROFILE_WARNING in out["warnings"]


@pytest.mark.parametrize("variant", ["all", "signature-only"])
def test_historic_ts_receipt_wrong_key_rejected(tmp_path, capsys, keys, variant):
    priv, pub = keys["signer"]
    other_priv, other_pub = keys["other"]
    unsigned = _ts_evidence(_apply(_base(), variant))
    by_signer = _ts_sign(copy.deepcopy(unsigned), priv)
    by_other = _ts_sign(copy.deepcopy(unsigned), other_priv)  # same content, honest other key

    for receipt, key, ok in (
        (by_signer, other_pub, False),
        (by_other, pub, False),
        (by_other, other_pub, True),
    ):
        path = _write(tmp_path, receipt)
        for entry in ENTRIES:
            rc, out = _cli(capsys, entry, path, "--public-key", key, "--strict")
            assert out["signature_verified"] is ok
            if ok:
                assert rc == 0, out["errors"]
            else:
                assert rc == 5, out["errors"]
                assert SIG_FAILED in " ".join(out["errors"])
                assert STRICT_NOT_VERIFIED in out["errors"]


@pytest.mark.parametrize("where, expected", [
    ("inputs", "context_hash mismatch"),
    ("extensions", "Fingerprint mismatch"),
])
def test_historic_ts_receipt_tamper_rejected(tmp_path, capsys, keys, where, expected):
    priv, pub = keys["signer"]
    receipt = _ts_sign(_ts_evidence(_apply(_base(), where)), priv)
    if where == "inputs":
        receipt["inputs"]["args"][EMOJI][FULLWIDTH_A] = "tampered"
    else:
        receipt["extensions"]["com.example.ts"][FULLWIDTH_A]["9"] = 3
    path = _write(tmp_path, receipt)
    for entry in ENTRIES:
        rc, out = _cli(capsys, entry, path, "--public-key", pub, "--strict")
        assert rc == 3, out["errors"]
        assert out["signature_verified"] is False
        assert any(expected in e for e in out["errors"]), out["errors"]


def test_cross_profile_evidence_is_never_combined(tmp_path, capsys, keys):
    """Each half genuinely verifies under its own profile; the receipt does not."""
    priv, pub = keys["signer"]
    # Legacy content hashes/fingerprints, signature over canonical bytes.
    legacy_evidence_canonical_sig = _ts_sign(
        _ts_evidence(_apply(_base(), "all")), priv, encode=canonical_json_bytes,
    )
    # Canonical content hashes/fingerprints, signature over legacy bytes.
    canonical_evidence_legacy_sig = _ts_sign(_python_evidence(_apply(_base(), "all")), priv)

    for receipt in (legacy_evidence_canonical_sig, canonical_evidence_legacy_sig):
        assert _failures(receipt, pub, CANONICAL) and _failures(receipt, pub, LEGACY)
        # The signature itself is genuine, and is reported truthfully...
        assert verify_receipt_signature(receipt, pub) is True
        result = verify_receipt(receipt, load_schema(), public_key_path=pub)
        assert result.valid is False
        assert result.exit_code == 3
        path = _write(tmp_path, receipt)
        for entry in ENTRIES:
            rc, out = _cli(capsys, entry, path, "--public-key", pub, "--strict")
            # ...but never combined with content verified under the other profile.
            assert rc == 3, out["errors"]
            assert out["signature_verified"] is True
            assert any("context_hash mismatch" in e for e in out["errors"]), out["errors"]


def test_unsigned_historic_ts_receipt_is_not_authenticated(tmp_path, capsys, keys):
    _, pub = keys["signer"]
    path = _write(tmp_path, _ts_evidence(_apply(_base(), "all")))
    for entry in ENTRIES:
        rc, out = _cli(capsys, entry, path)
        assert rc == 0, out["errors"]
        assert out["signature_present"] is False
        assert out["signature_verified"] is False
        assert LEGACY_TS_UTF16_PROFILE_WARNING in out["warnings"]

        rc, out = _cli(capsys, entry, path, "--public-key", pub, "--strict")
        assert rc == 5
        assert out["signature_verified"] is False
        assert STRICT_UNSIGNED in out["errors"]


# =============================================================================
# Public signer: re-signing a copy of existing evidence vs. new receipts
# =============================================================================

def _public_signers(priv):
    return (
        ("path", lambda r: sign_receipt(r, priv, signed_by="re-signer")),
        ("pem", lambda r: sign_receipt_from_pem(
            r, Path(priv).read_bytes(), signed_by="re-signer")),
    )


PRESERVED_FIELDS = (
    "receipt_id", "correlation_id", "context_hash", "output_hash",
    "receipt_fingerprint", "full_fingerprint", "inputs", "outputs",
    "extensions", "identity_verification",
)


@pytest.mark.parametrize("variant", sorted(VARIANTS))
def test_resigning_archived_ts_receipt_keeps_its_profile(tmp_path, capsys, keys, variant):
    """A parsed, unchanged historic TS receipt re-signed with a fresh key stays valid."""
    priv, pub = keys["signer"]
    fresh_priv, fresh_pub = keys["other"]
    archived = _write(
        tmp_path, _ts_sign(_ts_evidence(_apply(_base(), variant)), priv), "archived.json",
    )
    source_bytes = archived.read_bytes()
    original = json.loads(source_bytes)
    # Content/fingerprint commitments that the profile choice must honour.
    needs_legacy = CANONICAL_FAILURES[variant] - {"signature"}
    profile = LEGACY if needs_legacy else CANONICAL

    for label, sign in _public_signers(fresh_priv):
        resigned = sign(copy.deepcopy(original))

        assert archived.read_bytes() == source_bytes, label
        for name in PRESERVED_FIELDS:
            assert resigned.get(name) == original.get(name), (label, name)
        assert resigned["receipt_signature"]["key_id"] != original["receipt_signature"]["key_id"]

        # One profile for every check; never content in one and signature in the other.
        assert _failures(resigned, fresh_pub, profile) == set(), label
        other = CANONICAL if profile == LEGACY else LEGACY
        assert "signature" in _failures(resigned, fresh_pub, other), label
        assert verify_receipt_signature(resigned, fresh_pub) is True
        assert verify_receipt_signature(resigned, pub) is False

        result = verify_receipt(resigned, load_schema(), public_key_path=fresh_pub)
        assert result.valid, (label, result.errors)
        assert (LEGACY_TS_UTF16_PROFILE_WARNING in result.warnings) is bool(needs_legacy)

        path = _write(tmp_path, resigned, f"resigned-{label}.json")
        for entry in ENTRIES:
            rc, out = _cli(capsys, entry, path, "--public-key", fresh_pub, "--strict")
            assert rc == 0, (label, entry, out["errors"])
            assert out["signature_verified"] is True
            assert out["fingerprint_match"] is True


@pytest.mark.parametrize("variant", sorted(VARIANTS))
def test_public_signer_writes_new_receipts_canonically(keys, variant):
    """Fresh ordinary data, re-signed copies of it and stale evidence: UTF-8 only."""
    priv, pub = keys["signer"]
    other_priv, other_pub = keys["other"]
    for label, sign in _public_signers(priv):
        fresh = sign(_python_evidence(_apply(_base(), variant)))
        assert receipt_key_orders_diverge(fresh)
        assert _failures(fresh, pub, CANONICAL) == set(), label
        assert not _verify_receipt_with_key(fresh, load_public_key(pub), LEGACY)
        result = verify_receipt(fresh, load_schema(), public_key_path=pub)
        assert result.valid, (label, result.errors)
        assert LEGACY_TS_UTF16_PROFILE_WARNING not in result.warnings

        resigned = sign_receipt(copy.deepcopy(fresh), other_priv)
        assert _failures(resigned, other_pub, CANONICAL) == set(), label

        # Commitments coherent in neither profile never select the legacy order.
        stale = sign(_apply(_base(), variant))
        assert _verify_receipt_with_key(stale, load_public_key(pub), CANONICAL), label
        assert not _verify_receipt_with_key(stale, load_public_key(pub), LEGACY), label


# =============================================================================
# Evidence bundles
# =============================================================================

@pytest.mark.parametrize("case, valid", [
    ("ts-all", True),
    ("ts-signature-only", True),
    ("canonical-evidence-legacy-sig", False),
])
def test_bundle_uses_one_profile(tmp_path, case, valid):
    priv, pub = generate_keypair(tmp_path / "keys", signed_by="unicode-bundle")
    const_path = tmp_path / "constitution.yaml"
    save_constitution(
        sign_constitution(
            load_constitution(str(CONSTITUTION), validate=True),
            private_key_path=str(priv), signed_by="unicode-bundle",
        ),
        const_path,
    )
    const = load_constitution(str(const_path))
    check_configs, custom_records = configure_checks(const)
    base = generate_constitution_receipt(
        build_trace_data(
            correlation_id="unicode-bundle-001",
            query="What is the refund policy?",
            context="Physical products: 30-day returns. Digital: non-refundable.",
            output="Physical products can be returned within 30 days.",
        ),
        check_configs=check_configs,
        custom_records=custom_records,
        constitution_ref=constitution_to_receipt_ref(const),
        constitution_version=const.schema_version,
        enforcement_surface="gateway",
        invariants_scope="full",
        agent_identity={"agent_session_id": "unicode-bundle-session"},
    )
    if case == "ts-all":
        receipt = _ts_sign(_ts_evidence(_apply(base, "all")), str(priv))
    elif case == "ts-signature-only":
        receipt = _ts_sign(_ts_evidence(_apply(base, "signature-only")), str(priv))
    else:
        receipt = _ts_sign(_python_evidence(_apply(base, "all")), str(priv))

    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    bundle_path = tmp_path / "bundle.zip"
    create_bundle(receipt_path, const_path, pub, bundle_path)

    key_id = compute_key_id(load_public_key(str(pub)))
    for anchor in (None, {key_id}):
        result = verify_bundle(bundle_path, trusted_key_ids=anchor)
        assert result.valid is valid, (anchor, result.errors)
        if valid:
            assert all(c.passed for c in result.checks), result.checks
            assert LEGACY_TS_UTF16_PROFILE_WARNING in result.warnings
        else:
            assert any("context_hash mismatch" in e for e in result.errors), result.errors

def test_saved_typescript_gateway_receipt(capsys):
    """The actual pre-fix full-mode artifact must verify without being rewritten."""
    tests = Path(__file__).resolve().parent
    path = tests / "fixtures" / "historical-ts-unicode-full-receipt.json"
    public_key = tests / ".test_keys" / "historical-ts-unicode.pub"
    saved = path.read_bytes()
    assert hashlib.sha256(saved).hexdigest() == (
        "8ba36bd075e515d28d195b0d641b08a6c19ba54a07a65cefb3898260866cfb32"
    )
    rc, result = _cli(capsys, "sanna-verify", path, "--public-key", str(public_key), "--strict")
    assert rc == 0, result["errors"]
    assert result["signature_verified"] is True
    assert path.read_bytes() == saved
