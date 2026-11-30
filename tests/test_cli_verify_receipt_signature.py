"""Public ``sanna-verify`` CLI: receipt signature reporting and ``--strict``.

Regression coverage for the CLI reading ``receipt_signature.value`` while
signed receipts carry ``receipt_signature.signature``, which reported genuine
signed receipts as unsigned and made ``--strict`` reject them. Receipts are
genuinely signed via the normal ``generate_receipt`` + ``sign_receipt`` path
and anchored against the shared verifier ``verify_receipt_signature``.
"""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from sanna.cli import main_verify
from sanna.crypto import generate_keypair, sign_receipt, verify_receipt_signature
from sanna.receipt import generate_receipt, receipt_to_dict

LEGACY_FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "spec" / "fixtures" / "receipts" / "archive" / "v1.4" / "full-featured.json"
)

STRICT_UNSIGNED = "--strict: Receipt is unsigned. Provide a signed receipt."
STRICT_NO_KEY = "--strict: Receipt is signed but no --public-key provided."
STRICT_NOT_VERIFIED = (
    "--strict: Receipt signature did not verify against the provided --public-key."
)
SIG_FAILED = "Receipt signature verification FAILED"
NO_KEY_WARNING = "Receipt is signed but no --public-key provided. Signature UNVERIFIED."
NO_SIG_WITH_KEY = "Receipt has no signature but a public key was provided"
PRIVACY = "REDACTION_CLAIM_WITHOUT_MARKER"
FINGERPRINT = "Fingerprint mismatch"

VERIFIED = "Signature:   ✓ Verified"
FAILED = "Signature:   ✗ FAILED (does not verify against --public-key)"
UNVERIFIED = "Signature:   ⚠ UNVERIFIED (provide --public-key to verify)"
NOT_SIGNED = "Signature:   Not signed"


@pytest.fixture
def keys(tmp_path):
    pairs = {}
    for label in ("signer", "other"):
        priv, pub = generate_keypair(tmp_path / label)
        pairs[label] = (str(priv), str(pub))
    return pairs


def _receipt(keys, kind="signed", *, content_mode=None, alter_fingerprint=False):
    """Normal cv=10 gateway emission; genuinely signed unless ``kind`` is unsigned."""
    trace = {
        "correlation_id": "cli-sig-test",
        "observations": [],
        "output": {"final_answer": "The weather report is sunny."},
        "input": "What is the weather report?",
    }
    kwargs = {
        "invariants_scope": "full",
        "enforcement_surface": "gateway",
        "agent_identity": {"agent_session_id": "cli-sig-session"},
    }
    if content_mode is not None:
        kwargs["content_mode"] = content_mode
    receipt = receipt_to_dict(generate_receipt(trace, **kwargs))
    if kind == "unsigned":
        receipt.pop("receipt_signature", None)
        return receipt
    if kind == "null-sig":
        receipt["receipt_signature"] = None
        return receipt
    if alter_fingerprint:
        receipt["correlation_id"] = "cli-sig-test-altered"

    priv, pub = keys["signer"]
    receipt = sign_receipt(receipt, priv, signed_by="cli-sig-test")
    assert "value" not in receipt["receipt_signature"]
    assert verify_receipt_signature(receipt, pub) is True
    if kind == "tampered":
        # key_id still matches; only the real Ed25519 check can catch this.
        receipt["receipt_signature"]["signed_by"] = "someone-else"
        assert verify_receipt_signature(receipt, pub) is False
    return receipt


def _write(tmp_path, receipt):
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(receipt))
    return path


def _verify(capsys, path, *argv):
    """Run the public CLI in JSON and summary formats; return (rc, json, summary)."""
    capsys.readouterr()
    with patch("sys.argv", ["sanna-verify", str(path), *argv, "--format", "json"]):
        rc = main_verify()
    out = json.loads(capsys.readouterr().out)
    assert out["exit_code"] == rc
    assert out["valid"] is (rc == 0)
    with patch("sys.argv", ["sanna-verify", str(path), *argv]):
        assert main_verify() == rc
    return rc, out, capsys.readouterr().out


def _key_args(keys, key):
    return ["--public-key", keys[key][1]] if key else []


def _has(messages, needle):
    return any(needle in m for m in messages)


@pytest.mark.parametrize(
    "kind, key, strict, rc, present, verified, summary, required, forbidden",
    [
        pytest.param("signed", "signer", False, 0, True, True, VERIFIED, [], [SIG_FAILED],
                     id="signed-correct-key"),
        pytest.param("signed", "signer", True, 0, True, True, VERIFIED, [], ["--strict:"],
                     id="signed-correct-key-strict"),
        pytest.param("signed", "other", False, 5, True, False, FAILED, [SIG_FAILED], [],
                     id="signed-wrong-key"),
        pytest.param("signed", "other", True, 5, True, False, FAILED,
                     [SIG_FAILED, STRICT_NOT_VERIFIED], [STRICT_UNSIGNED],
                     id="signed-wrong-key-strict"),
        pytest.param("tampered", "signer", True, 5, True, False, FAILED,
                     [STRICT_NOT_VERIFIED], [], id="key-id-match-tampered-strict"),
        pytest.param("signed", None, False, 0, True, False, UNVERIFIED, [NO_KEY_WARNING], [],
                     id="signed-no-key"),
        pytest.param("signed", None, True, 5, True, False, UNVERIFIED,
                     [STRICT_NO_KEY], [STRICT_UNSIGNED], id="signed-no-key-strict"),
        pytest.param("unsigned", None, False, 0, False, False, NOT_SIGNED, [], [],
                     id="unsigned"),
        pytest.param("unsigned", "signer", False, 5, False, False, NOT_SIGNED,
                     [NO_SIG_WITH_KEY], [], id="unsigned-with-key"),
        pytest.param("unsigned", "signer", True, 5, False, False, NOT_SIGNED,
                     [STRICT_UNSIGNED], [], id="unsigned-with-key-strict"),
        pytest.param("null-sig", None, True, 5, False, False, NOT_SIGNED,
                     [STRICT_UNSIGNED], [], id="null-signature-strict"),
    ],
)
def test_signature_matrix(
    tmp_path, capsys, keys,
    kind, key, strict, rc, present, verified, summary, required, forbidden,
):
    path = _write(tmp_path, _receipt(keys, kind))
    argv = _key_args(keys, key) + (["--strict"] if strict else [])

    got_rc, out, text = _verify(capsys, path, *argv)

    messages = out["errors"] + out["warnings"]
    assert got_rc == rc, out["errors"]
    assert out["signature_present"] is present
    assert out["signature_verified"] is verified
    assert out["strict_mode"] is strict
    assert summary in text
    for needle in required:
        assert _has(messages, needle), (needle, messages)
    for needle in forbidden:
        assert not _has(messages, needle), (needle, messages)


@pytest.mark.parametrize(
    "failure, rc, marker",
    [
        pytest.param({"content_mode": "redacted"}, 5, PRIVACY, id="privacy"),
        pytest.param({"alter_fingerprint": True}, 3, FINGERPRINT, id="fingerprint"),
    ],
)
@pytest.mark.parametrize("key", ["signer", "other"])
def test_strict_composes_with_semantic_failure(tmp_path, capsys, keys, failure, rc, marker, key):
    """The semantic failure keeps its exit code and diagnostic; the signature
    status is reported independently and truthfully alongside it."""
    path = _write(tmp_path, _receipt(keys, **failure))

    got_rc, out, text = _verify(capsys, path, *_key_args(keys, key), "--strict")

    assert got_rc == rc, out["errors"]
    assert _has(out["errors"], marker), out["errors"]
    assert out["signature_present"] is True
    if key == "signer":
        assert out["signature_verified"] is True
        assert STRICT_NOT_VERIFIED not in out["errors"]
        assert VERIFIED in text
    else:
        # verify_receipt may stop before its own signature step on a semantic
        # failure, so --strict supplies the signature diagnostic; both stay visible.
        assert out["signature_verified"] is False
        assert STRICT_NOT_VERIFIED in out["errors"]
        assert FAILED in text


def test_published_legacy_cv9_receipt_reported_as_signed(capsys):
    """Archived v1.4 signed receipt (signing key not published): present, unverified."""
    if not LEGACY_FIXTURE.exists():
        pytest.skip(f"spec fixture not found: {LEGACY_FIXTURE}")

    rc, out, text = _verify(capsys, LEGACY_FIXTURE)
    assert rc == 0, out["errors"]
    assert out["signature_present"] is True
    assert out["signature_verified"] is False
    assert NO_KEY_WARNING in out["warnings"]
    assert UNVERIFIED in text

    rc, out, _ = _verify(capsys, LEGACY_FIXTURE, "--strict")
    assert rc == 5
    assert STRICT_NO_KEY in out["errors"]
    assert STRICT_UNSIGNED not in out["errors"]


# ---------------------------------------------------------------------------
# --receipt-set: every member gets the single-receipt key / --strict policy
# ---------------------------------------------------------------------------

def _write_set(tmp_path, receipts):
    set_dir = tmp_path / "receipt-set"
    set_dir.mkdir()
    for i, receipt in enumerate(receipts):
        (set_dir / f"r{i}.json").write_text(json.dumps(receipt))
    return set_dir


def _verify_set(capsys, set_dir, *argv):
    """Run ``--receipt-set`` in JSON and summary formats; return (rc, json, summary)."""
    capsys.readouterr()
    with patch("sys.argv", ["sanna-verify", "--receipt-set", str(set_dir), *argv, "--format", "json"]):
        rc = main_verify()
    out = json.loads(capsys.readouterr().out)
    assert out["exit_code"] == rc
    assert out["valid"] is (rc == 0)
    with patch("sys.argv", ["sanna-verify", "--receipt-set", str(set_dir), *argv]):
        assert main_verify() == rc
    return rc, out, capsys.readouterr().out


def _members(out):
    return {m["receipt_id"]: m for m in out["receipts"]}


def test_receipt_set_signed_with_trusted_key_strict(tmp_path, capsys, keys):
    receipts = [_receipt(keys), _receipt(keys)]
    set_dir = _write_set(tmp_path, receipts)

    rc, out, text = _verify_set(capsys, set_dir, "--public-key", keys["signer"][1], "--strict")

    assert rc == 0, out
    assert out["receipt_count"] == 2
    assert out["valid_count"] == 2
    assert out["strict_mode"] is True
    for member in out["receipts"]:
        assert member["valid"] is True
        assert member["signature_present"] is True
        assert member["signature_verified"] is True
        assert member["errors"] == []
    assert "Receipt set: PASS (2/2 receipt(s) valid)" in text


def test_receipt_set_mixed_signed_unsigned(tmp_path, capsys, keys):
    signed, unsigned = _receipt(keys), _receipt(keys, "unsigned")
    set_dir = _write_set(tmp_path, [signed, unsigned])

    # Ordinary non-strict, no key: unchanged behaviour plus the no-key warning.
    rc, out, _ = _verify_set(capsys, set_dir)
    members = _members(out)
    assert rc == 0, out
    assert members[signed["receipt_id"]]["signature_present"] is True
    assert members[signed["receipt_id"]]["signature_verified"] is False
    assert NO_KEY_WARNING in members[signed["receipt_id"]]["warnings"]
    assert members[unsigned["receipt_id"]]["signature_present"] is False

    # --strict with the trusted key: the unsigned member fails, the signed passes.
    rc, out, text = _verify_set(capsys, set_dir, "--public-key", keys["signer"][1], "--strict")
    members = _members(out)
    assert rc == 5
    assert out["valid_count"] == 1
    assert members[signed["receipt_id"]]["valid"] is True
    assert members[signed["receipt_id"]]["signature_verified"] is True
    assert members[unsigned["receipt_id"]]["valid"] is False
    assert STRICT_UNSIGNED in members[unsigned["receipt_id"]]["errors"]
    assert "Receipt set: FAIL (1/2 receipt(s) valid)" in text

    # --strict without a key: the signed member reports the missing key.
    rc, out, _ = _verify_set(capsys, set_dir, "--strict")
    members = _members(out)
    assert rc == 5
    assert STRICT_NO_KEY in members[signed["receipt_id"]]["errors"]
    assert STRICT_UNSIGNED in members[unsigned["receipt_id"]]["errors"]


def test_receipt_set_rejects_positional_receipt(tmp_path, capsys, keys):
    receipt = _receipt(keys)
    set_dir = _write_set(tmp_path, [receipt])
    with patch("sys.argv", ["sanna-verify", str(set_dir / "r0.json"), "--receipt-set", str(set_dir)]):
        assert main_verify() == 5
    assert "not both" in capsys.readouterr().err


def test_verify_receipt_set_api_trusted_key(keys):
    from sanna.verify import load_schema, verify_receipt_set

    signed, unsigned = _receipt(keys), _receipt(keys, "unsigned")
    results = verify_receipt_set(
        [signed, unsigned], schema=load_schema(), public_key_path=keys["signer"][1],
    )
    assert results[signed["receipt_id"]].valid is True
    assert results[unsigned["receipt_id"]].valid is False
    assert _has(results[unsigned["receipt_id"]].errors, NO_SIG_WITH_KEY)

    # Without a key the ordinary behaviour is unchanged.
    results = verify_receipt_set([signed, unsigned], schema=load_schema())
    assert all(r.valid for r in results.values())

    # The reserved placeholder is rejected rather than silently ignored.
    with pytest.raises(ValueError, match="public_key_path"):
        verify_receipt_set([signed], schema=load_schema(), public_key=keys["signer"][1])


def test_verify_receipt_set_api_rejects_duplicate_receipt_id(keys):
    from sanna.verify import DuplicateReceiptIdError, load_schema, verify_receipt_set

    signed = _receipt(keys)
    with pytest.raises(DuplicateReceiptIdError, match="duplicate receipt_id") as excinfo:
        verify_receipt_set(
            [signed, signed], schema=load_schema(), public_key_path=keys["signer"][1],
        )
    assert excinfo.value.duplicate_ids == [signed["receipt_id"]]
