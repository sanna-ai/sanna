"""Strict bundle verdict must be at least as strict as standalone verification.

Regression for a bundle-verification gap: step 2 of ``verify_bundle`` only
failed on JSON-schema errors (standalone exit code 2). A receipt whose schema,
fingerprint and Ed25519 signature are all intact but which standalone
``verify_receipt`` rejects -- content hash mismatch, a false redaction /
``hashes_only`` privacy claim, or a status/count inconsistency -- was reported
as a VALID bundle, because ``inputs``, ``outputs``, ``content_mode`` and the
check counters are not fingerprint fields.

Every receipt here is produced by the normal constitution receipt producer
(``generate_constitution_receipt``, the same function the gateway calls) and
then honestly signed with the test key, exactly as an emitter would. Each test
verifies the very ``receipt.json`` bytes stored in the bundle with both the
standalone verifier and the bundle verifier.

A legacy stripped ``hashes_only`` gateway call (no fingerprint-bound omission
declaration) can only be attributed via an externally trusted receipt
signature. The bundle hands its receipt key to standalone only when the key's
computed key_id is in the caller's trust anchor, so those cases are verified
both anchored (accepted) and unanchored (not certified).
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from sanna.bundle import BundleCheck, BundleVerificationResult, create_bundle, verify_bundle
from sanna.constitution import (
    constitution_to_receipt_ref,
    load_constitution,
    save_constitution,
    sign_constitution,
)
from sanna.crypto import compute_key_id, generate_keypair, load_public_key, sign_receipt
from sanna.enforcement import configure_checks
from sanna.middleware import build_trace_data, generate_constitution_receipt
from sanna.verify import load_schema, verify_receipt

CONSTITUTION = Path(__file__).parent / "constitutions" / "with_authority.yaml"
CHAIN_SKIPPED = "Constitution chain NOT verified"


# =============================================================================
# Producer helpers
# =============================================================================

@pytest.fixture
def keypair(tmp_path):
    return generate_keypair(tmp_path / "keys", signed_by="bundle-parity")


@pytest.fixture
def signed_const_path(tmp_path, keypair):
    priv, _ = keypair
    const = load_constitution(str(CONSTITUTION), validate=True)
    signed = sign_constitution(const, private_key_path=str(priv), signed_by="bundle-parity")
    out = tmp_path / "constitution.yaml"
    save_constitution(signed, out)
    return out


def _produce(const_path: Path, *, gateway: bool) -> dict:
    """Unsigned receipt from the normal producer.

    ``gateway=False`` is the legacy library-middleware shape (cv=9).
    ``gateway=True`` uses the gateway's producer arguments (cv=10).
    """
    const = load_constitution(str(const_path))
    check_configs, custom_records = configure_checks(const)
    trace = build_trace_data(
        correlation_id="bundle-parity-001",
        query="What is the refund policy?",
        context="Physical products: 30-day returns. Digital: non-refundable.",
        output="Physical products can be returned within 30 days.",
    )
    kwargs = {}
    if gateway:
        kwargs = dict(
            enforcement_surface="gateway",
            invariants_scope="full",
            agent_identity={"agent_session_id": "bundle-parity-session"},
        )
    return generate_constitution_receipt(
        trace,
        check_configs=check_configs,
        custom_records=custom_records,
        constitution_ref=constitution_to_receipt_ref(const),
        constitution_version=const.schema_version,
        **kwargs,
    )


def _hashes_only(receipt: dict) -> dict:
    """The hashes_only gateway emitter shape: content dropped, digests kept."""
    receipt["content_mode"] = "hashes_only"
    receipt["content_mode_source"] = "local_config"
    receipt["inputs"] = {}
    receipt["outputs"] = {}
    return receipt


def _bundle(tmp_path, keypair, const_path, receipt: dict, name: str) -> tuple[Path, Path]:
    priv, pub = keypair
    signed = sign_receipt(receipt, str(priv))
    receipt_path = tmp_path / f"{name}.receipt.json"
    receipt_path.write_text(json.dumps(signed, indent=2), encoding="utf-8")
    bundle_path = tmp_path / f"{name}.zip"
    create_bundle(receipt_path, const_path, pub, bundle_path)
    return bundle_path, receipt_path


def _standalone_on_bundle_bytes(bundle_path: Path, receipt_path: Path):
    """Run standalone verification on the exact receipt bytes in the bundle."""
    with zipfile.ZipFile(bundle_path) as zf:
        data = zf.read("receipt.json")
    assert data == receipt_path.read_bytes()
    return verify_receipt(json.loads(data), load_schema())


def _check(result: BundleVerificationResult, name: str) -> BundleCheck:
    return next(c for c in result.checks if c.name == name)


# =============================================================================
# Positive: valid bundles stay valid, warnings become visible
# =============================================================================

def test_legacy_cv9_bundle_valid_with_informational_warning(tmp_path, keypair, signed_const_path):
    receipt = _produce(signed_const_path, gateway=False)
    assert receipt["checks_version"] == "9"
    bundle, rpath = _bundle(tmp_path, keypair, signed_const_path, receipt, "cv9")

    standalone = _standalone_on_bundle_bytes(bundle, rpath)
    assert standalone.valid, standalone.errors

    result = verify_bundle(bundle)
    assert result.valid is True, result.errors
    assert all(c.passed for c in result.checks)
    assert len(result.checks) == 8
    assert result.errors == []
    # Informational legacy notice is preserved and visible, not fatal.
    assert any(w.startswith("CV9_LEGACY") for w in result.warnings)
    assert "CV9_LEGACY" in _check(result, "Receipt schema").detail
    # Exactly the standalone warnings, minus the chain notice the bundle
    # makes inapplicable by verifying the constitution itself.
    assert result.warnings == [w for w in standalone.warnings if not w.startswith(CHAIN_SKIPPED)]
    assert not any(w.startswith(CHAIN_SKIPPED) for w in result.warnings)


def _key_id(pub) -> str:
    """Actual cryptographic key_id of a public key file (the anchor entry)."""
    return compute_key_id(load_public_key(str(pub)))


def test_legacy_hashes_only_omission_accepted_by_anchored_bundle(
    tmp_path, keypair, signed_const_path,
):
    """A legitimately signed legacy stripped hashes_only gateway call.

    No fingerprint-bound declaration covers the omission, so it can only be
    attributed through the receipt signature under an externally trusted key:
    exactly what standalone does when given that key out of band.
    """
    _, pub = keypair
    receipt = _hashes_only(_produce(signed_const_path, gateway=True))
    assert receipt["checks_version"] == "10"
    bundle, rpath = _bundle(tmp_path, keypair, signed_const_path, receipt, "hashes_only")

    with zipfile.ZipFile(bundle) as zf:
        stored = json.loads(zf.read("receipt.json"))
    standalone = verify_receipt(stored, load_schema(), public_key_path=str(pub))
    assert standalone.valid, standalone.errors

    result = verify_bundle(bundle, trusted_key_ids={_key_id(pub)})
    assert result.trust_anchored is True
    assert result.valid is True, result.errors
    assert all(c.passed for c in result.checks)
    assert result.errors == []
    # The digests are preserved, not recomputed; the notice says so.
    notice = [w for w in result.warnings if "hashes_only" in w and "not recomputed" in w]
    assert notice, result.warnings
    assert notice[0] in _check(result, "Receipt schema").detail


def test_legacy_hashes_only_omission_not_certified_without_external_trust(
    tmp_path, keypair, signed_const_path,
):
    """Bundle self-consistency (bundled key + matching file name + valid
    signature) must not certify a historic omission: without an anchor that
    allowlists the receipt key, the bundle is as strict as standalone with no
    key, and the failure is the omission attribution, not the signature."""
    _, pub = keypair
    receipt = _hashes_only(_produce(signed_const_path, gateway=True))
    bundle, rpath = _bundle(tmp_path, keypair, signed_const_path, receipt, "untrusted")

    untrusted_standalone = _standalone_on_bundle_bytes(bundle, rpath)
    assert not untrusted_standalone.valid
    assert untrusted_standalone.exit_code != 2

    for anchor in (None, {"0" * 64}):
        result = verify_bundle(bundle, trusted_key_ids=anchor)
        assert result.valid is False, anchor
        schema_check = _check(result, "Receipt schema")
        assert schema_check.passed is False, anchor
        for err in untrusted_standalone.errors:
            assert err in result.errors
        # The signature is genuinely valid and reported once, by step 6.
        assert _check(result, "Receipt signature").passed is True


def test_trusted_key_does_not_certify_raw_content_on_hashes_only(
    tmp_path, keypair, signed_const_path,
):
    """External trust attributes an omission; it never excuses raw content."""
    _, pub = keypair
    receipt = _raw_content_on_hashes_only(_produce(signed_const_path, gateway=True))
    bundle, _ = _bundle(tmp_path, keypair, signed_const_path, receipt, "raw_trusted")

    result = verify_bundle(bundle, trusted_key_ids={_key_id(pub)})
    assert result.valid is False
    schema_check = _check(result, "Receipt schema")
    assert schema_check.passed is False
    assert "carries raw inputs/outputs" in schema_check.detail
    assert _check(result, "Receipt signature").passed is True
    assert _check(result, "Trust anchor").passed is True


def test_anchored_signature_failure_reported_once(tmp_path, keypair, signed_const_path):
    """Standalone also checks the signature under a trusted key; the bundle
    must report a bad signature through step 6 only."""
    _, pub = keypair
    receipt = _hashes_only(_produce(signed_const_path, gateway=True))
    bundle, rpath = _bundle(tmp_path, keypair, signed_const_path, receipt, "badsig")

    # Re-pack with a corrupted (but well-formed) signature value.
    with zipfile.ZipFile(bundle) as zf:
        members = {n: zf.read(n) for n in zf.namelist()}
    tampered = json.loads(members["receipt.json"])
    sig = tampered["receipt_signature"]["signature"]
    tampered["receipt_signature"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    members["receipt.json"] = json.dumps(tampered, indent=2).encode()
    bad_bundle = tmp_path / "badsig_repacked.zip"
    with zipfile.ZipFile(bad_bundle, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)

    result = verify_bundle(bad_bundle, trusted_key_ids={_key_id(pub)})
    assert result.valid is False
    assert _check(result, "Receipt signature").passed is False
    assert result.errors.count("Receipt signature verification failed") == 1
    assert not any(e.startswith("Receipt signature verification FAILED") for e in result.errors)
    assert "Receipt signature verification FAILED" not in _check(result, "Receipt schema").detail


def test_cli_shows_missing_content_warning(tmp_path, keypair, signed_const_path, capsys):
    from sanna.cli import main_verify_bundle

    _, pub = keypair
    receipt = _hashes_only(_produce(signed_const_path, gateway=True))
    bundle, _ = _bundle(tmp_path, keypair, signed_const_path, receipt, "cli")
    anchor = tmp_path / "trusted_key_ids.txt"
    anchor.write_text(_key_id(pub) + "\n", encoding="utf-8")

    with patch("sys.argv", ["sanna-verify-bundle", "--json",
                            "--trusted-key-ids", str(anchor), str(bundle)]):
        assert main_verify_bundle() == 0
    data = json.loads(capsys.readouterr().out)
    assert data["valid"] is True
    assert any("hashes_only" in w and "not recomputed" in w for w in data["warnings"])

    with patch("sys.argv", ["sanna-verify-bundle",
                            "--trusted-key-ids", str(anchor), str(bundle)]):
        assert main_verify_bundle() == 0
    out = capsys.readouterr().out
    assert "WARNING: content_mode='hashes_only'" in out
    assert "VERDICT: VALID" in out


# =============================================================================
# Negative: standalone content / privacy / semantic errors fail the bundle
# =============================================================================

def _content_tamper(r: dict) -> dict:
    r["outputs"]["response"] = "Digital products can be returned within 90 days."
    return r


def _redaction_claim_without_marker(r: dict) -> dict:
    r["content_mode"] = "redacted"
    r["content_mode_source"] = "local_config"
    return r


def _raw_content_on_hashes_only(r: dict) -> dict:
    inputs = dict(r["inputs"])
    _hashes_only(r)
    r["inputs"] = inputs
    return r


def _count_inconsistency(r: dict) -> dict:
    r["checks_passed"] = r["checks_passed"] + 1
    return r


NEGATIVE = {
    "content-hash": (_content_tamper, "output_hash mismatch"),
    "privacy-redaction-claim": (_redaction_claim_without_marker, "REDACTION_CLAIM_WITHOUT_MARKER"),
    "privacy-hashes-only-raw-content": (_raw_content_on_hashes_only, "carries raw inputs/outputs"),
    "semantic-check-counts": (_count_inconsistency, "checks_passed mismatch"),
}


@pytest.mark.parametrize("case", sorted(NEGATIVE))
def test_standalone_failure_fails_strict_bundle(case, tmp_path, keypair, signed_const_path):
    mutate, expected = NEGATIVE[case]
    receipt = mutate(_produce(signed_const_path, gateway=True))
    bundle, rpath = _bundle(tmp_path, keypair, signed_const_path, receipt, case)

    standalone = _standalone_on_bundle_bytes(bundle, rpath)
    assert not standalone.valid
    assert standalone.exit_code != 2, "must be schema-valid to exercise the gap"
    assert any(expected in e for e in standalone.errors), standalone.errors

    result = verify_bundle(bundle)
    assert result.valid is False
    schema_check = _check(result, "Receipt schema")
    assert schema_check.passed is False
    assert expected in schema_check.detail
    for err in standalone.errors:
        assert err in result.errors
    # Honest emitter: fingerprint, signatures and provenance are intact, so the
    # standalone failure is the only reason for the invalid verdict.
    for name in ("Bundle structure", "Receipt fingerprint", "Constitution signature",
                 "Provenance chain", "Receipt signature"):
        assert _check(result, name).passed is True, name


def test_privacy_failure_and_fingerprint_mismatch_both_reported(
    tmp_path, keypair, signed_const_path,
):
    """A receipt that is both privacy-invalid and fingerprint-mismatched.

    Standalone stops at the privacy failure before reaching the fingerprint
    (that ordering is the shared verifier's and is not pinned here). The
    bundle must still report the real privacy error in step 2 *and* the
    mismatch through exactly one failing fingerprint step.
    """
    receipt = _redaction_claim_without_marker(_produce(signed_const_path, gateway=True))
    receipt["correlation_id"] = "bundle-parity-002"  # fingerprinted field
    bundle, rpath = _bundle(tmp_path, keypair, signed_const_path, receipt, "privacy_fp")

    standalone = _standalone_on_bundle_bytes(bundle, rpath)
    assert not standalone.valid
    assert standalone.exit_code != 2
    privacy_errors = [e for e in standalone.errors if "REDACTION_CLAIM_WITHOUT_MARKER" in e]
    assert privacy_errors, standalone.errors

    result = verify_bundle(bundle)
    assert result.valid is False

    schema_check = _check(result, "Receipt schema")
    assert schema_check.passed is False
    for err in privacy_errors:
        assert err in schema_check.detail
        assert err in result.errors
    assert "Fingerprint mismatch" not in schema_check.detail

    fp_checks = [c for c in result.checks if c.name == "Receipt fingerprint"]
    assert len(fp_checks) == 1
    assert fp_checks[0].passed is False
    assert len([e for e in result.errors if "fingerprint" in e.lower()]) == 1

    # Honest signer: nothing else fails.
    assert {c.name for c in result.checks if not c.passed} == {
        "Receipt schema", "Receipt fingerprint",
    }


def test_fingerprint_only_mismatch_reported_once(tmp_path, keypair, signed_const_path):
    """Standalone's own fingerprint diagnostic is not duplicated by step 2."""
    receipt = _produce(signed_const_path, gateway=True)
    receipt["correlation_id"] = "bundle-parity-003"
    bundle, rpath = _bundle(tmp_path, keypair, signed_const_path, receipt, "fp_only")

    # Standalone does reach the fingerprint here, so step 2's dedup is exercised.
    standalone = _standalone_on_bundle_bytes(bundle, rpath)
    assert not standalone.valid
    assert any(e.startswith("Fingerprint mismatch:") for e in standalone.errors), standalone.errors

    result = verify_bundle(bundle)
    assert result.valid is False
    assert _check(result, "Receipt schema").passed is True
    assert _check(result, "Receipt fingerprint").passed is False
    assert len([e for e in result.errors if "fingerprint" in e.lower()]) == 1


# =============================================================================
# Compatibility
# =============================================================================

def test_non_strict_semantics_unchanged(tmp_path, keypair, signed_const_path):
    """Non-strict mode still keys on structure + fingerprint; errors still listed."""
    receipt = _content_tamper(_produce(signed_const_path, gateway=True))
    bundle, _ = _bundle(tmp_path, keypair, signed_const_path, receipt, "non_strict")

    result = verify_bundle(bundle, strict=False)
    assert result.valid is True
    assert any("output_hash mismatch" in e for e in result.errors)
    assert verify_bundle(bundle).valid is False


def test_result_dataclass_warnings_default():
    result = BundleVerificationResult(valid=True, checks=[], receipt_summary=None)
    assert result.warnings == []
    assert result.errors == []
    assert result.trust_anchored is False
