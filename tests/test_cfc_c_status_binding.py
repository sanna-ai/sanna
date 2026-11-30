"""CFC-C (spec Sections 2.23.4 and 4.6): halt evidence names the cited policy.

``enforcement.constitution_status_evidence.constitution_policy_hash`` must
equal ``constitution_ref.policy_hash`` whenever the evidence is present. The
unit tests exercise ``verify_constitution_status_binding`` directly on ordinary
dicts. The aggregation tests build unsigned in-memory receipts (no signature,
no key material) whose fingerprints are recomputed with the SDK's own
``compute_fingerprints``, and pass ``schema=None`` as in test_san214.py, so
only the verifier's semantic layer decides the verdict.
"""

import copy
import uuid
from datetime import datetime, timezone

from sanna.fingerprint import compute_fingerprints
from sanna.hashing import hash_obj
from sanna.verify import verify_constitution_status_binding, verify_receipt

POLICY_A = "a" * 64
POLICY_B = "b" * 64


def _evidence(policy_hash=POLICY_A):
    return {
        "constitution_policy_hash": policy_hash,
        "version": "1.0.0",
        "status_observed": "revoked",
        "status_checked_at": "2026-11-29T12:00:00Z",
        "status_etag": "etag-1",
    }


def _receipt(ref_hash=POLICY_A, evidence_hash=POLICY_A, *, with_evidence=True):
    enforcement = {
        "action": "halted",
        "reason": "constitution revoked",
        "failed_checks": [],
        "enforcement_mode": "halt",
        "timestamp": "2026-11-29T12:00:01Z",
    }
    if with_evidence:
        enforcement["halt_reason"] = "constitution_revoked"
        enforcement["constitution_status_evidence"] = _evidence(evidence_hash)
    receipt = {"enforcement": enforcement}
    if ref_hash is not None:
        receipt["constitution_ref"] = {"document_id": "agent/1.0.0", "policy_hash": ref_hash}
    return receipt


# ---------------------------------------------------------------------------
# Unit: verify_constitution_status_binding
# ---------------------------------------------------------------------------


class TestBindingUnit:
    def test_matching_reference_passes(self):
        assert verify_constitution_status_binding(_receipt()) == []

    def test_mismatched_reference_fails(self):
        errors = verify_constitution_status_binding(_receipt(POLICY_A, POLICY_B))
        assert len(errors) == 1
        assert "CFC-C" in errors[0]
        assert POLICY_A in errors[0] and POLICY_B in errors[0]

    def test_no_enforcement_is_out_of_scope(self):
        assert verify_constitution_status_binding({}) == []
        assert verify_constitution_status_binding({"enforcement": None}) == []

    def test_enforcement_without_evidence_is_out_of_scope(self):
        # Ordinary receipt: no status evidence, with or without a reference.
        assert verify_constitution_status_binding(_receipt(with_evidence=False)) == []
        assert verify_constitution_status_binding(_receipt(None, with_evidence=False)) == []

    def test_null_evidence_is_out_of_scope(self):
        receipt = _receipt(None, with_evidence=False)
        receipt["enforcement"]["constitution_status_evidence"] = None
        assert verify_constitution_status_binding(receipt) == []

    def test_missing_constitution_ref_fails(self):
        errors = verify_constitution_status_binding(_receipt(None))
        assert len(errors) == 1 and "no constitution_ref.policy_hash" in errors[0]

    def test_null_constitution_ref_fails(self):
        receipt = _receipt(None)
        receipt["constitution_ref"] = None
        assert len(verify_constitution_status_binding(receipt)) == 1

    def test_reference_without_policy_hash_fails(self):
        receipt = _receipt()
        del receipt["constitution_ref"]["policy_hash"]
        assert len(verify_constitution_status_binding(receipt)) == 1

    def test_non_string_or_empty_reference_fails(self):
        for bad in (None, "", 0, [POLICY_A], {"h": POLICY_A}):
            receipt = _receipt()
            receipt["constitution_ref"]["policy_hash"] = bad
            assert len(verify_constitution_status_binding(receipt)) == 1, bad

    def test_legacy_short_reference_does_not_match_full_hash(self):
        # A 16-char legacy reference is a valid constitution_ref spelling but
        # can never equal the 64-char evidence hash: exact equality only.
        errors = verify_constitution_status_binding(_receipt(POLICY_A[:16], POLICY_A))
        assert len(errors) == 1 and "does not equal" in errors[0]

    def test_case_difference_is_a_mismatch(self):
        errors = verify_constitution_status_binding(_receipt("A" * 64, POLICY_A))
        assert len(errors) == 1 and "does not equal" in errors[0]

    def test_malformed_evidence_object_fails(self):
        for bad in ("x", 1, [], True):
            receipt = _receipt()
            receipt["enforcement"]["constitution_status_evidence"] = bad
            errors = verify_constitution_status_binding(receipt)
            assert len(errors) == 1 and "must be an object" in errors[0], bad

    def test_missing_or_malformed_evidence_hash_fails(self):
        for bad in (None, "", "A" * 64, "a" * 63, "a" * 65, POLICY_A + "\n", "g" * 64, 7):
            receipt = _receipt(POLICY_A, bad)
            errors = verify_constitution_status_binding(receipt)
            assert len(errors) == 1 and "missing or malformed" in errors[0], repr(bad)
        receipt = _receipt()
        del receipt["enforcement"]["constitution_status_evidence"]["constitution_policy_hash"]
        assert len(verify_constitution_status_binding(receipt)) == 1

    def test_input_is_not_mutated(self):
        receipt = _receipt(POLICY_A, POLICY_B)
        before = copy.deepcopy(receipt)
        verify_constitution_status_binding(receipt)
        assert receipt == before


# ---------------------------------------------------------------------------
# Aggregation: verify_receipt verdict
# ---------------------------------------------------------------------------


def _full_unsigned_receipt(ref_hash=POLICY_A, evidence_hash=POLICY_A, *, with_evidence=True):
    """cv=8 unsigned halted receipt with self-consistent hashes and fingerprints."""
    base = _receipt(ref_hash, evidence_hash, with_evidence=with_evidence)
    inputs = {"query": "cfc-c test"}
    outputs = {"final_answer": "halted"}
    receipt = {
        "spec_version": "1.1",
        "tool_version": "1.0.0",
        "checks_version": "8",
        "receipt_id": str(uuid.uuid4()),
        "correlation_id": f"cfc-c-{uuid.uuid4().hex[:8]}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "inputs": inputs,
        "outputs": outputs,
        "context_hash": hash_obj(inputs),
        "output_hash": hash_obj(outputs),
        "checks": [],
        "checks_passed": 0,
        "checks_failed": 0,
        "status": "FAIL",
        # Same surface/scope as the passing cv=8 receipts in test_san214.py.
        "enforcement_surface": "cli_interceptor",
        "invariants_scope": "authority_only",
        **base,
    }
    fps = compute_fingerprints(receipt)
    receipt["receipt_fingerprint"] = fps.receipt_fingerprint
    receipt["full_fingerprint"] = fps.full_fingerprint
    return receipt


def _cfc_errors(result):
    return [e for e in result.errors if "CFC-C" in e]


class TestVerdictAggregation:
    def test_matching_evidence_is_valid(self):
        result = verify_receipt(_full_unsigned_receipt(), schema=None)
        assert result.valid, result.errors
        assert result.exit_code == 0

    def test_mismatched_evidence_blocks_valid_verdict(self):
        result = verify_receipt(_full_unsigned_receipt(POLICY_A, POLICY_B), schema=None)
        assert not result.valid
        assert result.exit_code == 5
        assert len(_cfc_errors(result)) == 1

    def test_missing_reference_blocks_valid_verdict(self):
        result = verify_receipt(_full_unsigned_receipt(None, POLICY_A), schema=None)
        assert not result.valid
        assert result.exit_code == 5
        assert len(_cfc_errors(result)) == 1

    def test_malformed_evidence_hash_blocks_valid_verdict(self):
        result = verify_receipt(_full_unsigned_receipt(POLICY_A, "z" * 64), schema=None)
        assert not result.valid
        assert len(_cfc_errors(result)) == 1

    def test_receipt_without_evidence_is_unchanged(self):
        # Control: no status evidence, with and without a constitution_ref.
        for ref in (POLICY_A, None):
            result = verify_receipt(
                _full_unsigned_receipt(ref, with_evidence=False), schema=None,
            )
            assert result.valid, result.errors
            assert _cfc_errors(result) == []
