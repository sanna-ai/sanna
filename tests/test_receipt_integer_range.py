"""Receipt writers emit only numbers every SDK reads exactly.

JSON parsers that decode numbers as IEEE-754 doubles (JavaScript, the
TypeScript SDK) round integers beyond 2**53 - 1, so such a receipt would hash
and verify differently across SDKs. ``generate_receipt``, the middleware
producers (used by the gateway, MCP server and interceptors, signed or not)
and receipt signing admit -(2**53 - 1)..2**53 - 1 and reject anything wider
before signing or returning. Verification of existing receipts is unchanged.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sanna.crypto import (
    compute_key_id,
    generate_keypair,
    load_private_key,
    sanitize_for_signing,
    sign_bytes,
    sign_receipt,
    sign_receipt_from_pem,
    verify_receipt_signature,
)
from sanna.fingerprint import compute_fingerprints
from sanna.hashing import receipt_canonical_json_bytes
from sanna.middleware import (
    _generate_no_invariants_receipt,
    build_trace_data,
    generate_constitution_receipt,
)
from sanna.receipt import generate_receipt, receipt_to_dict
from sanna.verify import load_schema, verify_receipt

MAX = 2**53 - 1

# Ordinary values at and inside the range, nested in arrays and objects.
IN_RANGE = {
    "max": MAX,
    "min": -MAX,
    "count": 42,
    "delta": -7,
    "zero": 0,
    "rows": [[MAX, -MAX], [{"n": 1}, {"n": -1}]],
}

WIDE = [MAX + 1, -(MAX + 1), 2**64, float(2**53), -1e21]

TRACE = {
    "correlation_id": "integer-range",
    "observations": [],
    "output": {"final_answer": "The weather report is sunny."},
    "input": "What is the weather report?",
}
CONSTITUTION_REF = {"document_id": "doc/1", "policy_hash": "a" * 64}


def _generate(**kwargs) -> dict:
    kwargs.setdefault("agent_identity", {"agent_session_id": "integer-range"})
    return receipt_to_dict(generate_receipt(
        TRACE, invariants_scope="full", enforcement_surface="gateway", **kwargs,
    ))


def _with_extension(receipt: dict, payload) -> dict:
    """Add a fingerprint-bound extension and rebind evidence as emitters do."""
    receipt["extensions"] = {"com.example.metrics": payload}
    fps = compute_fingerprints(receipt)
    receipt["receipt_fingerprint"] = fps.receipt_fingerprint
    receipt["full_fingerprint"] = fps.full_fingerprint
    return receipt


def _path(path: str) -> str:
    return re.escape(f" at {path} is outside the interoperable receipt integer range")


@pytest.fixture
def keys(tmp_path):
    priv, pub = generate_keypair(tmp_path / "keys")
    return str(priv), str(pub)


class TestAccepted:
    def test_in_range_signed_extension_verifies(self, keys):
        priv, pub = keys
        receipt = sign_receipt(_with_extension(_generate(), copy.deepcopy(IN_RANGE)), priv)
        result = verify_receipt(receipt, load_schema(), public_key_path=pub)
        assert result.valid, result.errors
        assert receipt["extensions"]["com.example.metrics"] == IN_RANGE

    def test_generator_keeps_boundary_values_in_caller_content(self, keys):
        priv, pub = keys
        receipt = _generate(
            constitution_ref_override={**CONSTITUTION_REF, "limits": IN_RANGE},
            enforcement={"action": "allowed", "reason": "ok", "budget": [MAX, -MAX]},
        )
        assert receipt["constitution_ref"]["limits"] == IN_RANGE
        assert receipt["enforcement"]["budget"] == [MAX, -MAX]
        assert verify_receipt_signature(sign_receipt(receipt, priv), pub)

    def test_empty_trace_and_empty_extension(self, keys):
        priv, pub = keys
        receipt = receipt_to_dict(generate_receipt({"correlation_id": "empty"}))
        assert receipt["inputs"] == {"query": None, "context": None}
        assert verify_receipt_signature(sign_receipt(receipt, priv), pub)
        signed = sign_receipt(_with_extension(_generate(), {}), priv)
        assert verify_receipt(signed, load_schema(), public_key_path=pub).valid


class TestRejected:
    @pytest.mark.parametrize("wide", WIDE, ids=repr)
    def test_generator_rejects_nested_constitution_ref(self, wide):
        with pytest.raises(ValueError, match=_path("$.constitution_ref.limits[1].n")):
            _generate(constitution_ref_override={
                **CONSTITUTION_REF, "limits": [0, {"n": wide}],
            })

    def test_generator_rejects_agent_identity_and_enforcement(self):
        with pytest.raises(ValueError, match=_path("$.agent_identity.quota")):
            _generate(agent_identity={"agent_session_id": "s", "quota": -(MAX + 1)})
        with pytest.raises(ValueError, match=_path("$.enforcement.budget[0]")):
            _generate(enforcement={"action": "allowed", "budget": [MAX + 1]})

    @pytest.mark.parametrize("signer", ["path", "pem"])
    @pytest.mark.parametrize("wide", WIDE, ids=repr)
    def test_signer_rejects_signed_extension_and_leaves_receipt_unchanged(
        self, keys, wide, signer,
    ):
        priv, _ = keys
        receipt = _with_extension(_generate(), {"rows": [[1, wide]]})
        before = copy.deepcopy(receipt)
        with pytest.raises(
            ValueError, match=_path("$.extensions.com.example.metrics.rows[0][1]"),
        ):
            if signer == "path":
                sign_receipt(receipt, priv)
            else:
                sign_receipt_from_pem(receipt, Path(priv).read_bytes())
        assert receipt == before


def _middleware(no_invariants: bool = False, **kwargs) -> dict:
    """Public middleware producers, as gateway / MCP / interceptors call them."""
    trace = build_trace_data(
        correlation_id="integer-range", query="q", context="c", output="a",
    )
    if no_invariants:
        return _generate_no_invariants_receipt(trace, constitution_ref=None, **kwargs)
    return generate_constitution_receipt(
        trace, check_configs=[], custom_records=[], constitution_ref=None,
        constitution_version="1.0.0", **kwargs,
    )


class TestMiddlewareProducers:
    @pytest.mark.parametrize("no_invariants", [False, True])
    def test_unsigned_in_range_emitted_and_signable(self, keys, no_invariants):
        priv, pub = keys
        receipt = _middleware(
            no_invariants, extensions={"com.example.lab": copy.deepcopy(IN_RANGE)},
        )
        assert receipt["extensions"]["com.example.lab"] == IN_RANGE
        assert "receipt_signature" not in receipt
        assert verify_receipt_signature(sign_receipt(receipt, priv), pub)

    @pytest.mark.parametrize("no_invariants", [False, True])
    @pytest.mark.parametrize("wide", [10**21, *WIDE], ids=repr)
    def test_unsigned_wide_extension_rejected(self, no_invariants, wide):
        with pytest.raises(ValueError, match=_path("$.extensions.com.example.lab.count")):
            _middleware(no_invariants, extensions={"com.example.lab": {"count": wide}})

    def test_unsigned_wide_authority_section_rejected(self):
        with pytest.raises(ValueError, match=_path("$.authority_decisions[0].quota")):
            _middleware(authority_decisions=[{"decision": "allow", "quota": 10**21}])

    def test_signed_middleware_wide_never_reaches_signer(self, keys):
        # Producer refuses first, so no unsigned or signed copy exists to persist.
        with pytest.raises(ValueError, match=_path("$.extensions.com.example.lab.count")):
            sign_receipt(
                _middleware(extensions={"com.example.lab": {"count": 10**21}}), keys[0],
            )


class TestExistingReceiptsUnchanged:
    def test_previously_signed_wide_integer_receipt_still_verifies(self, keys):
        """Signed exactly as the signer did before the range rule existed."""
        priv, pub = keys
        key = load_private_key(priv)
        receipt = _with_extension(_generate(), {"total": 2**60, "rows": [-(2**60)]})
        receipt["receipt_signature"] = {
            "signature": "",
            "key_id": compute_key_id(key.public_key()),
            "signed_by": "",
            "signed_at": datetime.now(timezone.utc).isoformat(),
            "scheme": "receipt_sig_v1",
        }
        data = receipt_canonical_json_bytes(sanitize_for_signing(receipt))
        receipt["receipt_signature"]["signature"] = sign_bytes(data, key)

        result = verify_receipt(receipt, load_schema(), public_key_path=pub)
        assert result.valid, result.errors

    def test_resigning_in_range_receipt_keeps_evidence(self, keys, tmp_path):
        priv, _ = keys
        original = sign_receipt(_with_extension(_generate(), copy.deepcopy(IN_RANGE)), priv)
        new_priv, new_pub = generate_keypair(tmp_path / "rotated")
        resigned = sign_receipt(copy.deepcopy(original), str(new_priv))
        assert resigned["receipt_fingerprint"] == original["receipt_fingerprint"]
        result = verify_receipt(resigned, load_schema(), public_key_path=str(new_pub))
        assert result.valid, result.errors
