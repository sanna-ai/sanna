"""Receipt privacy: content_mode='hashes_only' gateway call receipts.

The TS gateway honors content_mode='hashes_only' by storing empty ``inputs``
and ``outputs`` objects while preserving the original ``context_hash`` and
``output_hash`` (which the signed fingerprint covers). The verifier must
accept that shape without claiming to rehash absent content, reject raw
content or invalid digests on a call labeled hashes_only, and leave
manifest / anomaly / non-gateway / full / redacted hash checks unchanged.
"""
from __future__ import annotations

import copy
import hashlib

import pytest

from sanna.hashing import hash_obj
from sanna.verify import verify_content_hashes

H1 = hashlib.sha256(b"original inputs").hexdigest()
H2 = hashlib.sha256(b"original outputs").hexdigest()
M = {"__redacted__": True, "original_hash": H1}


def _call(**overrides) -> dict:
    r = {
        "content_mode": "hashes_only",
        "content_mode_source": "local_config",
        "enforcement_surface": "gateway",
        "event_type": "invocation_allowed",
        "inputs": {},
        "outputs": {},
        "context_hash": H1,
        "output_hash": H2,
    }
    r.update(overrides)
    return {k: v for k, v in r.items() if v is not _DROP}


_DROP = object()

ACCEPT = {
    "allowed": _call(),
    "halted": _call(event_type="invocation_halted"),
    "no-event-type": _call(event_type=_DROP),
}

REJECT = {
    "raw-args": _call(inputs={"args": {"q": "x"}}),
    "raw-results": _call(outputs={"content": [{"type": "text", "text": "hi"}]}),
    "raw-canonical-context": _call(inputs={"context": "raw"}),
    "marker-in-args": _call(inputs={"args": M}),
    "uppercase-digest": _call(output_hash=H2.upper()),
    "short-digest": _call(context_hash=H1[:16]),
    "non-hex-digest": _call(context_hash="z" * 64),
    "non-string-digest": _call(output_hash=None),
}

# Outside the gateway-call hashes_only shape: ordinary recompute applies, so a
# preserved (non-empty-content) digest over empty objects is a mismatch.
UNCHANGED_MISMATCH = {
    "session-manifest": _call(event_type="session_manifest"),
    "anomaly": _call(event_type="invocation_anomaly"),
    "middleware-surface": _call(enforcement_surface="middleware"),
    "no-surface": _call(enforcement_surface=_DROP),
    "full-mode": _call(content_mode="full"),
    "redacted-mode": _call(content_mode="redacted"),
    "no-content-mode": _call(content_mode=_DROP, content_mode_source=_DROP),
}


@pytest.mark.parametrize("case", sorted(ACCEPT))
def test_hashes_only_gateway_call_accepted_without_rehash(case):
    errors, warnings = verify_content_hashes(copy.deepcopy(ACCEPT[case]))
    assert errors == []
    assert any("hashes_only" in w and "not recomputed" in w for w in warnings), warnings


@pytest.mark.parametrize("case", sorted(REJECT))
def test_hashes_only_gateway_call_rejected(case):
    errors, _ = verify_content_hashes(copy.deepcopy(REJECT[case]))
    assert errors, f"{case} should be rejected"
    assert not any("mismatch: computed" in e for e in errors), (
        "hashes_only gateway calls must not claim a rehash of absent content"
    )


@pytest.mark.parametrize("case", sorted(UNCHANGED_MISMATCH))
def test_other_shapes_keep_ordinary_recompute(case):
    errors, _ = verify_content_hashes(copy.deepcopy(UNCHANGED_MISMATCH[case]))
    assert any("context_hash mismatch" in e for e in errors), errors
    assert any("output_hash mismatch" in e for e in errors), errors


@pytest.mark.parametrize("mode", ["full", "redacted", None])
def test_nonempty_gateway_content_hash_checks_intact(mode):
    receipt = _call(content_mode=mode, inputs={"context": "x"}, outputs={"response": "y"})
    receipt["context_hash"] = hash_obj(receipt["inputs"])
    receipt["output_hash"] = hash_obj(receipt["outputs"])
    assert verify_content_hashes(copy.deepcopy(receipt))[0] == []
    receipt["inputs"]["context"] = "tampered"
    assert any("context_hash mismatch" in e for e in verify_content_hashes(receipt)[0])


def test_manifest_empty_content_still_verifies_normally():
    receipt = _call(event_type="session_manifest",
                    context_hash=hash_obj({}), output_hash=hash_obj({}))
    errors, warnings = verify_content_hashes(receipt)
    assert errors == []
    assert not any("not recomputed" in w for w in warnings)


# ---------------------------------------------------------------------------
# End-to-end: schema, full fingerprint, Ed25519 signature verified normally.
# ---------------------------------------------------------------------------

def _signed_gateway_receipt(tmp_path):
    pytest.importorskip("mcp")
    from datetime import datetime, timezone

    from sanna.constitution import (
        AgentIdentity, Boundary, Constitution, Invariant, Provenance,
        save_constitution, sign_constitution,
    )
    from sanna.crypto import generate_keypair
    from sanna.enforcement import AuthorityDecision
    from sanna.gateway.server import DownstreamSpec, SannaGateway

    priv, pub = generate_keypair(str(tmp_path / "keys"))
    constitution = sign_constitution(
        Constitution(
            schema_version="0.1.0",
            identity=AgentIdentity(agent_name="test-agent", domain="testing"),
            provenance=Provenance(
                authored_by="author@example.com", approved_by=["approver@example.com"],
                approval_date="2024-01-01", approval_method="manual-sign-off",
            ),
            boundaries=[Boundary(id="B001", description="Test", category="scope", severity="high")],
            invariants=[Invariant(id="INV_NO_FABRICATION", rule="No fabricated claims", enforcement="warn")],
        ),
        private_key_path=str(priv),
    )
    const_path = tmp_path / "constitution.yaml"
    save_constitution(constitution, const_path)
    store = tmp_path / "receipts"
    store.mkdir()
    gw = SannaGateway(
        downstreams=[DownstreamSpec(name="mock", command="echo")],
        constitution_path=str(const_path),
        signing_key_path=str(priv),
        receipt_store_path=str(store),
    )
    args = {"q": "secret"}
    receipt = gw._generate_receipt(
        prefixed_name="mock_test_tool",
        original_name="test_tool",
        arguments=args,
        result_text="secret result",
        decision=AuthorityDecision(decision="allow", reason="ok", boundary_type="can_execute"),
        authority_decisions=[{
            "action": "test_tool", "params": args, "decision": "allow", "reason": "ok",
            "boundary_type": "can_execute", "escalation_target": None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }],
        invariants_scope="full",
    )
    return receipt, str(priv), str(pub)


def _to_hashes_only(receipt: dict, priv: str, inputs=None, outputs=None) -> dict:
    """Mirror the TS emitter: empty content, original digests preserved, then sign."""
    from sanna.crypto import sign_receipt

    out = copy.deepcopy(receipt)
    out.pop("receipt_signature", None)
    out["inputs"] = {} if inputs is None else inputs
    out["outputs"] = {} if outputs is None else outputs
    out["content_mode"] = "hashes_only"
    out["content_mode_source"] = "local_config"
    return sign_receipt(out, priv)


def test_end_to_end_hashes_only_gateway_call_verifies(tmp_path):
    from sanna.verify import load_schema, verify_receipt

    base, priv, pub = _signed_gateway_receipt(tmp_path)
    receipt = _to_hashes_only(base, priv)
    assert receipt["context_hash"] == base["context_hash"] != hash_obj({})

    result = verify_receipt(receipt, load_schema(), public_key_path=pub)
    assert result.valid, result.errors
    assert result.exit_code == 0


def test_end_to_end_tampered_preserved_digest_fails(tmp_path):
    from sanna.verify import load_schema, verify_receipt

    base, priv, pub = _signed_gateway_receipt(tmp_path)
    receipt = _to_hashes_only(base, priv)
    receipt["context_hash"] = H1
    result = verify_receipt(receipt, load_schema(), public_key_path=pub)
    assert not result.valid


def test_end_to_end_raw_args_on_hashes_only_call_fails(tmp_path):
    from sanna.verify import load_schema, verify_receipt

    base, priv, pub = _signed_gateway_receipt(tmp_path)
    receipt = _to_hashes_only(base, priv, inputs={"args": {"q": "secret"}})
    result = verify_receipt(receipt, load_schema(), public_key_path=pub)
    assert not result.valid
