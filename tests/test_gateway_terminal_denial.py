"""Gateway: cannot_execute is a terminal denial in enforced mode.

Regression coverage for the gateway enforcement pipeline
(``SannaGateway._forward_call`` -> ``_enforced_call`` / ``_handle_approve``):

- A ``cannot_execute`` halt (constitution or operator override) must not be
  downgraded by reasoning-failure handling (e.g.
  ``on_missing_justification: escalate``) into an approvable escalation.
- A pending escalation whose action is now ``cannot_execute`` must never be
  executed on approval.
- Legitimate ``must_escalate`` escalation + approval keeps working, and
  documented advisory/override behavior is unchanged.
- The saved, signed resolution receipt (approved / denied_by_policy) chains
  to the escalation receipt's ``full_fingerprint`` (spec Section 2.12).

The gateway harness here (fake downstream, signed constitution,
``_GatewayEnv``) is reused by ``test_gateway_escalation_parent_link.py``.
The downstream is an in-process fake that only records calls; no
subprocess, network, or filesystem side effects outside ``tmp_path``.
"""

from __future__ import annotations

import asyncio
import json

import pytest

pytest.importorskip("mcp", reason="mcp extra not installed")

import mcp.types as types

import sanna.gateway.server as gateway_server
from sanna.gateway.server import (
    DownstreamSpec,
    SannaGateway,
    _META_TOOL_APPROVE,
)


GOOD_JUSTIFICATION = (
    "Routine fixture maintenance requested by the operator for this test."
)


# =============================================================================
# Fake downstream
# =============================================================================

def _schema(**props: str) -> dict:
    return {
        "type": "object",
        "properties": {k: {"type": v} for k, v in props.items()},
        "required": list(props),
    }


class _RecordingDownstream:
    """Stand-in for DownstreamConnection that records every call_tool."""

    instances: list["_RecordingDownstream"] = []

    def __init__(self, command, args=None, env=None, timeout=30.0):
        self.tools = [
            {"name": "delete_item", "description": "Delete a fixture item.",
             "inputSchema": _schema(item_id="string")},
            {"name": "update_item", "description": "Update a fixture item.",
             "inputSchema": _schema(item_id="string", name="string")},
            {"name": "search", "description": "Search fixture items.",
             "inputSchema": _schema(query="string")},
        ]
        self.calls: list[tuple[str, dict]] = []
        self.last_call_was_connection_error = False
        _RecordingDownstream.instances.append(self)

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def call_tool(self, name, arguments=None):
        self.calls.append((name, dict(arguments or {})))
        return types.CallToolResult(
            content=[types.TextContent(
                type="text", text=json.dumps({"ok": True, "tool": name}),
            )],
            isError=False,
        )


@pytest.fixture(autouse=True)
def fake_downstream(monkeypatch):
    _RecordingDownstream.instances = []
    monkeypatch.setattr(
        gateway_server, "DownstreamConnection", _RecordingDownstream,
    )
    return _RecordingDownstream


# =============================================================================
# Helpers
# =============================================================================

def _signed_constitution(
    tmp_path,
    reasoning: dict,
    cannot_execute=("delete_item",),
    subdir: str = "base",
) -> tuple[str, str, str]:
    """Signed v1.1 constitution. Returns (path, private_key, public_key)."""
    from sanna.constitution import (
        parse_constitution, sign_constitution, save_constitution,
    )
    from sanna.crypto import generate_keypair

    out = tmp_path / subdir
    priv, pub = generate_keypair(str(out / "keys"))
    data = {
        "sanna_constitution": "1.1",
        "identity": {"agent_name": "fixture-agent", "domain": "testing"},
        "provenance": {
            "authored_by": "dev@test.com",
            "approved_by": ["approver@test.com"],
            "approval_date": "2026-01-01",
            "approval_method": "manual-sign-off",
        },
        "boundaries": [
            {"id": "B001", "description": "Test", "category": "scope",
             "severity": "high"},
        ],
        "version": "1.1",
        "authority_boundaries": {
            "cannot_execute": list(cannot_execute),
            "must_escalate": [{"condition": "update"}],
            "can_execute": ["search"],
        },
        "reasoning": reasoning,
    }
    signed = sign_constitution(
        parse_constitution(data), private_key_path=str(priv),
    )
    path = out / "constitution.yaml"
    save_constitution(signed, path)
    return str(path), str(priv), str(pub)


def _reasoning(
    on_missing="escalate",
    on_check_error="allow",
    auto_deny=False,
    require_for=("must_escalate", "cannot_execute"),
    evaluate_before_escalation=True,
) -> dict:
    return {
        "require_justification_for": list(require_for),
        "on_missing_justification": on_missing,
        "on_check_error": on_check_error,
        "auto_deny_on_reasoning_failure": auto_deny,
        "evaluate_before_escalation": evaluate_before_escalation,
        "checks": {
            "glc_002_minimum_substance": {"enabled": True, "min_length": 20},
        },
    }


class _GatewayEnv:
    """One gateway deployment: signed constitution, keys, receipt store and
    escalation store under ``tmp_path``.  Each ``gateway()`` call builds a
    new instance over the same files, so a second one models a restart."""

    def __init__(
        self, tmp_path, reasoning: dict, policy_overrides=None,
        approval_requires_reason: bool = False,
    ):
        self.const_path, self.priv, self.pub = _signed_constitution(
            tmp_path, reasoning,
        )
        self.policy_overrides = dict(policy_overrides or {})
        self.approval_requires_reason = approval_requires_reason
        self.secret = tmp_path / "gateway_secret"
        self.receipts = tmp_path / "receipts"
        self.receipts.mkdir()
        self.persist = tmp_path / "escalations" / "pending.json"

    def gateway(self) -> SannaGateway:
        return SannaGateway(
            downstreams=[DownstreamSpec(
                name="mock",
                command="unused-fake-downstream",
                policy_overrides=dict(self.policy_overrides),
            )],
            constitution_path=self.const_path,
            signing_key_path=self.priv,
            require_constitution_sig=False,
            gateway_secret_path=str(self.secret),
            approval_requires_reason=self.approval_requires_reason,
            receipt_store_path=str(self.receipts),
            escalation_persist_path=str(self.persist),
        )

    def stored_receipts(self) -> list[dict]:
        return [
            json.loads(p.read_bytes())
            for p in sorted(self.receipts.glob("*.json"))
        ]

    def stored_escalation_pair(self, esc_id: str) -> tuple[dict, dict]:
        """(escalation receipt, final resolution receipt) as saved."""
        mine = [
            r for r in self.stored_receipts()
            if r["extensions"]["com.sanna.gateway"].get("escalation_id")
            == esc_id
        ]
        final = [
            r for r in mine
            if "escalation_resolution" in r["extensions"]["com.sanna.gateway"]
        ]
        issued = [r for r in mine if r not in final]
        assert len(issued) == 1 and len(final) == 1, mine
        return issued[0], final[0]

    def persisted_entries(self) -> dict:
        return json.loads(self.persist.read_bytes())


def _make_gateway(tmp_path, reasoning: dict, **kwargs) -> SannaGateway:
    return _GatewayEnv(tmp_path, reasoning, **kwargs).gateway()


def _record_receipt_writes(gw) -> list[dict]:
    """Wrap the gateway's receipt persistence to observe audit writes."""
    written: list[dict] = []
    original = gw._persist_receipt_async

    async def _recording(receipt):
        written.append(receipt)
        return await original(receipt)

    gw._persist_receipt_async = _recording
    return written


async def _emit_unrelated_receipt(gw) -> str:
    """Emit an unrelated can_execute receipt so it becomes the gateway's
    latest fingerprint; return that fingerprint."""
    result = await gw._forward_call("mock_search", {"query": "fixture"})
    assert result.isError is not True
    fp = gw.last_receipt["full_fingerprint"]
    assert gw._last_receipt_fingerprint == fp
    return fp


def _assert_publicly_valid(receipt: dict, pub: str) -> None:
    from sanna.verify import load_schema, verify_receipt

    assert receipt.get("receipt_signature"), "saved receipt must be signed"
    result = verify_receipt(receipt, load_schema(), public_key_path=pub)
    assert result.valid, result.errors
    assert result.exit_code == 0


def _assert_saved_final_links_escalation(
    env: _GatewayEnv, esc_id: str, resolution: str, unrelated_fp: str,
) -> tuple[dict, dict]:
    """The saved, signed final receipt's only parent is the escalation
    receipt's ``full_fingerprint`` (spec 2.12) — not its ``receipt_id`` UUID
    (which stays the extension lookup ID) nor the latest unrelated receipt.
    Both saved receipts pass public verification."""
    issued, final = env.stored_escalation_pair(esc_id)
    fp = issued["full_fingerprint"]
    assert isinstance(fp, str) and len(fp) == 64
    assert fp != unrelated_fp
    assert final["parent_receipts"] == [fp]
    gw_ext = final["extensions"]["com.sanna.gateway"]
    assert gw_ext["escalation_receipt_id"] == issued["receipt_id"]
    assert gw_ext["escalation_resolution"] == resolution
    _assert_publicly_valid(issued, env.pub)
    _assert_publicly_valid(final, env.pub)
    return issued, final


def _tighten_policy(tmp_path, gw, mode: str, reasoning: dict) -> None:
    """Make update_item cannot_execute after its escalation was created
    (operator override, or a reloaded stricter signed constitution)."""
    if mode == "operator-override":
        gw._downstream_states["mock"].spec.policy_overrides[
            "update_item"
        ] = "cannot_execute"
    else:
        from sanna.constitution import load_constitution

        path, _, _ = _signed_constitution(
            tmp_path, reasoning,
            cannot_execute=("delete_item", "update_item"),
            subdir="tightened",
        )
        gw._constitution = load_constitution(path)


def _downstream_calls() -> list[tuple[str, dict]]:
    assert len(_RecordingDownstream.instances) == 1
    return _RecordingDownstream.instances[0].calls


def _assert_terminal_halt_receipt(receipt: dict) -> None:
    gw_ext = receipt["extensions"]["com.sanna.gateway"]
    assert gw_ext["decision"] == "halt"
    assert gw_ext["boundary_type"] == "cannot_execute"
    assert receipt["enforcement"]["action"] == "halted"
    decisions = receipt["authority_decisions"]
    assert decisions, "halt receipt must record the authority decision"
    assert all(d["decision"] == "halt" for d in decisions)
    assert all(d["boundary_type"] == "cannot_execute" for d in decisions)


def _run(coro_fn):
    asyncio.run(coro_fn())


# =============================================================================
# Terminal denial on the normal call path
# =============================================================================

class TestCannotExecuteStaysTerminal:

    @pytest.mark.parametrize(
        "reasoning, arguments",
        [
            # Missing justification + escalate must not downgrade the halt.
            (_reasoning(on_missing="escalate"), {"item_id": "fixture-1"}),
            # Failed check + on_check_error=escalate.
            (
                _reasoning(on_missing="allow", on_check_error="escalate"),
                {"item_id": "fixture-1", "_justification": "short"},
            ),
            # Failed check + on_check_error=block / auto-deny.
            (
                _reasoning(on_missing="block", on_check_error="block",
                           auto_deny=True),
                {"item_id": "fixture-1", "_justification": "short"},
            ),
            # Advisory reasoning config (allow/allow) still cannot unlock it.
            (
                _reasoning(on_missing="allow", on_check_error="allow"),
                {"item_id": "fixture-1"},
            ),
        ],
        ids=["missing-escalate", "check-escalate", "check-block", "advisory"],
    )
    def test_constitution_cannot_execute_halts(
        self, tmp_path, reasoning, arguments,
    ):
        gw = _make_gateway(tmp_path, reasoning)

        async def _test():
            await gw.start()
            try:
                result = await gw._forward_call(
                    "mock_delete_item", dict(arguments),
                )
                assert result.isError is True
                text = result.content[0].text
                assert "Action denied by policy" in text
                assert "cannot_execute" in text
                assert "ESCALATION_REQUIRED" not in text

                assert len(gw.escalation_store) == 0
                assert _downstream_calls() == []
                _assert_terminal_halt_receipt(gw.last_receipt)
            finally:
                await gw.shutdown()

        _run(_test)

    def test_operator_cannot_execute_override_halts(self, tmp_path):
        """Operator cannot_execute override is terminal too, even for a
        tool the constitution lists as can_execute."""
        gw = _make_gateway(
            tmp_path,
            _reasoning(on_missing="escalate",
                       require_for=("cannot_execute",)),
            policy_overrides={"search": "cannot_execute"},
        )

        async def _test():
            await gw.start()
            try:
                result = await gw._forward_call(
                    "mock_search", {"query": "fixture"},
                )
                assert result.isError is True
                assert "Action denied by policy" in result.content[0].text
                assert len(gw.escalation_store) == 0
                assert _downstream_calls() == []
                _assert_terminal_halt_receipt(gw.last_receipt)
            finally:
                await gw.shutdown()

        _run(_test)


# =============================================================================
# Previously pending approvals
# =============================================================================

UPDATE_ARGS = {
    "item_id": "fixture-2", "name": "renamed",
    "_justification": GOOD_JUSTIFICATION,
}


async def _escalate_update(gw) -> tuple[str, dict]:
    """Create a pending escalation through the normal must_escalate path."""
    esc = await gw._forward_call("mock_update_item", dict(UPDATE_ARGS))
    data = json.loads(esc.content[0].text)
    assert data["status"] == "ESCALATION_REQUIRED"
    assert len(gw.escalation_store) == 1
    return data["escalation_id"], gw.last_receipt


class TestPolicyTighteningBeforeApproval:

    @pytest.mark.parametrize("mode", ["operator-override", "constitution"])
    def test_valid_approval_is_denied_without_execution(self, tmp_path, mode):
        """Escalation created while update_item was must_escalate; policy
        then tightens to cannot_execute; a fully valid approval is denied.
        The saved, signed denial receipt chains to the escalation receipt."""
        reasoning = _reasoning(on_missing="escalate")
        env = _GatewayEnv(tmp_path, reasoning)
        gw = env.gateway()
        unrelated_call = [("search", {"query": "fixture"})]

        async def _test():
            await gw.start()
            try:
                esc_id, esc_receipt = await _escalate_update(gw)
                token = gw._compute_approval_token(
                    gw.escalation_store.get(esc_id),
                )
                unrelated_fp = await _emit_unrelated_receipt(gw)
                _tighten_policy(tmp_path, gw, mode, reasoning)
                written = _record_receipt_writes(gw)

                result = await gw._forward_call(
                    _META_TOOL_APPROVE,
                    {"escalation_id": esc_id, "approval_token": token},
                )
                assert result.isError is True
                assert "Action denied by policy" in result.content[0].text
                assert len(gw.escalation_store) == 0
                assert _downstream_calls() == unrelated_call

                assert len(written) == 1
                receipt = written[0]
                _assert_terminal_halt_receipt(receipt)
                gw_ext = receipt["extensions"]["com.sanna.gateway"]
                assert gw_ext["escalation_id"] == esc_id
                assert gw_ext["escalation_receipt_id"] == (
                    esc_receipt["receipt_id"]
                )
                assert gw_ext["escalation_resolution"] == "denied_by_policy"

                issued, final = _assert_saved_final_links_escalation(
                    env, esc_id, "denied_by_policy", unrelated_fp,
                )
                assert issued["receipt_id"] == esc_receipt["receipt_id"]
                assert final["receipt_id"] == receipt["receipt_id"]

                again = await gw._forward_call(
                    _META_TOOL_APPROVE,
                    {"escalation_id": esc_id, "approval_token": token},
                )
                assert "ESCALATION_NOT_FOUND" in again.content[0].text
                assert _downstream_calls() == unrelated_call
            finally:
                await gw.shutdown()

        _run(_test)

    @pytest.mark.parametrize(
        "case, expected_error",
        [
            ("missing-token", "MISSING_APPROVAL_TOKEN"),
            ("wrong-token", "INVALID_APPROVAL_TOKEN"),
            ("missing-reason", "MISSING_OVERRIDE_REASON"),
        ],
    )
    def test_failed_validation_precedes_policy_check(
        self, tmp_path, case, expected_error,
    ):
        """Invalid approvals are rejected by the existing token/reason
        validation with no retirement and no audit write; the entry stays
        pending until a valid approval resolves it as denied_by_policy."""
        gw = _make_gateway(
            tmp_path, _reasoning(on_missing="escalate"),
            approval_requires_reason=True,
        )

        async def _test():
            await gw.start()
            try:
                esc_id, esc_receipt = await _escalate_update(gw)
                token = gw._compute_approval_token(
                    gw.escalation_store.get(esc_id),
                )
                _tighten_policy(tmp_path, gw, "operator-override", {})
                written = _record_receipt_writes(gw)

                bad_args = {
                    "missing-token": {"escalation_id": esc_id,
                                      "override_reason": "fixture"},
                    "wrong-token": {"escalation_id": esc_id,
                                    "approval_token": "not-the-token",
                                    "override_reason": "fixture"},
                    "missing-reason": {"escalation_id": esc_id,
                                       "approval_token": token},
                }[case]
                rejected = await gw._forward_call(_META_TOOL_APPROVE, bad_args)
                assert rejected.isError is True
                assert expected_error in rejected.content[0].text

                entry = gw.escalation_store.get(esc_id)
                assert entry is not None and entry.status == "pending"
                assert len(gw.escalation_store) == 1
                assert written == []
                assert gw.last_receipt is esc_receipt
                assert _downstream_calls() == []

                resolved = await gw._forward_call(
                    _META_TOOL_APPROVE,
                    {"escalation_id": esc_id, "approval_token": token,
                     "override_reason": "fixture"},
                )
                assert resolved.isError is True
                assert "Action denied by policy" in resolved.content[0].text
                assert len(gw.escalation_store) == 0
                assert len(written) == 1
                assert written[0]["extensions"]["com.sanna.gateway"][
                    "escalation_resolution"
                ] == "denied_by_policy"
                assert _downstream_calls() == []
            finally:
                await gw.shutdown()

        _run(_test)


# =============================================================================
# Legitimate escalation / approval and documented overrides unchanged
# =============================================================================

class TestPermittedPathsUnchanged:

    @pytest.mark.parametrize(
        "arguments",
        [
            {"item_id": "fixture-2", "name": "renamed",
             "_justification": GOOD_JUSTIFICATION},
            # Missing justification on must_escalate + escalate still escalates.
            {"item_id": "fixture-2", "name": "renamed"},
        ],
        ids=["justified", "missing-justification"],
    )
    def test_must_escalate_then_approve_executes_once(
        self, tmp_path, arguments,
    ):
        """Approval executes once; the saved, signed approval receipt chains
        to the escalation receipt, not the latest unrelated receipt."""
        env = _GatewayEnv(tmp_path, _reasoning(on_missing="escalate"))
        gw = env.gateway()

        async def _test():
            await gw.start()
            try:
                esc = await gw._forward_call(
                    "mock_update_item", dict(arguments),
                )
                assert esc.isError is not True
                esc_data = json.loads(esc.content[0].text)
                assert esc_data["status"] == "ESCALATION_REQUIRED"
                esc_id = esc_data["escalation_id"]
                assert len(gw.escalation_store) == 1
                assert _downstream_calls() == []
                unrelated_fp = await _emit_unrelated_receipt(gw)

                entry = gw.escalation_store.get(esc_id)
                token = gw._compute_approval_token(entry)
                approved = await gw._forward_call(
                    _META_TOOL_APPROVE,
                    {"escalation_id": esc_id, "approval_token": token},
                )
                assert approved.isError is not True
                assert len(gw.escalation_store) == 0
                assert _downstream_calls() == [
                    ("search", {"query": "fixture"}),
                    ("update_item",
                     {"item_id": "fixture-2", "name": "renamed"}),
                ]
                gw_ext = gw.last_receipt["extensions"]["com.sanna.gateway"]
                assert gw_ext["escalation_resolution"] == "approved"

                _, final = _assert_saved_final_links_escalation(
                    env, esc_id, "approved", unrelated_fp,
                )
                assert final["receipt_id"] == gw.last_receipt["receipt_id"]
            finally:
                await gw.shutdown()

        _run(_test)

    def test_can_execute_missing_justification_escalate_still_escalates(
        self, tmp_path,
    ):
        """Non-terminal reasoning routing (allow -> escalate) is unchanged."""
        gw = _make_gateway(
            tmp_path,
            _reasoning(on_missing="escalate", require_for=("can_execute",)),
        )

        async def _test():
            await gw.start()
            try:
                result = await gw._forward_call(
                    "mock_search", {"query": "fixture"},
                )
                assert result.isError is not True
                data = json.loads(result.content[0].text)
                assert data["status"] == "ESCALATION_REQUIRED"
                assert len(gw.escalation_store) == 1
                assert _downstream_calls() == []
            finally:
                await gw.shutdown()

        _run(_test)

    def test_operator_can_execute_override_still_wins(self, tmp_path):
        """Per-tool operator override 'always wins' (documented in
        _resolve_policy) — not a terminal denial, so it is forwarded."""
        gw = _make_gateway(
            tmp_path, _reasoning(on_missing="escalate"),
            policy_overrides={"delete_item": "can_execute"},
        )

        async def _test():
            await gw.start()
            try:
                result = await gw._forward_call(
                    "mock_delete_item", {"item_id": "fixture-3"},
                )
                assert result.isError is not True
                assert len(gw.escalation_store) == 0
                assert _downstream_calls() == [
                    ("delete_item", {"item_id": "fixture-3"}),
                ]
            finally:
                await gw.shutdown()

        _run(_test)
