"""Gateway: approvals atomically claim the escalation before dispatch.

Regression coverage for ``SannaGateway._handle_approve`` and
``EscalationStore.claim_async`` / ``release_claim_async``:

- The pending -> approved (claimed) transition happens under the store lock,
  is persisted before dispatch, and only one concurrent approval can win it;
  every other approval is refused before resolution or dispatch.
- Approved forwarding goes through the ordinary connection/circuit-breaker
  safeguards; a blocked approval is never dispatched and its claim returns
  to ``pending`` (in memory and on disk) so it can be retried.
- Failures restore a coherent persisted status (claim persist failure ->
  pending; dispatch failure -> failed).
- Current cannot_execute policy is still honored right before dispatch.
- Ordinary approval keeps working with stored arguments and receipt chain.
- Operator denial (``_handle_deny`` / ``EscalationStore.deny_async``) is
  pending-only and atomic under the same lock: it never retires a claimed
  (in-flight) escalation, so concurrent approve/deny requests produce one
  final outcome and at most one downstream invocation.
- Lifecycle writes finish before the store lock is released even when the
  caller is cancelled, and a cancelled pre-dispatch approval releases its
  claim.

The downstream is an in-process fake that only records calls; nothing
outside ``tmp_path`` is touched.
"""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path

import pytest

pytest.importorskip("mcp", reason="mcp extra not installed")

import mcp.types as types

import sanna.gateway.server as gateway_server
from sanna.gateway.server import (
    CircuitState,
    DownstreamSpec,
    EscalationStore,
    SannaGateway,
    _META_TOOL_APPROVE,
    _META_TOOL_DENY,
)


JUSTIFICATION = (
    "Routine fixture maintenance requested by the operator for this test."
)
UPDATE_ARGS = {
    "item_id": "fixture-7", "name": "renamed",
    "_justification": JUSTIFICATION,
}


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
    """Stand-in for DownstreamConnection that records every call_tool.

    ``hold`` (an asyncio.Event) makes call_tool wait inside the dispatch;
    ``on_call`` runs at dispatch time; ``fail_with`` makes call_tool raise.
    """

    instances: list["_RecordingDownstream"] = []

    def __init__(self, command, args=None, env=None, timeout=30.0):
        self.tools = [
            {"name": "update_item", "description": "Update a fixture item.",
             "inputSchema": _schema(item_id="string", name="string")},
        ]
        self.calls: list[tuple[str, dict]] = []
        self.last_call_was_connection_error = False
        self.hold: asyncio.Event | None = None
        self.on_call = None
        self.fail_with: Exception | None = None
        _RecordingDownstream.instances.append(self)

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def call_tool(self, name, arguments=None):
        self.calls.append((name, dict(arguments or {})))
        if self.on_call is not None:
            self.on_call()
        if self.hold is not None:
            await self.hold.wait()
        if self.fail_with is not None:
            raise self.fail_with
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

def _signed_constitution(tmp_path) -> tuple[str, str]:
    from sanna.constitution import (
        parse_constitution, sign_constitution, save_constitution,
    )
    from sanna.crypto import generate_keypair

    out = tmp_path / "constitution"
    priv, _pub = generate_keypair(str(out / "keys"))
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
            "cannot_execute": [],
            "must_escalate": [{"condition": "update"}],
            "can_execute": [],
        },
    }
    signed = sign_constitution(
        parse_constitution(data), private_key_path=str(priv),
    )
    path = out / "constitution.yaml"
    save_constitution(signed, path)
    return str(path), str(priv)


def _make_gateway(tmp_path) -> tuple[SannaGateway, Path]:
    const_path, key_path = _signed_constitution(tmp_path)
    persist = tmp_path / "escalations" / "pending.json"
    gw = SannaGateway(
        downstreams=[DownstreamSpec(
            name="mock", command="unused-fake-downstream",
        )],
        constitution_path=const_path,
        signing_key_path=key_path,
        require_constitution_sig=False,
        gateway_secret_path=str(tmp_path / "gateway_secret"),
        escalation_persist_path=str(persist),
    )
    return gw, persist


def _downstream() -> _RecordingDownstream:
    assert len(_RecordingDownstream.instances) == 1
    return _RecordingDownstream.instances[0]


def _persisted_status(persist: Path, esc_id: str) -> str | None:
    """Status of *esc_id* as written in the persisted store bytes."""
    if not persist.exists():
        return None
    record = json.loads(persist.read_bytes()).get(esc_id)
    return None if record is None else record["status"]


async def _escalate(gw) -> tuple[str, str, dict]:
    esc = await gw._forward_call("mock_update_item", dict(UPDATE_ARGS))
    data = json.loads(esc.content[0].text)
    assert data["status"] == "ESCALATION_REQUIRED"
    esc_id = data["escalation_id"]
    token = gw._compute_approval_token(gw.escalation_store.get(esc_id))
    return esc_id, token, gw.last_receipt


def _approve_args(esc_id: str, token: str) -> dict:
    return {"escalation_id": esc_id, "approval_token": token}


def _error_code(result) -> str:
    assert result.isError is True
    return json.loads(result.content[0].text)["error"]


def _gw_ext(receipt: dict) -> dict:
    return receipt["extensions"]["com.sanna.gateway"]


FORWARDED = ("update_item", {"item_id": "fixture-7", "name": "renamed"})


def _run(coro_fn):
    asyncio.run(coro_fn())


def _record_receipts(gw) -> list[dict]:
    """Record every receipt the gateway persists from now on."""
    seen: list[dict] = []
    original = gw._persist_receipt

    def _recording(receipt):
        seen.append(receipt)
        return original(receipt)

    gw._persist_receipt = _recording
    return seen


def _resolutions(receipts: list[dict]) -> list[str]:
    """Escalation resolutions (final outcomes) among *receipts*."""
    out = []
    for r in receipts:
        ext = r.get("extensions", {}).get("com.sanna.gateway", {})
        if ext.get("escalation_resolution"):
            out.append(ext["escalation_resolution"])
    return out


def _deny_args(esc_id: str) -> dict:
    return {"escalation_id": esc_id}


def _new_store(tmp_path) -> tuple[EscalationStore, Path]:
    persist = tmp_path / "store" / "pending.json"
    store = EscalationStore(
        timeout=300, persist_path=str(persist), secret=b"k" * 32,
    )
    return store, persist


def _new_entry(store: EscalationStore):
    return store.create(
        prefixed_name="srv_update_item", original_name="update_item",
        arguments={"item_id": "fixture-1"}, server_name="srv",
        reason="fixture",
    )


# =============================================================================
# Store-level claim semantics
# =============================================================================

class TestStoreClaim:

    def test_only_one_concurrent_claim_wins(self, tmp_path):
        persist = tmp_path / "store" / "pending.json"
        store = EscalationStore(
            timeout=300, persist_path=str(persist), secret=b"k" * 32,
        )
        entry = store.create(
            prefixed_name="srv_update_item", original_name="update_item",
            arguments={"item_id": "fixture-1"}, server_name="srv",
            reason="fixture",
        )
        eid = entry.escalation_id

        async def _test():
            outcomes = await asyncio.gather(*(
                store.claim_async(eid, override_reason=f"r{i}")
                for i in range(5)
            ))
            codes = sorted(o for o, _ in outcomes)
            assert codes == ["approved"] * 4 + [EscalationStore.CLAIMED]
            winner = next(i for i, (o, _) in enumerate(outcomes)
                          if o == EscalationStore.CLAIMED)
            # Losers did not overwrite the winner's override reason.
            assert entry.override_reason == f"r{winner}"
            assert _persisted_status(persist, eid) == "approved"

            # Release is only for claimed entries and persists pending.
            await store.release_claim_async(eid)
            assert entry.status == "pending"
            assert _persisted_status(persist, eid) == "pending"

            await store.mark_status_async(eid, "failed")
            await store.release_claim_async(eid)
            assert entry.status == "failed"
            assert (await store.claim_async(eid))[0] == "failed"
            assert (await store.claim_async("esc_missing"))[0] == "not_found"

        _run(_test)

    def test_claim_persist_failure_rolls_back(self, tmp_path):
        persist = tmp_path / "store" / "pending.json"
        store = EscalationStore(
            timeout=300, persist_path=str(persist), secret=b"k" * 32,
        )
        entry = store.create(
            prefixed_name="srv_update_item", original_name="update_item",
            arguments={}, server_name="srv", reason="fixture",
        )

        def _fail(_snapshot):
            raise OSError("fixture disk failure")

        store._write_snapshot_to_disk = _fail

        async def _test():
            with pytest.raises(OSError, match="fixture disk failure"):
                await store.claim_async(
                    entry.escalation_id, override_reason="why",
                )
            assert entry.status == "pending"
            assert entry.override_reason == ""
            assert _persisted_status(persist, entry.escalation_id) == "pending"

        _run(_test)


# =============================================================================
# Gateway approval path
# =============================================================================

class TestConcurrentApprovals:

    def test_concurrent_valid_approvals_forward_once(self, tmp_path):
        """Two valid approvals that both pass validation while the store
        lock is busy: exactly one dispatches, the other is refused."""
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            ds = _downstream()
            ds.hold = asyncio.Event()
            tasks: list[asyncio.Task] = []
            try:
                esc_id, token, esc_receipt = await _escalate(gw)
                store = gw.escalation_store

                # Make both approvals reach the claim while the lock is held
                # by other store work (e.g. purge/persist), then let them race.
                await store._lock.acquire()
                tasks = [
                    asyncio.create_task(gw._forward_call(
                        _META_TOOL_APPROVE, _approve_args(esc_id, token),
                    ))
                    for _ in range(2)
                ]
                for _ in range(10):
                    await asyncio.sleep(0)
                store._lock.release()

                done, _ = await asyncio.wait(
                    tasks, timeout=5, return_when=asyncio.FIRST_COMPLETED,
                )
                assert len(done) == 1, "loser must be refused, not dispatched"
                loser = done.pop().result()
                assert _error_code(loser) == "ESCALATION_ALREADY_EXECUTING"
                assert ds.calls == [FORWARDED]
                # The winning claim is persisted while dispatch is in flight.
                assert _persisted_status(persist, esc_id) == "approved"

                ds.hold.set()
                results = await asyncio.gather(*tasks)
                winners = [r for r in results if r.isError is not True]
                assert len(winners) == 1
                assert ds.calls == [FORWARDED]
                assert gw.escalation_store.get(esc_id) is None
                assert _persisted_status(persist, esc_id) is None
                ext = _gw_ext(gw.last_receipt)
                assert ext["escalation_resolution"] == "approved"
                assert ext["escalation_receipt_id"] == esc_receipt["receipt_id"]
            finally:
                ds.hold.set()
                for t in tasks:
                    if not t.done():
                        await t
                await gw.shutdown()

        _run(_test)


class TestCircuitBreakerOnApproval:

    @pytest.mark.parametrize(
        "state", [CircuitState.OPEN, CircuitState.HALF_OPEN],
    )
    def test_blocked_circuit_prevents_dispatch_and_releases_claim(
        self, tmp_path, state,
    ):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            try:
                esc_id, token, _ = await _escalate(gw)
                ds_state = gw._downstream_states["mock"]
                ds_state.circuit_state = state

                blocked = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert blocked.isError is True
                assert "circuit breaker" in blocked.content[0].text
                assert _downstream().calls == []
                assert _gw_ext(gw.last_receipt)["boundary_type"] == (
                    "downstream_unhealthy"
                )
                # Nothing executed: claim restored to pending, in memory and
                # in the persisted bytes.
                assert gw.escalation_store.get(esc_id).status == "pending"
                assert _persisted_status(persist, esc_id) == "pending"

                # Once the downstream recovers the same approval succeeds.
                ds_state.circuit_state = CircuitState.CLOSED
                ok = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert ok.isError is not True
                assert _downstream().calls == [FORWARDED]
                assert gw.escalation_store.get(esc_id) is None
                assert _gw_ext(gw.last_receipt)["escalation_resolution"] == (
                    "approved"
                )
            finally:
                await gw.shutdown()

        _run(_test)


class TestCoherentStatusAfterFailure:

    def test_claim_persist_failure_does_not_dispatch(self, tmp_path):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            try:
                esc_id, token, _ = await _escalate(gw)
                store = gw.escalation_store
                original_write = store._write_snapshot_to_disk

                def _fail(_snapshot):
                    raise OSError("fixture disk failure")

                store._write_snapshot_to_disk = _fail
                with pytest.raises(OSError, match="fixture disk failure"):
                    await gw._forward_call(
                        _META_TOOL_APPROVE, _approve_args(esc_id, token),
                    )
                assert _downstream().calls == []
                assert store.get(esc_id).status == "pending"
                assert _persisted_status(persist, esc_id) == "pending"

                store._write_snapshot_to_disk = original_write
                ok = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert ok.isError is not True
                assert _downstream().calls == [FORWARDED]
            finally:
                await gw.shutdown()

        _run(_test)

    def test_dispatch_failure_persists_failed(self, tmp_path):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            try:
                esc_id, token, _ = await _escalate(gw)
                _downstream().fail_with = RuntimeError("fixture downstream")
                with pytest.raises(RuntimeError, match="fixture downstream"):
                    await gw._forward_call(
                        _META_TOOL_APPROVE, _approve_args(esc_id, token),
                    )
                assert _downstream().calls == [FORWARDED]
                assert gw.escalation_store.get(esc_id).status == "failed"
                assert _persisted_status(persist, esc_id) == "failed"

                _downstream().fail_with = None
                again = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert _error_code(again) == "ESCALATION_FAILED"
                assert _downstream().calls == [FORWARDED]
            finally:
                await gw.shutdown()

        _run(_test)


class TestPolicyAtDispatch:

    def test_policy_tightened_during_predispatch_is_honored(self, tmp_path):
        """cannot_execute that takes effect after the claim (while the
        pre-dispatch safeguards run) still prevents dispatch."""
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            try:
                esc_id, token, esc_receipt = await _escalate(gw)
                original_gate = gw._circuit_gate

                async def _tightening_gate(*args, **kwargs):
                    gw._downstream_states["mock"].spec.policy_overrides[
                        "update_item"
                    ] = "cannot_execute"
                    return await original_gate(*args, **kwargs)

                gw._circuit_gate = _tightening_gate
                result = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert result.isError is True
                assert "Action denied by policy" in result.content[0].text
                assert _downstream().calls == []
                assert gw.escalation_store.get(esc_id) is None
                assert _persisted_status(persist, esc_id) is None
                ext = _gw_ext(gw.last_receipt)
                assert ext["escalation_resolution"] == "denied_by_policy"
                assert ext["escalation_receipt_id"] == esc_receipt["receipt_id"]
            finally:
                await gw.shutdown()

        _run(_test)


class TestOrdinaryApproval:

    def test_single_approval_forwards_stored_args_once(self, tmp_path):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            try:
                esc_id, token, esc_receipt = await _escalate(gw)
                seen: list[str | None] = []
                _downstream().on_call = lambda: seen.append(
                    _persisted_status(persist, esc_id),
                )
                result = await gw._forward_call(
                    _META_TOOL_APPROVE,
                    {**_approve_args(esc_id, token),
                     "override_reason": "fixture approval"},
                )
                assert result.isError is not True
                assert json.loads(result.content[0].text) == {
                    "ok": True, "tool": "update_item",
                }
                # Stored args forwarded (minus _justification), exactly once,
                # with the claim persisted before dispatch.
                assert _downstream().calls == [FORWARDED]
                assert seen == ["approved"]
                assert gw.escalation_store.get(esc_id) is None
                ext = _gw_ext(gw.last_receipt)
                assert ext["escalation_resolution"] == "approved"
                assert ext["escalation_id"] == esc_id
                assert ext["escalation_receipt_id"] == esc_receipt["receipt_id"]

                again = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert _error_code(again) == "ESCALATION_NOT_FOUND"
                assert _downstream().calls == [FORWARDED]
            finally:
                await gw.shutdown()

        _run(_test)


# =============================================================================
# Store-level denial semantics
# =============================================================================

class TestStoreDeny:

    def test_deny_is_pending_only(self, tmp_path):
        store, persist = _new_store(tmp_path)
        entry = _new_entry(store)
        eid = entry.escalation_id

        async def _test():
            assert (await store.claim_async(eid))[0] == EscalationStore.CLAIMED
            # Claimed (in flight): refused, record neither retired nor
            # rewritten.
            assert await store.deny_async(eid) == ("approved", entry)
            assert store.get(eid) is entry
            assert _persisted_status(persist, eid) == "approved"

            # Back to pending: the denial wins and is persisted.
            await store.release_claim_async(eid)
            assert await store.deny_async(eid) == (EscalationStore.DENIED, entry)
            assert store.get(eid) is None
            assert _persisted_status(persist, eid) is None
            assert (await store.deny_async(eid))[0] == "not_found"

            failed = _new_entry(store)
            await store.mark_status_async(failed.escalation_id, "failed")
            assert (await store.deny_async(failed.escalation_id))[0] == "failed"
            assert store.get(failed.escalation_id) is failed

        _run(_test)

    def test_expired_entries_are_discarded_unless_claimed(self, tmp_path):
        store, _persist = _new_store(tmp_path)
        expired = _new_entry(store)
        claimed = _new_entry(store)
        stale = "2000-01-01T00:00:00+00:00"

        async def _test():
            await store.claim_async(claimed.escalation_id)
            expired.created_at = stale
            claimed.created_at = stale

            assert (await store.deny_async(expired.escalation_id))[0] == (
                "expired"
            )
            assert store.get(expired.escalation_id) is None

            # An in-flight claim is never retired by deny or expiry cleanup.
            assert (await store.deny_async(claimed.escalation_id))[0] == (
                "approved"
            )
            assert await store.remove_expired_async(
                claimed.escalation_id,
            ) is False
            assert store.get(claimed.escalation_id) is claimed

        _run(_test)

    def test_concurrent_denials_resolve_once(self, tmp_path):
        store, persist = _new_store(tmp_path)
        eid = _new_entry(store).escalation_id

        async def _test():
            outcomes = await asyncio.gather(*(
                store.deny_async(eid) for _ in range(4)
            ))
            assert sorted(o for o, _ in outcomes) == (
                [EscalationStore.DENIED] + ["not_found"] * 3
            )
            assert _persisted_status(persist, eid) is None

        _run(_test)

    def test_deny_persist_failure_rolls_back(self, tmp_path):
        store, persist = _new_store(tmp_path)
        entry = _new_entry(store)

        def _fail(_snapshot):
            raise OSError("fixture disk failure")

        store._write_snapshot_to_disk = _fail

        async def _test():
            with pytest.raises(OSError, match="fixture disk failure"):
                await store.deny_async(entry.escalation_id)
            assert store.get(entry.escalation_id) is entry
            assert entry.status == "pending"
            assert _persisted_status(persist, entry.escalation_id) == "pending"

        _run(_test)

    @pytest.mark.parametrize("write_fails", [False, True])
    def test_cancelled_deny_finishes_write_before_unlocking(
        self, tmp_path, write_fails,
    ):
        """Cancellation mid-persist: the write completes under the lock and
        the in-memory state matches what reached disk."""
        store, persist = _new_store(tmp_path)
        entry = _new_entry(store)
        eid = entry.escalation_id
        original_write = store._write_snapshot_to_disk
        started, proceed = threading.Event(), threading.Event()

        def _slow_write(snapshot):
            started.set()
            proceed.wait(5)
            if write_fails:
                raise OSError("fixture disk failure")
            original_write(snapshot)

        store._write_snapshot_to_disk = _slow_write

        async def _test():
            task = asyncio.create_task(store.deny_async(eid))
            try:
                assert await asyncio.to_thread(started.wait, 5)
                task.cancel()
                for _ in range(10):
                    await asyncio.sleep(0)
                assert not task.done()
                assert store._lock.locked()
            finally:
                proceed.set()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert not store._lock.locked()
            if write_fails:
                assert store.get(eid) is entry
                assert _persisted_status(persist, eid) == "pending"
            else:
                assert store.get(eid) is None
                assert _persisted_status(persist, eid) is None

        _run(_test)


# =============================================================================
# Gateway: approve / deny lifecycle
# =============================================================================

class TestApproveDenyRace:

    def test_deny_refused_while_approval_in_flight(self, tmp_path):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            ds = _downstream()
            ds.hold = asyncio.Event()
            dispatched = asyncio.Event()
            ds.on_call = dispatched.set
            task = None
            try:
                esc_id, token, _ = await _escalate(gw)
                receipts = _record_receipts(gw)
                task = asyncio.create_task(gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                ))
                await asyncio.wait_for(dispatched.wait(), timeout=5)

                denied = await gw._forward_call(
                    _META_TOOL_DENY, _deny_args(esc_id),
                )
                assert _error_code(denied) == "ESCALATION_ALREADY_EXECUTING"
                # The claimed record was not retired; no outcome emitted.
                assert gw.escalation_store.get(esc_id).status == "approved"
                assert _persisted_status(persist, esc_id) == "approved"
                assert _resolutions(receipts) == []

                ds.hold.set()
                result = await task
                assert result.isError is not True
                assert ds.calls == [FORWARDED]
                assert _resolutions(receipts) == ["approved"]
                assert gw.escalation_store.get(esc_id) is None
                assert _persisted_status(persist, esc_id) is None
            finally:
                ds.hold.set()
                if task is not None and not task.done():
                    await task
                await gw.shutdown()

        _run(_test)

    @pytest.mark.parametrize("first", ["approve", "deny"])
    def test_racing_approve_and_deny_resolve_once(self, tmp_path, first):
        """Both requests pass validation and queue on the store lock; the
        one that takes it first is the only final outcome."""
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            tasks: dict[str, asyncio.Task] = {}
            try:
                esc_id, token, esc_receipt = await _escalate(gw)
                receipts = _record_receipts(gw)
                store = gw.escalation_store
                requests = {
                    "approve": (_META_TOOL_APPROVE, _approve_args(esc_id, token)),
                    "deny": (_META_TOOL_DENY, _deny_args(esc_id)),
                }
                order = [first] + [k for k in requests if k != first]

                await store._lock.acquire()
                try:
                    for kind in order:
                        tasks[kind] = asyncio.create_task(
                            gw._forward_call(*requests[kind]),
                        )
                        for _ in range(10):
                            await asyncio.sleep(0)
                finally:
                    store._lock.release()
                approved = await tasks["approve"]
                denied = await tasks["deny"]

                if first == "approve":
                    assert approved.isError is not True
                    assert _error_code(denied) == "ESCALATION_ALREADY_EXECUTING"
                    assert _downstream().calls == [FORWARDED]
                    assert _resolutions(receipts) == ["approved"]
                else:
                    assert json.loads(denied.content[0].text)["status"] == (
                        "denied"
                    )
                    assert _error_code(approved) == "ESCALATION_NOT_FOUND"
                    assert _downstream().calls == []
                    assert _resolutions(receipts) == ["denied"]
                assert _gw_ext(receipts[-1])["escalation_receipt_id"] == (
                    esc_receipt["receipt_id"]
                )
                assert store.get(esc_id) is None
                assert _persisted_status(persist, esc_id) is None
            finally:
                for t in tasks.values():
                    if not t.done():
                        await t
                await gw.shutdown()

        _run(_test)

    def test_concurrent_denials_emit_one_receipt(self, tmp_path):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            try:
                esc_id, _, _ = await _escalate(gw)
                receipts = _record_receipts(gw)
                results = await asyncio.gather(*(
                    gw._forward_call(_META_TOOL_DENY, _deny_args(esc_id))
                    for _ in range(3)
                ))
                ok = [r for r in results if r.isError is not True]
                assert len(ok) == 1
                assert sorted(
                    _error_code(r) for r in results if r.isError is True
                ) == ["ESCALATION_NOT_FOUND"] * 2
                assert _resolutions(receipts) == ["denied"]
                assert _downstream().calls == []
                assert _persisted_status(persist, esc_id) is None
            finally:
                await gw.shutdown()

        _run(_test)


class TestSerialDenyOutcomes:

    def test_deny_after_dispatch_failure_is_refused(self, tmp_path):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            try:
                esc_id, token, _ = await _escalate(gw)
                _downstream().fail_with = RuntimeError("fixture downstream")
                with pytest.raises(RuntimeError, match="fixture downstream"):
                    await gw._forward_call(
                        _META_TOOL_APPROVE, _approve_args(esc_id, token),
                    )
                receipts = _record_receipts(gw)
                # The action may have run; a "not executed" denial would
                # contradict that, so the deny is refused.
                denied = await gw._forward_call(
                    _META_TOOL_DENY, _deny_args(esc_id),
                )
                assert _error_code(denied) == "ESCALATION_FAILED"
                assert receipts == []
                assert gw.escalation_store.get(esc_id).status == "failed"
                assert _persisted_status(persist, esc_id) == "failed"
            finally:
                await gw.shutdown()

        _run(_test)

    def test_deny_after_blocked_approval_is_final(self, tmp_path):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            try:
                esc_id, token, esc_receipt = await _escalate(gw)
                ds_state = gw._downstream_states["mock"]
                ds_state.circuit_state = CircuitState.OPEN
                blocked = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert blocked.isError is True
                assert _persisted_status(persist, esc_id) == "pending"

                ds_state.circuit_state = CircuitState.CLOSED
                receipts = _record_receipts(gw)
                denied = await gw._forward_call(
                    _META_TOOL_DENY, _deny_args(esc_id),
                )
                assert json.loads(denied.content[0].text)["status"] == "denied"
                assert _resolutions(receipts) == ["denied"]
                ext = _gw_ext(receipts[-1])
                assert ext["escalation_receipt_id"] == esc_receipt["receipt_id"]
                assert _persisted_status(persist, esc_id) is None

                again = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert _error_code(again) == "ESCALATION_NOT_FOUND"
                assert _downstream().calls == []
            finally:
                await gw.shutdown()

        _run(_test)

    def test_deny_persist_failure_keeps_pending_without_receipt(self, tmp_path):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            try:
                esc_id, token, _ = await _escalate(gw)
                store = gw.escalation_store
                original_write = store._write_snapshot_to_disk

                def _fail(_snapshot):
                    raise OSError("fixture disk failure")

                receipts = _record_receipts(gw)
                store._write_snapshot_to_disk = _fail
                with pytest.raises(OSError, match="fixture disk failure"):
                    await gw._forward_call(_META_TOOL_DENY, _deny_args(esc_id))
                assert receipts == []
                assert store.get(esc_id).status == "pending"
                assert _persisted_status(persist, esc_id) == "pending"

                store._write_snapshot_to_disk = original_write
                ok = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert ok.isError is not True
                assert _downstream().calls == [FORWARDED]
                assert _resolutions(receipts) == ["approved"]
            finally:
                await gw.shutdown()

        _run(_test)

    def test_failing_receipt_sink_does_not_undo_denial(self, tmp_path):
        """Receipt sink failures stay nonfatal: the durable denial stands."""
        gw, persist = _make_gateway(tmp_path)

        class _FailingSink:
            def store(self, receipt):
                raise RuntimeError("fixture sink outage")

        async def _test():
            await gw.start()
            try:
                esc_id, _, _ = await _escalate(gw)
                gw._sink = _FailingSink()
                denied = await gw._forward_call(
                    _META_TOOL_DENY, _deny_args(esc_id),
                )
                assert json.loads(denied.content[0].text)["status"] == "denied"
                assert _gw_ext(gw.last_receipt)["escalation_resolution"] == (
                    "denied"
                )
                assert gw.escalation_store.get(esc_id) is None
                assert _persisted_status(persist, esc_id) is None
            finally:
                await gw.shutdown()

        _run(_test)


class TestCancelledApproval:

    def test_cancel_before_dispatch_releases_claim(self, tmp_path):
        gw, persist = _make_gateway(tmp_path)

        async def _test():
            await gw.start()
            gate_entered, gate_hold = asyncio.Event(), asyncio.Event()
            original_gate = gw._circuit_gate

            async def _slow_gate(*args, **kwargs):
                gate_entered.set()
                await gate_hold.wait()
                return await original_gate(*args, **kwargs)

            try:
                esc_id, token, _ = await _escalate(gw)
                gw._circuit_gate = _slow_gate
                task = asyncio.create_task(gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                ))
                await asyncio.wait_for(gate_entered.wait(), timeout=5)
                assert _persisted_status(persist, esc_id) == "approved"
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                assert _downstream().calls == []
                assert gw.escalation_store.get(esc_id).status == "pending"
                assert _persisted_status(persist, esc_id) == "pending"

                # The released claim is retryable.
                gate_hold.set()
                ok = await gw._forward_call(
                    _META_TOOL_APPROVE, _approve_args(esc_id, token),
                )
                assert ok.isError is not True
                assert _downstream().calls == [FORWARDED]
            finally:
                gate_hold.set()
                await gw.shutdown()

        _run(_test)
