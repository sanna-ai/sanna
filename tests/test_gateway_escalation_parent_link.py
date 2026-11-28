"""Gateway: escalation resolution receipts chain to the escalation receipt's
``full_fingerprint`` (spec Section 2.12), not its ``receipt_id`` UUID.

The live approval and ``denied_by_policy`` paths are asserted end to end in
``test_gateway_terminal_denial.py`` (whose gateway harness this file reuses).
This file covers the distinct failure modes of carrying that link:

- issuance: the parent receipt is stored, then the link is persisted on the
  pending entry, then the token is delivered; a raising sink or a failed
  link discards the escalation, while a sink's nonfatal failure result
  proceeds with no parent recorded
- deferred reasoning (approved / denied_by_reasoning after approval)
- restore: the persisted link is used after the escalation store is reloaded
- legacy restore: entries persisted by older SDKs (no fingerprint) still load
  and resolve with no parent rather than an unrelated one
"""

from __future__ import annotations

import asyncio
import json
import os

import pytest

pytest.importorskip("mcp", reason="mcp extra not installed")

from sanna.gateway.server import (
    PendingEscalation,
    _META_TOOL_APPROVE,
    _META_TOOL_DENY,
)
from sanna.sinks.sink import ReceiptSink, SinkResult

from test_gateway_terminal_denial import (  # shared gateway harness
    UPDATE_ARGS,
    _GatewayEnv,
    _assert_publicly_valid,
    _assert_saved_final_links_escalation,
    _downstream_calls,
    _emit_unrelated_receipt,
    _escalate_update,
    _reasoning,
    fake_downstream,  # noqa: F401 - autouse fixture
)


# Arguments forwarded downstream (``_justification`` is stripped).
EXECUTED = ("update_item", {"item_id": "fixture-2", "name": "renamed"})


def _block_reasoning(evaluate_before_escalation: bool = True) -> dict:
    return _reasoning(
        on_missing="block", on_check_error="block",
        require_for=("must_escalate",),
        evaluate_before_escalation=evaluate_before_escalation,
    )


async def _approve(gw, esc_id: str):
    token = gw._compute_approval_token(gw.escalation_store.get(esc_id))
    return await gw._forward_call(
        _META_TOOL_APPROVE,
        {"escalation_id": esc_id, "approval_token": token},
    )


async def _deny(gw, esc_id: str):
    return await gw._forward_call(_META_TOOL_DENY, {"escalation_id": esc_id})


def _run(coro_fn):
    asyncio.run(coro_fn())


# =============================================================================
# Issuance ordering and storage failures
# =============================================================================

class TestIssuanceLink:

    def test_parent_stored_then_link_persisted_then_token(self, tmp_path):
        env = _GatewayEnv(tmp_path, _block_reasoning())
        gw = env.gateway()
        events: list[str] = []
        store = gw.escalation_store
        original_record = store.record_escalation_receipt_async

        async def _record(esc_id, receipt_id, fp, token_hash=None):
            stored_ids = [r["receipt_id"] for r in env.stored_receipts()]
            assert receipt_id in stored_ids, "parent must be stored first"
            events.append("link")
            return await original_record(
                esc_id, receipt_id, fp, token_hash=token_hash,
            )

        async def _deliver(entry, token):
            events.append("token")
            record = env.persisted_entries()[entry.escalation_id]
            assert record["token_hash"] == gw._hash_token(token)

        store.record_escalation_receipt_async = _record
        gw._deliver_token_async = _deliver

        async def _test():
            await gw.start()
            try:
                esc_id, issued = await _escalate_update(gw)
                assert events == ["link", "token"]

                [saved] = [
                    r for r in env.stored_receipts()
                    if r["receipt_id"] == issued["receipt_id"]
                ]
                _assert_publicly_valid(saved, env.pub)
                record = env.persisted_entries()[esc_id]
                assert record["escalation_receipt_id"] == saved["receipt_id"]
                assert record["escalation_receipt_fingerprint"] == (
                    saved["full_fingerprint"]
                )
                assert record["_record_hmac"]
            finally:
                await gw.shutdown()

        _run(_test)

    @pytest.mark.parametrize(
        "failure", ["sink-raises", "receipt-raises", "link-raises"],
    )
    def test_storage_failure_discards_escalation(self, tmp_path, failure):
        env = _GatewayEnv(tmp_path, _block_reasoning())
        gw = env.gateway()
        delivered: list[str] = []

        async def _deliver(entry, token):
            delivered.append(entry.escalation_id)

        async def _fail(*args, **kwargs):
            raise OSError("disk full")

        gw._deliver_token_async = _deliver

        async def _test():
            await gw.start()
            try:
                if failure == "link-raises":
                    gw.escalation_store.record_escalation_receipt_async = _fail
                elif failure == "receipt-raises":
                    gw._persist_receipt_async = _fail
                else:  # FailurePolicy.RAISE contract: store() raises
                    gw.configure_sink(_Sink(raises=True))
                result = await gw._forward_call(
                    "mock_update_item", dict(UPDATE_ARGS),
                )
                assert result.isError is True
                body = json.loads(result.content[0].text)
                assert body["error"] == "ESCALATION_PERSIST_FAILED"
                assert len(gw.escalation_store) == 0
                assert env.persisted_entries() == {}
                assert delivered == []
                assert _downstream_calls() == []
            finally:
                await gw.shutdown()

        _run(_test)

    def test_nonfatal_sink_failure_proceeds_without_parent(
        self, tmp_path, caplog,
    ):
        """A sink under LOG_AND_CONTINUE / BUFFER_AND_RETRY returns a failed
        SinkResult instead of raising.  The escalation proceeds as that
        policy dictates, but no parent fingerprint is recorded, so the
        resolution receipt carries no parent_receipts."""
        env = _GatewayEnv(tmp_path, _block_reasoning())
        gw = env.gateway()
        sink = _Sink(raises=False)
        gw.configure_sink(sink)
        delivered: list[str] = []

        async def _deliver(entry, token):
            delivered.append(entry.escalation_id)

        gw._deliver_token_async = _deliver

        async def _test():
            await gw.start()
            try:
                with caplog.at_level("WARNING", logger="sanna.gateway.server"):
                    esc_id, issued = await _escalate_update(gw)
                assert delivered == [esc_id]
                assert "not stored by the receipt sink" in caplog.text
                record = env.persisted_entries()[esc_id]
                assert record["escalation_receipt_id"] == issued["receipt_id"]
                assert record["escalation_receipt_fingerprint"] == ""

                result = await _approve(gw, esc_id)
                assert result.isError is not True
                assert _downstream_calls() == [EXECUTED]
                [final] = [
                    r for r in sink.received
                    if r.get("extensions", {}).get("com.sanna.gateway", {})
                    .get("escalation_resolution") == "approved"
                ]
                assert final.get("parent_receipts") is None
            finally:
                await gw.shutdown()

        _run(_test)


class _Sink(ReceiptSink):
    """Fails every store per the ReceiptSink contract: raising models
    FailurePolicy.RAISE; a failed SinkResult models the nonfatal policies."""

    def __init__(self, raises: bool):
        self.raises = raises
        self.received: list[dict] = []

    def store(self, receipt):
        self.received.append(receipt)
        if self.raises:
            raise RuntimeError("sink unavailable")
        return SinkResult(failed=1, errors=("sink unavailable",))


# =============================================================================
# Deferred reasoning (evaluated at approval time)
# =============================================================================

class TestDeferredReasoningLink:

    @pytest.mark.parametrize(
        "justified, resolution",
        [(False, "denied_by_reasoning"), (True, "approved")],
        ids=["deferred-denied", "deferred-approved"],
    )
    def test_deferred_reasoning_outcome_links_escalation(
        self, tmp_path, justified, resolution,
    ):
        env = _GatewayEnv(
            tmp_path, _block_reasoning(evaluate_before_escalation=False),
        )
        gw = env.gateway()
        arguments = dict(UPDATE_ARGS)
        if not justified:
            del arguments["_justification"]

        async def _test():
            await gw.start()
            try:
                esc = await gw._forward_call("mock_update_item", arguments)
                esc_id = json.loads(esc.content[0].text)["escalation_id"]
                unrelated_fp = await _emit_unrelated_receipt(gw)
                result = await _approve(gw, esc_id)
                assert (result.isError is True) is (not justified)
                update_calls = [
                    c for c in _downstream_calls() if c[0] == "update_item"
                ]
                assert update_calls == ([EXECUTED] if justified else [])

                _, final = _assert_saved_final_links_escalation(
                    env, esc_id, resolution, unrelated_fp,
                )
                assert "reasoning_evaluation" in (
                    final["extensions"]["com.sanna.gateway"]
                )
            finally:
                await gw.shutdown()

        _run(_test)


# =============================================================================
# Restore paths (escalation store reloaded from disk by a new gateway)
# =============================================================================

async def _issue_then_crash(env: _GatewayEnv) -> tuple[str, object]:
    """Issue an escalation, then stop the gateway without a clean shutdown
    (shutdown() clears the persisted store), modelling a process restart
    with the entry still pending.  Returns (escalation_id, old gateway)."""
    gw = env.gateway()
    await gw.start()
    esc_id, _ = await _escalate_update(gw)
    await gw._escalation_store.stop_purge_timer()
    return esc_id, gw


def _rewrite_persisted_record(env: _GatewayEnv, gw, esc_id, mutate) -> None:
    """Rewrite one persisted record (re-HMAC'd with the gateway secret)."""
    data = env.persisted_entries()
    record = data[esc_id]
    mutate(record)
    record["_record_hmac"] = gw.escalation_store._compute_record_hmac(record)
    env.persist.write_text(json.dumps(data, indent=2))
    os.chmod(env.persist, 0o600)


async def _resolve(gw, esc_id: str, outcome: str) -> None:
    if outcome == "approve":
        result = await _approve(gw, esc_id)
        assert result.isError is not True
    else:
        result = await _deny(gw, esc_id)
        assert json.loads(result.content[0].text)["status"] == "denied"


class TestRestoredEscalationLink:

    @pytest.mark.parametrize(
        "outcome, resolution", [("approve", "approved"), ("deny", "denied")],
    )
    def test_restored_entry_links_original_fingerprint(
        self, tmp_path, fake_downstream, outcome, resolution,
    ):
        env = _GatewayEnv(tmp_path, _block_reasoning())

        async def _test():
            esc_id, _ = await _issue_then_crash(env)

            gw = env.gateway()
            await gw.start()
            try:
                entry = gw.escalation_store.get(esc_id)
                assert entry is not None
                unrelated_fp = await _emit_unrelated_receipt(gw)
                await _resolve(gw, esc_id, outcome)

                issued, _ = _assert_saved_final_links_escalation(
                    env, esc_id, resolution, unrelated_fp,
                )
                assert entry.escalation_receipt_fingerprint == (
                    issued["full_fingerprint"]
                )
                update_calls = [
                    c for c in fake_downstream.instances[-1].calls
                    if c[0] == "update_item"
                ]
                assert update_calls == (
                    [EXECUTED] if outcome == "approve" else []
                )
            finally:
                await gw.shutdown()

        _run(_test)

    @pytest.mark.parametrize(
        "outcome, keep_receipt_id",
        [("approve", True), ("deny", False)],
        ids=["approve-legacy-with-receipt-id",
             "deny-legacy-without-receipt-id"],
    )
    def test_legacy_entry_without_fingerprint_has_no_parent(
        self, tmp_path, outcome, keep_receipt_id,
    ):
        """Entries persisted by older SDKs (no fingerprint field) still load
        and resolve; the final receipt carries no parent rather than the
        unrelated latest fingerprint, and still verifies."""
        env = _GatewayEnv(tmp_path, _block_reasoning())

        async def _test():
            esc_id, old_gw = await _issue_then_crash(env)

            def _as_legacy(record):
                del record["escalation_receipt_fingerprint"]
                if not keep_receipt_id:
                    record["escalation_receipt_id"] = ""

            _rewrite_persisted_record(env, old_gw, esc_id, _as_legacy)

            gw = env.gateway()
            await gw.start()
            try:
                entry = gw.escalation_store.get(esc_id)
                assert entry is not None
                assert entry.escalation_receipt_fingerprint == ""
                unrelated_fp = await _emit_unrelated_receipt(gw)
                await _resolve(gw, esc_id, outcome)

                issued, final = env.stored_escalation_pair(esc_id)
                assert unrelated_fp != issued["full_fingerprint"]
                # No parent (field absent) — never the unrelated latest one.
                assert final.get("parent_receipts") is None
                gw_ext = final["extensions"]["com.sanna.gateway"]
                if keep_receipt_id:
                    assert gw_ext["escalation_receipt_id"] == (
                        issued["receipt_id"]
                    )
                _assert_publicly_valid(final, env.pub)
            finally:
                await gw.shutdown()

        _run(_test)

    def test_non_string_fingerprint_record_is_skipped(self, tmp_path):
        env = _GatewayEnv(tmp_path, _block_reasoning())

        async def _test():
            esc_id, old_gw = await _issue_then_crash(env)

            def _bad(record):
                record["escalation_receipt_fingerprint"] = 12345

            _rewrite_persisted_record(env, old_gw, esc_id, _bad)

            gw = env.gateway()
            try:
                assert gw.escalation_store.get(esc_id) is None
            finally:
                await gw.shutdown()

        _run(_test)


# =============================================================================
# Serialization compatibility
# =============================================================================

class TestPendingEscalationSerialization:

    _BASE = {
        "escalation_id": "esc_fixture",
        "prefixed_name": "mock_update_item",
        "original_name": "update_item",
        "arguments": {"item_id": "fixture-2"},
        "server_name": "mock",
        "reason": "fixture",
        "created_at": "2026-01-01T00:00:00+00:00",
        "escalation_receipt_id": "fixture-receipt-id",
    }

    def test_legacy_dict_defaults_to_empty_fingerprint(self):
        entry = PendingEscalation.from_dict(dict(self._BASE))
        assert entry.escalation_receipt_fingerprint == ""
        assert entry.escalation_receipt_id == "fixture-receipt-id"

    def test_positional_construction_unchanged(self):
        """The new field is appended last with a default, so existing
        positional construction keeps its meaning."""
        entry = PendingEscalation(
            "esc_fixture", "mock_update_item", "update_item", {}, "mock",
            "fixture", "2026-01-01T00:00:00+00:00", "rid", "thash",
            "pending", "or", "od", 7, "digest",
        )
        assert entry.escalation_receipt_id == "rid"
        assert entry.token_hash == "thash"
        assert entry.args_digest == "digest"
        assert entry.escalation_receipt_fingerprint == ""

    def test_round_trip_preserves_fingerprint(self):
        fp = "ab" * 32
        entry = PendingEscalation.from_dict(
            {**self._BASE, "escalation_receipt_fingerprint": fp},
        )
        assert entry.to_dict()["escalation_receipt_fingerprint"] == fp
        assert PendingEscalation.from_dict(
            entry.to_dict(),
        ).escalation_receipt_fingerprint == fp
