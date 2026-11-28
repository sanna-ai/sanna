"""Gateway producer honors public content_mode on real persisted receipts.

Drives a configured ``SannaGateway`` (signed constitution, signing key,
filesystem receipt store) through an in-process fake downstream across the
ordinary call lifecycle -- allow, policy denial, escalation, approval,
circuit-breaker error -- plus the session manifest and an invocation anomaly
produced by a public tools/call to a tool the public tools/list withheld
(normal routing tables; nothing is emptied by hand).
Every receipt is then read back from disk and must pass the whole public
``verify_receipt`` verdict (schema, content hashes, markers, fingerprint,
status, Ed25519 signature) with the public key, and the raw bytes are
searched for the benign sample values the agent sent and the downstream
returned.

Downstream forwarding and the agent-facing results must keep the raw values.
"""

from __future__ import annotations

import asyncio
import copy
import functools
import hashlib
import json
import re
from datetime import datetime, timezone

import pytest

pytest.importorskip("mcp", reason="mcp extra not installed")

import mcp.types as types

import sanna.gateway.server as gateway_server
from sanna.gateway.server import (
    CircuitState,
    DownstreamSpec,
    SannaGateway,
    _META_TOOL_APPROVE,
)
from sanna.hashing import hash_obj, hash_text
from sanna.redaction import RedactionConfig
from sanna.verify import load_schema, verify_receipt
from sanna.verify_manifest import verify_invocation_anomaly_receipt

# Benign, unique sample values. None may appear in any persisted byte
# (OUT_SAMPLE is allowed only where a selective config leaves the result raw).
ARG_SAMPLE = "sample-arg-7f3a"
JUST_SAMPLE = "sample-just-2b9e"
DENY_SAMPLE = "sample-deny-5c0d"
UPDATE_SAMPLE = "sample-upd-4d8f"
ERROR_SAMPLE = "sample-err-6a1c"
ANOMALY_SAMPLE = "sample-anom-3e5b"
OUT_SAMPLE = "sample-out-91c2"
INPUT_SAMPLES = (
    ARG_SAMPLE, JUST_SAMPLE, DENY_SAMPLE, UPDATE_SAMPLE, ERROR_SAMPLE,
    ANOMALY_SAMPLE,
)

# "non-refundable" in the args + "eligible ... refund" in the result makes the
# C1 (INV_NO_FABRICATION) check fail and quote both as evidence snippets.
SEARCH_ARGS = {
    "query": f"plan is non-refundable {ARG_SAMPLE}",
    "_justification": f"operator asked {JUST_SAMPLE}",
}
UPDATE_ARGS = {"item_id": UPDATE_SAMPLE, "name": "renamed"}
RESULT_TEXT = f"You are eligible for a refund {OUT_SAMPLE}"
ANOMALY_TOOL = "mock_delete_item"
TYPO_TOOL = "mock_no_such_tool"
# Takes no arguments and returns no content: a genuine empty call.
EMPTY_TOOL = "mock_ping"

_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_AUTHORITY_BOUNDARY_ENUM = {
    "cannot_execute", "must_escalate", "can_execute", "uncategorized",
}


def _schema(**props: str) -> dict:
    return {
        "type": "object",
        "properties": {k: {"type": v} for k, v in props.items()},
        "required": list(props),
    }


class _FakeDownstream:
    """Stand-in for DownstreamConnection; records forwarded calls."""

    instances: list["_FakeDownstream"] = []

    def __init__(self, command, args=None, env=None, timeout=30.0):
        self.tools = [
            {"name": "search", "description": "Search.",
             "inputSchema": _schema(query="string")},
            {"name": "update_item", "description": "Update.",
             "inputSchema": _schema(item_id="string", name="string")},
            {"name": "delete_item", "description": "Delete.",
             "inputSchema": _schema(item_id="string")},
            {"name": "ping", "description": "Ping.",
             "inputSchema": _schema()},
        ]
        self.calls: list[tuple[str, dict]] = []
        self.last_call_was_connection_error = False
        _FakeDownstream.instances.append(self)

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def list_tools(self):
        return self.tools

    async def call_tool(self, name, arguments=None):
        self.calls.append((name, dict(arguments or {})))
        if name == "ping":
            return types.CallToolResult(content=[], isError=False)
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=RESULT_TEXT)],
            isError=False,
        )


@pytest.fixture(autouse=True)
def fake_downstream(monkeypatch):
    _FakeDownstream.instances = []
    monkeypatch.setattr(gateway_server, "DownstreamConnection", _FakeDownstream)
    return _FakeDownstream


def _make_gateway(
    tmp_path, content_mode, redaction_config=None, extra_invariants=(),
):
    from sanna.constitution import (
        parse_constitution, save_constitution, sign_constitution,
    )
    from sanna.crypto import generate_keypair

    priv, pub = generate_keypair(str(tmp_path / "keys"))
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
        "invariants": [
            {"id": "INV_NO_FABRICATION", "rule": "No fabricated claims",
             "enforcement": "warn"},
            *extra_invariants,
        ],
        "version": "1.1",
        "authority_boundaries": {
            "cannot_execute": ["delete_item"],
            "must_escalate": [{"condition": "update"}],
            "can_execute": ["search"],
        },
    }
    const_path = tmp_path / "constitution.yaml"
    save_constitution(
        sign_constitution(parse_constitution(data), private_key_path=str(priv)),
        const_path,
    )
    store = tmp_path / "receipts"
    gw = SannaGateway(
        downstreams=[DownstreamSpec(name="mock", command="unused-fake")],
        constitution_path=str(const_path),
        signing_key_path=str(priv),
        receipt_store_path=str(store),
        require_constitution_sig=False,
        require_approval_token=False,
        gateway_secret_path=str(tmp_path / "gateway_secret"),
        redaction_config=redaction_config,
    )
    if content_mode is not None:  # None: omitted (documented default)
        gw.configure_content_mode(content_mode, "local_config")
    return gw, store, str(pub)


async def _public_list(gw) -> list[types.Tool]:
    """MCP tools/list through the gateway's registered public handler."""
    handler = gw._server.request_handlers[types.ListToolsRequest]
    result = await handler(types.ListToolsRequest(method="tools/list"))
    return result.root.tools


async def _public_call(gw, name: str, arguments: dict) -> types.CallToolResult:
    """MCP tools/call through the gateway's registered public handler."""
    handler = gw._server.request_handlers[types.CallToolRequest]
    result = await handler(types.CallToolRequest(
        method="tools/call",
        params=types.CallToolRequestParams(name=name, arguments=arguments),
    ))
    return result.root


async def _drive(gw, *, error_and_anomaly: bool = True) -> dict:
    """Run the lifecycle; return the agent-facing results by step."""
    await gw.start()
    try:
        # Before any tools/list nothing is withheld yet, so a cannot_execute
        # call gets the ordinary policy denial (halt receipt, not forwarded).
        # Called on the gateway directly: the MCP call handler may refresh its
        # tool cache via tools/list first, which would withhold the tool.
        denied = await gw._forward_call(ANOMALY_TOOL, {"item_id": DENY_SAMPLE})
        # Public tools/list -> session_manifest; the denied tool is withheld.
        listed = {t.name for t in await _public_list(gw)}
        assert ANOMALY_TOOL not in listed and "mock_search" in listed
        assert gw._manifest_full_fingerprint is not None
        allowed = await gw._forward_call("mock_search", dict(SEARCH_ARGS))
        escalated = await gw._forward_call("mock_update_item", dict(UPDATE_ARGS))
        esc_id = json.loads(escalated.content[0].text)["escalation_id"]
        approved = await gw._forward_call(
            _META_TOOL_APPROVE, {"escalation_id": esc_id},
        )
        results = {
            "allowed": allowed, "denied": denied,
            "escalated": escalated, "approved": approved,
        }
        if error_and_anomaly:
            ds = gw._downstream_states["mock"]
            ds.circuit_state = CircuitState.OPEN
            ds.circuit_opened_at = datetime.now(timezone.utc)
            results["error"] = await gw._forward_call(
                "mock_search", {"query": ERROR_SAMPLE},
            )
            ds.circuit_state = CircuitState.CLOSED
            ds.circuit_opened_at = None
            # The withheld tool keeps its downstream route; the public call
            # must still be refused before routing and recorded as an anomaly.
            assert gw._get_ds_for_tool(ANOMALY_TOOL) is not None
            results["anomaly"] = await _public_call(
                gw, ANOMALY_TOOL, {"item_id": ANOMALY_SAMPLE},
            )
            results["typo"] = await _public_call(
                gw, TYPO_TOOL, {"item_id": ANOMALY_SAMPLE},
            )
        return results
    finally:
        await gw.shutdown()


async def _list_then_call(gw, name: str, arguments: dict) -> types.CallToolResult:
    """Start, public tools/list (session manifest), one public tools/call."""
    await gw.start()
    try:
        await _public_list(gw)
        return await _public_call(gw, name, arguments)
    finally:
        await gw.shutdown()


def _load_persisted(store) -> list[tuple[str, str, dict]]:
    out = []
    for path in sorted(store.glob("*.json")):
        raw = path.read_text(encoding="utf-8")
        out.append((path.name, raw, json.loads(raw)))
    return out


def _kind(receipt: dict) -> str:
    event_type = receipt.get("event_type")
    if event_type in ("session_manifest", "invocation_anomaly"):
        return event_type
    gw_ext = receipt["extensions"]["com.sanna.gateway"]
    if gw_ext.get("escalation_resolution") == "approved":
        return "approved"
    if gw_ext["decision"] == "escalate":
        return "escalated"
    if gw_ext["boundary_type"] == "downstream_unhealthy":
        return "error"
    return {"allow": "allowed", "halt": "denied"}[gw_ext["decision"]]


def _marker_for(value: str) -> dict:
    return {
        "__redacted__": True,
        "original_hash": hashlib.sha256(value.encode("utf-8")).hexdigest(),
    }


@functools.cache
def _receipt_schema() -> dict:
    return load_schema()


def _assert_publicly_valid(label: str, receipt: dict, pub: str) -> None:
    """The whole public verdict on a saved receipt, as an auditor gets it.

    ``verify_receipt`` with the public key runs schema validation (including
    the authority_decisions enum and content_mode rules), event semantics,
    content hashes, redaction-marker consistency, fingerprint, status and the
    Ed25519 signature; any failure is an error, so an empty error list with
    ``valid`` is the acceptance criterion. Warnings are informational.
    """
    assert receipt.get("receipt_signature", {}).get("signature"), label
    result = verify_receipt(receipt, _receipt_schema(), public_key_path=pub)
    assert (result.valid, result.exit_code, result.errors) == (True, 0, []), (
        label, result.errors,
    )
    assert result.computed_fingerprint
    assert result.computed_fingerprint == result.expected_fingerprint, label
    assert result.computed_status == result.expected_status, label
    assert [c.name for c in result.checks if c.status == "FAIL"] == [], label


@pytest.mark.parametrize("mode", ["hashes_only", "redacted"])
def test_content_mode_protects_every_persisted_receipt(tmp_path, mode):
    gw, store, pub = _make_gateway(tmp_path, mode)
    results = asyncio.run(_drive(gw))

    # Downstream data and agent-facing results keep the raw values.
    calls = _FakeDownstream.instances[0].calls
    assert calls == [
        ("search", {"query": SEARCH_ARGS["query"]}),
        ("update_item", UPDATE_ARGS),
    ]
    assert results["allowed"].content[0].text == RESULT_TEXT
    assert results["approved"].content[0].text == RESULT_TEXT
    assert json.loads(results["escalated"].content[0].text)["parameters"] == UPDATE_ARGS
    assert results["denied"].isError and results["error"].isError

    # The withheld tool gets the same public error as an unknown name, and
    # was never forwarded (calls above contain no delete_item).
    for step, tool in (("anomaly", ANOMALY_TOOL), ("typo", TYPO_TOOL)):
        assert results[step].isError
        assert [c.text for c in results[step].content] == [f"Unknown tool: {tool}"]

    # Exactly one anomaly (the typo emits none) alongside the six others.
    persisted = _load_persisted(store)
    by_kind = {_kind(r): (name, raw, r) for name, raw, r in persisted}
    assert len(persisted) == len(by_kind) == 7, sorted(by_kind)

    # Every saved event -- allow, denial, escalation, final approval,
    # circuit-breaker error, session manifest, anomaly -- passes the whole
    # public verdict, signature included.
    for kind, (name, raw, receipt) in by_kind.items():
        for sample in INPUT_SAMPLES + (OUT_SAMPLE,):
            assert sample not in raw, f"{sample} leaked into {kind} ({name})"
        assert receipt["content_mode"] == mode
        assert receipt["content_mode_source"] == "local_config"
        _assert_publicly_valid(kind, receipt, pub)

    # Ordinary call receipts.
    for kind in ("allowed", "denied", "escalated", "approved", "error"):
        name, _raw, receipt = by_kind[kind]
        gw_ext = receipt["extensions"]["com.sanna.gateway"]
        assert {
            ad["boundary_type"] for ad in receipt["authority_decisions"]
        } <= _AUTHORITY_BOUNDARY_ENUM, kind
        if mode == "hashes_only":
            assert receipt["inputs"] == {} and receipt["outputs"] == {}
            assert gw_ext["content_mode"] == "hashes_only"
            assert gw_ext["content_mode_source"] == "local_config"
            assert gw_ext["content_stripped"] is True
            assert gw_ext["content_omission"] == {
                "content_mode": "hashes_only",
                "omitted_paths": ["inputs", "outputs"],
                "retained_digests": ["context_hash", "output_hash"],
                "independently_rehashable": False,
            }
            assert gw_ext["content_omission"]["independently_rehashable"] is False
            assert "redacted_fields" not in receipt
        else:
            assert receipt["redacted_fields"] == ["inputs.context", "outputs.response"]
            assert receipt["inputs"]["context"]["__redacted__"] is True
            assert receipt["outputs"]["response"]["__redacted__"] is True
            assert "content_stripped" not in gw_ext
            assert "content_omission" not in gw_ext
            assert name.endswith(".redacted.json")

    # Manifest / anomaly receipts retain safe summary content: no omission
    # declaration.
    for kind in ("session_manifest", "invocation_anomaly"):
        ext = by_kind[kind][2].get("extensions") or {}
        assert "content_omission" not in (ext.get("com.sanna.gateway") or {}), kind

    # Circuit-breaker error: the protocol authority decision carries the
    # boundary that applies to mock_search (can_execute); the failure
    # classification stays diagnostic (gateway extension and reason).
    error = by_kind["error"][2]
    (error_decision,) = error["authority_decisions"]
    assert error_decision["decision"] == "halt"
    assert error_decision["boundary_type"] == "can_execute"
    assert error_decision["reason"].startswith(
        "Downstream error (downstream_unhealthy): ",
    )
    error_ext = error["extensions"]["com.sanna.gateway"]
    assert error_ext["boundary_type"] == "downstream_unhealthy"
    assert error_ext["enforcement"]["level"] == "downstream_unhealthy"
    assert error["enforcement"]["action"] == "halted"

    # Original digests are preserved (hashes_only) or bound by the marker
    # original_hash (redacted).
    allowed = by_kind["allowed"][2]
    original_context = json.dumps(SEARCH_ARGS, sort_keys=True)
    if mode == "hashes_only":
        assert allowed["context_hash"] == hash_obj(
            {"query": "search", "context": original_context},
        )
        assert allowed["output_hash"] == hash_obj({"response": RESULT_TEXT})
    else:
        assert allowed["inputs"]["context"] == _marker_for(original_context)
        assert allowed["outputs"]["response"] == _marker_for(RESULT_TEXT)

    # C1 fired on real content; its snippet evidence is protected.
    (c1,) = [c for c in allowed["checks"] if c.get("triggered_by") == "INV_NO_FABRICATION"]
    assert c1["passed"] is False and c1["evidence"]
    if mode == "hashes_only":
        assert _HEX64.match(c1["evidence"])
    else:
        assert c1["evidence"] == "<redacted>"

    # Anomaly from the public call: documented envelope, chained to the
    # current manifest, protected tool name, arguments absent everywhere in
    # the persisted signed bytes.
    _name, raw, anomaly = by_kind["invocation_anomaly"]
    expected_tool = (
        hash_text(ANOMALY_TOOL) if mode == "hashes_only" else "<redacted>"
    )
    for absent in ("delete_item", "item_id", ANOMALY_SAMPLE):
        assert absent not in raw, absent
    assert anomaly["status"] == "FAIL"
    assert anomaly["enforcement"]["action"] == "halted"
    assert anomaly["enforcement"]["reason"] == "tool_suppressed_by_constitution"
    assert anomaly["inputs"] == {
        "query": f"tools/call name={expected_tool}", "context": None,
    }
    assert anomaly["extensions"]["com.sanna.anomaly"] == {
        "attempted_tool": expected_tool,
        "suppression_basis": "session_manifest",
    }
    manifest = by_kind["session_manifest"][2]
    assert anomaly["parent_receipts"] == [manifest["full_fingerprint"]]
    assert anomaly["receipt_signature"]["signature"]  # verified above
    parent_check = {
        c.name: c for c in verify_invocation_anomaly_receipt(
            anomaly, receipt_set=[r for _n, _raw, r in persisted],
        )
    }["anomaly_parent_receipts_resolves_to_session_manifest"]
    assert parent_check.status == "PASS", parent_check.message


def test_selective_redaction_config_kept_and_echoed_args_protected(tmp_path):
    """A configured field selection is honored; duplicates are still protected."""
    gw, store, pub = _make_gateway(
        tmp_path, "redacted",
        redaction_config=RedactionConfig(enabled=True, fields=["arguments"]),
    )
    asyncio.run(_drive(gw, error_and_anomaly=False))

    persisted = _load_persisted(store)
    by_kind = {_kind(r): (name, raw, r) for name, raw, r in persisted}
    assert sorted(by_kind) == [
        "allowed", "approved", "denied", "escalated", "session_manifest",
    ]

    for kind, (name, raw, receipt) in by_kind.items():
        assert name.endswith(".redacted.json")
        for sample in INPUT_SAMPLES:
            assert sample not in raw, f"{sample} leaked into {kind} ({name})"
        # The unselected result slot stays raw by configuration; nowhere else
        # (e.g. C1 evidence) may echo it.
        rest = copy.deepcopy(receipt)
        rest.pop("outputs", None)
        assert OUT_SAMPLE not in json.dumps(rest), kind
        _assert_publicly_valid(kind, receipt, pub)

    allowed = by_kind["allowed"][2]
    assert allowed["redacted_fields"] == ["inputs.context"]
    assert allowed["outputs"]["response"] == RESULT_TEXT

    # The escalation result embeds the arguments, so it is protected even
    # though result_text is not a selected field.
    escalated = by_kind["escalated"][2]
    assert escalated["redacted_fields"] == ["inputs.context", "outputs.response"]
    assert escalated["outputs"]["response"]["__redacted__"] is True


@pytest.mark.parametrize(
    ("fields", "marked"),
    [
        (None, ["inputs.context", "outputs.response"]),
        (["arguments"], ["inputs.context"]),
        (["result_text"], ["outputs.response"]),
    ],
    ids=["mode-default", "select-arguments", "select-result"],
)
def test_redacted_empty_args_and_result_carry_valid_markers(
    tmp_path, fields, marked,
):
    """A real public call with no arguments and an empty result: every
    selected slot still carries the marker of the (empty) original, so the
    redacted declaration is backed and the receipt passes public verification.
    """
    gw, store, pub = _make_gateway(
        tmp_path, "redacted",
        redaction_config=(
            None if fields is None
            else RedactionConfig(enabled=True, fields=fields)
        ),
    )

    result = asyncio.run(_list_then_call(gw, EMPTY_TOOL, {}))
    assert not result.isError
    assert _FakeDownstream.instances[0].calls == [("ping", {})]

    persisted = _load_persisted(store)
    assert sorted(_kind(r) for _n, _raw, r in persisted) == [
        "allowed", "session_manifest",
    ]
    for _name, _raw, receipt in persisted:
        _assert_publicly_valid(_kind(receipt), receipt, pub)

    (ping,) = [r for _n, _raw, r in persisted if _kind(r) == "allowed"]
    assert ping["extensions"]["com.sanna.gateway"]["tool_name"] == "ping"
    assert ping["content_mode"] == "redacted"
    assert ping["redacted_fields"] == marked
    slots = {
        "inputs.context": ping["inputs"]["context"],
        "outputs.response": ping["outputs"]["response"],
    }
    for path, value in slots.items():
        # Selected: marker of the empty original. Unselected: left empty.
        assert value == (_marker_for("") if path in marked else None), path


def test_tool_withheld_after_downstream_refresh_is_not_routed(tmp_path):
    """A restart that re-discovers a withheld tool keeps routing coherent."""
    gw, store, pub = _make_gateway(tmp_path, "hashes_only")

    async def run():
        await gw.start()
        try:
            ds = gw._downstream_states["mock"]
            full_catalog = list(ds.connection.tools)
            ds.connection.tools = [
                t for t in full_catalog if t["name"] != "delete_item"
            ]
            gw._rebuild_tool_map_for(ds)
            listed = {t.name for t in await _public_list(gw)}
            assert "mock_search" in listed
            assert ANOMALY_TOOL not in gw._suppressed_tool_names

            # Restart re-discovers delete_item: route and suppression agree.
            ds.connection.tools = full_catalog
            gw._rebuild_tool_map_for(ds)
            assert gw._get_ds_for_tool(ANOMALY_TOOL) is not None
            assert ANOMALY_TOOL in gw._suppressed_tool_names
            return await _public_call(
                gw, ANOMALY_TOOL, {"item_id": ANOMALY_SAMPLE},
            )
        finally:
            await gw.shutdown()

    result = asyncio.run(run())
    assert result.isError
    assert [c.text for c in result.content] == [f"Unknown tool: {ANOMALY_TOOL}"]
    assert _FakeDownstream.instances[0].calls == []
    persisted = _load_persisted(store)
    assert sorted(_kind(r) for _n, _raw, r in persisted) == [
        "invocation_anomaly", "session_manifest",
    ]
    for _n, raw, receipt in persisted:
        assert ANOMALY_SAMPLE not in raw
        _assert_publicly_valid(_kind(receipt), receipt, pub)


@pytest.mark.parametrize(
    "bad_mode", ["raw", "hash_only", "Redacted", "", None, 1],
)
def test_unrecognized_programmatic_content_mode_rejected_before_start(
    tmp_path, bad_mode,
):
    """An explicit unrecognized mode (or source) is refused at configuration,
    before start; it never falls back to persisting raw content."""
    gw, store, _pub = _make_gateway(tmp_path, None)
    with pytest.raises(ValueError, match="Invalid content_mode "):
        gw.configure_content_mode(bad_mode, "local_config")
    with pytest.raises(ValueError, match="Invalid content_mode_source"):
        gw.configure_content_mode("redacted", "somewhere_else")
    assert gw._content_mode == ""  # unchanged: still the omitted default
    assert list(store.glob("*.json")) == []


def test_omitted_content_mode_keeps_documented_default(tmp_path):
    """Never configuring content_mode keeps raw receipts with no declaration."""
    gw, store, pub = _make_gateway(tmp_path, None)
    asyncio.run(_list_then_call(gw, "mock_search", dict(SEARCH_ARGS)))

    persisted = _load_persisted(store)
    for _n, _raw, receipt in persisted:
        assert "content_mode" not in receipt
        assert "content_mode_source" not in receipt
        _assert_publicly_valid(_kind(receipt), receipt, pub)
    (allowed,) = [r for _n, _raw, r in persisted if _kind(r) == "allowed"]
    assert "redacted_fields" not in allowed
    assert allowed["inputs"]["context"] == json.dumps(SEARCH_ARGS, sort_keys=True)
    assert allowed["outputs"]["response"] == RESULT_TEXT


ECHO_INV = "INV_SYNTH_ECHO"
RAISE_INV = "INV_SYNTH_RAISE"
_EVALUATOR_ERROR = "Evaluator error (fail_closed): "


def _echo_evaluator(context, output, constitution, check_config):
    from sanna.receipt import CheckResult
    return CheckResult(
        check_id=ECHO_INV, name="Synthetic echo", passed=True,
        severity="info", details=f"saw {context} -> {output}",
    )


def _raising_evaluator(context, output, constitution, check_config):
    raise ValueError(f"cannot parse {context} / {output}")


@pytest.mark.parametrize("mode", ["hashes_only", "redacted"])
def test_custom_evaluator_details_and_errors_protected(tmp_path, monkeypatch, mode):
    """Free-text evaluator details and exception text never echo call content;
    labels, status and pass/fail are kept."""
    from sanna import evaluators

    monkeypatch.setitem(evaluators._EVALUATOR_REGISTRY, ECHO_INV, _echo_evaluator)
    monkeypatch.setitem(evaluators._EVALUATOR_REGISTRY, RAISE_INV, _raising_evaluator)
    gw, store, pub = _make_gateway(tmp_path, mode, extra_invariants=[
        {"id": ECHO_INV, "rule": "Synthetic echo", "enforcement": "warn"},
        {"id": RAISE_INV, "rule": "Synthetic raise", "enforcement": "warn"},
    ])

    result = asyncio.run(
        _list_then_call(gw, "mock_search", dict(SEARCH_ARGS)),
    )
    assert result.content[0].text == RESULT_TEXT
    assert _FakeDownstream.instances[0].calls == [
        ("search", {"query": SEARCH_ARGS["query"]}),
    ]

    persisted = _load_persisted(store)
    for _n, _raw, receipt in persisted:
        _assert_publicly_valid(_kind(receipt), receipt, pub)
    (allowed_raw, allowed), = [
        (raw, r) for _n, raw, r in persisted if _kind(r) == "allowed"
    ]
    for sample in (ARG_SAMPLE, JUST_SAMPLE, OUT_SAMPLE):
        assert sample not in allowed_raw, sample

    checks = {c["check_id"]: c for c in allowed["checks"]}
    echo, boom = checks[ECHO_INV], checks[RAISE_INV]
    assert echo["passed"] is True and echo["severity"] == "info"
    assert boom["passed"] is False and boom["status"] == "FAILED"
    assert boom["details"].startswith(_EVALUATOR_ERROR)
    protected = boom["details"][len(_EVALUATOR_ERROR):]
    if mode == "hashes_only":
        assert _HEX64.match(echo["details"])
        assert _HEX64.match(protected)
    else:
        assert echo["details"] == "<redacted>"
        assert protected == "<redacted>"

    # Built-in check details are fixed text and stay readable.
    (c1,) = [c for c in allowed["checks"] if c.get("triggered_by") == "INV_NO_FABRICATION"]
    assert c1["details"] and c1["details"] != "<redacted>"
    assert not _HEX64.match(c1["details"])
