"""Receipt privacy verification row (cross-SDK aligned with sanna-ts
packages/core/tests/privacy-verification-row.test.ts).

1. Spec section 2.11.1 markers are exact: ``{__redacted__: true,
   original_hash: <64 lowercase hex>}`` and nothing else, in every declared
   supported slot. ``inputs.query`` is a supported slot (schema
   ``inputs.query`` oneOf ``RedactionMarker``).
2. ``hashes_only`` gateway call receipts: the content omission must be
   attributed by the fingerprint-bound
   ``extensions["com.sanna.gateway"].content_omission`` declaration, OR (legacy)
   by a verified trusted receipt signature. Retained digests are always
   reported as not independently recomputed.
3. Manifest / anomaly receipts: genuinely protected names need no call
   marker; anomaly ``inputs.query`` must carry the treated name; under
   ``redacted`` / ``hashes_only`` they must not retain attempted arguments or
   outputs (event-specific check, single-receipt and receipt-set).

Benign local fixtures only.
"""
from __future__ import annotations

import copy
import hashlib

import pytest

from sanna.hashing import hash_obj, hash_text
from sanna.verify import (
    _check_gateway_redaction_markers_correct,
    _check_hashes_only_attribution,
    _is_redaction_marker,
)
from sanna.verify_manifest import (
    anomaly_query_is_treated,
    verify_invocation_anomaly_receipt,
)

CODE = "REDACTION_CLAIM_WITHOUT_MARKER:"
H = hashlib.sha256(b"Please water the office plants on Tuesday.").hexdigest()
H2 = hashlib.sha256(b"Reminder noted for Tuesday.").hexdigest()
M = {"__redacted__": True, "original_hash": H}
M2 = {"__redacted__": True, "original_hash": H2}

OMISSION = {
    "content_mode": "hashes_only",
    "omitted_paths": ["inputs", "outputs"],
    "retained_digests": ["context_hash", "output_hash"],
    "independently_rehashable": False,
}


# ---------------------------------------------------------------------------
# 1. Exact two-field markers
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    (M, True),
    ({"original_hash": H, "__redacted__": True}, True),  # key order irrelevant
    ({**M, "note": "extra"}, False),
    ({**M, "original_value": "Tuesday"}, False),
    ({"__redacted__": True}, False),
    ({"__redacted__": 1, "original_hash": H}, False),
    ({"__redacted__": True, "original_hash": H.upper()}, False),
    ({"__redacted__": True, "original_hash": H + "\n"}, False),
    ([M], False),
    ("<redacted>", False),
])
def test_marker_shape_is_exact(value, expected):
    assert _is_redaction_marker(value) is expected


def _redacted(inputs, outputs, fields=None, mode="redacted", **extra):
    r = {"content_mode": mode, "content_mode_source": "local_config",
         "inputs": inputs, "outputs": outputs, **extra}
    if fields is not None:
        r["redacted_fields"] = fields
    return r


@pytest.mark.parametrize("slot_receipt", [
    _redacted({"tool": "echo", "args": {**M, "x": 1}}, {"content": M2}, ["inputs.args", "outputs.content"]),
    _redacted({"tool": "echo", "args": M}, {"content": {**M2, "extra": True}}, ["inputs.args", "outputs.content"]),
    _redacted({"context": {**M, "x": 1}}, {"response": M2}, ["inputs.context", "outputs.response"]),
    _redacted({"query": {**M, "x": 1}}, {"response": None}, ["inputs.query"]),
    # legacy (no redacted_fields): canonical slots also need exact markers
    _redacted({"context": {**M, "x": 1}}, {"response": M2}),
], ids=["ts-args", "ts-content", "py-context", "query", "legacy-no-metadata"])
def test_extra_key_marker_rejected_in_declared_slot(slot_receipt):
    errors = _check_gateway_redaction_markers_correct(copy.deepcopy(slot_receipt))
    assert errors and all(e.startswith(CODE) for e in errors), errors
    assert any("malformed" in e for e in errors), errors


def test_ts_gateway_producer_shape_still_accepted():
    receipt = _redacted({"tool": "echo", "args": M}, {"content": M2}, ["inputs.args", "outputs.content"])
    assert _check_gateway_redaction_markers_correct(receipt) == []


def test_python_legacy_producer_shape_still_accepted():
    # sanna.redaction._apply_redaction_markers shape, with and without metadata
    assert _check_gateway_redaction_markers_correct(
        _redacted({"query": "q", "context": M}, {"response": M2})) == []
    assert _check_gateway_redaction_markers_correct(
        _redacted({"query": "q", "context": M}, {"response": M2},
                  ["inputs.context", "outputs.response"])) == []


# ---------------------------------------------------------------------------
# 1b. inputs.query is a supported declared slot
# ---------------------------------------------------------------------------

def test_inputs_query_declared_marker_accepted():
    receipt = _redacted({"query": M, "context": None}, {"response": None}, ["inputs.query"])
    assert _check_gateway_redaction_markers_correct(receipt) == []


def test_inputs_query_declared_alongside_context():
    receipt = _redacted({"query": M, "context": M2}, {"response": "Noted."},
                        ["inputs.context", "inputs.query"])
    assert _check_gateway_redaction_markers_correct(receipt) == []


def test_inputs_query_declared_but_raw_rejected():
    receipt = _redacted({"query": "what is on Tuesday?", "context": M}, {"response": None},
                        ["inputs.context", "inputs.query"])
    errors = _check_gateway_redaction_markers_correct(receipt)
    assert any("inputs.query" in e for e in errors), errors


def test_inputs_query_marker_under_full_is_mismatch():
    receipt = _redacted({"query": M}, {"response": None}, ["inputs.query"], mode="full")
    assert any(e.startswith(CODE) for e in _check_gateway_redaction_markers_correct(receipt))


def test_unknown_slot_still_rejected():
    receipt = _redacted({"prompt": M}, {"response": None}, ["inputs.prompt"])
    errors = _check_gateway_redaction_markers_correct(receipt)
    assert any("unsupported path" in e for e in errors), errors


# ---------------------------------------------------------------------------
# 2. hashes_only attribution
# ---------------------------------------------------------------------------

def _stripped_call(omission=OMISSION, drop_omission=False, **overrides):
    gw: dict = {"server_name": "garden-notes"}
    if not drop_omission:
        gw["content_omission"] = copy.deepcopy(omission)
    r = {
        "content_mode": "hashes_only",
        "content_mode_source": "local_config",
        "enforcement_surface": "gateway",
        "event_type": "invocation_allowed",
        "inputs": {},
        "outputs": {},
        "context_hash": H,
        "output_hash": H2,
        "extensions": {"com.sanna.gateway": gw},
    }
    r.update(overrides)
    return r


def test_declared_omission_attributed_without_signature():
    errors, warnings = _check_hashes_only_attribution(_stripped_call(), signature_verified=False)
    assert errors == []
    assert any("HASHES_ONLY_OMISSION_DECLARED" in w and "not independently recomputed" in w
               for w in warnings), warnings


def test_absent_declaration_unsigned_is_unattested():
    errors, warnings = _check_hashes_only_attribution(
        _stripped_call(drop_omission=True), signature_verified=False)
    assert any(e.startswith("HASHES_ONLY_OMISSION_UNATTESTED") for e in errors), errors
    assert warnings == []


def test_absent_declaration_absent_extensions_unattested():
    receipt = _stripped_call()
    del receipt["extensions"]
    errors, _ = _check_hashes_only_attribution(receipt, signature_verified=False)
    assert any(e.startswith("HASHES_ONLY_OMISSION_UNATTESTED") for e in errors), errors


def test_absent_declaration_legacy_signed_attributed():
    errors, warnings = _check_hashes_only_attribution(
        _stripped_call(drop_omission=True), signature_verified=True)
    assert errors == []
    assert any("HASHES_ONLY_LEGACY_SIGNED" in w and "not independently recomputed" in w
               for w in warnings), warnings


@pytest.mark.parametrize("bad", [
    {**OMISSION, "independently_rehashable": True},
    {**OMISSION, "independently_rehashable": 0},
    {**OMISSION, "content_mode": "redacted"},
    {**OMISSION, "omitted_paths": ["inputs"]},
    {**OMISSION, "retained_digests": ["output_hash", "context_hash"]},
    {**OMISSION, "note": "extra"},
    None,
    "hashes_only",
], ids=["rehashable-true", "rehashable-int", "mode", "paths", "digest-order", "extra-key", "null", "string"])
def test_malformed_declaration_rejected_even_when_signed(bad):
    errors, _ = _check_hashes_only_attribution(_stripped_call(omission=bad), signature_verified=True)
    assert any(e.startswith("HASHES_ONLY_OMISSION_DECLARATION_MALFORMED") for e in errors), errors


@pytest.mark.parametrize("override", [
    {"content_mode": "full"},
    {"enforcement_surface": "middleware"},
    {"event_type": "session_manifest"},
], ids=["full-label", "non-gateway", "manifest"])
def test_declaration_on_non_hashes_only_call_is_mismatch(override):
    errors, _ = _check_hashes_only_attribution(_stripped_call(**override), signature_verified=True)
    assert any(e.startswith("HASHES_ONLY_OMISSION_DECLARATION_MISMATCH") for e in errors), errors


def test_non_hashes_only_receipts_untouched():
    receipt = {"content_mode": "full", "enforcement_surface": "gateway",
               "inputs": {"context": "x"}, "outputs": {"response": "y"}}
    assert _check_hashes_only_attribution(receipt, signature_verified=False) == ([], [])
    assert _check_hashes_only_attribution({"inputs": {}, "outputs": {}}, False) == ([], [])


# End-to-end through verify_receipt with schema, fingerprint and Ed25519.

def _gateway_call_receipt(*, with_declaration: bool) -> dict:
    """Mirror the TS gateway emitter: digest the original content, then strip."""
    from sanna.middleware import build_trace_data, generate_constitution_receipt

    gw: dict = {"server_name": "garden-notes"}
    if with_declaration:
        gw["content_omission"] = copy.deepcopy(OMISSION)
    receipt = generate_constitution_receipt(
        build_trace_data(correlation_id="gw-privacyrow01", query="echo",
                         context='{"text": "water the plants"}', output="Noted."),
        check_configs=[], custom_records=[], constitution_ref=None, constitution_version="",
        extensions={"com.sanna.gateway": gw},
        content_mode="hashes_only", content_mode_source="local_config",
        enforcement_surface="gateway", invariants_scope="none",
        agent_identity={"agent_session_id": "privacy-row-session"},
    )
    receipt["event_type"] = "invocation_allowed"
    assert receipt["context_hash"] != hash_obj({})
    receipt["inputs"] = {}
    receipt["outputs"] = {}
    return receipt


@pytest.fixture
def keys(tmp_path):
    from sanna.crypto import generate_keypair
    priv, pub = generate_keypair(str(tmp_path / "keys"))
    return str(priv), str(pub)


def _verify(receipt, pub=None):
    from sanna.verify import load_schema, verify_receipt
    return verify_receipt(receipt, load_schema(), public_key_path=pub)


def test_e2e_declared_unsigned_valid():
    result = _verify(_gateway_call_receipt(with_declaration=True))
    assert result.valid, result.errors
    assert any("not recomputed" in w for w in result.warnings)
    assert any("HASHES_ONLY_OMISSION_DECLARED" in w for w in result.warnings)


def test_e2e_declared_signed_valid(keys):
    from sanna.crypto import sign_receipt
    priv, pub = keys
    result = _verify(sign_receipt(_gateway_call_receipt(with_declaration=True), priv), pub)
    assert result.valid, result.errors


def test_e2e_declaration_is_fingerprint_bound():
    receipt = _gateway_call_receipt(with_declaration=False)
    receipt["extensions"]["com.sanna.gateway"]["content_omission"] = copy.deepcopy(OMISSION)
    result = _verify(receipt)
    assert not result.valid
    assert any("ingerprint mismatch" in e for e in result.errors), result.errors


def test_e2e_legacy_signed_valid_with_trusted_key(keys):
    from sanna.crypto import sign_receipt
    priv, pub = keys
    result = _verify(sign_receipt(_gateway_call_receipt(with_declaration=False), priv), pub)
    assert result.valid, result.errors
    assert any("HASHES_ONLY_LEGACY_SIGNED" in w for w in result.warnings)


def test_e2e_legacy_signed_without_key_is_unattested(keys):
    from sanna.crypto import sign_receipt
    priv, _ = keys
    result = _verify(sign_receipt(_gateway_call_receipt(with_declaration=False), priv))
    assert not result.valid
    assert any("HASHES_ONLY_OMISSION_UNATTESTED" in e for e in result.errors), result.errors


def test_e2e_legacy_unsigned_is_unattested():
    result = _verify(_gateway_call_receipt(with_declaration=False))
    assert not result.valid
    assert any("HASHES_ONLY_OMISSION_UNATTESTED" in e for e in result.errors), result.errors


def test_e2e_legacy_signed_wrong_key_is_unattested(keys, tmp_path):
    from sanna.crypto import generate_keypair, sign_receipt
    priv, _ = keys
    _, other_pub = generate_keypair(str(tmp_path / "other"))
    result = _verify(sign_receipt(_gateway_call_receipt(with_declaration=False), priv), str(other_pub))
    assert not result.valid
    assert any("HASHES_ONLY_OMISSION_UNATTESTED" in e for e in result.errors), result.errors


# ---------------------------------------------------------------------------
# 3. Manifest / anomaly event privacy
# ---------------------------------------------------------------------------

PY_MANIFEST = {"event_type": "session_manifest", "content_mode": "redacted",
               "inputs": {"query": "session_manifest", "context": None},
               "outputs": {"response": None}}
TS_MANIFEST = {"event_type": "session_manifest", "content_mode": "redacted",
               "inputs": {"query": "session_manifest"}, "outputs": {"content": None}}


@pytest.mark.parametrize("receipt", [PY_MANIFEST, TS_MANIFEST], ids=["py", "ts"])
def test_protected_manifest_needs_no_call_marker(receipt):
    assert _check_gateway_redaction_markers_correct(copy.deepcopy(receipt)) == []


def test_manifest_with_call_content_keeps_marker_rule():
    receipt = copy.deepcopy(PY_MANIFEST)
    receipt["inputs"]["context"] = "delete_records, read_notes"
    assert any(e.startswith(CODE) for e in _check_gateway_redaction_markers_correct(receipt))


def test_manifest_with_unexpected_query_keeps_marker_rule():
    receipt = copy.deepcopy(TS_MANIFEST)
    receipt["inputs"]["query"] = "delete_records"
    assert any(e.startswith(CODE) for e in _check_gateway_redaction_markers_correct(receipt))


def _anomaly(event_type, field, prefix, mode, name="water_plants", query_name=None, **extra):
    treated = {"redacted": "<redacted>", "hashes_only": hash_text(name)}.get(mode, name)
    q = query_name if query_name is not None else treated
    r = {
        "event_type": event_type,
        "content_mode": mode,
        "content_mode_source": "local_config",
        "inputs": {"query": f"{prefix}{q}"},
        "outputs": {"response": ""},
        "extensions": {"com.sanna.anomaly": {field: treated, "suppression_basis": "session_manifest"}},
    }
    r.update(extra)
    return r


ANOMALY_VARIANTS = [
    ("invocation_anomaly", "attempted_tool", "tools/call name="),
    ("cli_invocation_anomaly", "attempted_command", "subprocess name="),
    ("api_invocation_anomaly", "attempted_endpoint", "http endpoint="),
    ("api_invocation_anomaly", "attempted_endpoint", "api endpoint="),
]


def _marker_check(receipt):
    return [c for c in verify_invocation_anomaly_receipt(receipt) if c.name == "redaction_markers_correct"]


@pytest.mark.parametrize("mode", ["redacted", "hashes_only"])
@pytest.mark.parametrize("event_type,field,prefix", ANOMALY_VARIANTS)
def test_treated_anomaly_query_passes(event_type, field, prefix, mode):
    receipt = _anomaly(event_type, field, prefix, mode)
    assert anomaly_query_is_treated(receipt)
    assert all(c.status == "PASS" for c in _marker_check(receipt))
    if mode == "redacted":
        assert _check_gateway_redaction_markers_correct(receipt) == []


@pytest.mark.parametrize("mode", ["redacted", "hashes_only"])
@pytest.mark.parametrize("event_type,field,prefix", ANOMALY_VARIANTS)
def test_cleartext_anomaly_query_fails(event_type, field, prefix, mode):
    receipt = _anomaly(event_type, field, prefix, mode, query_name="water_plants")
    assert not anomaly_query_is_treated(receipt)
    assert any(c.status == "FAIL" and "inputs.query" in c.message for c in _marker_check(receipt))


def test_anomaly_query_must_match_extension_value():
    receipt = _anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "hashes_only",
                       query_name=hash_text("some_other_tool"))
    assert not anomaly_query_is_treated(receipt)


@pytest.mark.parametrize("query", [None, "", M])
def test_anomaly_query_absent_or_marker_ok(query):
    receipt = _anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "redacted")
    receipt["inputs"]["query"] = query
    assert anomaly_query_is_treated(receipt)


def test_anomaly_query_extra_key_marker_not_treated():
    receipt = _anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "redacted")
    receipt["inputs"]["query"] = {**M, "x": 1}
    assert not anomaly_query_is_treated(receipt)


def test_anomaly_with_raw_arguments_context_keeps_marker_rule():
    receipt = _anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "redacted")
    receipt["inputs"]["context"] = "{'text': 'water the plants'}"
    assert any(e.startswith(CODE) for e in _check_gateway_redaction_markers_correct(receipt))


@pytest.mark.parametrize("mode", ["full", None])
def test_full_or_absent_mode_anomaly_query_unconstrained(mode):
    receipt = _anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", mode)
    assert anomaly_query_is_treated(receipt)
    assert _marker_check(receipt) == []


# ---------------------------------------------------------------------------
# 3b. Protected events must not retain call content
# ---------------------------------------------------------------------------

RAW_ARGS = "{'text': 'water the plants on Tuesday'}"
RETAINS = "retains call content at"
PROTECTED_MODES = ["redacted", "hashes_only"]


def _retained_fails(checks):
    return [c for c in checks if c.name == "redaction_markers_correct"
            and c.status == "FAIL" and RETAINS in c.message]


@pytest.mark.parametrize("mode", PROTECTED_MODES)
@pytest.mark.parametrize("event_type,field,prefix", ANOMALY_VARIANTS)
def test_protected_anomaly_retaining_arguments_fails(event_type, field, prefix, mode):
    # Treated name in extension AND query; only inputs.context leaks.
    receipt = _anomaly(event_type, field, prefix, mode)
    receipt["inputs"]["context"] = RAW_ARGS
    assert anomaly_query_is_treated(receipt)
    fails = _retained_fails(verify_invocation_anomaly_receipt(receipt))
    assert [c.message.split(RETAINS)[1].split()[0] for c in fails] == ["inputs.context"]
    assert f"content_mode={mode}" in fails[0].message
    assert "water the plants" not in fails[0].message


@pytest.mark.parametrize("mode", PROTECTED_MODES)
@pytest.mark.parametrize("section,key,value", [
    ("outputs", "response", "Unknown tool: water_plants"),
    ("outputs", "content", [{"type": "text", "text": "watered"}]),
    ("inputs", "args", {"text": "water the plants"}),
    ("inputs", "context", {"text": "water the plants"}),
    ("inputs", "context", {**M, "x": 1}),  # extra-key marker is not a marker
], ids=["py-response", "ts-content", "ts-args", "object-context", "fake-marker"])
def test_protected_anomaly_retaining_payload_fails(section, key, value, mode):
    receipt = _anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", mode)
    receipt[section][key] = value
    fails = _retained_fails(verify_invocation_anomaly_receipt(receipt))
    assert any(f"{RETAINS} {section}.{key} " in c.message for c in fails), fails


@pytest.mark.parametrize("mode", PROTECTED_MODES)
def test_raw_duplicate_query_and_arguments_both_reported(mode):
    receipt = _anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", mode,
                       query_name="water_plants")
    receipt["inputs"]["context"] = RAW_ARGS
    fails = [c for c in verify_invocation_anomaly_receipt(receipt)
             if c.name == "redaction_markers_correct" and c.status == "FAIL"]
    assert any("inputs.query" in c.message for c in fails)
    assert any(f"{RETAINS} inputs.context" in c.message for c in fails)


def _manifest(mode, inputs, outputs):
    from sanna.verify_manifest import verify_session_manifest_receipt
    receipt = {
        "event_type": "session_manifest", "content_mode": mode,
        "enforcement_surface": "gateway",
        "constitution_ref": {"policy_hash": H},
        "inputs": inputs, "outputs": outputs,
        "extensions": {"com.sanna.manifest": {"version": "0.1", "composition_basis": "static",
                                              "surfaces": {"mcp": {"tools_delivered": [],
                                                                   "tools_suppressed": []}}}},
    }
    return receipt, verify_session_manifest_receipt(receipt)


@pytest.mark.parametrize("mode", PROTECTED_MODES)
@pytest.mark.parametrize("inputs,outputs,path", [
    ({"query": "session_manifest", "context": "delete_records, read_notes"}, {"response": None}, "inputs.context"),
    ({"query": "session_manifest"}, {"content": "delete_records"}, "outputs.content"),
    ({"query": "delete_records"}, {"content": None}, "inputs.query"),
], ids=["py-context", "ts-content", "query"])
def test_protected_manifest_retaining_content_fails(inputs, outputs, path, mode):
    _, checks = _manifest(mode, inputs, outputs)
    assert any(f"{RETAINS} {path} " in c.message for c in _retained_fails(checks)), checks


# Genuine emitter shapes (Python gateway/CLI/HTTP, TS gateway/CLI/HTTP) must pass.

@pytest.mark.parametrize("mode", PROTECTED_MODES)
@pytest.mark.parametrize("inputs_extra,outputs", [
    ({"context": None}, {"response": None}),   # Python emitters (all surfaces)
    ({}, {"response": ""}),                     # TS gateway
    ({}, {"content": None}),                    # TS CLI / HTTP
    ({"context": M}, {"response": M2}),         # spec 2.11.1 markers (wire-compatible hashes)
], ids=["python", "ts-gateway", "ts-interceptor", "markers"])
@pytest.mark.parametrize("event_type,field,prefix", ANOMALY_VARIANTS)
def test_genuine_protected_anomaly_shapes_pass(event_type, field, prefix, inputs_extra, outputs, mode):
    import json
    receipt = _anomaly(event_type, field, prefix, mode)
    receipt["inputs"].update(copy.deepcopy(inputs_extra))
    receipt["outputs"] = copy.deepcopy(outputs)
    for r in (receipt, json.loads(json.dumps(receipt))):  # persisted and wire forms
        checks = [c for c in verify_invocation_anomaly_receipt(r) if c.name == "redaction_markers_correct"]
        assert [c.status for c in checks] == ["PASS"], checks
        if mode == "redacted":
            assert _check_gateway_redaction_markers_correct(r) == []


@pytest.mark.parametrize("mode", PROTECTED_MODES)
@pytest.mark.parametrize("inputs,outputs", [
    ({"query": "session_manifest", "context": None}, {"response": None}),  # Python
    ({"query": "session_manifest"}, {"content": None}),                    # TS gateway
    ({"query": "session_manifest"}, {"response": ""}),                     # TS CLI / HTTP
], ids=["python", "ts-gateway", "ts-interceptor"])
def test_genuine_protected_manifest_shapes_pass(inputs, outputs, mode):
    receipt, checks = _manifest(mode, inputs, outputs)
    assert [c.status for c in checks if c.name == "redaction_markers_correct"] == ["PASS"]
    if mode == "redacted":
        assert _check_gateway_redaction_markers_correct(receipt) == []


def test_full_mode_anomaly_keeps_raw_arguments():
    # Full mode: raw semantics, quoted and hash-looking argument values included.
    receipt = _anomaly("invocation_anomaly", "attempted_tool", "tools/call name=", "full")
    receipt["inputs"]["context"] = f"{{'text': \"it's Tuesday\", 'sha': '{H}'}}"
    receipt["outputs"] = {"response": None}
    assert _marker_check(receipt) == []
    assert _check_gateway_redaction_markers_correct(receipt) == []


def test_ordinary_call_with_quoted_and_hash_values_unchanged():
    # Not a protected event: the call-marker / redacted_fields rules are unchanged.
    receipt = _redacted({"query": f'look up "{H}"', "context": M}, {"response": M2},
                        ["inputs.context", "outputs.response"], event_type="invocation_allowed")
    assert _check_gateway_redaction_markers_correct(receipt) == []


# Receipt-set verification: same verdict, each per-receipt failure counted once.

def _built_pair(mode, context):
    """Schema-valid manifest + anomaly pair built like the Python emitters."""
    from datetime import datetime, timezone

    from sanna.anomaly import redact_attempted_field
    from sanna.middleware import build_trace_data, generate_constitution_receipt
    from sanna.receipt import HaltEvent

    def build(cid, query, ctx, **kw):
        return generate_constitution_receipt(
            build_trace_data(correlation_id=cid, query=query, context=ctx, output=""),
            check_configs=[], custom_records=[], constitution_ref=None, constitution_version="",
            content_mode=mode, content_mode_source="local_config",
            agent_identity={"agent_session_id": "privacy-row-session"}, **kw)

    manifest = build("manifest-privrow01", "session_manifest", "",
                     extensions={"com.sanna.manifest": {
                         "version": "0.1", "composition_basis": "static",
                         "surfaces": {"mcp": {"tools_delivered": [], "tools_suppressed": []}}}},
                     enforcement=None, authority_decisions=None,
                     enforcement_surface="gateway", invariants_scope="none")
    manifest["event_type"] = "session_manifest"
    treated = redact_attempted_field("water_plants", mode)
    anomaly = build("anomaly-privrow01", f"tools/call name={treated}", context,
                    extensions={"com.sanna.anomaly": {"attempted_tool": treated,
                                                      "suppression_basis": "session_manifest"}},
                    enforcement=HaltEvent(halted=True, reason="tool_suppressed_by_constitution",
                                          failed_checks=[], enforcement_mode="halt",
                                          timestamp=datetime.now(timezone.utc).isoformat()),
                    authority_decisions=None, enforcement_surface="gateway",
                    invariants_scope="authority_only",
                    parent_receipts=[manifest["full_fingerprint"]])
    anomaly["event_type"] = "invocation_anomaly"
    return manifest, anomaly


@pytest.mark.parametrize("mode", PROTECTED_MODES)
def test_receipt_set_rejects_retained_arguments_once(mode):
    from sanna.verify import load_schema, verify_receipt, verify_receipt_set
    manifest, anomaly = _built_pair(mode, RAW_ARGS)
    single = verify_receipt(anomaly, load_schema())
    result = verify_receipt_set([manifest, anomaly], schema=load_schema())[anomaly["receipt_id"]]
    for r in (single, result):
        assert not r.valid
        assert sum(RETAINS in e and "inputs.context" in e for e in r.errors) == 1, r.errors
    markers = [c for c in result.checks if c.name == "redaction_markers_correct"]
    assert len(markers) == 1 and markers[0].status == "FAIL", markers
    assert [c.name for c in result.checks].count("anomaly_event_type_in_valid_set") == 1


@pytest.mark.parametrize("mode", PROTECTED_MODES)
def test_receipt_set_accepts_honest_protected_pair(mode):
    from sanna.verify import load_schema, verify_receipt_set
    manifest, anomaly = _built_pair(mode, "")
    assert anomaly["inputs"] == {"query": anomaly["inputs"]["query"], "context": None}
    result = verify_receipt_set([manifest, anomaly], schema=load_schema())[anomaly["receipt_id"]]
    assert not [e for e in result.errors if RETAINS in e or "inputs.query" in e], result.errors
    statuses = {c.name: c.status for c in result.checks}
    assert statuses["redaction_markers_correct"] == "PASS"
    assert statuses["anomaly_parent_receipts_resolves_to_session_manifest"] == "PASS"
