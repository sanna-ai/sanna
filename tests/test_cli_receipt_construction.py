"""CLI subprocess interceptor receipt construction (stored-receipt acceptance).

The shared Python CLI emitter must produce receipts whose stored form binds
their actual content before optional signing / persistence:

- ordinary ``cli_invocation_{allowed,halted}`` receipts bind ``extensions``
  and ``enforcement`` in the fingerprint and are signed when a key is
  configured (unsigned public receipts stay unsigned without a key);
- ``cli_invocation_anomaly`` is born at checks_version 10 with
  ``agent_identity`` (no post-fingerprint mutation);
- ``redacted`` / ``hashes_only`` never carry raw runtime argv, binary or
  justification in clear fields (reason / extensions / correlation_id);
- ``full`` stores the actual query / justification / response; ``redacted``
  markers and ``hashes_only`` digests bind exactly those original bytes;
- a configured signing failure never persists an unsigned receipt, keeps the
  halt / escalate exception, and does not fail an already-executed action.

Every assertion runs on the receipt as stored by the sink (JSON round trip).
Benign examples only: ``echo`` with literal arguments; blocked commands use a
binary name that does not exist and is halted before any execution.
"""
from __future__ import annotations

import json
import textwrap

import pytest

from sanna.interceptors import patch_subprocess, unpatch_subprocess
from sanna.interceptors import subprocess_interceptor
from sanna.sinks.sink import ReceiptSink, SinkResult

ALLOW_ARG = "hello-sanna-arg"
NOMATCH_ARG = "goodbye-sanna-arg"
INVARIANT_ARG = "blocked-sanna-arg"
ESCALATE_ARG = "escalate-sanna-arg"
JUSTIFICATION = "sanna-justification-phrase"
BLOCKED_BINARY = "sanna-blocked-tool"  # never on PATH; halted before execution
RAW_TOKENS = ("echo", ALLOW_ARG, NOMATCH_ARG, INVARIANT_ARG, JUSTIFICATION, BLOCKED_BINARY)

OMISSION = {
    "content_mode": "hashes_only",
    "omitted_paths": ["inputs", "outputs"],
    "retained_digests": ["context_hash", "output_hash"],
    "independently_rehashable": False,
}

CONSTITUTION_YAML = textwrap.dedent(f"""\
    sanna_constitution: "1.0"
    identity:
      agent_name: cli-construction-agent
      domain: testing
      description: CLI receipt construction fixture
    provenance:
      authored_by: author@example.test
      approved_by:
        - approver@example.test
      approval_date: "2026-11-01"
      approval_method: test-approval
      change_history: []
    boundaries:
      - id: B001
        description: Test boundary
        category: scope
        severity: info
    trust_tiers:
      autonomous:
        - Answer questions
      requires_approval: []
      prohibited: []
    halt_conditions: []
    invariants:
      - id: INV_NO_FABRICATION
        rule: Do not claim facts absent from provided sources.
        enforcement: warn
    authority_boundaries:
      can_execute:
        - greet
      cannot_execute:
        - blocked
      must_escalate:
        - condition: "deploy"
      anomaly_tracking:
        cli: true
        http: false
    cli_permissions:
      mode: strict
      justification_required: false
      commands:
        - id: rule-greet
          binary: echo
          authority: can_execute
          argv_pattern: "{ALLOW_ARG}*"
          description: "Greeting allowed"
        - id: rule-escalate
          binary: echo
          authority: must_escalate
          argv_pattern: "{ESCALATE_ARG}*"
          description: "Escalated greeting"
        - id: rule-blocked
          binary: {BLOCKED_BINARY}
          authority: cannot_execute
          description: "Blocked tool"
      invariants:
        - id: inv-guard
          description: "Guard phrase is blocked"
          pattern: "{INVARIANT_ARG}"
          verdict: halt
    """)


class StoredSink(ReceiptSink):
    """Stores the JSON round trip of each receipt (what an archive holds)."""

    def __init__(self):
        self.receipts: list[dict] = []

    def store(self, receipt: dict) -> SinkResult:
        self.receipts.append(json.loads(json.dumps(receipt)))
        return SinkResult(stored=1)

    def by_event_type(self, event_type: str) -> list[dict]:
        return [r for r in self.receipts if r.get("event_type") == event_type]


@pytest.fixture(autouse=True)
def _cleanup():
    yield
    unpatch_subprocess()


@pytest.fixture
def constitution_path(tmp_path):
    path = tmp_path / "cli-construction.yaml"
    path.write_text(CONSTITUTION_YAML)
    return str(path)


@pytest.fixture
def keys(tmp_path):
    """Trusted signer plus a distinct, untrusted keypair."""
    from sanna.crypto import generate_keypair

    trusted_priv, trusted_pub = generate_keypair(str(tmp_path / "trusted"))
    _other_priv, other_pub = generate_keypair(str(tmp_path / "other"))
    return {
        "pem": trusted_priv.read_bytes(),
        "pub": str(trusted_pub),
        "other_pub": str(other_pub),
    }


def _patch(constitution_path, sink, *, signing_key=None, content_mode=None):
    patch_subprocess(
        constitution_path=constitution_path,
        sink=sink,
        agent_id="test-agent",
        mode="enforce",
        signing_key=signing_key,
        content_mode=content_mode,
    )


def _verify(receipt, pub=None):
    from sanna.verify import load_schema, verify_receipt
    return verify_receipt(receipt, load_schema(), public_key_path=pub)


def _key_id(pub_path):
    from sanna.crypto import compute_key_id, load_public_key
    return compute_key_id(load_public_key(pub_path))


QUERIES = {
    "allowed": f"echo {ALLOW_ARG}",
    "strict_no_match": f"echo {NOMATCH_ARG}",
    "invariant": f"echo {ALLOW_ARG} {INVARIANT_ARG}",
}


# Actual first-match decision reasons (cli_authority). The invariant reason
# comes from inv-guard and naturally does not name the binary.
EXPECTED_REASONS = {
    "allowed": "Binary 'echo' matches can_execute rule: rule-greet",
    "strict_no_match": "Binary 'echo' not listed in strict mode cli_permissions",
    "invariant": "Invariant 'inv-guard' matched: Guard phrase is blocked",
}


def _sha256(text):
    import hashlib
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _run_case(case):
    import subprocess
    if case == "allowed":
        result = subprocess.run(["echo", ALLOW_ARG], justification=JUSTIFICATION)
        assert result.returncode == 0
        return "cli_invocation_allowed", "allowed", "rule-greet"
    if case == "strict_no_match":
        with pytest.raises(FileNotFoundError):
            subprocess.run(["echo", NOMATCH_ARG], justification=JUSTIFICATION)
        return "cli_invocation_halted", "halted", None
    if case == "invariant":
        with pytest.raises(FileNotFoundError):
            subprocess.run(["echo", ALLOW_ARG, INVARIANT_ARG], justification=JUSTIFICATION)
        return "cli_invocation_halted", "halted", "inv-guard"
    raise AssertionError(case)


def _clear_text(receipt):
    unsigned = {k: v for k, v in receipt.items() if k != "receipt_signature"}
    return json.dumps(unsigned, sort_keys=True)


# ---------------------------------------------------------------------------
# Ordinary receipts
# ---------------------------------------------------------------------------

def test_unsigned_public_receipt_without_key_binds_extensions(constitution_path):
    from sanna.fingerprint import compute_fingerprints

    sink = StoredSink()
    _patch(constitution_path, sink)
    sink.receipts.clear()
    _run_case("allowed")

    receipt = sink.by_event_type("cli_invocation_allowed")[-1]
    assert "receipt_signature" not in receipt
    assert receipt["checks_version"] == "10"
    assert receipt["agent_identity"]["agent_session_id"]
    assert receipt.get("content_mode") is None
    ext = receipt["extensions"]["com.sanna.interceptor"]
    assert ext["binary"] == "echo"
    assert ext["rule_id"] == "rule-greet"
    assert "echo" in receipt["enforcement"]["reason"]

    fps = compute_fingerprints(receipt)
    assert fps.full_fingerprint == receipt["full_fingerprint"]
    assert fps.receipt_fingerprint == receipt["receipt_fingerprint"]
    result = _verify(receipt)
    assert result.valid, result.errors
    assert result.exit_code == 0

    # Extensions are fingerprint-bound: altering them is detected.
    tampered = json.loads(json.dumps(receipt))
    tampered["extensions"]["com.sanna.interceptor"]["rule_id"] = "rule-other"
    tampered_result = _verify(tampered)
    assert not tampered_result.valid
    assert tampered_result.exit_code == 3


@pytest.mark.parametrize("content_mode", [None, "full", "redacted", "hashes_only"])
@pytest.mark.parametrize("case", ["allowed", "strict_no_match", "invariant"])
def test_signed_ordinary_receipt_verifies(
    constitution_path, keys, content_mode, case, monkeypatch,
):
    sink = StoredSink()
    _patch(constitution_path, sink, signing_key=keys["pem"], content_mode=content_mode)
    sink.receipts.clear()
    returned = []
    real_emit = subprocess_interceptor._emit_receipt
    monkeypatch.setattr(
        subprocess_interceptor, "_emit_receipt",
        lambda **kw: returned.append(real_emit(**kw)) or returned[-1],
    )
    event_type, action, rule_id = _run_case(case)

    stored = sink.by_event_type(event_type)
    assert len(stored) == 1, [r.get("event_type") for r in sink.receipts]
    assert not sink.by_event_type("cli_invocation_anomaly")
    receipt = stored[0]
    # The returned fingerprint is the final stored one (post-privacy rebind).
    assert returned == [receipt["receipt_fingerprint"]]

    # Real first-match decision and action outcome are preserved.
    assert receipt["enforcement"]["action"] == action
    assert receipt["status"] == ("PASS" if action == "allowed" else "FAIL")
    assert receipt["extensions"]["com.sanna.interceptor"]["rule_id"] == rule_id
    assert receipt["checks_version"] == "10"
    assert receipt["assurance"] == "partial"

    # Signed by the configured trusted key; verifies in full.
    assert receipt["receipt_signature"]["key_id"] == _key_id(keys["pub"])
    result = _verify(receipt, keys["pub"])
    assert result.valid, result.errors
    assert result.exit_code == 0
    wrong = _verify(receipt, keys["other_pub"])
    assert not wrong.valid
    assert any("signature verification FAILED" in e for e in wrong.errors), wrong.errors

    ext = receipt["extensions"]["com.sanna.interceptor"]
    if content_mode in (None, "full"):
        assert ext["binary"] == "echo"
        assert receipt["enforcement"]["reason"] == EXPECTED_REASONS[case]
        assert "content_omission" not in ext
        assert "redacted_fields" not in receipt
        return

    from sanna.hashing import hash_text

    assert receipt["content_mode"] == content_mode
    assert receipt["content_mode_source"] == "local_config"
    assert receipt["correlation_id"].startswith("cli-")
    clear = _clear_text(receipt)
    for token in RAW_TOKENS:
        assert token not in clear, f"raw {token!r} in {content_mode} receipt"

    if content_mode == "hashes_only":
        assert receipt["inputs"] == {} and receipt["outputs"] == {}
        assert ext["content_omission"] == OMISSION
        assert ext["binary"] == hash_text("echo")
        assert any("HASHES_ONLY_OMISSION_DECLARED" in w and "com.sanna.interceptor" in w
                   for w in result.warnings), result.warnings
    else:  # redacted
        assert ext["binary"] == "<redacted>"
        assert "content_omission" not in ext
        assert receipt["redacted_fields"] == [
            "inputs.context", "inputs.query", "outputs.response",
        ]
        assert receipt["inputs"]["query"] == {
            "__redacted__": True, "original_hash": _sha256(QUERIES[case]),
        }
        assert receipt["inputs"]["context"] == {
            "__redacted__": True, "original_hash": _sha256(JUSTIFICATION),
        }
        marker = receipt["outputs"]["response"]
        assert set(marker) == {"__redacted__", "original_hash"}
        assert marker["__redacted__"] is True and len(marker["original_hash"]) == 64


@pytest.mark.parametrize("case", ["allowed", "strict_no_match", "invariant"])
def test_private_digests_bind_actual_full_content(constitution_path, keys, case):
    """Markers / retained digests cover the actual pre-privacy content."""
    from sanna.hashing import hash_obj

    def stored(content_mode):
        sink = StoredSink()
        _patch(constitution_path, sink, signing_key=keys["pem"], content_mode=content_mode)
        sink.receipts.clear()
        event_type, _action, _rule = _run_case(case)
        unpatch_subprocess()
        (receipt,) = sink.by_event_type(event_type)
        return receipt

    full = stored("full")
    inputs, outputs = full["inputs"], full["outputs"]
    raw_reason = full["enforcement"]["reason"]
    # Full mode keeps the meaningful observed data, not None placeholders.
    assert inputs == {"query": QUERIES[case], "context": JUSTIFICATION}
    decision = "allow" if case == "allowed" else "halt"
    assert outputs["response"] == (
        f"decision={decision}, reason={raw_reason}"
        + (", exit_code=0" if case == "allowed" else "")
    )
    assert full["context_hash"] == hash_obj(inputs)
    assert full["output_hash"] == hash_obj(outputs)

    redacted = stored("redacted")
    for section, key in (("inputs", "query"), ("inputs", "context"), ("outputs", "response")):
        assert redacted[section][key] == {
            "__redacted__": True, "original_hash": _sha256(full[section][key]),
        }
    assert redacted["context_hash"] == hash_obj(redacted["inputs"])
    assert redacted["output_hash"] == hash_obj(redacted["outputs"])

    hashes_only = stored("hashes_only")
    assert hashes_only["inputs"] == {} and hashes_only["outputs"] == {}
    # Digests of the actual normal input/output, not of a sanitized response.
    assert hashes_only["context_hash"] == hash_obj(inputs)
    assert hashes_only["output_hash"] == hash_obj(outputs)

    for private in (redacted, hashes_only):
        clear = _clear_text(private)
        for raw in (raw_reason, inputs["query"], JUSTIFICATION, outputs["response"]):
            assert raw not in clear
        result = _verify(private, keys["pub"])
        assert result.valid, result.errors


@pytest.mark.parametrize("content_mode", [None, "redacted", "hashes_only"])
def test_os_system_extension_is_fingerprint_bound(constitution_path, keys, content_mode):
    import os

    sink = StoredSink()
    _patch(constitution_path, sink, signing_key=keys["pem"], content_mode=content_mode)
    sink.receipts.clear()
    os.system(f"echo {ALLOW_ARG} > /dev/null")

    receipt = sink.by_event_type("cli_invocation_allowed")[-1]
    assert receipt["extensions"]["com.sanna.interceptor"]["capture_limitation"] == "os.system"
    result = _verify(receipt, keys["pub"])
    assert result.valid, result.errors
    if content_mode is not None:
        clear = _clear_text(receipt)
        assert "echo" not in clear and ALLOW_ARG not in clear
    if content_mode == "redacted":
        # No justification: the selected context slot is still marked ("").
        assert receipt["inputs"]["context"] == {
            "__redacted__": True, "original_hash": _sha256(""),
        }
        assert "inputs.query" in receipt["redacted_fields"]


def test_optional_extensions_cannot_override_treated_keys(constitution_path):
    from sanna.hashing import EMPTY_HASH
    from sanna.interceptors.cli_authority import CliAuthorityDecision

    sink = StoredSink()
    _patch(constitution_path, sink, content_mode="redacted")
    sink.receipts.clear()
    fingerprint = subprocess_interceptor._emit_receipt(
        event_type="cli_invocation_allowed",
        context_limitation="cli_no_justification",
        input_hash=EMPTY_HASH,
        reasoning_hash=EMPTY_HASH,
        action_hash=EMPTY_HASH,
        decision=CliAuthorityDecision(
            decision="allow", reason="Binary 'echo' allowed", rule_id="rule-greet",
        ),
        binary_name="echo",
        argv=[ALLOW_ARG],
        cwd="/",
        justification=None,
        extensions={"binary": "echo", "surface": "echo", "capture_limitation": "os.system"},
    )
    (receipt,) = sink.receipts
    ext = receipt["extensions"]["com.sanna.interceptor"]
    assert ext["binary"] == "<redacted>" and ext["surface"] == "cli"
    assert ext["capture_limitation"] == "os.system"
    assert "echo" not in _clear_text(receipt) and ALLOW_ARG not in _clear_text(receipt)
    assert fingerprint == receipt["receipt_fingerprint"]
    result = _verify(receipt)
    assert result.valid, result.errors


# ---------------------------------------------------------------------------
# Sink failure: no acknowledgement, policy outcome unchanged
# ---------------------------------------------------------------------------

class FailingSink(StoredSink):
    """Acknowledges the session manifest; then fails (returned) or raises."""

    def __init__(self, failure):
        super().__init__()
        self.failure = failure
        self.attempts: list[str] = []

    def store(self, receipt: dict) -> SinkResult:
        if receipt.get("event_type") == "session_manifest":
            return super().store(receipt)
        self.attempts.append(receipt.get("event_type"))
        if self.failure == "raise":
            raise OSError("sink-down")
        return SinkResult(failed=1, errors=("sink-down",))


@pytest.mark.parametrize("failure", ["returned", "raise"])
@pytest.mark.parametrize("case", ["allowed", "strict_no_match", "invariant"])
def test_ordinary_sink_failure_returns_no_fingerprint(
    constitution_path, keys, case, failure, monkeypatch, caplog,
):
    sink = FailingSink(failure)
    _patch(constitution_path, sink, signing_key=keys["pem"])
    returned = []
    real_emit = subprocess_interceptor._emit_receipt
    monkeypatch.setattr(
        subprocess_interceptor, "_emit_receipt",
        lambda **kw: returned.append(real_emit(**kw)) or returned[-1],
    )
    # _run_case asserts the unchanged outcome (returncode 0 / FileNotFoundError).
    event_type, _action, _rule = _run_case(case)

    assert sink.attempts == [event_type]
    assert returned == [None]
    if failure == "raise":
        assert "Failed to persist CLI receipt" in caplog.text
    else:
        assert "Receipt sink reported failures" in caplog.text
    assert "sink-down" in caplog.text


# ---------------------------------------------------------------------------
# Anomaly receipts
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("content_mode", [None, "redacted", "hashes_only"])
def test_signed_anomaly_born_cv10_and_verifies(constitution_path, keys, content_mode):
    import subprocess
    from sanna.verify_manifest import verify_invocation_anomaly_receipt

    sink = StoredSink()
    _patch(constitution_path, sink, signing_key=keys["pem"], content_mode=content_mode)
    manifest = sink.by_event_type("session_manifest")[0]

    with pytest.raises(FileNotFoundError):
        subprocess.run([BLOCKED_BINARY, ALLOW_ARG])
    # An ordinary allowed call in the same session shares the agent identity.
    _run_case("allowed")

    anomalies = sink.by_event_type("cli_invocation_anomaly")
    assert len(anomalies) == 1
    assert not sink.by_event_type("cli_invocation_halted")
    anomaly = anomalies[0]
    allowed = sink.by_event_type("cli_invocation_allowed")[-1]

    assert anomaly["checks_version"] == "10"
    assert anomaly["spec_version"] == "1.5"
    assert anomaly["agent_identity"] == allowed["agent_identity"]
    assert anomaly["parent_receipts"] == [manifest["full_fingerprint"]]
    assert anomaly["receipt_signature"]["key_id"] == _key_id(keys["pub"])

    result = _verify(anomaly, keys["pub"])
    assert result.valid, result.errors
    assert result.exit_code == 0
    checks = verify_invocation_anomaly_receipt(anomaly, receipt_set=sink.receipts)
    assert not [c for c in checks if c.status == "FAIL"], checks

    if content_mode is None:
        assert anomaly.get("content_mode") is None
        assert anomaly["extensions"]["com.sanna.anomaly"]["attempted_command"] == BLOCKED_BINARY
    else:
        assert anomaly["content_mode"] == content_mode
        assert anomaly["content_mode_source"] == "local_config"
        assert BLOCKED_BINARY not in _clear_text(anomaly)
        assert ALLOW_ARG not in _clear_text(anomaly)


@pytest.mark.parametrize("failure", ["returned", "raise"])
def test_anomaly_sink_failure_is_logged(constitution_path, keys, failure, caplog):
    import subprocess

    sink = FailingSink(failure)
    _patch(constitution_path, sink, signing_key=keys["pem"])

    # Suppressed command keeps its terminal outcome.
    with pytest.raises(FileNotFoundError):
        subprocess.run([BLOCKED_BINARY, ALLOW_ARG])
    assert sink.attempts == ["cli_invocation_anomaly"]
    assert "cli_invocation_anomaly receipt persistence failed" in caplog.text
    assert "sink-down" in caplog.text


# ---------------------------------------------------------------------------
# Configured signing failure: no unsigned fallback
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("case", ["allowed", "halted", "escalated"])
def test_signing_failure_persists_no_unsigned_ordinary_receipt(
    constitution_path, keys, case, caplog,
):
    import subprocess

    sink = StoredSink()
    _patch(constitution_path, sink, signing_key=keys["pem"])
    sink.receipts.clear()
    subprocess_interceptor._state["signing_key"] = b"not-a-pem-key"

    if case == "allowed":
        # Already executed successfully: not reported as failed afterwards.
        assert subprocess.run(["echo", ALLOW_ARG]).returncode == 0
    elif case == "halted":
        with pytest.raises(FileNotFoundError):
            subprocess.run(["echo", NOMATCH_ARG])
    else:
        with pytest.raises(PermissionError, match="Escalation required"):
            subprocess.run(["echo", ESCALATE_ARG])
    assert sink.receipts == []
    assert "failed to sign CLI receipt" in caplog.text
    assert "receipt not persisted" in caplog.text


def test_signing_failure_refuses_pre_exec_in_enforce(constitution_path, keys):
    """Legitimate failure branch: nothing has executed yet, so exec is refused."""
    import os

    sink = StoredSink()
    _patch(constitution_path, sink, signing_key=keys["pem"])
    sink.receipts.clear()
    subprocess_interceptor._state["signing_key"] = b"not-a-pem-key"
    calls = []
    real_execv = subprocess_interceptor._originals["os.execv"]
    # Stub the original so a regression can never replace the test process.
    subprocess_interceptor._originals["os.execv"] = lambda *a, **k: calls.append(a)
    try:
        with pytest.raises(RuntimeError, match="failed to sign.*exec refused"):
            os.execv("/bin/echo", [ALLOW_ARG])
    finally:
        subprocess_interceptor._originals["os.execv"] = real_execv
    assert calls == []
    assert sink.receipts == []


def test_signing_failure_persists_no_unsigned_anomaly(constitution_path, keys):
    import subprocess

    sink = StoredSink()
    _patch(constitution_path, sink, signing_key=keys["pem"])
    sink.receipts.clear()
    subprocess_interceptor._state["signing_key"] = b"not-a-pem-key"

    with pytest.raises(Exception) as excinfo:
        subprocess.run([BLOCKED_BINARY, ALLOW_ARG])
    assert not isinstance(excinfo.value, FileNotFoundError)
    assert sink.receipts == []
