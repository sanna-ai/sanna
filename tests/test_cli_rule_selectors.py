"""CLI session manifest rule selectors and anomaly matching (spec Section 2.20.4).

The manifest writer must never list one token in both patterns_delivered and
patterns_suppressed (strict verifiers reject that), and a
cli_invocation_anomaly must be keyed on the evaluator's first-matching rule,
not on the bare executable.

Both SDKs read the golden cases from the pinned protocol fixture.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

import pytest

import sanna.interceptors.subprocess_interceptor as subprocess_interceptor
from sanna.constitution import (
    AgentIdentity,
    AuthorityBoundaries,
    Boundary,
    CliCommand,
    CliPermissions,
    Constitution,
    Provenance,
    parse_constitution,
)
from sanna.hashing import canonicalize_text, hash_text
from sanna.interceptors import patch_subprocess, unpatch_subprocess
from sanna.interceptors.cli_authority import evaluate_cli_authority
from sanna.manifest import (
    cli_rule_selectors,
    generate_manifest,
    suppressed_cli_rule_selectors,
)
from sanna.sinks.sink import ReceiptSink, SinkResult
from sanna.verify_manifest import (
    verify_invocation_anomaly_receipt,
    verify_session_manifest_receipt,
)


# =============================================================================
# Shared protocol vectors
# =============================================================================

def _cmd(id_, binary, authority, argv_pattern=None):
    c = {"id": id_, "binary": binary, "authority": authority}
    if argv_pattern is not None:
        c["argv_pattern"] = argv_pattern
    return c


def _constitution_dict(commands, mode="strict", visibility=None):
    ab = {"cannot_execute": [], "must_escalate": [], "can_execute": []}
    if visibility is not None:
        ab["escalation_visibility"] = visibility
    return {
        "sanna_constitution": "1.0.0",
        "identity": {"agent_name": "crs-test", "domain": "testing"},
        "provenance": {
            "authored_by": "test-author@sanna.dev",
            "approved_by": ["test-author@sanna.dev"],
            "approval_date": "2026-11-28",
            "approval_method": "test-fixture",
        },
        "boundaries": [{"id": "B001", "description": "test", "category": "scope", "severity": "high"}],
        "authority_boundaries": ab,
        "cli_permissions": {"mode": mode, "commands": commands},
    }


_VECTOR_FILE = Path(__file__).resolve().parents[1] / "spec" / "fixtures" / "cli-rule-selector-vectors.json"
VECTORS = [
    (
        vector["id"],
        vector["input"]["constitution"],
        vector["expected_cli_surface"],
        [(call["binary"], call["argv"], call["expected_selector"], call["expected_listing"])
         for call in vector["invocations"]],
    )
    for vector in json.loads(_VECTOR_FILE.read_text(encoding="utf-8"))["vectors"]
]


@pytest.mark.parametrize("vid,cons_dict,expected,_inv", VECTORS, ids=[v[0] for v in VECTORS])
def test_cli_surface_vector(vid, cons_dict, expected, _inv):
    cons = parse_constitution(cons_dict)
    surface = generate_manifest(cons, surfaces=["cli"])["surfaces"]["cli"]
    assert surface == expected
    assert not set(surface["patterns_delivered"]) & set(surface["patterns_suppressed"])
    assert set(surface["suppression_reasons"]) == set(surface["patterns_suppressed"])
    # The unchanged strict reader accepts the shared golden (the TS suite
    # checks the same bytes with the TS reader).
    fails = [c for c in verify_session_manifest_receipt(_manifest_receipt(surface))
             if c.status == "FAIL"]
    assert not fails, fails


QUALIFIED_TOKEN = re.compile(r"(?:[A-Za-z0-9._~-]+)?/(?:0|[1-9][0-9]*)")
BARE_TOKEN = re.compile(r"[A-Za-z0-9._~-]+")


@pytest.mark.parametrize("vid,cons_dict,expected,_inv", VECTORS, ids=[v[0] for v in VECTORS])
def test_tokens_are_portable_ascii(vid, cons_dict, expected, _inv):
    """Every token, bare or qualified, is unreserved ASCII and
    canonicalization-invariant."""
    for token in expected["patterns_delivered"] + expected["patterns_suppressed"]:
        pattern = QUALIFIED_TOKEN if "/" in token else BARE_TOKEN
        assert pattern.fullmatch(token), token
        assert canonicalize_text(token) == token


@pytest.mark.parametrize("vid,cons_dict,expected,_inv", VECTORS, ids=[v[0] for v in VECTORS])
def test_hashes_only_surface_stays_disjoint(vid, cons_dict, expected, _inv):
    """hashes_only keeps every entry distinct and the lists disjoint."""
    cons = parse_constitution(cons_dict)
    hashed = generate_manifest(cons, surfaces=["cli"], content_mode="hashes_only")["surfaces"]["cli"]
    for key in ("patterns_delivered", "patterns_suppressed"):
        assert len(set(hashed[key])) == len(expected[key])
    assert not set(hashed["patterns_delivered"]) & set(hashed["patterns_suppressed"])
    fails = [c for c in verify_session_manifest_receipt(_manifest_receipt(hashed))
             if c.status == "FAIL"]
    assert not fails, fails


@pytest.mark.parametrize("vid,cons_dict,expected,invocations", VECTORS, ids=[v[0] for v in VECTORS])
def test_evaluator_first_match_resolves_to_listed_selector(vid, cons_dict, expected, invocations):
    """Reuses the evaluator's own match (command_index); no second matcher."""
    cons = parse_constitution(cons_dict)
    selectors = cli_rule_selectors(cons)
    for binary, argv, want_selector, want_listing in invocations:
        decision = evaluate_cli_authority(binary, argv, cons)
        if want_selector is None:
            assert decision.command_index is None, (binary, argv)
            continue
        selector, reason = selectors[decision.command_index]
        assert selector == want_selector, (binary, argv)
        listing = "delivered" if reason is None else "suppressed"
        assert listing == want_listing
        assert selector in expected[f"patterns_{listing}"]


def test_redacted_cli_surface_crs_001():
    cons = parse_constitution(VECTORS[0][1])
    surface = generate_manifest(cons, surfaces=["cli"], content_mode="redacted")["surfaces"]["cli"]
    assert surface == {
        "patterns_delivered": ["<redacted>", "<redacted>"],
        "patterns_suppressed": ["<redacted>"],
        "aggregate_suppression_reasons": ["cannot_execute"],
        "mode": "strict",
    }


def test_hashes_only_cli_surface_crs_001():
    cons = parse_constitution(VECTORS[0][1])
    surface = generate_manifest(cons, surfaces=["cli"], content_mode="hashes_only")["surfaces"]["cli"]
    assert surface["patterns_delivered"] == sorted([hash_text("echo/0"), hash_text("ls")])
    assert surface["patterns_suppressed"] == [hash_text("echo/1")]
    assert surface["suppression_reasons"] == {hash_text("echo/1"): "cannot_execute"}


# =============================================================================
# Selector identity: ids and literal names never make selectors collide
# =============================================================================

def _direct_constitution(commands, mode="strict"):
    """Dataclass construction, bypassing validation (unsupported inputs)."""
    return Constitution(
        schema_version="1.0.0",
        identity=AgentIdentity(agent_name="t", domain="testing"),
        provenance=Provenance(authored_by="a", approved_by=["a"], approval_date="2026-11-28",
                              approval_method="test"),
        boundaries=[Boundary(id="B001", description="t", category="scope", severity="medium")],
        authority_boundaries=AuthorityBoundaries(cannot_execute=[], must_escalate=[], can_execute=[]),
        cli_permissions=CliPermissions(mode=mode, commands=commands),
    )


def test_selectors_do_not_depend_on_rule_ids():
    """Repeated or omitted ids (rejected by validation) still give distinct selectors."""
    cons = _direct_constitution([
        CliCommand(id="", binary="echo", authority="can_execute", argv_pattern="--preview*"),
        CliCommand(id="", binary="echo", authority="cannot_execute", argv_pattern="--apply*"),
        CliCommand(id="dup", binary="echo", authority="can_execute", argv_pattern="--list*"),
        CliCommand(id="dup", binary="echo", authority="cannot_execute", argv_pattern="--purge*"),
    ])
    assert [s for s, _ in cli_rule_selectors(cons)] == ["echo/0", "echo/1", "echo/2", "echo/3"]
    assert suppressed_cli_rule_selectors(cons) == {1: "echo/1", 3: "echo/3"}
    assert evaluate_cli_authority("echo", ["--purge"], cons).command_index == 3


@pytest.mark.parametrize("cmds", [
    [_cmd("a", "echo", "can_execute"), _cmd("a", "ls", "can_execute")],
    [_cmd("", "echo", "can_execute")],
])
def test_validation_rejects_repeated_or_omitted_ids(cmds):
    with pytest.raises(ValueError):
        parse_constitution(_constitution_dict(cmds))


def test_validation_rejects_selector_separator_in_binary():
    with pytest.raises(ValueError):
        parse_constitution(_constitution_dict([_cmd("a", "echo/1", "can_execute")]))


def test_unvalidated_separator_binary_is_always_qualified():
    """Even outside the supported domain, a literal 'echo/1' never equals a selector."""
    cons = _direct_constitution([
        CliCommand(id="r0", binary="echo", authority="can_execute", argv_pattern="--preview*"),
        CliCommand(id="r1", binary="echo", authority="cannot_execute", argv_pattern="--apply*"),
        CliCommand(id="r2", binary="echo/1", authority="can_execute"),
    ])
    selectors = [s for s, _ in cli_rule_selectors(cons)]
    assert selectors == ["echo/0", "echo/1", "/2"]
    assert len(set(selectors)) == len(selectors)


def test_names_outside_unreserved_ascii_are_index_only():
    """Valid names outside [A-Za-z0-9._~-] (NFC/NFD pair, ASCII '+') get
    index-only tokens; hashes_only stays disjoint and keeps every entry."""
    cons = parse_constitution(_constitution_dict([
        _cmd("nfc-ok", "é", "can_execute", "--ok*"),
        _cmd("nfc-no", "é", "cannot_execute", "--no*"),
        _cmd("nfd-ok", "é", "can_execute", "--ok*"),
        _cmd("nfd-no", "é", "cannot_execute", "--no*"),
        _cmd("cpp-ok", "c++", "can_execute", "--ok*"),
        _cmd("cpp-no", "c++", "cannot_execute", "--no*"),
    ]))
    assert [s for s, _ in cli_rule_selectors(cons)] == ["/0", "/1", "/2", "/3", "/4", "/5"]
    assert evaluate_cli_authority("é", ["--no"], cons).command_index == 3
    hashed = generate_manifest(cons, surfaces=["cli"], content_mode="hashes_only")["surfaces"]["cli"]
    assert len(set(hashed["patterns_delivered"])) == 3
    assert len(set(hashed["patterns_suppressed"])) == 3
    assert not set(hashed["patterns_delivered"]) & set(hashed["patterns_suppressed"])
    fails = [c for c in verify_session_manifest_receipt(_manifest_receipt(hashed))
             if c.status == "FAIL"]
    assert not fails, fails


def test_uniform_non_portable_name_is_index_only():
    """Only unreserved ASCII names keep a shared bare token; same-listing rules
    for any other name get the existing index-only spelling."""
    cons = parse_constitution(_constitution_dict([
        _cmd("a", "\U00010000", "cannot_execute", "--apply*"),
        _cmd("b", "\U00010000", "cannot_execute", "--purge*"),
        _cmd("c", "c++", "can_execute"),
        _cmd("d", "ls", "can_execute", "-l*"),
        _cmd("e", "ls", "can_execute", "-a*"),
    ]))
    assert cli_rule_selectors(cons) == [
        ("/0", "cannot_execute"), ("/1", "cannot_execute"), ("/2", None),
        ("ls", None), ("ls", None),
    ]
    assert suppressed_cli_rule_selectors(cons) == {0: "/0", 1: "/1"}


# =============================================================================
# Readers: historical bytes keep their outcome
# =============================================================================

def _manifest_receipt(cli_surface):
    return {
        "event_type": "session_manifest",
        "extensions": {"com.sanna.manifest": {
            "version": "0.1", "composition_basis": "static", "surfaces": {"cli": cli_surface},
        }},
        "constitution_ref": {"policy_hash": "a" * 64},
        "enforcement_surface": "cli_interceptor",
    }


def test_historical_overlapping_cli_manifest_still_rejected():
    receipt = _manifest_receipt({
        "patterns_delivered": ["echo"], "patterns_suppressed": ["echo"],
        "suppression_reasons": {"echo": "cannot_execute"}, "mode": "strict",
    })
    fails = [c for c in verify_session_manifest_receipt(receipt) if c.status == "FAIL"]
    assert [c.name for c in fails] == ["manifest_no_overlap_delivered_suppressed"]


def test_historical_bare_cli_manifest_still_valid():
    receipt = _manifest_receipt({
        "patterns_delivered": ["git", "ls"], "patterns_suppressed": ["rm"],
        "suppression_reasons": {"rm": "cannot_execute"}, "mode": "strict",
    })
    assert not [c for c in verify_session_manifest_receipt(receipt) if c.status == "FAIL"]


# =============================================================================
# Public entry points: patch_subprocess + ordinary subprocess calls
# =============================================================================

_YAML = """\
sanna_constitution: "1.0"
identity:
  agent_name: cli-selector-test-agent
  domain: testing
provenance:
  authored_by: tester@test.com
  approved_by:
    - approver@test.com
  approval_date: "2026-11-28"
  approval_method: test-approval
  change_history: []
boundaries:
  - id: B001
    description: Test boundary
    category: scope
    severity: info
authority_boundaries:
  can_execute: []
  cannot_execute: []
  must_escalate: []
  escalation_visibility: {visibility}
  anomaly_tracking:
    cli: true
    http: false
cli_permissions:
  mode: {mode}
  justification_required: false
  commands:
{commands}
  invariants:
    - id: inv-preview-held
      description: Previewing held notes is halted
      pattern: "--preview held"
      verdict: halt
"""

_PREVIEW_APPLY_COMMANDS = """\
    - id: echo-preview
      binary: echo
      authority: can_execute
      argv_pattern: "--preview*"
    - id: echo-apply
      binary: echo
      authority: cannot_execute
      argv_pattern: "--apply*"
"""

_APPLY_ONLY_COMMANDS = """\
    - id: echo-apply
      binary: echo
      authority: cannot_execute
      argv_pattern: "--apply*"
"""

_ESCALATE_COMMANDS = """\
    - id: echo-apply
      binary: echo
      authority: must_escalate
      argv_pattern: "--apply*"
    - id: echo-any
      binary: echo
      authority: can_execute
"""

# Distinctive runtime argument: must never appear in anomaly evidence.
ARG_TOKEN = "notes-7f3a.txt"


class CaptureSink(ReceiptSink):
    def __init__(self):
        self.receipts: list[dict] = []

    def store(self, receipt: dict) -> SinkResult:
        self.receipts.append(receipt)
        return SinkResult(stored=1)

    def of(self, event_type: str) -> list[dict]:
        return [r for r in self.receipts if r.get("event_type") == event_type]


@pytest.fixture(autouse=True)
def _cleanup():
    yield
    unpatch_subprocess()


def _patch(tmp_path: Path, commands: str, *, mode="strict", visibility="visible",
           content_mode=None) -> CaptureSink:
    path = tmp_path / "cli-selectors.yaml"
    path.write_text(_YAML.format(commands=commands, mode=mode, visibility=visibility))
    sink = CaptureSink()
    patch_subprocess(
        constitution_path=str(path), sink=sink, agent_id="test-agent",
        mode="enforce", content_mode=content_mode,
    )
    return sink


ENTRY_POINTS = {
    "run": lambda argv: subprocess.run(argv),
    "call": lambda argv: subprocess.call(argv, stdout=subprocess.DEVNULL),
    "check_call": lambda argv: subprocess.check_call(argv, stdout=subprocess.DEVNULL),
    "check_output": lambda argv: subprocess.check_output(argv),
    "Popen": lambda argv: subprocess.Popen(argv, stdout=subprocess.PIPE).communicate(),
}


@pytest.mark.parametrize("content_mode", [None, "redacted", "hashes_only"])
def test_stored_manifest_passes_strict_verifier(tmp_path, content_mode):
    sink = _patch(tmp_path, _PREVIEW_APPLY_COMMANDS, content_mode=content_mode)
    (manifest,) = sink.of("session_manifest")
    fails = [c for c in verify_session_manifest_receipt(manifest) if c.status == "FAIL"]
    assert not fails, fails
    cli = manifest["extensions"]["com.sanna.manifest"]["surfaces"]["cli"]
    if content_mode is None:
        assert cli["patterns_delivered"] == ["echo/0"]
        assert cli["patterns_suppressed"] == ["echo/1"]
    elif content_mode == "hashes_only":
        assert cli["patterns_suppressed"] == [hash_text("echo/1")]


@pytest.mark.parametrize("entry", sorted(ENTRY_POINTS))
def test_allowed_preview_is_not_an_anomaly(tmp_path, entry):
    sink = _patch(tmp_path, _PREVIEW_APPLY_COMMANDS)
    ENTRY_POINTS[entry](["echo", "--preview", ARG_TOKEN])
    assert len(sink.of("cli_invocation_allowed")) == 1
    assert not sink.of("cli_invocation_anomaly")


@pytest.mark.parametrize("entry", sorted(ENTRY_POINTS))
def test_denied_apply_anomaly_names_matched_rule(tmp_path, entry):
    sink = _patch(tmp_path, _PREVIEW_APPLY_COMMANDS)
    (manifest,) = sink.of("session_manifest")
    with pytest.raises(FileNotFoundError) as exc:
        ENTRY_POINTS[entry](["echo", "--apply", ARG_TOKEN])
    assert exc.value.filename == "echo"  # terminal behavior unchanged

    (anomaly,) = sink.of("cli_invocation_anomaly")
    assert not sink.of("cli_invocation_halted")
    ext = anomaly["extensions"]["com.sanna.anomaly"]
    assert ext["attempted_command"] == "echo/1"
    assert anomaly["inputs"]["query"] == "subprocess name=echo/1"
    assert anomaly["parent_receipts"] == [manifest["full_fingerprint"]]
    assert ARG_TOKEN not in json.dumps(anomaly, default=str)
    fails = [c for c in verify_invocation_anomaly_receipt(anomaly, receipt_set=sink.receipts)
             if c.status == "FAIL"]
    assert not fails, fails


def test_unmatched_args_strict_default_is_halted_not_anomaly(tmp_path):
    sink = _patch(tmp_path, _PREVIEW_APPLY_COMMANDS)
    with pytest.raises(FileNotFoundError):
        subprocess.run(["echo", "--status"])
    assert len(sink.of("cli_invocation_halted")) == 1
    assert not sink.of("cli_invocation_anomaly")


def test_invariant_halt_on_delivered_rule_is_not_anomaly(tmp_path):
    sink = _patch(tmp_path, _PREVIEW_APPLY_COMMANDS)
    with pytest.raises(FileNotFoundError):
        subprocess.run(["echo", "--preview", "held"])
    assert len(sink.of("cli_invocation_halted")) == 1
    assert not sink.of("cli_invocation_anomaly")


@pytest.mark.parametrize("content_mode", ["redacted", "hashes_only"])
def test_private_anomaly_evidence_matches_manifest_entry(tmp_path, content_mode):
    sink = _patch(tmp_path, _PREVIEW_APPLY_COMMANDS, content_mode=content_mode)
    with pytest.raises(FileNotFoundError):
        subprocess.run(["echo", "--apply", ARG_TOKEN])
    (anomaly,) = sink.of("cli_invocation_anomaly")
    attempted = anomaly["extensions"]["com.sanna.anomaly"]["attempted_command"]
    if content_mode == "redacted":
        assert attempted == "<redacted>"
    else:
        assert attempted == hash_text("echo/1")
        (manifest,) = sink.of("session_manifest")
        cli = manifest["extensions"]["com.sanna.manifest"]["surfaces"]["cli"]
        assert attempted in cli["patterns_suppressed"]
    assert anomaly["inputs"]["query"] == f"subprocess name={attempted}"
    assert ARG_TOKEN not in json.dumps(anomaly, default=str)
    fails = [c for c in verify_invocation_anomaly_receipt(anomaly, receipt_set=sink.receipts)
             if c.status == "FAIL"]
    assert not fails, fails


class TestSingleConditionalRulePermissive:
    """One conditional deny; unmatched args are allowed by the permissive default."""

    def test_manifest_keeps_historical_bare_token(self, tmp_path):
        sink = _patch(tmp_path, _APPLY_ONLY_COMMANDS, mode="permissive")
        (manifest,) = sink.of("session_manifest")
        cli = manifest["extensions"]["com.sanna.manifest"]["surfaces"]["cli"]
        assert cli["patterns_suppressed"] == ["echo"]
        assert cli["patterns_delivered"] == []

    def test_default_allowed_args_no_false_anomaly(self, tmp_path):
        sink = _patch(tmp_path, _APPLY_ONLY_COMMANDS, mode="permissive")
        subprocess.run(["echo", "--preview", ARG_TOKEN])
        assert len(sink.of("cli_invocation_allowed")) == 1
        assert not sink.of("cli_invocation_anomaly")

    def test_invariant_halt_under_default_no_false_anomaly(self, tmp_path):
        sink = _patch(tmp_path, _APPLY_ONLY_COMMANDS, mode="permissive")
        with pytest.raises(FileNotFoundError):
            subprocess.run(["echo", "--preview", "held"])
        assert len(sink.of("cli_invocation_halted")) == 1
        assert not sink.of("cli_invocation_anomaly")

    def test_matched_deny_is_anomaly_with_bare_token(self, tmp_path):
        sink = _patch(tmp_path, _APPLY_ONLY_COMMANDS, mode="permissive")
        with pytest.raises(FileNotFoundError):
            subprocess.run(["echo", "--apply", ARG_TOKEN])
        (anomaly,) = sink.of("cli_invocation_anomaly")
        assert anomaly["extensions"]["com.sanna.anomaly"]["attempted_command"] == "echo"


def test_suppressed_escalation_keeps_python_escalate_behavior(tmp_path):
    """Escalation visibility shapes the manifest; Python still escalates (no anomaly)."""
    sink = _patch(tmp_path, _ESCALATE_COMMANDS, visibility="suppressed")
    (manifest,) = sink.of("session_manifest")
    cli = manifest["extensions"]["com.sanna.manifest"]["surfaces"]["cli"]
    assert cli["patterns_suppressed"] == ["echo/0"]
    assert cli["suppression_reasons"] == {"echo/0": "escalation_suppressed"}
    assert cli["patterns_delivered"] == ["echo/1"]
    with pytest.raises(PermissionError):
        subprocess.run(["echo", "--apply", ARG_TOKEN])
    assert len(sink.of("cli_invocation_escalated")) == 1
    assert not sink.of("cli_invocation_anomaly")


def test_no_anomaly_linkage_to_failed_manifest(tmp_path, monkeypatch):
    """A FAIL placeholder manifest has no cli surface; anomalies must not name it."""
    import sanna.manifest as manifest_mod

    def _boom(*_a, **_k):
        raise RuntimeError("generation failed")

    monkeypatch.setattr(manifest_mod, "generate_manifest", _boom)
    sink = _patch(tmp_path, _PREVIEW_APPLY_COMMANDS)
    (manifest,) = sink.of("session_manifest")
    assert manifest["status"] == "FAIL"
    with pytest.raises(FileNotFoundError):
        subprocess.run(["echo", "--apply", ARG_TOKEN])
    assert not sink.of("cli_invocation_anomaly")
    assert len(sink.of("cli_invocation_halted")) == 1


# YAML escapes keep this file ASCII; the loader yields U+10000 and U+E001.
_NON_ASCII_COMMANDS = r"""    - id: sup-preview
      binary: "\U00010000"
      authority: can_execute
      argv_pattern: "--preview*"
    - id: sup-apply
      binary: "\U00010000"
      authority: cannot_execute
      argv_pattern: "--apply*"
    - id: pua-preview
      binary: ""
      authority: can_execute
      argv_pattern: "--preview*"
    - id: pua-apply
      binary: ""
      authority: cannot_execute
      argv_pattern: "--apply*"
"""


def test_non_ascii_names_stored_manifest_and_anomaly(tmp_path):
    """Loaded policy, real startup: index-only tokens pass the strict reader and
    the anomaly names the matched rule's token."""
    sink = _patch(tmp_path, _NON_ASCII_COMMANDS)
    (manifest,) = sink.of("session_manifest")
    cli = manifest["extensions"]["com.sanna.manifest"]["surfaces"]["cli"]
    assert cli["patterns_delivered"] == ["/0", "/2"]
    assert cli["patterns_suppressed"] == ["/1", "/3"]
    assert not [c for c in verify_session_manifest_receipt(manifest) if c.status == "FAIL"]

    with pytest.raises(FileNotFoundError):
        subprocess.run(["\U00010000", "--apply", ARG_TOKEN])
    (anomaly,) = sink.of("cli_invocation_anomaly")
    assert anomaly["extensions"]["com.sanna.anomaly"]["attempted_command"] == "/1"
    assert anomaly["parent_receipts"] == [manifest["full_fingerprint"]]
    fails = [c for c in verify_invocation_anomaly_receipt(anomaly, receipt_set=sink.receipts)
             if c.status == "FAIL"]
    assert not fails, fails


class _RejectingManifestSink(CaptureSink):
    def store(self, receipt: dict) -> SinkResult:
        if receipt.get("event_type") == "session_manifest":
            return SinkResult(stored=0, failed=1, errors=("rejected",))
        return super().store(receipt)


def test_rejected_startup_manifest_rolls_back_and_retry_is_clean(tmp_path):
    """Enforce-mode startup whose manifest the sink rejects leaves no wrapper or
    state behind; a retry captures the real originals and links anomalies."""
    sub_names = ("run", "Popen", "call", "check_call", "check_output")
    os_names = [n for n in ("system", "popen", "execv", "spawnv") if hasattr(os, n)]
    sub_before = {n: getattr(subprocess, n) for n in sub_names}
    os_before = {n: getattr(os, n) for n in os_names}

    def assert_restored():
        for n, fn in sub_before.items():
            assert getattr(subprocess, n) is fn, n
        for n, fn in os_before.items():
            assert getattr(os, n) is fn, n

    path = tmp_path / "rejected.yaml"
    path.write_text(_YAML.format(commands=_PREVIEW_APPLY_COMMANDS, mode="strict",
                                 visibility="visible"))
    with pytest.raises(RuntimeError, match="refusing to start"):
        patch_subprocess(constitution_path=str(path), sink=_RejectingManifestSink(),
                         agent_id="test-agent", mode="enforce")
    assert_restored()
    assert subprocess_interceptor._patched is False
    assert not subprocess_interceptor._originals
    assert not subprocess_interceptor._state
    assert not subprocess_interceptor._patched_os_funcs

    sink = _patch(tmp_path, _PREVIEW_APPLY_COMMANDS)
    (manifest,) = sink.of("session_manifest")
    with pytest.raises(FileNotFoundError):
        subprocess.run(["echo", "--apply", ARG_TOKEN])
    (anomaly,) = sink.of("cli_invocation_anomaly")
    assert anomaly["parent_receipts"] == [manifest["full_fingerprint"]]

    unpatch_subprocess()
    assert_restored()


# =============================================================================
# constitution_ref for an unsigned authored policy (no stored policy_hash)
# =============================================================================

def _receipt_signer() -> tuple[bytes, bytes]:
    """Independent Ed25519 receipt signer (private PEM, public PEM)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def test_unsigned_authored_policy_with_receipt_signer(tmp_path):
    """The actual unsigned policy (no stored policy_hash, no author signature)
    with a separate receipt signer: manifest, anomaly and ordinary receipts all
    name the loaded policy by its canonical core hash, report the author
    signature as absent and claim no approval; the strict readers accept the
    stored evidence and the policy file is left untouched."""
    from sanna.constitution import compute_constitution_hash, load_constitution
    from sanna.crypto import verify_receipt_signature_from_pem

    path = tmp_path / "unsigned.yaml"
    path.write_text(_YAML.format(commands=_PREVIEW_APPLY_COMMANDS, mode="strict",
                                 visibility="visible"))
    original = path.read_bytes()
    loaded = load_constitution(path)
    assert loaded.policy_hash is None
    assert loaded.provenance.signature is None
    bound_digest = compute_constitution_hash(loaded)

    private_pem, public_pem = _receipt_signer()
    sink = CaptureSink()
    patch_subprocess(constitution_path=str(path), sink=sink, agent_id="test-agent",
                     mode="enforce", signing_key=private_pem)
    subprocess.run(["echo", "--preview", ARG_TOKEN])
    with pytest.raises(FileNotFoundError):
        subprocess.run(["echo", "--apply", ARG_TOKEN])

    (manifest,) = sink.of("session_manifest")
    (anomaly,) = sink.of("cli_invocation_anomaly")
    (allowed,) = sink.of("cli_invocation_allowed")

    assert not [c for c in verify_session_manifest_receipt(manifest) if c.status == "FAIL"]
    assert not [c for c in verify_invocation_anomaly_receipt(anomaly, receipt_set=sink.receipts)
                if c.status == "FAIL"]
    assert anomaly["parent_receipts"] == [manifest["full_fingerprint"]]

    for receipt in (manifest, anomaly, allowed):
        ref = receipt["constitution_ref"]
        assert ref["policy_hash"] == bound_digest
        assert ref["document_id"] == f"{loaded.identity.agent_name}/{loaded.schema_version}"
        assert ref["signature_verified"] == "no_signature"
        assert ref["constitution_approval"] == {"status": "unapproved"}
        assert not {"signature", "key_id", "signed_by", "signed_at", "scheme"} & set(ref)
    # One startup reference: every receipt names the same policy identically.
    assert manifest["constitution_ref"] == anomaly["constitution_ref"] == allowed["constitution_ref"]

    # The receipt signer is independent of the (absent) author signature.
    for receipt in (manifest, anomaly):
        assert verify_receipt_signature_from_pem(receipt, public_pem)

    assert path.read_bytes() == original


def test_unhashed_policy_carrying_signature_is_unchecked():
    """A signature block without a stored hash is reported, never verified."""
    from dataclasses import replace

    from sanna.constitution import ConstitutionSignature, compute_constitution_hash

    cons = parse_constitution(VECTORS[0][1])
    sig = ConstitutionSignature(value="c2lnbmF0dXJl", key_id="ab" * 32, signed_by="author",
                                signed_at="2026-11-28T00:00:00+00:00",
                                scheme="constitution_sig_v2")
    cons = replace(cons, provenance=replace(cons.provenance, signature=sig))
    ref = subprocess_interceptor._build_cli_constitution_ref(cons)
    assert ref["policy_hash"] == compute_constitution_hash(cons)
    assert ref["signature"] == sig.value
    assert ref["signature_verified"] is None
    assert ref["constitution_approval"] == {"status": "unapproved"}
    assert cons.policy_hash is None


def test_stored_policy_hash_reference_unchanged():
    """Hashed (and signed) policies keep constitution_to_receipt_ref as-is."""
    from sanna.constitution import constitution_to_receipt_ref, sign_constitution

    hashed = sign_constitution(parse_constitution(VECTORS[0][1]))
    assert hashed.policy_hash
    ref = subprocess_interceptor._build_cli_constitution_ref(hashed)
    assert ref == constitution_to_receipt_ref(hashed)
    assert "signature_verified" not in ref


# Unsigned policy that loads (identity allows extra keys) but whose core hash
# cannot be computed: canonical hashing rejects the non-integral float.
_FRACTIONAL_IDENTITY_YAML = _YAML.replace(
    "  domain: testing\n", "  domain: testing\n  review_weight: 0.5\n", 1)


@pytest.mark.parametrize("mode", ["enforce", "audit"])
def test_no_policy_reference_stores_no_session_manifest(tmp_path, mode):
    """Without a usable constitution_ref no session_manifest is stored: enforce
    refuses to start and restores originals; audit continues unlinked."""
    path = tmp_path / "fractional.yaml"
    path.write_text(_FRACTIONAL_IDENTITY_YAML.format(
        commands=_PREVIEW_APPLY_COMMANDS, mode="strict", visibility="visible"))
    sink = CaptureSink()
    run_before = subprocess.run

    def start():
        patch_subprocess(constitution_path=str(path), sink=sink,
                         agent_id="test-agent", mode=mode)

    if mode == "enforce":
        with pytest.raises(RuntimeError, match=r"refusing to start.*0\.5"):
            start()
        assert subprocess.run is run_before
        assert subprocess_interceptor._patched is False
        assert not subprocess_interceptor._state
    else:
        start()
        subprocess.run(["echo", "--apply", ARG_TOKEN], stdout=subprocess.DEVNULL)
        assert len(sink.of("cli_invocation_halted")) == 1
        assert not sink.of("cli_invocation_anomaly")
    assert not sink.of("session_manifest")


# =============================================================================
# Omitted cli_permissions under an activated CLI interceptor
# =============================================================================
#
# The evaluator allows every invocation when the block is omitted, so the
# active interceptor's manifest describes that permissive default exactly as a
# declared empty permissive block (never as a declared empty strict one).
# Generic generate_manifest callers keep omitting the undeclared surface.

# Documented compatibility policy with no cli_permissions block (unchanged).
_NO_CLI_POLICY = Path(__file__).parent / "constitutions" / "with_authority.yaml"


def _without_cli_block():
    d = _constitution_dict([])
    del d["cli_permissions"]
    return parse_constitution(d)


def _declared_empty_cli(mode, content_mode):
    cons = parse_constitution(_constitution_dict([], mode=mode))
    return generate_manifest(cons, surfaces=["cli"], content_mode=content_mode)["surfaces"]["cli"]


@pytest.mark.parametrize("content_mode", [None, "redacted", "hashes_only"])
def test_omitted_cli_block_reads_as_declared_empty_permissive(content_mode):
    implicit = _without_cli_block()
    assert implicit.cli_permissions is None
    assert evaluate_cli_authority("anything", [], implicit).decision == "allow"

    def cli(cons, **kw):
        out = generate_manifest(cons, surfaces=["cli"], content_mode=content_mode, **kw)
        return out["surfaces"].get("cli")

    # Generic callers: unrequested default output unchanged.
    assert cli(implicit) is None
    assert cli(implicit, cli_interceptor_active=False) is None
    assert generate_manifest(implicit, content_mode=content_mode)["surfaces"] == {}

    active = cli(implicit, cli_interceptor_active=True)
    permissive = _declared_empty_cli("permissive", content_mode)
    strict = _declared_empty_cli("strict", content_mode)
    assert active == permissive
    assert strict["mode"] == "strict"
    assert active != strict
    # Same reason / aggregation treatment as the declared block: redacted
    # drops suppression_reasons and adds no aggregate for nothing suppressed.
    expected = {"patterns_delivered": [], "patterns_suppressed": [], "mode": "permissive"}
    if content_mode != "redacted":
        expected["suppression_reasons"] = {}
    assert active == expected

    # A declared block is unaffected by the activation signal.
    for declared in ("strict", "permissive"):
        cons = parse_constitution(_constitution_dict([], mode=declared))
        assert cli(cons, cli_interceptor_active=True) == cli(cons)
    # The signal never adds a surface the caller filtered out.
    assert generate_manifest(implicit, surfaces=["http"], content_mode=content_mode,
                             cli_interceptor_active=True)["surfaces"] == {}

    receipt = _manifest_receipt(active)
    if content_mode is not None:
        receipt["content_mode"] = content_mode
    fails = [c for c in verify_session_manifest_receipt(receipt) if c.status == "FAIL"]
    assert not fails, fails


@pytest.mark.parametrize("content_mode", [None, "redacted", "hashes_only"])
def test_omitted_cli_block_stored_manifest_with_authority_policy(content_mode):
    """The actual compatibility policy, real startup with an independent
    receipt signer: the stored manifest describes the permissive default, the
    strict reader accepts it, the policy reference is the loaded policy's and
    the file is left untouched."""
    from sanna.constitution import load_constitution
    from sanna.crypto import verify_receipt_signature_from_pem

    original = _NO_CLI_POLICY.read_bytes()
    loaded = load_constitution(_NO_CLI_POLICY)
    assert loaded.cli_permissions is None

    private_pem, public_pem = _receipt_signer()
    sink = CaptureSink()
    patch_subprocess(constitution_path=str(_NO_CLI_POLICY), sink=sink, agent_id="test-agent",
                     mode="enforce", content_mode=content_mode, signing_key=private_pem)
    subprocess.run(["echo", ARG_TOKEN], stdout=subprocess.DEVNULL)

    (manifest,) = sink.of("session_manifest")
    assert manifest["status"] == "PASS"
    assert manifest["enforcement_surface"] == "cli_interceptor"
    surfaces = manifest["extensions"]["com.sanna.manifest"]["surfaces"]
    assert surfaces == {"cli": _declared_empty_cli("permissive", content_mode)}
    fails = [c for c in verify_session_manifest_receipt(manifest) if c.status == "FAIL"]
    assert not fails, fails
    assert verify_receipt_signature_from_pem(manifest, public_pem)
    assert manifest["constitution_ref"]["policy_hash"] == loaded.policy_hash

    assert len(sink.of("cli_invocation_allowed")) == 1
    assert not sink.of("cli_invocation_anomaly")
    assert _NO_CLI_POLICY.read_bytes() == original
