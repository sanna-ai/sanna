"""Historical TypeScript SDK 1.0.0 default tool_version (protocol spec Section 2.1).

The published @sanna-ai/core 1.0.0 wrote ``tool_version: "sanna-ts/1.0.0"`` on
spec_version "1.1" / checks_version "6". The bundled receipt schema admits that
exact spelling on that exact profile only. The genuine receipt below was
produced by that published package with a test issuer and is verified from its
original bytes; it is never rewritten or re-signed. Controls use ordinary
unsigned instances at the schema layer only.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from sanna.cli import main_sanna, main_verify
from sanna.verify import load_schema, verify_schema

TESTS = Path(__file__).resolve().parent
GENUINE = TESTS / "fixtures" / "historical-ts-1.0.0-default-receipt.json"
GENUINE_KEY = TESTS / ".test_keys" / "historical-ts-1.0.0-default.pub"
HISTORICAL = "sanna-ts/1.0.0"

# Ordinary cv6 instance (not derived from any signed specimen).
_CV6 = {
    "spec_version": "1.1",
    "tool_version": "1.0.0",
    "checks_version": "6",
    "receipt_id": "4cb75f4c-c071-417b-913a-eab8a2faee8d",
    "correlation_id": "sanna-historical-tool-version",
    "timestamp": "2026-01-01T00:00:00.000Z",
    "inputs": {"query": "What is 2 + 2?", "context": "Arithmetic."},
    "outputs": {"response": "4"},
    "context_hash": "a" * 64,
    "output_hash": "b" * 64,
    "checks": [
        {"check_id": "C1", "name": "Context Contradiction", "passed": True,
         "severity": "info", "evidence": None},
    ],
    "checks_passed": 1,
    "checks_failed": 0,
    "status": "PASS",
    "receipt_fingerprint": "c" * 16,
    "full_fingerprint": "c" * 64,
}

# Ordinary cv10 instance.
_CV10 = {
    **_CV6,
    "spec_version": "1.5",
    "tool_version": "1.6.0",
    "checks_version": "10",
    "enforcement_surface": "middleware",
    "invariants_scope": "full",
    "tool_name": "sanna",
    "agent_identity": {"agent_session_id": "session-1"},
}


@pytest.fixture(scope="module")
def schema():
    return load_schema()


def _with(base, **overrides):
    r = json.loads(json.dumps(base))
    r.update(overrides)
    return r


def _cli(capsys, entry, path, *argv):
    capsys.readouterr()
    if entry == "sanna-verify":
        argv_full = ["sanna-verify", str(path), *argv, "--format", "json"]
        main = main_verify
    else:
        argv_full = ["sanna", "verify", str(path), *argv, "--format", "json"]
        main = main_sanna
    with patch("sys.argv", argv_full):
        rc = main()
    out = json.loads(capsys.readouterr().out)
    assert out["exit_code"] == rc
    return rc, out


# ── Genuine case ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("entry", ["sanna-verify", "sanna verify"])
def test_genuine_ts_1_0_0_default_receipt_verifies_strict(capsys, entry):
    saved = GENUINE.read_bytes()
    assert b'"tool_version":"sanna-ts/1.0.0"' in saved
    assert b'"spec_version":"1.1"' in saved
    assert b'"checks_version":"6"' in saved

    rc, out = _cli(capsys, entry, GENUINE, "--public-key", str(GENUINE_KEY), "--strict")
    assert rc == 0, out["errors"]
    assert out["valid"] is True
    assert out["signature_verified"] is True
    assert GENUINE.read_bytes() == saved


def test_genuine_receipt_passes_bundled_schema(schema):
    receipt = json.loads(GENUINE.read_text(encoding="utf-8"))
    assert verify_schema(receipt, schema) == []


# ── Controls (schema layer, ordinary unsigned data) ──────────────────────


def test_bare_control_on_historical_profile(schema):
    assert verify_schema(_CV6, schema) == []


def test_historical_spelling_on_historical_profile(schema):
    assert verify_schema(_with(_CV6, tool_version=HISTORICAL), schema) == []


@pytest.mark.parametrize(
    "spec_version,checks_version",
    [("1.0", "6"), ("1.2", "6"), ("1.1", "5"), ("1.1", "7")],
)
def test_historical_spelling_rejected_on_other_legacy_profiles(schema, spec_version, checks_version):
    bare = _with(_CV6, spec_version=spec_version, checks_version=checks_version)
    assert verify_schema(bare, schema) == []
    assert verify_schema(_with(bare, tool_version=HISTORICAL), schema) != []


def test_historical_spelling_rejected_on_current_profile(schema):
    assert verify_schema(_CV10, schema) == []
    assert verify_schema(_with(_CV10, tool_version=HISTORICAL), schema) != []
    assert verify_schema(_with(_CV10, tool_version=HISTORICAL, spec_version="1.1"), schema) != []


@pytest.mark.parametrize(
    "tool_version",
    [
        "sanna-ts/1.1.0",
        "sanna-ts/1.3.0",
        "sanna/1.0.0",
        "sanna-ts/1.0.0 ",
        "SANNA-TS/1.0.0",
        "sanna-ts/1.0",
        "v1.0.0",
        "1.0",
        "",
    ],
)
def test_other_malformed_spellings_still_rejected(schema, tool_version):
    assert verify_schema(_with(_CV6, tool_version=tool_version), schema) != []
    assert verify_schema(_with(_CV10, tool_version=tool_version), schema) != []
