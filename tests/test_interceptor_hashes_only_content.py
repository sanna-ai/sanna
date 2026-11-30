"""Receipt privacy: declared hashes_only ordinary CLI / HTTP interceptor calls.

The TypeScript CLI and HTTP interceptor writers honor content_mode='hashes_only'
on ordinary call receipts by storing empty ``inputs`` / ``outputs`` objects,
preserving the original ``context_hash`` / ``output_hash``, and recording the
exact fingerprint-bound declaration at
``extensions["com.sanna.interceptor"].content_omission``. The verifier checks
the retained digests' representation, the fingerprint and (with a trusted key)
the Ed25519 signature, and reports that the content was omitted and the digests
were not independently recomputed.

Interceptor receipts without the declaration (historical full-content receipts,
including ones labeled hashes_only) keep the ordinary content-hash recompute.

Positive signed coverage only; harmless literal example values.
"""
from __future__ import annotations

import copy

import pytest

from sanna.hashing import hash_obj

OMISSION = {
    "content_mode": "hashes_only",
    "omitted_paths": ["inputs", "outputs"],
    "retained_digests": ["context_hash", "output_hash"],
    "independently_rehashable": False,
}

INTERCEPTOR_EVENTS = [
    ("cli_interceptor", "cli", "cli_invocation_allowed"),
    ("cli_interceptor", "cli", "cli_invocation_halted"),
    ("cli_interceptor", "cli", "cli_invocation_escalated"),
    ("http_interceptor", "http", "api_invocation_allowed"),
    ("http_interceptor", "http", "api_invocation_halted"),
    ("http_interceptor", "http", "api_invocation_escalated"),
]


@pytest.fixture
def keys(tmp_path):
    from sanna.crypto import generate_keypair
    priv, pub = generate_keypair(str(tmp_path / "keys"))
    return str(priv), str(pub)


def _interceptor_receipt(surface, short_surface, event_type, *, content_mode, declared):
    """Build a receipt like the interceptor writers: digest original content."""
    from sanna.middleware import build_trace_data, generate_constitution_receipt

    interceptor_ext: dict = {"surface": short_surface, "rule_id": "notes-read"}
    if declared:
        interceptor_ext["content_omission"] = copy.deepcopy(OMISSION)
    receipt = generate_constitution_receipt(
        build_trace_data(correlation_id=f"{short_surface}-omission01", query="list notes",
                         context='{"argv": ["ls", "notes"]}', output="Listed 3 notes."),
        check_configs=[], custom_records=[], constitution_ref=None, constitution_version="",
        extensions={"com.sanna.interceptor": interceptor_ext},
        content_mode=content_mode,
        content_mode_source="local_config" if content_mode is not None else None,
        enforcement_surface=surface, invariants_scope="authority_only",
        agent_identity={"agent_session_id": "interceptor-omission-session"},
    )
    receipt["event_type"] = event_type
    return receipt


def _verify(receipt, pub):
    from sanna.verify import load_schema, verify_receipt
    return verify_receipt(receipt, load_schema(), public_key_path=pub)


@pytest.mark.parametrize("surface,short_surface,event_type", INTERCEPTOR_EVENTS)
def test_declared_hashes_only_interceptor_call_verifies_signed(keys, surface, short_surface, event_type):
    from sanna.crypto import sign_receipt

    priv, pub = keys
    receipt = _interceptor_receipt(surface, short_surface, event_type,
                                   content_mode="hashes_only", declared=True)
    original_context_hash = receipt["context_hash"]
    original_output_hash = receipt["output_hash"]
    # Writer shape: content stripped after digesting, original digests kept.
    receipt["inputs"] = {}
    receipt["outputs"] = {}
    receipt = sign_receipt(receipt, priv)
    assert receipt["context_hash"] == original_context_hash != hash_obj({})
    assert receipt["output_hash"] == original_output_hash != hash_obj({})

    result = _verify(receipt, pub)
    assert result.valid, result.errors
    assert result.exit_code == 0
    assert any("com.sanna.interceptor" in w and "HASHES_ONLY_OMISSION_DECLARED" in w
               and "not independently recomputed" in w for w in result.warnings), result.warnings
    assert any("inputs/outputs omitted" in w and "not recomputed" in w
               for w in result.warnings), result.warnings
    assert not any("com.sanna.gateway" in w for w in result.warnings), result.warnings


@pytest.mark.parametrize("surface,short_surface,event_type", INTERCEPTOR_EVENTS)
@pytest.mark.parametrize("content_mode", ["hashes_only", "full", None])
def test_undeclared_full_content_interceptor_call_rehashes(keys, surface, short_surface,
                                                           event_type, content_mode):
    """Historical / ordinary interceptor receipts keep the content-hash recompute."""
    from sanna.crypto import sign_receipt

    priv, pub = keys
    receipt = sign_receipt(
        _interceptor_receipt(surface, short_surface, event_type,
                             content_mode=content_mode, declared=False),
        priv,
    )
    assert receipt["inputs"] and receipt["outputs"]

    result = _verify(receipt, pub)
    assert result.valid, result.errors
    assert not any("not recomputed" in w or "not independently recomputed" in w
                   for w in result.warnings), result.warnings
