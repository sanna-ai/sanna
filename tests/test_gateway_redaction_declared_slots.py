"""Receipt privacy: verifier lockstep with the TypeScript gateway receipt fix.

The TS gateway emits ``inputs.args`` / ``outputs.content`` and records the
actual redacted paths in ``redacted_fields`` with spec section 2.11.1
markers. ``_check_gateway_redaction_markers_correct`` must accept those
receipts when the metadata is truthful, keep accepting historical receipts
that use the canonical ``inputs.context`` / ``outputs.response`` slots (with
or without metadata), and never let an unrelated path establish redaction.
A selective redaction leaves unselected slots raw, so an undeclared slot is
not inspected even when its ordinary payload resembles a marker.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from sanna.verify import _check_gateway_redaction_markers_correct

CODE = "REDACTION_CLAIM_WITHOUT_MARKER:"
M = {"__redacted__": True, "original_hash": "b4c9a289323b21a01c3e940f150eb9b8c542587f1abfd8f0e1cc1ffc5e475514"}
M2 = {"__redacted__": True, "original_hash": "4ae7c3b6ac0beff671efa8cf57386151c06e58ca53a78d83f36107316cec125f"}
BAD = {"__redacted__": True, "original_hash": "abc123"}
_ABSENT = object()


def _receipt(mode="redacted", inputs=None, outputs=None, fields=_ABSENT) -> dict:
    r: dict = {"inputs": inputs, "outputs": outputs}
    if mode is not None:
        r["content_mode"] = mode
        r["content_mode_source"] = "local_config"
    if fields is not _ABSENT:
        r["redacted_fields"] = fields
    return r


ACCEPT = {
    # TS gateway slots, truthful metadata
    "ts-full": _receipt(inputs={"args": M}, outputs={"content": M2},
                        fields=["inputs.args", "outputs.content"]),
    "ts-selective-args": _receipt(inputs={"args": M}, outputs={"content": "raw"},
                                  fields=["inputs.args"]),
    "ts-selective-content": _receipt(inputs={"args": {"q": "x"}}, outputs={"content": M2},
                                     fields=["outputs.content"]),
    # Canonical slots, truthful metadata (Python emitter shape)
    "legacy-full": _receipt(inputs={"context": M}, outputs={"response": M2},
                            fields=["inputs.context", "outputs.response"]),
    "legacy-selective": _receipt(inputs={"context": M}, outputs={"response": "raw"},
                                 fields=["inputs.context"]),
    # Historical receipts without metadata
    "legacy-absent-metadata": _receipt(inputs={"context": M}, outputs={"response": "raw"}),
    "legacy-null-metadata": _receipt(inputs={"context": "raw"}, outputs={"response": M2}, fields=None),
    # Malformed metadata falls back to the historical canonical-slot rule
    "malformed-metadata-str": _receipt(inputs={"context": M}, outputs={"response": "raw"},
                                       fields="inputs.context"),
    "malformed-metadata-item": _receipt(inputs={"context": M}, outputs={"response": "raw"},
                                        fields=[1]),
    # Selective redaction leaves unselected raw slots as-is, even if marker-shaped
    "unselected-marker-shaped-content": _receipt(inputs={"args": M}, outputs={"content": M2},
                                                 fields=["inputs.args"]),
    "unselected-malformed-marker-shaped-content": _receipt(inputs={"args": M}, outputs={"content": BAD},
                                                           fields=["inputs.args"]),
    "unselected-marker-shaped-legacy-slot": _receipt(inputs={"context": BAD, "args": M}, outputs={},
                                                     fields=["inputs.args"]),
    # content_mode='full' with raw TS content
    "full-raw-ts": _receipt(mode="full", inputs={"args": {"q": "x"}}, outputs={"content": "raw"}),
    "full-empty-metadata": _receipt(mode="full", inputs={"args": {"q": "x"}},
                                    outputs={"content": "raw"}, fields=[]),
}

REJECT = {
    # Unrelated / unknown paths never establish redaction
    "ts-marker-without-metadata": _receipt(inputs={"args": M}, outputs={"content": "raw"}),
    "malformed-metadata-cannot-establish-ts": _receipt(inputs={"args": M}, outputs={"content": "raw"},
                                                       fields="inputs.args"),
    # inputs.query is a schema-declared marker slot (accepted in test_inputs_query_*);
    # an arbitrary inputs key is not.
    "unknown-path-only": _receipt(inputs={"prompt": M, "context": "raw"}, outputs={"response": "raw"},
                                  fields=["inputs.prompt"]),
    "unknown-path-alongside-valid": _receipt(inputs={"args": M}, outputs={"content": "raw"},
                                             fields=["inputs.args", "extensions.x"]),
    "empty-metadata-redacted": _receipt(inputs={"context": M}, outputs={"response": "raw"}, fields=[]),
    # Declared fields must hold valid markers
    "declared-raw": _receipt(inputs={"args": {"q": "x"}}, outputs={"content": M2},
                             fields=["inputs.args", "outputs.content"]),
    "declared-malformed": _receipt(inputs={"args": M}, outputs={"content": BAD},
                                   fields=["inputs.args", "outputs.content"]),
    "declared-legacy-slot-lie": _receipt(inputs={"context": "raw", "args": M}, outputs={},
                                         fields=["inputs.context"]),
    # content_mode='full' contradicted by metadata
    "full-with-declared-ts": _receipt(mode="full", inputs={"args": M}, outputs={"content": "raw"},
                                      fields=["inputs.args"]),
    # Defensive: malformed original_hash values are reported, not raised
    "declared-nonstring-hash": _receipt(inputs={"args": {"__redacted__": True, "original_hash": 5}},
                                        outputs={}, fields=["inputs.args"]),
    "declared-trailing-newline-hash": _receipt(
        inputs={"args": {"__redacted__": True, "original_hash": M["original_hash"] + "\n"}},
        outputs={}, fields=["inputs.args"]),
    "legacy-nonstring-hash": _receipt(inputs={"context": {"__redacted__": True, "original_hash": None}},
                                      outputs={"response": "raw"}),
    # Defensive: non-dict containers do not crash
    "non-dict-containers": _receipt(inputs=["x"], outputs="y", fields=["inputs.args"]),
}


@pytest.mark.parametrize("case", sorted(ACCEPT))
def test_accepts(case):
    assert _check_gateway_redaction_markers_correct(copy.deepcopy(ACCEPT[case])) == []


@pytest.mark.parametrize("case", sorted(REJECT))
def test_rejects_with_stable_code(case):
    errors = _check_gateway_redaction_markers_correct(copy.deepcopy(REJECT[case]))
    assert errors, f"{case} should be rejected"
    assert all(e.startswith(CODE) for e in errors), errors


def test_does_not_mutate_receipt():
    receipt = copy.deepcopy(REJECT["declared-malformed"])
    snapshot = copy.deepcopy(receipt)
    _check_gateway_redaction_markers_correct(receipt)
    assert receipt == snapshot


VECTORS_PATH = Path("spec/fixtures/gateway-redaction-vectors.json")


def test_published_apply_vectors_verify_with_declared_metadata():
    """Every published apply_redaction vector, declared via its expected_redacted_fields, verifies."""
    if not VECTORS_PATH.exists():
        pytest.skip(f"Vectors file not found at {VECTORS_PATH}")
    vectors = json.loads(VECTORS_PATH.read_text())["apply_redaction_vectors"]
    checked = 0
    for v in vectors:
        if not v["expected_redacted_fields"]:
            continue
        receipt = _receipt(
            inputs={"context": v["expected_inputs_context_after_redaction"]},
            outputs={"response": v["expected_outputs_response_after_redaction"]},
            fields=list(v["expected_redacted_fields"]),
        )
        assert _check_gateway_redaction_markers_correct(receipt) == [], v["vector_id"]
        checked += 1
    assert checked >= 3
