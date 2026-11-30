"""Approval evidence: author-to-approver chain, trust anchors, signature shape.

* The bundle ``governance_summary`` distinguishes a verified approver
  signature from the full authenticated author-to-approver chain; the
  ``constitution_approval_verified`` flag is set only after BOTH the author
  key and the approver key verify.
* ``verify_bundle`` with a supplied trust anchor requires the key_id of the
  bundled key that actually verified an exact-revision approval.
* The standalone verifier (and the bundle verifier) require an 'approved'
  record to carry a structurally valid Ed25519 signature even when no
  approver key is supplied; historical (legacy) inspection and absent-key
  diagnostics are preserved.

All fixtures are benign local data: temp files and freshly generated,
separate author / receipt / approver / unrelated keys.
"""

import base64
import json
import zipfile
from dataclasses import replace

import pytest
import yaml

from sanna.bundle import create_bundle, verify_bundle
from sanna.constitution import (
    APPROVAL_SCOPE_EXACT_REVISION,
    APPROVAL_SCOPE_LEGACY_CORE_POLICY,
    AgentIdentity,
    ApprovalChain,
    ApprovalRecord,
    Boundary,
    Constitution,
    Invariant,
    Provenance,
    _approval_record_to_signable_dict,
    approve_constitution,
    compute_constitution_hash,
    constitution_to_receipt_ref,
    load_constitution,
    save_constitution,
    sign_constitution,
)
from sanna.crypto import (
    compute_key_id,
    generate_keypair,
    load_private_key,
    load_public_key,
    sign_bytes,
)
from sanna.hashing import canonical_json_bytes
from sanna.middleware import sanna_observe
from sanna.verify import (
    _verify_approval_chain,
    load_schema,
    verify_constitution_chain,
    verify_receipt,
)


# Structurally invalid signatures for an 'approved' record.
_MALFORMED_SIGNATURES = [
    ("not-base64", "not a signature!"),
    ("short-32-bytes", base64.b64encode(b"\x01" * 32).decode("ascii")),
    ("long-65-bytes", base64.b64encode(b"\x02" * 65).decode("ascii")),
    ("whitespace-only", "   "),
]


# =============================================================================
# FIXTURES / HELPERS
# =============================================================================

@pytest.fixture
def keys(tmp_path):
    """Separate (private, public) key pairs per role."""
    return {
        role: generate_keypair(tmp_path / f"{role}_keys")
        for role in ("author", "receipt", "approver", "other")
    }


def _kid(pub) -> str:
    return compute_key_id(load_public_key(str(pub)))


def _policy() -> Constitution:
    return Constitution(
        schema_version="0.1.0",
        identity=AgentIdentity(agent_name="evidence-agent", domain="testing"),
        provenance=Provenance(
            authored_by="author@example.com",
            approved_by=["approver@example.com"],
            approval_date="2026-01-01",
            approval_method="manual",
        ),
        boundaries=[Boundary(id="B001", description="Stay in scope",
                             category="scope", severity="high")],
        invariants=[Invariant(id="INV_NO_FABRICATION", rule="No fabrication",
                              enforcement="halt")],
    )


def _legacy_record(constitution, approver_priv) -> ApprovalRecord:
    """A pre-revision-binding record: content_hash == core policy hash."""
    rec = ApprovalRecord(
        status="approved",
        approver_id="legacy-approver@example.com",
        approver_role="CISO",
        approved_at="2026-01-20T00:00:00+00:00",
        approval_signature="",
        constitution_version="0.9",
        content_hash=compute_constitution_hash(constitution),
    )
    data = canonical_json_bytes(_approval_record_to_signable_dict(rec))
    rec.approval_signature = sign_bytes(data, load_private_key(str(approver_priv)))
    return rec


def _write_policy(tmp_path, keys, approval="exact"):
    """Author-signed (v2) policy; approval in {"exact", "legacy", None}."""
    author_priv, author_pub = keys["author"]
    signed = sign_constitution(
        _policy(), private_key_path=str(author_priv), signed_by="author@example.com",
    )
    path = tmp_path / "policy.yaml"
    save_constitution(signed, path)
    if approval == "exact":
        approve_constitution(
            path, keys["approver"][0], "approver@example.com", "VP Risk", "1",
            author_public_key_path=str(author_pub),
        )
    elif approval == "legacy":
        rec = _legacy_record(signed, keys["approver"][0])
        save_constitution(replace(signed, approval=ApprovalChain(records=[rec])), path)
    return path


def _receipt(path, keys, tmp_path):
    @sanna_observe(require_constitution_sig=False, constitution_path=str(path),
                   private_key_path=str(keys["receipt"][0]))
    def agent(query, context):
        return "The answer is grounded in context."

    receipt = agent(query="test?", context="Context about testing.").receipt
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2))
    return receipt_path, receipt


def _bundle(tmp_path, keys, path, *, approver_key=True, author_key=True,
            name="bundle.zip"):
    receipt_path, _ = _receipt(path, keys, tmp_path)
    out = tmp_path / name
    create_bundle(
        receipt_path=receipt_path,
        constitution_path=path,
        public_key_path=keys["receipt"][1],
        output_path=out,
        approver_public_key_path=keys["approver"][1] if approver_key else None,
        constitution_public_key_path=keys["author"][1] if author_key else None,
    )
    return out


def _metadata(bundle_path) -> dict:
    with zipfile.ZipFile(bundle_path) as zf:
        return json.loads(zf.read("metadata.json"))


def _check(result, name):
    matches = [c for c in result.checks if c.name == name]
    assert len(matches) == 1, [c.name for c in result.checks]
    return matches[0]


def _rewrite_bundle(src_path, out_path, *, extra_pub=None, approval_signature=None):
    """Copy a bundle, optionally adding a public key or replacing the
    approval signature in constitution.yaml (benign local zip)."""
    with zipfile.ZipFile(src_path) as src, zipfile.ZipFile(out_path, "w") as dst:
        for name in src.namelist():
            data = src.read(name)
            if name == "constitution.yaml" and approval_signature is not None:
                doc = yaml.safe_load(data)
                doc["approval"]["records"][-1]["approval_signature"] = approval_signature
                data = yaml.dump(doc, default_flow_style=False).encode()
            dst.writestr(name, data)
        if extra_pub is not None:
            dst.writestr(f"public_keys/{_kid(extra_pub)}.pub", extra_pub.read_text())
    return out_path


def _with_approval_signature(path, signature):
    """Rewrite the policy file's current approval record signature."""
    loaded = load_constitution(path)
    rec = replace(loaded.approval.current, approval_signature=signature)
    save_constitution(replace(loaded, approval=ApprovalChain(records=[rec])), path)
    return load_constitution(path)


# =============================================================================
# create_bundle: governance_summary distinguishes signature vs chain
# =============================================================================

class TestGovernanceSummaryChain:
    def test_both_keys_verify_full_chain(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        out = _bundle(tmp_path, keys, path)
        gs = _metadata(out)["governance_summary"]
        assert gs["constitution_approval_scope"] == APPROVAL_SCOPE_EXACT_REVISION
        assert gs["constitution_approval_signature_verified"] is True
        assert gs["constitution_author_signature_verified"] is True
        assert gs["constitution_approval_verified"] is True
        assert gs["constitution_approved_by"] == "approver@example.com (VP Risk)"

        # Read/verify the same bundle: full chain reported, all checks pass.
        with zipfile.ZipFile(out) as zf:
            names = set(zf.namelist())
        assert {f"public_keys/{_kid(keys[r][1])}.pub"
                for r in ("receipt", "author", "approver")} <= names
        result = verify_bundle(out)
        assert result.valid is True, result.errors
        detail = _check(result, "Approval verification").detail.lower()
        assert "signature verified" in detail
        assert "author-to-approver chain authenticated" in detail

    def test_approver_signature_alone_is_not_chain_verified(self, tmp_path, keys):
        """The receipt key is not the author key and no author key is
        supplied: the approver signature verifies, the chain does not."""
        path = _write_policy(tmp_path, keys)
        out = _bundle(tmp_path, keys, path, author_key=False)
        gs = _metadata(out)["governance_summary"]
        assert gs["constitution_approval_signature_verified"] is True
        assert gs["constitution_author_signature_verified"] is False
        assert gs["constitution_approval_verified"] is False

    def test_wrong_author_key_is_not_chain_verified(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        receipt_path, _ = _receipt(path, keys, tmp_path)
        out = tmp_path / "wrong_author.zip"
        create_bundle(
            receipt_path=receipt_path, constitution_path=path,
            public_key_path=keys["receipt"][1], output_path=out,
            approver_public_key_path=keys["approver"][1],
            constitution_public_key_path=keys["other"][1],
        )
        gs = _metadata(out)["governance_summary"]
        assert gs["constitution_approval_signature_verified"] is True
        assert gs["constitution_author_signature_verified"] is False
        assert gs["constitution_approval_verified"] is False

    def test_missing_approver_key_is_not_verified(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        out = _bundle(tmp_path, keys, path, approver_key=False)
        gs = _metadata(out)["governance_summary"]
        assert gs["constitution_approval_signature_verified"] is False
        assert gs["constitution_author_signature_verified"] is True
        assert gs["constitution_approval_verified"] is False

    def test_mismatched_approver_key_still_raises(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        receipt_path, _ = _receipt(path, keys, tmp_path)
        out = tmp_path / "bad.zip"
        with pytest.raises(ValueError, match="does not verify"):
            create_bundle(
                receipt_path=receipt_path, constitution_path=path,
                public_key_path=keys["receipt"][1], output_path=out,
                approver_public_key_path=keys["other"][1],
                constitution_public_key_path=keys["author"][1],
            )
        assert not out.exists()

    def test_legacy_record_never_verified(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys, approval="legacy")
        out = _bundle(tmp_path, keys, path)
        gs = _metadata(out)["governance_summary"]
        assert gs["constitution_approval_scope"] == APPROVAL_SCOPE_LEGACY_CORE_POLICY
        assert gs["constitution_approval_signature_verified"] is False
        assert gs["constitution_author_signature_verified"] is True
        assert gs["constitution_approval_verified"] is False
        assert "constitution_approved_by" not in gs

    def test_unapproved_summary_unchanged(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys, approval=None)
        out = _bundle(tmp_path, keys, path, approver_key=False)
        md = _metadata(out)
        assert md["approval_status"] == "unapproved"
        gs = md["governance_summary"]
        assert gs["constitution_author"] == "author@example.com"
        assert gs["constitution_approval_verified"] is False
        for absent in ("constitution_approval_scope", "constitution_approved_by",
                       "constitution_approval_signature_verified",
                       "constitution_author_signature_verified"):
            assert absent not in gs


# =============================================================================
# verify_bundle: author verdict feeds the approval check
# =============================================================================

class TestBundleChainVerification:
    def test_unverified_author_fails_approval_even_with_valid_approver(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        out = _bundle(tmp_path, keys, path, author_key=False)
        result = verify_bundle(out)
        assert result.valid is False
        assert _check(result, "Constitution signature").passed is False
        approval = _check(result, "Approval verification")
        assert approval.passed is False
        detail = approval.detail.lower()
        assert "author-to-approver chain not authenticated" in detail
        assert "author-to-approver chain authenticated" not in detail
        assert "approval not verified" in detail


# =============================================================================
# verify_bundle: trust anchor includes the actual matching approver key
# =============================================================================

class TestApproverTrustAnchor:
    def _anchor(self, keys, *roles):
        return {_kid(keys[r][1]) for r in roles}

    def test_anchor_without_approver_key_fails(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        out = _bundle(tmp_path, keys, path)
        result = verify_bundle(out, trusted_key_ids=self._anchor(keys, "receipt", "author"))
        assert result.trust_anchored is True
        assert result.valid is False
        anchor = _check(result, "Trust anchor")
        assert anchor.passed is False
        assert f"approver key_id {_kid(keys['approver'][1])[:16]}" in anchor.detail
        assert any("approver key_id" in e for e in result.errors)

    def test_anchor_with_unrelated_extra_key_fails(self, tmp_path, keys):
        """The anchor must hold the key that actually verified, not merely
        some other bundled key."""
        path = _write_policy(tmp_path, keys)
        base = _bundle(tmp_path, keys, path)
        out = _rewrite_bundle(base, tmp_path / "extra.zip", extra_pub=keys["other"][1])
        anchor = self._anchor(keys, "receipt", "author", "other")
        result = verify_bundle(out, trusted_key_ids=anchor)
        assert _check(result, "Approval verification").passed is True
        assert _check(result, "Trust anchor").passed is False
        assert result.valid is False

    def test_anchor_with_matching_approver_key_passes(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        out = _bundle(tmp_path, keys, path)
        result = verify_bundle(
            out, trusted_key_ids=self._anchor(keys, "receipt", "author", "approver"),
        )
        assert result.valid is True, result.errors
        assert result.trust_anchored is True
        anchor = _check(result, "Trust anchor")
        assert anchor.passed is True
        assert "approver key_id" in anchor.detail
        assert "not trust-anchored" not in anchor.detail.lower()

    def test_unverified_approval_is_not_called_trusted(self, tmp_path, keys):
        """Strict + anchored: a current exact approval with no bundled
        approver key fails the approval step (it can never be anchored)."""
        path = _write_policy(tmp_path, keys)
        out = _bundle(tmp_path, keys, path, approver_key=False)
        result = verify_bundle(out, trusted_key_ids=self._anchor(keys, "receipt", "author"))
        assert result.valid is False
        assert result.trust_anchored is True
        approval = _check(result, "Approval verification")
        assert approval.passed is False
        assert "not verified" in approval.detail.lower()
        assert "approver public key for approver@example.com is missing" in approval.detail
        assert result.approval_evidence["approver_authentication"] == "unavailable"
        assert result.approval_evidence["approval_trust_anchored"] is False
        anchor = _check(result, "Trust anchor")
        assert anchor.passed is True
        assert "approval is not trust-anchored" in anchor.detail.lower()
        assert "approver key_id" not in anchor.detail

    def test_legacy_inspection_unchanged_under_anchor(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys, approval="legacy")
        out = _bundle(tmp_path, keys, path)
        result = verify_bundle(out, trusted_key_ids=self._anchor(keys, "receipt", "author"))
        assert result.valid is True, result.errors
        approval = _check(result, "Approval verification")
        assert approval.passed is True
        assert "legacy" in approval.detail.lower()
        assert "not an approval of this exact revision" in approval.detail.lower()
        assert "not trust-anchored" in _check(result, "Trust anchor").detail.lower()

    def test_no_anchor_behaviour_unchanged(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        out = _bundle(tmp_path, keys, path)
        result = verify_bundle(out)
        assert result.valid is True, result.errors
        assert result.trust_anchored is False
        assert "self-consistent only" in _check(result, "Trust anchor").detail


# =============================================================================
# Approved records must carry a structurally valid signature
# =============================================================================

class TestApprovalSignatureShape:
    @pytest.mark.parametrize("sig", [s[1] for s in _MALFORMED_SIGNATURES],
                             ids=[s[0] for s in _MALFORMED_SIGNATURES])
    def test_bundle_rejects_malformed_signature_without_approver_key(
        self, tmp_path, keys, sig,
    ):
        path = _write_policy(tmp_path, keys)
        base = _bundle(tmp_path, keys, path, approver_key=False)
        out = _rewrite_bundle(base, tmp_path / "malformed.zip", approval_signature=sig)
        result = verify_bundle(out)
        approval = _check(result, "Approval verification")
        assert approval.passed is False
        detail = approval.detail.lower()
        assert "structurally valid" in detail or "missing/empty" in detail
        assert result.valid is False

    @pytest.mark.parametrize("sig", [s[1] for s in _MALFORMED_SIGNATURES],
                             ids=[s[0] for s in _MALFORMED_SIGNATURES])
    def test_standalone_rejects_malformed_signature_without_key(self, tmp_path, keys, sig):
        path = _write_policy(tmp_path, keys)
        loaded = _with_approval_signature(path, sig)
        receipt = {"constitution_ref": constitution_to_receipt_ref(loaded)}
        errors, warnings = verify_constitution_chain(receipt, str(path), str(keys["author"][1]))
        assert any("structurally valid ed25519" in e.lower() for e in errors), errors
        assert not any("present but no --approver-public-key" in w for w in warnings)

    def test_standalone_rejects_empty_signature_without_key(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        loaded = _with_approval_signature(path, "")
        errors, _ = _verify_approval_chain({"constitution_ref": {}}, loaded)
        assert any("missing/empty" in e for e in errors), errors

    def test_standalone_empty_signature_with_key_keeps_message(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        loaded = _with_approval_signature(path, "")
        errors, _ = _verify_approval_chain(
            {"constitution_ref": {}}, loaded, str(keys["approver"][1]),
        )
        assert errors == [
            "Constitution approval has no signature but --approver-public-key was provided"
        ]

    def test_verify_receipt_rejects_malformed_signature_without_key(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        _, receipt = _receipt(path, keys, tmp_path)
        schema = load_schema()
        kwargs = dict(
            public_key_path=str(keys["receipt"][1]),
            constitution_path=str(path),
            constitution_public_key_path=str(keys["author"][1]),
        )
        ok = verify_receipt(receipt, schema, **kwargs)
        assert ok.valid is True, ok.errors
        assert any("signature not verified" in w for w in ok.warnings)

        _with_approval_signature(path, base64.b64encode(b"\x03" * 32).decode("ascii"))
        bad = verify_receipt(receipt, schema, **kwargs)
        assert bad.valid is False
        assert any("structurally valid ed25519" in e.lower() for e in bad.errors), bad.errors

    def test_well_formed_signature_without_key_keeps_warning(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys)
        loaded = load_constitution(path)
        receipt = {"constitution_ref": constitution_to_receipt_ref(loaded)}
        errors, warnings = verify_constitution_chain(receipt, str(path), str(keys["author"][1]))
        assert errors == []
        assert any("signature not verified" in w for w in warnings)

    def test_legacy_inspection_without_key_preserved(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys, approval="legacy")
        loaded = load_constitution(path)
        receipt = {"constitution_ref": constitution_to_receipt_ref(loaded)}
        errors, warnings = verify_constitution_chain(receipt, str(path), str(keys["author"][1]))
        assert errors == []
        assert any("legacy" in w.lower() and "not an approval of this exact" in w.lower()
                   for w in warnings), warnings
        assert any("signature not verified" in w for w in warnings)

    @pytest.mark.parametrize("status", ["pending", "revoked"])
    def test_non_approved_status_has_no_signature_requirement(self, tmp_path, keys, status):
        path = _write_policy(tmp_path, keys)
        loaded = load_constitution(path)
        rec = replace(loaded.approval.current, status=status, approval_signature="")
        loaded = replace(loaded, approval=ApprovalChain(records=[rec]))
        errors, warnings = _verify_approval_chain({"constitution_ref": {}}, loaded)
        assert errors == []
        assert any(status in w for w in warnings)
