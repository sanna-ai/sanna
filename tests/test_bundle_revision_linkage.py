"""Bundle step 5 revision linkage and step 7 shared approval keys.

* ``verify_bundle`` classifies the receipt -> constitution linkage on
  ``revision_linkage``: ``revision_verified`` (exact author-signed revision,
  author and receipt signatures verified), ``policy_hash_only`` (historical
  narrow reference), ``unchecked`` (the receipt declares its reference was not
  verified at runtime, or the exact reference could not be authenticated) and
  ``mismatch`` (the receipt names a different revision; strict failure).
* An exact-revision approval whose key is the actual verifying key of the
  constitution author and/or receipt signer is reported with the shared
  roles and is never described as independent; pass/fail semantics and the
  flat trusted-key behaviour are unchanged.

All artifacts are ordinary, legitimately signed local data (fresh keys per
role) plus the existing historical spec bundle fixture.
"""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from sanna.bundle import (
    REVISION_LINKAGE_MISMATCH,
    REVISION_LINKAGE_POLICY_HASH_ONLY,
    REVISION_LINKAGE_UNCHECKED,
    REVISION_LINKAGE_VERIFIED,
    create_bundle,
    verify_bundle,
)
from sanna.constitution import (
    APPROVAL_SCOPE_EXACT_REVISION,
    AgentIdentity,
    Boundary,
    Constitution,
    Invariant,
    Provenance,
    approve_constitution,
    constitution_to_receipt_ref,
    load_constitution,
    save_constitution,
    sign_constitution,
)
from sanna.crypto import compute_key_id, generate_keypair, load_public_key, sign_receipt
from sanna.enforcement import configure_checks
from sanna.middleware import _build_trace_data, _generate_constitution_receipt, sanna_observe


# =============================================================================
# HELPERS
# =============================================================================

@pytest.fixture
def keys(tmp_path):
    """Separate (private, public) key pairs per role."""
    return {
        role: generate_keypair(tmp_path / f"{role}_keys")
        for role in ("author", "receipt", "approver", "rotated_author")
    }


def _kid(pub) -> str:
    return compute_key_id(load_public_key(str(pub)))


def _policy() -> Constitution:
    return Constitution(
        schema_version="0.1.0",
        identity=AgentIdentity(agent_name="linkage-agent", domain="testing"),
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


def _write_policy(tmp_path, author_priv, name="policy.yaml", signing_version=2):
    signed = sign_constitution(
        _policy(), private_key_path=str(author_priv), signed_by="author@example.com",
        signing_version=signing_version,
    )
    path = tmp_path / name
    save_constitution(signed, path)
    return path


def _observed_receipt(tmp_path, path, receipt_priv, *, author_pub=None, name="receipt.json"):
    """Receipt from the middleware. With ``author_pub`` the runtime verifies
    the author signature (``signature_verified: true``); without it the
    runtime records ``signature_verified: false``."""
    kwargs = dict(constitution_path=str(path), private_key_path=str(receipt_priv))
    if author_pub is not None:
        kwargs.update(require_constitution_sig=True,
                      constitution_public_key_path=str(author_pub))
    else:
        kwargs.update(require_constitution_sig=False)

    @sanna_observe(**kwargs)
    def agent(query, context):
        return "The answer is grounded in context."

    receipt = agent(query="test?", context="Context about testing.").receipt
    out = tmp_path / name
    out.write_text(json.dumps(receipt, indent=2))
    return out, receipt


def _signed_receipt_with_ref(tmp_path, path, receipt_priv, const_ref, name):
    const = load_constitution(str(path))
    check_configs, custom_records = configure_checks(const)
    trace_data = _build_trace_data(
        correlation_id=f"linkage-{name}-001",
        query="What is the refund policy?",
        context="Physical products: 30-day returns.",
        output="Physical products can be returned within 30 days.",
    )
    receipt = _generate_constitution_receipt(
        trace_data,
        check_configs=check_configs,
        custom_records=custom_records,
        constitution_ref=const_ref,
        constitution_version=const.schema_version,
    )
    receipt = sign_receipt(receipt, str(receipt_priv))
    out = tmp_path / f"{name}_receipt.json"
    out.write_text(json.dumps(receipt, indent=2))
    return out


def _undeclared_receipt(tmp_path, path, receipt_priv):
    """Signed receipt whose constitution_ref is built directly from the
    constitution (signature value copied, no ``signature_verified``)."""
    ref = constitution_to_receipt_ref(load_constitution(str(path)))
    return _signed_receipt_with_ref(tmp_path, path, receipt_priv, ref, "undeclared")


def _null_declared_receipt(tmp_path, path, receipt_priv):
    """Signed receipt as the TS emitter writes it when no author key was
    available at runtime: ``signature_verified`` explicitly null."""
    ref = constitution_to_receipt_ref(load_constitution(str(path)))
    ref["signature_verified"] = None
    return _signed_receipt_with_ref(tmp_path, path, receipt_priv, ref, "null_declared")


def _policy_hash_only_receipt(tmp_path, path, receipt_priv):
    """Historical-shape receipt, as in the archived v1.2-v1.4 spec receipts:
    constitution_ref carries the policy hash, a v1 ``scheme`` and
    ``signature_verified: true`` but no author signature value/key_id."""
    ref = constitution_to_receipt_ref(load_constitution(str(path)))
    for name in ("signature", "key_id", "signed_by", "signed_at"):
        ref.pop(name, None)
    ref["scheme"] = "constitution_sig_v1"
    ref["signature_verified"] = True
    return _signed_receipt_with_ref(tmp_path, path, receipt_priv, ref, "historical")


def _bundle(tmp_path, receipt_path, const_path, receipt_pub, author_pub=None,
            approver_pub=None, name="bundle.zip"):
    out = tmp_path / name
    create_bundle(
        receipt_path=receipt_path,
        constitution_path=const_path,
        public_key_path=receipt_pub,
        output_path=out,
        constitution_public_key_path=author_pub,
        approver_public_key_path=approver_pub,
    )
    return out


def _check(result, name):
    matches = [c for c in result.checks if c.name == name]
    assert len(matches) == 1, [c.name for c in result.checks]
    return matches[0]


# =============================================================================
# Step 5: revision linkage classification
# =============================================================================

class TestRevisionLinkage:
    def test_runtime_verified_exact_revision(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys["author"][0])
        receipt_path, receipt = _observed_receipt(
            tmp_path, path, keys["receipt"][0], author_pub=keys["author"][1],
        )
        assert receipt["constitution_ref"]["signature_verified"] is True
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1], keys["author"][1])

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        chain = _check(result, "Provenance chain")
        assert chain.passed is True
        assert f"[{REVISION_LINKAGE_VERIFIED}]" in chain.detail
        assert "verified at runtime" in chain.detail
        assert result.revision_linkage == {
            "classification": REVISION_LINKAGE_VERIFIED,
            "exact_revision_reference": True,
            "author_signature_verified": True,
            "receipt_signature_verified": True,
            "author_key_id": _kid(keys["author"][1]),
            "runtime_signature_verification": "verified",
        }

    def test_runtime_unchecked_reference_is_reported_not_failed(self, tmp_path, keys):
        """A receipt that declares ``signature_verified: false`` keeps its
        existing passing verdict but is classified ``unchecked``."""
        path = _write_policy(tmp_path, keys["author"][0])
        receipt_path, receipt = _observed_receipt(tmp_path, path, keys["receipt"][0])
        assert receipt["constitution_ref"]["signature_verified"] is False
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1], keys["author"][1])

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        chain = _check(result, "Provenance chain")
        assert chain.passed is True
        assert f"[{REVISION_LINKAGE_UNCHECKED}]" in chain.detail
        assert "not verified at runtime" in chain.detail.lower()
        linkage = result.revision_linkage
        assert linkage["classification"] == REVISION_LINKAGE_UNCHECKED
        assert linkage["runtime_signature_verification"] == "unchecked"
        # The bundle itself still authenticated the exact revision.
        assert linkage["exact_revision_reference"] is True
        assert linkage["author_signature_verified"] is True
        assert linkage["receipt_signature_verified"] is True

    def test_copied_signature_without_declaration_is_not_runtime_verified(
        self, tmp_path, keys,
    ):
        path = _write_policy(tmp_path, keys["author"][0])
        receipt_path = _undeclared_receipt(tmp_path, path, keys["receipt"][0])
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1], keys["author"][1])

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        linkage = result.revision_linkage
        assert linkage["classification"] == REVISION_LINKAGE_VERIFIED
        assert linkage["runtime_signature_verification"] == "not_declared"
        detail = _check(result, "Provenance chain").detail
        assert "does not declare runtime verification" in detail

    def test_explicit_null_runtime_declaration_is_unchecked(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys["author"][0])
        receipt_path = _null_declared_receipt(tmp_path, path, keys["receipt"][0])
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1], keys["author"][1])

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        chain = _check(result, "Provenance chain")
        assert chain.passed is True
        assert "signature_verified=null" in chain.detail
        linkage = result.revision_linkage
        assert linkage["classification"] == REVISION_LINKAGE_UNCHECKED
        assert linkage["runtime_signature_verification"] == "unchecked"

    def test_v1_author_signature_is_historical_not_exact(self, tmp_path, keys):
        """A verified constitution_sig_v1 author signature does not cover the
        full governed revision: the exact-looking reference stays valid but is
        labelled as a historical author signature plus narrow policy hash."""
        path = _write_policy(tmp_path, keys["author"][0], signing_version=1)
        receipt_path, _ = _observed_receipt(
            tmp_path, path, keys["receipt"][0], author_pub=keys["author"][1],
        )
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1], keys["author"][1])

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        assert _check(result, "Constitution signature").passed is True
        chain = _check(result, "Provenance chain")
        assert chain.passed is True
        assert "historical author signature plus narrow policy hash" in chain.detail
        assert "constitution_sig_v1 author signature (verified)" in chain.detail
        linkage = result.revision_linkage
        assert linkage["classification"] == REVISION_LINKAGE_POLICY_HASH_ONLY
        assert linkage["exact_revision_reference"] is False
        assert linkage["author_signature_verified"] is True

    def test_exact_reference_without_author_authentication_is_not_verified(
        self, tmp_path, keys,
    ):
        """The author key is not bundled: the exact reference matches, but the
        linkage is never reported as authenticated."""
        path = _write_policy(tmp_path, keys["author"][0])
        receipt_path, _ = _observed_receipt(
            tmp_path, path, keys["receipt"][0], author_pub=keys["author"][1],
        )
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1])

        result = verify_bundle(out)
        assert result.valid is False
        assert _check(result, "Constitution signature").passed is False
        chain = _check(result, "Provenance chain")
        assert chain.passed is True
        assert REVISION_LINKAGE_VERIFIED not in chain.detail
        assert "NOT authenticated" in chain.detail
        linkage = result.revision_linkage
        assert linkage["classification"] == REVISION_LINKAGE_UNCHECKED
        assert linkage["author_signature_verified"] is False
        assert linkage["author_key_id"] is None
        assert linkage["receipt_signature_verified"] is True
        assert linkage["runtime_signature_verification"] == "verified"

    def test_historical_policy_hash_only_reference(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys["author"][0])
        receipt_path = _policy_hash_only_receipt(tmp_path, path, keys["receipt"][0])
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1], keys["author"][1])

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        chain = _check(result, "Provenance chain")
        assert chain.passed is True
        assert f"[{REVISION_LINKAGE_POLICY_HASH_ONLY}]" in chain.detail
        assert "NOT evidence of this exact" in chain.detail
        linkage = result.revision_linkage
        assert linkage["classification"] == REVISION_LINKAGE_POLICY_HASH_ONLY
        assert linkage["exact_revision_reference"] is False
        # The historical runtime declaration is reported, but it does not
        # upgrade a policy-hash-only reference to exact revision evidence.
        assert linkage["runtime_signature_verification"] == "verified"

    def test_historical_spec_bundle_keeps_verdict_with_narrow_label(self):
        bundle_path = Path("spec/fixtures/bundles/genuine.bundle.zip")
        if not bundle_path.exists():
            pytest.skip("spec submodule not initialized")
        result = verify_bundle(str(bundle_path))
        assert result.valid is True, result.errors
        assert _check(result, "Provenance chain").passed is True
        assert result.revision_linkage["classification"] == REVISION_LINKAGE_POLICY_HASH_ONLY

    def test_receipt_for_previous_revision_after_key_rotation(self, tmp_path, keys):
        """Operational key rotation: the policy is re-signed by a new author
        key after the receipt was issued. Same policy hash, different
        revision: strict verification fails step 5; lenient is unchanged."""
        path_a = _write_policy(tmp_path, keys["author"][0], name="policy_a.yaml")
        receipt_path, _ = _observed_receipt(
            tmp_path, path_a, keys["receipt"][0], author_pub=keys["author"][1],
        )
        path_b = _write_policy(tmp_path, keys["rotated_author"][0], name="policy_b.yaml")
        assert load_constitution(str(path_a)).policy_hash == \
            load_constitution(str(path_b)).policy_hash
        out = _bundle(tmp_path, receipt_path, path_b, keys["receipt"][1],
                      keys["rotated_author"][1])

        result = verify_bundle(out)
        assert result.valid is False
        assert _check(result, "Constitution signature").passed is True
        assert _check(result, "Receipt signature").passed is True
        chain = _check(result, "Provenance chain")
        assert chain.passed is False
        assert "different signed version" in chain.detail
        assert "Key ID mismatch" in chain.detail
        assert result.revision_linkage["classification"] == REVISION_LINKAGE_MISMATCH
        assert result.revision_linkage["exact_revision_reference"] is False

        lenient = verify_bundle(out, strict=False)
        assert lenient.valid is True
        assert lenient.revision_linkage["classification"] == REVISION_LINKAGE_MISMATCH


# =============================================================================
# Step 7: approver key shared with verified signer roles
# =============================================================================

def _approve(path, approver_priv, author_pub):
    approve_constitution(
        path, approver_priv, "approver@example.com", "VP Risk", "1",
        author_public_key_path=str(author_pub),
    )


class TestSharedApprovalKeys:
    def test_three_distinct_verified_keys(self, tmp_path, keys, capsys, monkeypatch):
        monkeypatch.delenv("SANNA_TRUSTED_KEY_IDS", raising=False)
        path = _write_policy(tmp_path, keys["author"][0])
        _approve(path, keys["approver"][0], keys["author"][1])
        receipt_path, _ = _observed_receipt(
            tmp_path, path, keys["receipt"][0], author_pub=keys["author"][1],
        )
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1],
                      keys["author"][1], keys["approver"][1])

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        detail = _check(result, "Approval verification").detail
        assert "three distinct keys" in detail
        assert "does not establish independent people or governance" in detail
        assert "NOT distinct" not in detail
        expected_evidence = {
            "status": "approved",
            "scope": APPROVAL_SCOPE_EXACT_REVISION,
            "approver_authentication": "verified",
            "approver_key_id": _kid(keys["approver"][1]),
            "shared_key_roles": [],
            "approver_key_distinct": True,
            # No anchor supplied: the approval is verified but not anchored.
            "approval_trust_anchored": False,
        }
        assert result.approval_evidence == expected_evidence

        # Machine JSON from the CLI carries both structured results.
        from sanna.cli import main_verify_bundle
        capsys.readouterr()
        with patch("sys.argv", ["sanna-verify-bundle", "--json", str(out)]):
            assert main_verify_bundle() == 0
        data = json.loads(capsys.readouterr().out)
        assert data["approval_evidence"] == expected_evidence
        assert data["revision_linkage"] == result.revision_linkage
        assert data["revision_linkage"]["classification"] == REVISION_LINKAGE_VERIFIED

    def test_approver_key_same_as_author(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys["author"][0])
        with pytest.warns(UserWarning, match="identical"):
            _approve(path, keys["author"][0], keys["author"][1])
        receipt_path, _ = _observed_receipt(
            tmp_path, path, keys["receipt"][0], author_pub=keys["author"][1],
        )
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1], keys["author"][1])

        anchor = {_kid(keys["receipt"][1]), _kid(keys["author"][1])}
        result = verify_bundle(out, trusted_key_ids=anchor)
        # Established semantics: an exact approval verified by a trusted key
        # passes; the flat trust set already holds the shared key.
        assert result.valid is True, result.errors
        approval = _check(result, "Approval verification")
        assert approval.passed is True
        assert "signature verified" in approval.detail
        assert "NOT distinct from the constitution author" in approval.detail
        assert "receipt signer" not in approval.detail
        evidence = result.approval_evidence
        assert evidence["approver_authentication"] == "verified"
        assert evidence["approver_key_id"] == _kid(keys["author"][1])
        assert evidence["shared_key_roles"] == ["constitution_author"]
        assert evidence["approver_key_distinct"] is False

    def test_single_key_for_author_receipt_and_approver(self, tmp_path, keys):
        author_priv, author_pub = keys["author"]
        path = _write_policy(tmp_path, author_priv)
        with pytest.warns(UserWarning, match="identical"):
            _approve(path, author_priv, author_pub)
        receipt_path, _ = _observed_receipt(tmp_path, path, author_priv, author_pub=author_pub)
        out = _bundle(tmp_path, receipt_path, path, author_pub)

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        detail = _check(result, "Approval verification").detail
        assert "NOT distinct from the constitution author and receipt signer" in detail
        assert result.approval_evidence["shared_key_roles"] == [
            "constitution_author", "receipt_signer",
        ]
        assert result.approval_evidence["approver_key_distinct"] is False

    def test_missing_approver_key_reports_unavailable(self, tmp_path, keys):
        """Compatibility contract: an exact approval without a bundled
        approver key still passes, with authentication reported unavailable."""
        path = _write_policy(tmp_path, keys["author"][0])
        _approve(path, keys["approver"][0], keys["author"][1])
        receipt_path, _ = _observed_receipt(
            tmp_path, path, keys["receipt"][0], author_pub=keys["author"][1],
        )
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1], keys["author"][1])

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        approval = _check(result, "Approval verification")
        assert approval.passed is True
        assert "approver authentication unavailable" in approval.detail
        assert "signature not verified" in approval.detail
        evidence = result.approval_evidence
        assert evidence["approver_authentication"] == "unavailable"
        assert evidence["approver_key_id"] is None
        assert evidence["approver_key_distinct"] is None
        assert evidence["approval_trust_anchored"] is False

    def _anchored_setup(self, tmp_path, keys, *, approver_key):
        """Ordinary bundle of an exactly approved policy; the optional
        approver public key is included or omitted at creation."""
        path = _write_policy(tmp_path, keys["author"][0])
        _approve(path, keys["approver"][0], keys["author"][1])
        receipt_path, _ = _observed_receipt(
            tmp_path, path, keys["receipt"][0], author_pub=keys["author"][1],
        )
        return _bundle(tmp_path, receipt_path, path, keys["receipt"][1],
                       keys["author"][1], keys["approver"][1] if approver_key else None)

    def test_strict_anchored_three_key_approval_is_trust_anchored(
        self, tmp_path, keys, capsys, monkeypatch,
    ):
        monkeypatch.delenv("SANNA_TRUSTED_KEY_IDS", raising=False)
        out = self._anchored_setup(tmp_path, keys, approver_key=True)
        anchor = {_kid(keys[r][1]) for r in ("receipt", "author", "approver")}

        result = verify_bundle(out, trusted_key_ids=anchor)
        assert result.valid is True, result.errors
        assert result.trust_anchored is True
        assert _check(result, "Approval verification").passed is True
        evidence = result.approval_evidence
        assert evidence["approver_authentication"] == "verified"
        assert evidence["approval_trust_anchored"] is True

        # Direct machine JSON from the CLI.
        from sanna.cli import main_verify_bundle
        anchor_file = tmp_path / "trusted_key_ids.txt"
        anchor_file.write_text("\n".join(sorted(anchor)) + "\n", encoding="utf-8")
        capsys.readouterr()
        with patch("sys.argv", ["sanna-verify-bundle", "--json",
                                "--trusted-key-ids", str(anchor_file), str(out)]):
            assert main_verify_bundle() == 0
        data = json.loads(capsys.readouterr().out)
        assert data["valid"] is True
        assert data["trust_anchored"] is True
        assert data["approval_evidence"]["approval_trust_anchored"] is True

    def test_strict_anchored_missing_approver_key_fails_step_7(
        self, tmp_path, keys, capsys, monkeypatch,
    ):
        monkeypatch.delenv("SANNA_TRUSTED_KEY_IDS", raising=False)
        out = self._anchored_setup(tmp_path, keys, approver_key=False)
        anchor = {_kid(keys[r][1]) for r in ("receipt", "author")}

        result = verify_bundle(out, trusted_key_ids=anchor)
        assert result.valid is False
        approval = _check(result, "Approval verification")
        assert approval.passed is False
        assert "approver public key for approver@example.com is missing" in approval.detail
        assert any("approver public key for approver@example.com" in e
                   for e in result.errors)
        evidence = result.approval_evidence
        assert evidence["approver_authentication"] == "unavailable"
        assert evidence["approval_trust_anchored"] is False
        # Every other step passes: the missing approver key is the only reason.
        assert all(c.passed for c in result.checks if c.name != "Approval verification")

        # Lenient inspection with the same anchor stays warning-only.
        lenient = verify_bundle(out, strict=False, trusted_key_ids=anchor)
        assert lenient.valid is True
        assert _check(lenient, "Approval verification").passed is True
        assert lenient.approval_evidence["approval_trust_anchored"] is False

        # Direct machine JSON from the CLI (strict by default).
        from sanna.cli import main_verify_bundle
        anchor_file = tmp_path / "trusted_key_ids.txt"
        anchor_file.write_text("\n".join(sorted(anchor)) + "\n", encoding="utf-8")
        capsys.readouterr()
        with patch("sys.argv", ["sanna-verify-bundle", "--json",
                                "--trusted-key-ids", str(anchor_file), str(out)]):
            assert main_verify_bundle() == 1
        data = json.loads(capsys.readouterr().out)
        assert data["valid"] is False
        assert data["approval_evidence"]["approver_authentication"] == "unavailable"
        assert data["approval_evidence"]["approval_trust_anchored"] is False
        step7 = [c for c in data["checks"] if c["name"] == "Approval verification"][0]
        assert step7["passed"] is False

    def test_no_approval_has_no_evidence(self, tmp_path, keys):
        path = _write_policy(tmp_path, keys["author"][0])
        receipt_path, _ = _observed_receipt(
            tmp_path, path, keys["receipt"][0], author_pub=keys["author"][1],
        )
        out = _bundle(tmp_path, receipt_path, path, keys["receipt"][1], keys["author"][1])

        result = verify_bundle(out)
        assert result.valid is True, result.errors
        assert _check(result, "Approval verification").passed is True
        assert result.approval_evidence is None
