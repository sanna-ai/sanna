"""Approval of an exact author-signed constitution revision.

New approval records bind ``content_hash`` to a domain-separated, versioned
digest of the exact author-signed revision: every effective policy section,
provenance metadata and the author signature block, excluding only the
approval block. The narrow protocol ``policy_hash`` and the pinned schemas
are unchanged.

Legacy records whose ``content_hash`` equals the older core-policy hash stay
loadable and inspectable, but every verifier reports their limited scope and
none of them treats such a record as approval of the current revision.

All fixtures are benign local data (temp files, freshly generated keys).
"""

import json
import zipfile
from dataclasses import replace

import pytest
import yaml

from sanna.constitution import (
    APPROVAL_BINDING_REVISION_V1,
    APPROVAL_SCOPE_EXACT_REVISION,
    APPROVAL_SCOPE_LEGACY_CORE_POLICY,
    APPROVAL_SCOPE_UNBOUND,
    ApprovalChain,
    ApprovalRecord,
    _approval_record_to_signable_dict,
    _constitution_to_signable_dict_v2,
    approve_constitution,
    classify_approval_binding,
    compute_approval_revision_hash,
    compute_constitution_hash,
    compute_content_hash,
    compute_legacy_approval_hash,
    constitution_to_receipt_ref,
    load_constitution,
    parse_constitution,
    save_constitution,
    sign_constitution,
    validate_against_schema,
)
from sanna.crypto import generate_keypair, load_private_key, sign_bytes
from sanna.hashing import canonical_json_bytes


# =============================================================================
# FIXTURES
# =============================================================================

def _policy_data() -> dict:
    """Signed-policy fixture with CLI/API permissions and composition."""
    return {
        "sanna_constitution": "1.1",
        "version": "1.1",
        "identity": {"agent_name": "revision-agent", "domain": "testing"},
        "provenance": {
            "authored_by": "author@example.com",
            "approved_by": ["lead@example.com"],
            "approval_date": "2026-01-15",
            "approval_method": "manual-sign-off",
        },
        "boundaries": [
            {"id": "B001", "description": "Stay in scope", "category": "scope",
             "severity": "high"},
        ],
        "invariants": [
            {"id": "INV_NO_FABRICATION", "rule": "No fabrication", "enforcement": "halt"},
        ],
        "authority_boundaries": {
            "cannot_execute": ["delete_records"],
            "must_escalate": [],
            "can_execute": ["read_records"],
        },
        "composition": {"escalation_visibility": "visible"},
        "cli_permissions": {
            "mode": "strict",
            "justification_required": True,
            "commands": [
                {"id": "cli-001", "binary": "git", "authority": "can_execute",
                 "argv_pattern": "status *"},
            ],
            "invariants": [],
        },
        "api_permissions": {
            "mode": "strict",
            "justification_required": True,
            "endpoints": [
                {"id": "api-001", "url_pattern": "https://api.example.com/v1/*",
                 "authority": "can_execute", "methods": ["GET"]},
            ],
            "invariants": [],
        },
    }


# Sections the v1 signed form does not cover; a v1 signature must not be
# created over a policy that carries them.
_V1_UNCOVERED_SECTIONS = ("composition", "cli_permissions", "api_permissions")


def _v1_policy_data() -> dict:
    """Basic typed policy that is fully representable under constitution_sig_v1
    (no CLI/API permissions or composition)."""
    data = _policy_data()
    for key in _V1_UNCOVERED_SECTIONS:
        data.pop(key)
    return data


def _sign_v1(author_priv):
    """Fresh v1 signature via the normal signing API over a v1-representable policy."""
    authored = parse_constitution(_v1_policy_data())
    assert all(getattr(authored, key) is None for key in _V1_UNCOVERED_SECTIONS)
    return sign_constitution(authored, private_key_path=str(author_priv), signing_version=1)


def _edit_cli(data):
    data["cli_permissions"]["commands"][0]["authority"] = "cannot_execute"


def _edit_api(data):
    data["api_permissions"]["endpoints"][0]["methods"] = ["GET", "DELETE"]


def _edit_composition(data):
    data["composition"]["escalation_visibility"] = "suppressed"


def _edit_document_version(data):
    data["version"] = "1.2"


def _edit_provenance(data):
    data["provenance"]["approved_by"] = ["someone-else@example.com"]


# Ordinary edits that the narrow protocol policy_hash does NOT cover.
_ORDINARY_EDITS = [
    ("cli-permissions", _edit_cli),
    ("api-permissions", _edit_api),
    ("composition", _edit_composition),
    ("document-version", _edit_document_version),
    ("provenance-metadata", _edit_provenance),
]


@pytest.fixture
def keys(tmp_path):
    author_priv, author_pub = generate_keypair(tmp_path / "author")
    other_priv, other_pub = generate_keypair(tmp_path / "other_author")
    approver_priv, approver_pub = generate_keypair(tmp_path / "approver")
    return {
        "author_priv": author_priv, "author_pub": author_pub,
        "other_priv": other_priv, "other_pub": other_pub,
        "approver_priv": approver_priv, "approver_pub": approver_pub,
    }


def _write_signed(path, data, priv, signed_by="author@example.com"):
    signed = sign_constitution(
        parse_constitution(data), private_key_path=str(priv), signed_by=signed_by,
    )
    save_constitution(signed, path)
    return signed


def _approve(path, keys, version="1"):
    return approve_constitution(
        path, keys["approver_priv"], "approver@example.com", "VP Risk", version,
        author_public_key_path=str(keys["author_pub"]),
    )


def _copy_approval(src_path, dst_path):
    """Copy the approval block of one file into another (stale copy)."""
    approval = load_constitution(src_path).approval
    target = load_constitution(dst_path)
    save_constitution(replace(target, approval=approval), dst_path)


def _legacy_record(constitution, approver_priv) -> ApprovalRecord:
    """A pre-repair approval record: content_hash == core policy hash."""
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


def _exact_record(constitution, approver_priv) -> ApprovalRecord:
    """An approver-signed record carrying the revision digest, built by hand
    (bypassing approve_constitution's author-authentication guard)."""
    rec = ApprovalRecord(
        status="approved",
        approver_id="approver@example.com",
        approver_role="VP Risk",
        approved_at="2026-01-21T00:00:00+00:00",
        approval_signature="",
        constitution_version="1",
        content_hash=compute_approval_revision_hash(constitution),
    )
    data = canonical_json_bytes(_approval_record_to_signable_dict(rec))
    rec.approval_signature = sign_bytes(data, load_private_key(str(approver_priv)))
    return rec


def _rewrite_bundle_with_extra_key(bundle_path, extra_pub, out_path):
    """Copy a bundle, adding one extra public key file (benign local zip)."""
    from sanna.crypto import compute_key_id, load_public_key
    kid = compute_key_id(load_public_key(str(extra_pub)))
    with zipfile.ZipFile(bundle_path) as src, zipfile.ZipFile(out_path, "w") as dst:
        for name in src.namelist():
            dst.writestr(name, src.read(name))
        dst.writestr(f"public_keys/{kid}.pub", extra_pub.read_text())
    return out_path


def _write_legacy_approved(path, keys, priv_key="author_priv"):
    signed = _write_signed(path, _policy_data(), keys[priv_key])
    rec = _legacy_record(signed, keys["approver_priv"])
    save_constitution(replace(signed, approval=ApprovalChain(records=[rec])), path)
    return rec


def _receipt_for(path) -> dict:
    return {"constitution_ref": constitution_to_receipt_ref(load_constitution(path))}


# =============================================================================
# Digest: domain-separated, versioned, exact revision
# =============================================================================

class TestRevisionDigest:
    def test_digest_is_64_hex_and_distinct_from_policy_hash(self, keys):
        signed = sign_constitution(
            parse_constitution(_policy_data()), private_key_path=str(keys["author_priv"]),
        )
        digest = compute_approval_revision_hash(signed)
        assert len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
        assert digest != signed.policy_hash
        assert digest != compute_constitution_hash(signed)
        assert compute_legacy_approval_hash(signed) == compute_constitution_hash(signed)

    def test_public_content_hash_keeps_prior_semantics(self, keys):
        """compute_content_hash stays the documented core hash; new approvals
        use compute_approval_revision_hash explicitly."""
        signed = sign_constitution(
            parse_constitution(_policy_data()), private_key_path=str(keys["author_priv"]),
        )
        assert compute_content_hash(signed) == compute_constitution_hash(signed)
        assert compute_content_hash(signed) != compute_approval_revision_hash(signed)

    def test_digest_is_domain_separated(self, keys):
        """Not a bare hash of the revision material: the versioned domain tag
        is part of the hashed input."""
        import hashlib
        signed = sign_constitution(
            parse_constitution(_policy_data()), private_key_path=str(keys["author_priv"]),
        )
        material = _constitution_to_signable_dict_v2(signed)
        material["provenance"]["signature"]["value"] = signed.provenance.signature.value
        bare = hashlib.sha256(canonical_json_bytes(material)).hexdigest()
        assert compute_approval_revision_hash(signed) != bare
        assert APPROVAL_BINDING_REVISION_V1.endswith(".v1")

    def test_digest_excludes_approval_block(self, keys):
        signed = sign_constitution(
            parse_constitution(_policy_data()), private_key_path=str(keys["author_priv"]),
        )
        rec = _legacy_record(signed, keys["approver_priv"])
        with_approval = replace(signed, approval=ApprovalChain(records=[rec]))
        assert compute_approval_revision_hash(with_approval) == compute_approval_revision_hash(signed)

    @pytest.mark.parametrize("edit", [e[1] for e in _ORDINARY_EDITS],
                             ids=[e[0] for e in _ORDINARY_EDITS])
    def test_ordinary_edits_change_digest_not_policy_hash(self, keys, edit):
        base = parse_constitution(_policy_data())
        data = _policy_data()
        edit(data)
        edited = parse_constitution(data)
        # The narrow protocol policy_hash is deliberately unchanged...
        assert compute_constitution_hash(edited) == compute_constitution_hash(base)
        # ...but the approval revision digest is not.
        assert compute_approval_revision_hash(edited) != compute_approval_revision_hash(base)

    def test_resign_and_authority_change_change_digest(self, keys):
        authored = parse_constitution(_policy_data())
        first = sign_constitution(authored, private_key_path=str(keys["author_priv"]))
        resigned = sign_constitution(authored, private_key_path=str(keys["author_priv"]))
        other = sign_constitution(authored, private_key_path=str(keys["other_priv"]))
        hash_only = sign_constitution(authored)
        digests = {compute_approval_revision_hash(c) for c in (first, resigned, other, hash_only)}
        assert len(digests) == 4
        assert len({c.policy_hash for c in (first, resigned, other, hash_only)}) == 1


# =============================================================================
# SDK: approve binds the exact revision; schemas and policy_hash preserved
# =============================================================================

class TestApproveBindsExactRevision:
    @pytest.mark.parametrize("suffix", [".yaml", ".json"])
    def test_new_approval_binds_exact_revision(self, tmp_path, keys, suffix):
        path = tmp_path / f"c{suffix}"
        signed = _write_signed(path, _policy_data(), keys["author_priv"])
        record = _approve(path, keys)

        loaded = load_constitution(path, validate=True)
        assert loaded.policy_hash == signed.policy_hash == compute_constitution_hash(signed)
        assert record.content_hash == compute_approval_revision_hash(loaded)
        assert record.content_hash != loaded.policy_hash

        binding = classify_approval_binding(loaded)
        assert binding.scope == APPROVAL_SCOPE_EXACT_REVISION
        assert binding.binds_current_revision is True
        assert binding.is_legacy is False

        text = path.read_text()
        raw = json.loads(text) if suffix == ".json" else yaml.safe_load(text)
        assert validate_against_schema(raw) == []

    def test_receipt_ref_reports_exact_approval(self, tmp_path, keys):
        from sanna.verify import load_schema
        import jsonschema
        path = tmp_path / "c.yaml"
        _write_signed(path, _policy_data(), keys["author_priv"])
        record = _approve(path, keys)
        ref = constitution_to_receipt_ref(load_constitution(path))
        assert ref["constitution_approval"]["status"] == "approved"
        assert ref["constitution_approval"]["content_hash"] == record.content_hash
        ref_schema = load_schema()["properties"]["constitution_ref"]
        jsonschema.validate(ref, ref_schema)

    def test_verify_chain_passes_for_exact_revision(self, tmp_path, keys):
        from sanna.verify import verify_constitution_chain
        path = tmp_path / "c.yaml"
        _write_signed(path, _policy_data(), keys["author_priv"])
        _approve(path, keys)
        errors, warnings = verify_constitution_chain(
            _receipt_for(path), str(path), str(keys["author_pub"]),
            approver_public_key_path=str(keys["approver_pub"]),
        )
        assert errors == []
        assert not any("legacy" in w.lower() for w in warnings)


# =============================================================================
# Stale copied approvals and fresh re-approval
# =============================================================================

def _stale_scenarios():
    """(id, builder) — builder(tmp_path, keys) -> path of a revision B that
    carries an approval copied from approved revision A."""
    def edited(edit):
        def build(tmp_path, keys):
            a = tmp_path / "a.yaml"
            _write_signed(a, _policy_data(), keys["author_priv"])
            _approve(a, keys)
            data = _policy_data()
            edit(data)
            b = tmp_path / "b.yaml"
            _write_signed(b, data, keys["author_priv"])
            _copy_approval(a, b)
            return b
        return build

    def resigned_same_author(tmp_path, keys):
        a = tmp_path / "a.yaml"
        _write_signed(a, _policy_data(), keys["author_priv"])
        _approve(a, keys)
        b = tmp_path / "b.yaml"
        _write_signed(b, _policy_data(), keys["author_priv"])
        _copy_approval(a, b)
        return b

    def authority_change(tmp_path, keys):
        a = tmp_path / "a.yaml"
        _write_signed(a, _policy_data(), keys["author_priv"])
        _approve(a, keys)
        b = tmp_path / "b.yaml"
        _write_signed(b, _policy_data(), keys["other_priv"], signed_by="other@example.com")
        _copy_approval(a, b)
        return b

    scenarios = [(name, edited(fn)) for name, fn in _ORDINARY_EDITS]
    scenarios.append(("resign-same-author", resigned_same_author))
    scenarios.append(("authority-change", authority_change))
    return scenarios


_STALE = _stale_scenarios()


class TestStaleCopiedApproval:
    @pytest.fixture(params=[s[1] for s in _STALE], ids=[s[0] for s in _STALE])
    def stale_path(self, request, tmp_path, keys):
        return request.param(tmp_path, keys)

    def test_classified_unbound(self, stale_path):
        loaded = load_constitution(stale_path, validate=True)
        binding = classify_approval_binding(loaded)
        assert binding.scope == APPROVAL_SCOPE_UNBOUND
        assert binding.binds_current_revision is False

    def test_receipt_ref_does_not_claim_approval(self, stale_path):
        ref = constitution_to_receipt_ref(load_constitution(stale_path))
        assert ref["constitution_approval"] == {"status": "unapproved"}

    def test_verify_chain_rejects(self, stale_path, keys):
        from sanna.verify import _verify_approval_chain
        loaded = load_constitution(stale_path)
        errors, _ = _verify_approval_chain(
            {"constitution_ref": {}}, loaded, str(keys["approver_pub"]),
        )
        assert any("does not bind" in e and "re-approval" in e for e in errors), errors

    def test_bundle_approval_check_fails(self, stale_path, keys, tmp_path):
        from sanna.bundle import _verify_approval_in_bundle
        keys_dir = tmp_path / "bundle_keys"
        keys_dir.mkdir()
        (keys_dir / "approver.pub").write_text(keys["approver_pub"].read_text())
        check = _verify_approval_in_bundle(load_constitution(stale_path), keys_dir)
        assert check.passed is False
        assert "does not bind" in check.detail

    def test_fresh_approval_rebinds(self, stale_path, keys):
        from sanna.verify import _verify_approval_chain
        before = load_constitution(stale_path).approval.current
        loaded_author_pub = (
            keys["other_pub"]
            if load_constitution(stale_path).provenance.signature.signed_by == "other@example.com"
            else keys["author_pub"]
        )
        record = approve_constitution(
            stale_path, keys["approver_priv"], "approver@example.com", "VP Risk", "2",
            author_public_key_path=str(loaded_author_pub),
        )
        assert record.previous_version_hash == before.content_hash
        assert record.content_hash != before.content_hash
        loaded = load_constitution(stale_path, validate=True)
        assert classify_approval_binding(loaded).scope == APPROVAL_SCOPE_EXACT_REVISION
        errors, _ = _verify_approval_chain(
            _receipt_for(stale_path), loaded, str(keys["approver_pub"]),
        )
        assert errors == []
        assert constitution_to_receipt_ref(loaded)["constitution_approval"]["status"] == "approved"


class TestBundleRevisionBinding:
    def _receipt(self, const_path, priv, tmp_path):
        from sanna.middleware import sanna_observe

        @sanna_observe(require_constitution_sig=False, constitution_path=str(const_path),
                       private_key_path=str(priv))
        def agent(query, context):
            return "The answer is grounded in context."

        result = agent(query="test?", context="Context about testing.")
        receipt_path = tmp_path / "receipt.json"
        receipt_path.write_text(json.dumps(result.receipt))
        return receipt_path, result.receipt

    def _bundle(self, tmp_path, const_path, keys, author_pub_key="author_pub",
                author_priv_key="author_priv"):
        from sanna.bundle import create_bundle
        receipt_path, receipt = self._receipt(const_path, keys[author_priv_key], tmp_path)
        out = tmp_path / "bundle.zip"
        create_bundle(
            receipt_path=receipt_path, constitution_path=const_path,
            public_key_path=keys[author_pub_key], output_path=out,
            approver_public_key_path=keys["approver_pub"],
        )
        with zipfile.ZipFile(out) as zf:
            metadata = json.loads(zf.read("metadata.json"))
        return out, receipt, metadata

    def test_exact_revision_bundle_verifies(self, tmp_path, keys):
        from sanna.bundle import verify_bundle
        path = tmp_path / "c.yaml"
        _write_signed(path, _policy_data(), keys["author_priv"])
        _approve(path, keys)
        out, receipt, metadata = self._bundle(tmp_path, path, keys)
        assert receipt["constitution_ref"]["constitution_approval"]["status"] == "approved"
        gs = metadata["governance_summary"]
        assert gs["constitution_approval_verified"] is True
        assert gs["constitution_approval_scope"] == APPROVAL_SCOPE_EXACT_REVISION
        result = verify_bundle(out)
        assert result.valid is True, result.errors
        check = [c for c in result.checks if c.name == "Approval verification"][0]
        assert check.passed and "exact revision" in check.detail

    def test_resigned_bundle_with_copied_approval_fails(self, tmp_path, keys):
        from sanna.bundle import verify_bundle
        a = tmp_path / "a.yaml"
        _write_signed(a, _policy_data(), keys["author_priv"])
        _approve(a, keys)
        b = tmp_path / "b.yaml"
        _write_signed(b, _policy_data(), keys["other_priv"], signed_by="other@example.com")
        _copy_approval(a, b)
        out, receipt, metadata = self._bundle(
            tmp_path, b, keys, author_pub_key="other_pub", author_priv_key="other_priv",
        )
        assert receipt["constitution_ref"]["constitution_approval"] == {"status": "unapproved"}
        gs = metadata["governance_summary"]
        assert gs["constitution_approval_verified"] is False
        assert gs["constitution_approval_scope"] == APPROVAL_SCOPE_UNBOUND
        assert "constitution_approved_by" not in gs
        result = verify_bundle(out)
        assert result.valid is False
        check = [c for c in result.checks if c.name == "Approval verification"][0]
        assert check.passed is False

    def test_legacy_bundle_reports_limited_scope(self, tmp_path, keys):
        from sanna.bundle import verify_bundle
        path = tmp_path / "legacy.yaml"
        _write_legacy_approved(path, keys)
        out, receipt, metadata = self._bundle(tmp_path, path, keys)
        assert receipt["constitution_ref"]["constitution_approval"] == {"status": "unapproved"}
        gs = metadata["governance_summary"]
        assert gs["constitution_approval_verified"] is False
        assert gs["constitution_approval_scope"] == APPROVAL_SCOPE_LEGACY_CORE_POLICY
        assert "constitution_approved_by" not in gs
        result = verify_bundle(out)
        check = [c for c in result.checks if c.name == "Approval verification"][0]
        assert "legacy" in check.detail.lower()
        assert "not an approval of this exact revision" in check.detail.lower()
        assert "exact revision, signature verified" not in check.detail.lower()


# =============================================================================
# Legacy approvals: safe inspection, limited scope, never full approval
# =============================================================================

class TestLegacyApproval:
    def test_legacy_record_loads_and_is_inspectable(self, tmp_path, keys):
        path = tmp_path / "legacy.yaml"
        rec = _write_legacy_approved(path, keys)
        loaded = load_constitution(path, validate=True)
        assert loaded.approval.current == rec
        assert loaded.approval.is_approved  # raw record status, unchanged
        binding = classify_approval_binding(loaded)
        assert binding.scope == APPROVAL_SCOPE_LEGACY_CORE_POLICY
        assert binding.is_legacy is True
        assert binding.binds_current_revision is False
        assert binding.recorded_hash == loaded.policy_hash
        assert "legacy" in binding.describe().lower()

    def test_legacy_verify_chain_warns_without_full_approval(self, tmp_path, keys):
        from sanna.verify import verify_constitution_chain
        path = tmp_path / "legacy.yaml"
        _write_legacy_approved(path, keys)
        errors, warnings = verify_constitution_chain(
            _receipt_for(path), str(path), str(keys["author_pub"]),
            approver_public_key_path=str(keys["approver_pub"]),
        )
        assert errors == []
        assert any("legacy" in w.lower() and "not an approval of this exact" in w.lower()
                   for w in warnings), warnings

    def test_legacy_approval_signature_still_checked(self, tmp_path, keys):
        from sanna.verify import _verify_approval_chain
        path = tmp_path / "legacy.yaml"
        _write_legacy_approved(path, keys)
        errors, _ = _verify_approval_chain(
            {"constitution_ref": {}}, load_constitution(path), str(keys["other_pub"]),
        )
        assert any("approval signature" in e.lower() for e in errors)

    def test_legacy_receipt_from_before_repair_still_cross_checks(self, tmp_path, keys):
        """A receipt minted before the repair copied the legacy record as
        'approved'; it stays consistent (no error), only the scope warning."""
        from sanna.verify import _verify_approval_chain
        path = tmp_path / "legacy.yaml"
        rec = _write_legacy_approved(path, keys)
        old_receipt = {"constitution_ref": {"constitution_approval": {
            "status": rec.status, "approver_id": rec.approver_id,
            "approver_role": rec.approver_role, "approved_at": rec.approved_at,
            "constitution_version": rec.constitution_version,
            "content_hash": rec.content_hash,
        }}}
        errors, warnings = _verify_approval_chain(old_receipt, load_constitution(path))
        assert errors == []
        assert any("legacy" in w.lower() for w in warnings)

    def test_legacy_approval_survives_authority_change_only_as_legacy(self, tmp_path, keys):
        """The core hash ignores provenance, so a legacy record still matches
        after a re-sign by a different key — it must never count as approval."""
        path = tmp_path / "legacy.yaml"
        rec = _write_legacy_approved(path, keys)
        resigned = sign_constitution(
            load_constitution(path), private_key_path=str(keys["other_priv"]),
            signed_by="other@example.com",
        )
        save_constitution(resigned, path)
        loaded = load_constitution(path)
        assert loaded.approval.current == rec
        binding = classify_approval_binding(loaded)
        assert binding.scope == APPROVAL_SCOPE_LEGACY_CORE_POLICY
        assert binding.binds_current_revision is False
        assert constitution_to_receipt_ref(loaded)["constitution_approval"] == {"status": "unapproved"}

    def test_reapproving_legacy_upgrades_binding(self, tmp_path, keys):
        path = tmp_path / "legacy.yaml"
        rec = _write_legacy_approved(path, keys)
        new = _approve(path, keys, version="1.0")
        assert new.previous_version_hash == rec.content_hash
        loaded = load_constitution(path, validate=True)
        assert classify_approval_binding(loaded).scope == APPROVAL_SCOPE_EXACT_REVISION


# =============================================================================
# CLI sign / hash / approve
# =============================================================================

class TestCliSignApprove:
    def test_cli_resign_invalidates_and_cli_approve_rebinds(self, tmp_path, keys, monkeypatch, capsys):
        from sanna.cli import approve_constitution_cmd, main_sign_constitution
        path = tmp_path / "c.yaml"
        _write_signed(path, _policy_data(), keys["author_priv"])
        _approve(path, keys)
        assert classify_approval_binding(load_constitution(path)).binds_current_revision

        # Re-sign via CLI with a different authority key.
        monkeypatch.setattr("sys.argv", [
            "sanna-sign-constitution", str(path),
            "--private-key", str(keys["other_priv"]), "--signed-by", "other@example.com",
        ])
        assert main_sign_constitution() == 0
        err = capsys.readouterr().err
        assert "no longer binds" in err and "re-approve" in err.lower()

        resigned = load_constitution(path)
        assert resigned.approval is not None  # kept for inspection
        assert classify_approval_binding(resigned).scope == APPROVAL_SCOPE_UNBOUND
        assert constitution_to_receipt_ref(resigned)["constitution_approval"] == {"status": "unapproved"}

        # Fresh CLI approval against the new authority key binds the new revision.
        monkeypatch.setattr("sys.argv", [
            "sanna-approve-constitution", str(path),
            "--approver-key", str(keys["approver_priv"]),
            "--approver-id", "approver@example.com", "--approver-role", "VP Risk",
            "--version", "2", "--author-public-key", str(keys["other_pub"]),
            "--non-interactive",
        ])
        assert approve_constitution_cmd() == 0
        out = capsys.readouterr().out
        assert APPROVAL_BINDING_REVISION_V1 in out
        reapproved = load_constitution(path, validate=True)
        assert classify_approval_binding(reapproved).scope == APPROVAL_SCOPE_EXACT_REVISION

    def test_cli_approve_rejects_wrong_author_key_after_authority_change(
        self, tmp_path, keys, monkeypatch,
    ):
        from sanna.cli import approve_constitution_cmd
        path = tmp_path / "c.yaml"
        _write_signed(path, _policy_data(), keys["other_priv"])
        monkeypatch.setattr("sys.argv", [
            "sanna-approve-constitution", str(path),
            "--approver-key", str(keys["approver_priv"]),
            "--approver-id", "approver@example.com", "--approver-role", "VP Risk",
            "--version", "1", "--author-public-key", str(keys["author_pub"]),
            "--non-interactive",
        ])
        assert approve_constitution_cmd() == 1
        assert load_constitution(path).approval is None

    def test_cli_hash_only_strips_signature_and_warns(self, tmp_path, keys, monkeypatch, capsys):
        from sanna.cli import main_hash_constitution
        path = tmp_path / "c.yaml"
        _write_signed(path, _policy_data(), keys["author_priv"])
        _approve(path, keys)
        monkeypatch.setattr("sys.argv", ["sanna-hash-constitution", str(path)])
        assert main_hash_constitution() == 0
        assert "no longer binds" in capsys.readouterr().err
        assert classify_approval_binding(load_constitution(path)).scope == APPROVAL_SCOPE_UNBOUND

    def test_cli_verify_only_reports_scope(self, tmp_path, keys, monkeypatch, capsys):
        from sanna.cli import main_sign_constitution
        path = tmp_path / "legacy.yaml"
        _write_legacy_approved(path, keys)
        monkeypatch.setattr("sys.argv", ["sanna-sign-constitution", str(path), "--verify-only"])
        assert main_sign_constitution() == 0
        out = capsys.readouterr().out
        assert APPROVAL_SCOPE_LEGACY_CORE_POLICY in out


# =============================================================================
# MCP tool
# =============================================================================

class TestMcpRevisionBinding:
    @pytest.fixture(autouse=True)
    def _need_mcp(self):
        pytest.importorskip("mcp", reason="mcp extra not installed")

    def _check(self, path, keys, author_pub="author_pub"):
        from sanna.mcp.server import sanna_check_constitution_approval
        return json.loads(sanna_check_constitution_approval(
            constitution_path=str(path),
            author_public_key_path=str(keys[author_pub]),
            approver_public_key_path=str(keys["approver_pub"]),
        ))

    def test_exact_revision_approved(self, tmp_path, keys):
        path = tmp_path / "c.yaml"
        _write_signed(path, _policy_data(), keys["author_priv"])
        _approve(path, keys)
        result = self._check(path, keys)
        assert result["approved"] is True
        assert result["approval_scope"] == APPROVAL_SCOPE_EXACT_REVISION
        assert result["approval_binding"] == APPROVAL_BINDING_REVISION_V1
        assert result["content_hash_valid"] is True

    @pytest.mark.parametrize("builder", [s[1] for s in _STALE], ids=[s[0] for s in _STALE])
    def test_stale_copied_approval_not_approved(self, tmp_path, keys, builder):
        path = builder(tmp_path, keys)
        signer = load_constitution(path).provenance.signature.signed_by
        result = self._check(
            path, keys, author_pub="other_pub" if signer == "other@example.com" else "author_pub",
        )
        assert result["approved"] is False
        assert result["approval_scope"] == APPROVAL_SCOPE_UNBOUND
        assert result["content_hash_valid"] is False

    def test_legacy_not_approved_but_inspectable(self, tmp_path, keys):
        path = tmp_path / "legacy.yaml"
        rec = _write_legacy_approved(path, keys)
        result = self._check(path, keys)
        assert result["approved"] is False
        assert result["approval_scope"] == APPROVAL_SCOPE_LEGACY_CORE_POLICY
        assert result["content_hash_valid"] is False
        assert "legacy" in result["reason"].lower()
        legacy = result["legacy_approval"]
        assert legacy["approver_id"] == rec.approver_id
        assert legacy["core_policy_hash_valid"] is True
        assert "cli_permissions" in legacy["not_covered"]
        assert result["approval_signature"]["verified"] is True

    def test_legacy_with_wrong_approver_key_not_approved(self, tmp_path, keys):
        from sanna.mcp.server import sanna_check_constitution_approval
        path = tmp_path / "legacy.yaml"
        _write_legacy_approved(path, keys)
        result = json.loads(sanna_check_constitution_approval(
            constitution_path=str(path),
            author_public_key_path=str(keys["author_pub"]),
            approver_public_key_path=str(keys["other_pub"]),
        ))
        assert result["approved"] is False
        assert result["approval_scope"] == APPROVAL_SCOPE_LEGACY_CORE_POLICY
        assert result["approval_signature"]["verified"] is False

    def test_v1_revision_with_exact_digest_not_approved(self, tmp_path, keys):
        path = tmp_path / "v1.yaml"
        signed = _sign_v1(keys["author_priv"])
        rec = _exact_record(signed, keys["approver_priv"])
        save_constitution(replace(signed, approval=ApprovalChain(records=[rec])), path)
        result = self._check(path, keys)
        assert result["approved"] is False
        assert result["approval_scope"] == APPROVAL_SCOPE_UNBOUND
        assert result["author_signature"]["verified"] is True


# =============================================================================
# Approver key: real Ed25519 confirmation before any positive summary
# =============================================================================

def _signed_receipt(const_path, priv, tmp_path):
    from sanna.middleware import sanna_observe

    @sanna_observe(require_constitution_sig=False, constitution_path=str(const_path),
                   private_key_path=str(priv))
    def agent(query, context):
        return "The answer is grounded in context."

    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(agent(query="test?", context="Context.").receipt))
    return receipt_path


def _metadata(bundle_path):
    with zipfile.ZipFile(bundle_path) as zf:
        return json.loads(zf.read("metadata.json"))


def _approval_check(result):
    return [c for c in result.checks if c.name == "Approval verification"][0]


class TestApproverKeyConfirmation:
    def _approved(self, tmp_path, keys):
        path = tmp_path / "c.yaml"
        _write_signed(path, _policy_data(), keys["author_priv"])
        _approve(path, keys)
        return path, _signed_receipt(path, keys["author_priv"], tmp_path)

    def test_create_bundle_rejects_mismatched_approver_key(self, tmp_path, keys):
        from sanna.bundle import create_bundle
        path, receipt_path = self._approved(tmp_path, keys)
        out = tmp_path / "bad.zip"
        with pytest.raises(ValueError, match="does not verify"):
            create_bundle(
                receipt_path=receipt_path, constitution_path=path,
                public_key_path=keys["author_pub"], output_path=out,
                approver_public_key_path=keys["other_pub"],
            )
        assert not out.exists()

    def test_missing_approver_key_is_unverified_not_positive(self, tmp_path, keys):
        from sanna.bundle import create_bundle, verify_bundle
        path, receipt_path = self._approved(tmp_path, keys)
        out = tmp_path / "nokey.zip"
        create_bundle(
            receipt_path=receipt_path, constitution_path=path,
            public_key_path=keys["author_pub"], output_path=out,
        )
        assert _metadata(out)["governance_summary"]["constitution_approval_verified"] is False
        result = verify_bundle(out)
        assert result.valid is True
        check = _approval_check(result)
        assert check.passed is True
        assert "not verified" in check.detail.lower()
        assert "signature verified" not in check.detail.lower()

    def test_valid_approver_key_is_positive(self, tmp_path, keys):
        from sanna.bundle import create_bundle, verify_bundle
        path, receipt_path = self._approved(tmp_path, keys)
        out = tmp_path / "ok.zip"
        create_bundle(
            receipt_path=receipt_path, constitution_path=path,
            public_key_path=keys["author_pub"], output_path=out,
            approver_public_key_path=keys["approver_pub"],
        )
        assert _metadata(out)["governance_summary"]["constitution_approval_verified"] is True
        assert "signature verified" in _approval_check(verify_bundle(out)).detail.lower()

    def test_verify_bundle_fails_with_mismatched_bundled_approver_key(self, tmp_path, keys):
        from sanna.bundle import create_bundle, verify_bundle
        path, receipt_path = self._approved(tmp_path, keys)
        base = tmp_path / "base.zip"
        create_bundle(
            receipt_path=receipt_path, constitution_path=path,
            public_key_path=keys["author_pub"], output_path=base,
        )
        wrong = _rewrite_bundle_with_extra_key(base, keys["other_pub"], tmp_path / "wrong.zip")
        result = verify_bundle(wrong)
        check = _approval_check(result)
        assert check.passed is False
        assert "does not verify" in check.detail
        assert result.valid is False

    def test_legacy_mismatched_approver_key_fails(self, tmp_path, keys):
        from sanna.bundle import create_bundle, verify_bundle
        path = tmp_path / "legacy.yaml"
        _write_legacy_approved(path, keys)
        receipt_path = _signed_receipt(path, keys["author_priv"], tmp_path)
        with pytest.raises(ValueError, match="does not verify"):
            create_bundle(
                receipt_path=receipt_path, constitution_path=path,
                public_key_path=keys["author_pub"], output_path=tmp_path / "x.zip",
                approver_public_key_path=keys["other_pub"],
            )
        base = tmp_path / "legacy_base.zip"
        create_bundle(
            receipt_path=receipt_path, constitution_path=path,
            public_key_path=keys["author_pub"], output_path=base,
        )
        assert "legacy" in _approval_check(verify_bundle(base)).detail.lower()
        wrong = _rewrite_bundle_with_extra_key(base, keys["other_pub"], tmp_path / "lw.zip")
        assert _approval_check(verify_bundle(wrong)).passed is False

    def test_sdk_legacy_never_full_approval_when_verification_requested(self, tmp_path, keys):
        from sanna.verify import verify_constitution_chain
        path = tmp_path / "legacy.yaml"
        _write_legacy_approved(path, keys)
        errors, warnings = verify_constitution_chain(
            _receipt_for(path), str(path), str(keys["author_pub"]),
            approver_public_key_path=str(keys["approver_pub"]),
        )
        assert errors == []
        assert any("not an approval of this exact" in w.lower() for w in warnings)
        assert classify_approval_binding(load_constitution(path)).binds_current_revision is False
        assert constitution_to_receipt_ref(load_constitution(path))["constitution_approval"] == {
            "status": "unapproved",
        }
        errors, _ = verify_constitution_chain(
            _receipt_for(path), str(path), str(keys["author_pub"]),
            approver_public_key_path=str(keys["other_pub"]),
        )
        assert any("approval signature" in e.lower() for e in errors)


# =============================================================================
# Only author-authenticated (v2) revisions are approved or treated as exact
# =============================================================================

class TestAuthorAuthenticatedRevision:
    def _write_v1(self, path, keys):
        signed = _sign_v1(keys["author_priv"])
        save_constitution(signed, path)
        return signed

    def test_valid_v1_author_is_refused_with_actionable_resign(self, tmp_path, keys):
        from sanna.constitution import SannaConstitutionError
        from sanna.crypto import verify_constitution_full
        path = tmp_path / "v1.yaml"
        self._write_v1(path, keys)
        with pytest.raises(SannaConstitutionError, match="re-sign") as exc:
            _approve(path, keys)
        assert "constitution_sig_v2" in str(exc.value)
        # Historical v1 document is untouched and still inspectable/verifiable.
        loaded = load_constitution(path, validate=True)
        assert loaded.approval is None
        assert loaded.provenance.signature.scheme == "constitution_sig_v1"
        assert verify_constitution_full(loaded, str(keys["author_pub"])) is True

    def test_valid_v1_author_cli_approve_fails(self, tmp_path, keys, monkeypatch, capsys):
        from sanna.cli import approve_constitution_cmd
        path = tmp_path / "v1.yaml"
        self._write_v1(path, keys)
        monkeypatch.setattr("sys.argv", [
            "sanna-approve-constitution", str(path),
            "--approver-key", str(keys["approver_priv"]),
            "--approver-id", "approver@example.com", "--approver-role", "VP Risk",
            "--version", "1", "--author-public-key", str(keys["author_pub"]),
            "--non-interactive",
        ])
        assert approve_constitution_cmd() == 1
        assert "re-sign" in capsys.readouterr().err
        assert load_constitution(path).approval is None

    def test_v1_then_v2_resign_is_approvable(self, tmp_path, keys):
        path = tmp_path / "v1.yaml"
        v1 = self._write_v1(path, keys)
        save_constitution(sign_constitution(v1, private_key_path=str(keys["author_priv"])), path)
        _approve(path, keys)
        assert classify_approval_binding(load_constitution(path)).binds_current_revision

    def test_exact_digest_on_v1_revision_is_unbound(self, tmp_path, keys):
        path = tmp_path / "v1.yaml"
        signed = self._write_v1(path, keys)
        rec = _exact_record(signed, keys["approver_priv"])
        save_constitution(replace(signed, approval=ApprovalChain(records=[rec])), path)
        loaded = load_constitution(path)
        binding = classify_approval_binding(loaded)
        assert binding.scope == APPROVAL_SCOPE_UNBOUND
        assert "constitution_sig_v1" in binding.describe()
        assert constitution_to_receipt_ref(loaded)["constitution_approval"] == {"status": "unapproved"}

    def test_exact_digest_on_unsigned_revision_is_unbound(self, keys):
        hashed_only = sign_constitution(parse_constitution(_policy_data()))
        rec = _exact_record(hashed_only, keys["approver_priv"])
        binding = classify_approval_binding(hashed_only, rec)
        assert binding.scope == APPROVAL_SCOPE_UNBOUND
        assert "no author signature" in binding.describe()

    def test_unverified_approval_is_refused(self, tmp_path, keys):
        from sanna.constitution import SannaConstitutionError
        path = tmp_path / "c.yaml"
        _write_signed(path, _policy_data(), keys["author_priv"])
        with pytest.raises(SannaConstitutionError, match="author signature"):
            approve_constitution(
                path, keys["approver_priv"], "approver@example.com", "VP Risk", "1",
                verify_author_sig=False,
            )
        with pytest.raises(SannaConstitutionError, match="Author public key required"):
            approve_constitution(
                path, keys["approver_priv"], "approver@example.com", "VP Risk", "1",
            )
        assert load_constitution(path).approval is None
