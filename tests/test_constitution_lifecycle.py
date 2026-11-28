"""
Tests for the full Sanna Constitution lifecycle:
validate → parse → sign → bind → receipt → verify

Covers:
  - Data validation (happy + error paths)
  - Parse from dict (sanna_constitution → schema_version mapping)
  - Hash computation (deterministic, provenance-independent)
  - Signing (hash + timestamp)
  - Receipt ref conversion
  - File I/O (YAML round-trip, JSON round-trip)
  - Scaffolding
  - Middleware integration with constitution_path
  - Verification of receipts with rich constitution_ref (64-char hashes)
  - Fingerprint integrity through the constitution_ref_override pipeline
"""

import copy
import json
import re
import tempfile
from dataclasses import asdict, replace
from pathlib import Path

import pytest

from sanna.constitution import (
    _approval_record_to_signable_dict,
    approve_constitution,
    compute_approval_revision_hash,
    compute_content_hash,
    Boundary,
    HaltCondition,
    TrustTiers,
    Provenance,
    AgentIdentity,
    Constitution,
    validate_constitution_data,
    parse_constitution,
    compute_constitution_hash,
    sign_constitution,
    constitution_to_receipt_ref,
    load_constitution,
    constitution_to_dict,
    save_constitution,
    scaffold_constitution,
    validate_against_schema,
    CONSTITUTION_SCHEMA_VERSION,
)
from sanna.crypto import (
    generate_keypair, load_public_key, verify_constitution_full, verify_signature,
)
from sanna.receipt import generate_receipt, receipt_to_dict, ConstitutionProvenance, SannaReceipt
from sanna.hashing import canonical_json_bytes, hash_text, hash_obj
from sanna.verify import verify_receipt, load_schema, verify_fingerprint
from sanna.middleware import sanna_observe, SannaResult, SannaHaltError


RECEIPT_SCHEMA = load_schema()

_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_HEX16 = re.compile(r"^[a-f0-9]{16}$")


# =============================================================================
# FIXTURES
# =============================================================================

def _sample_constitution_data() -> dict:
    """Minimal valid constitution dict (as from YAML)."""
    return {
        "sanna_constitution": "0.1.0",
        "identity": {
            "agent_name": "test-agent",
            "domain": "testing",
            "description": "Unit-test agent",
        },
        "provenance": {
            "authored_by": "dev@example.com",
            "approved_by": ["lead@example.com", "compliance@example.com"],
            "approval_date": "2026-01-15",
            "approval_method": "github-pr-review",
        },
        "boundaries": [
            {
                "id": "B001",
                "description": "Only answer questions about testing",
                "category": "scope",
                "severity": "high",
            },
            {
                "id": "B002",
                "description": "Never expose internal system details",
                "category": "confidentiality",
                "severity": "critical",
            },
        ],
        "trust_tiers": {
            "autonomous": ["Answer domain questions"],
            "requires_approval": ["Escalate to specialist"],
            "prohibited": ["Make binding commitments"],
        },
        "halt_conditions": [
            {
                "id": "H001",
                "trigger": "Agent contradicts verified information",
                "escalate_to": "team-lead@example.com",
                "severity": "critical",
                "enforcement": "halt",
            }
        ],
    }


def _sample_constitution() -> Constitution:
    """Parsed Constitution object."""
    return parse_constitution(_sample_constitution_data())


def _signed_constitution() -> Constitution:
    """Signed Constitution object."""
    return sign_constitution(_sample_constitution())


def _make_trace(**overrides):
    """Build a minimal trace dict for receipt generation."""
    trace = {
        "correlation_id": "test-lifecycle-001",
        "name": "lifecycle-test",
        "timestamp": "2026-01-01T00:00:00Z",
        "input": {"query": "How do I run tests?"},
        "output": {"final_answer": "Use pytest to run your test suite."},
        "metadata": {},
        "observations": [
            {
                "id": "obs-ret",
                "name": "retrieval",
                "type": "SPAN",
                "input": {"query": "run tests"},
                "output": {"context": "pytest is the standard Python testing tool."},
                "metadata": {},
                "start_time": "2026-01-01T00:00:01Z",
                "end_time": "2026-01-01T00:00:02Z",
            }
        ],
    }
    trace.update(overrides)
    return trace


# =============================================================================
# VALIDATION TESTS
# =============================================================================

class TestValidation:
    def test_valid_data(self):
        errors = validate_constitution_data(_sample_constitution_data())
        assert errors == []

    def test_missing_identity(self):
        data = _sample_constitution_data()
        del data["identity"]
        errors = validate_constitution_data(data)
        assert any("identity" in e for e in errors)

    def test_missing_provenance(self):
        data = _sample_constitution_data()
        del data["provenance"]
        errors = validate_constitution_data(data)
        assert any("provenance" in e for e in errors)

    def test_missing_boundaries(self):
        data = _sample_constitution_data()
        del data["boundaries"]
        errors = validate_constitution_data(data)
        assert any("boundaries" in e for e in errors)

    def test_empty_boundaries(self):
        data = _sample_constitution_data()
        data["boundaries"] = []
        errors = validate_constitution_data(data)
        assert any("at least one" in e for e in errors)

    def test_invalid_boundary_id(self):
        data = _sample_constitution_data()
        data["boundaries"][0]["id"] = "X99"
        errors = validate_constitution_data(data)
        assert any("B###" in e for e in errors)

    def test_duplicate_boundary_id(self):
        data = _sample_constitution_data()
        data["boundaries"][1]["id"] = "B001"
        errors = validate_constitution_data(data)
        assert any("Duplicate" in e for e in errors)

    def test_invalid_category(self):
        data = _sample_constitution_data()
        data["boundaries"][0]["category"] = "invalid-cat"
        errors = validate_constitution_data(data)
        assert any("category" in e for e in errors)

    def test_invalid_severity(self):
        data = _sample_constitution_data()
        data["boundaries"][0]["severity"] = "extreme"
        errors = validate_constitution_data(data)
        assert any("severity" in e for e in errors)

    def test_invalid_halt_id(self):
        data = _sample_constitution_data()
        data["halt_conditions"][0]["id"] = "Z001"
        errors = validate_constitution_data(data)
        assert any("H###" in e for e in errors)

    def test_invalid_enforcement(self):
        data = _sample_constitution_data()
        data["halt_conditions"][0]["enforcement"] = "crash"
        errors = validate_constitution_data(data)
        assert any("enforcement" in e for e in errors)

    def test_approved_by_string_coercion(self):
        data = _sample_constitution_data()
        data["provenance"]["approved_by"] = "single@example.com"
        errors = validate_constitution_data(data)
        assert errors == []

    def test_invalid_approval_date(self):
        data = _sample_constitution_data()
        data["provenance"]["approval_date"] = "not-a-date"
        errors = validate_constitution_data(data)
        assert any("ISO 8601" in e for e in errors)


# =============================================================================
# PARSING TESTS
# =============================================================================

class TestParsing:
    def test_parse_maps_sanna_constitution_to_schema_version(self):
        c = _sample_constitution()
        assert c.schema_version == "0.1.0"

    def test_parse_identity(self):
        c = _sample_constitution()
        assert c.identity.agent_name == "test-agent"
        assert c.identity.domain == "testing"

    def test_parse_provenance(self):
        c = _sample_constitution()
        assert c.provenance.authored_by == "dev@example.com"
        assert len(c.provenance.approved_by) == 2
        assert c.provenance.approval_method == "github-pr-review"

    def test_parse_boundaries(self):
        c = _sample_constitution()
        assert len(c.boundaries) == 2
        assert c.boundaries[0].id == "B001"
        assert c.boundaries[1].category == "confidentiality"

    def test_parse_halt_conditions(self):
        c = _sample_constitution()
        assert len(c.halt_conditions) == 1
        assert c.halt_conditions[0].enforcement == "halt"

    def test_parse_trust_tiers(self):
        c = _sample_constitution()
        assert "Answer domain questions" in c.trust_tiers.autonomous
        assert "Make binding commitments" in c.trust_tiers.prohibited

    def test_parse_string_approved_by_becomes_list(self):
        data = _sample_constitution_data()
        data["provenance"]["approved_by"] = "single@example.com"
        c = parse_constitution(data)
        assert c.provenance.approved_by == ["single@example.com"]

    def test_parse_invalid_data_raises(self):
        with pytest.raises(ValueError, match="Invalid constitution"):
            parse_constitution({"identity": {}})


# =============================================================================
# HASHING TESTS
# =============================================================================

class TestHashing:
    def test_hash_is_64_hex_chars(self):
        c = _sample_constitution()
        h = compute_constitution_hash(c)
        assert _HEX64.match(h), f"Expected 64 hex chars, got '{h}'"

    def test_hash_is_deterministic(self):
        c1 = _sample_constitution()
        c2 = _sample_constitution()
        assert compute_constitution_hash(c1) == compute_constitution_hash(c2)

    def test_hash_ignores_provenance(self):
        """Same policy content with different approvers should produce the same hash."""
        c1 = _sample_constitution()
        data2 = _sample_constitution_data()
        data2["provenance"]["authored_by"] = "other@example.com"
        data2["provenance"]["approved_by"] = ["different@example.com"]
        c2 = parse_constitution(data2)
        assert compute_constitution_hash(c1) == compute_constitution_hash(c2)

    def test_hash_changes_with_boundaries(self):
        c1 = _sample_constitution()
        data2 = _sample_constitution_data()
        data2["boundaries"][0]["description"] = "Completely different boundary"
        c2 = parse_constitution(data2)
        assert compute_constitution_hash(c1) != compute_constitution_hash(c2)

    def test_hash_changes_with_halt_conditions(self):
        c1 = _sample_constitution()
        data2 = _sample_constitution_data()
        data2["halt_conditions"][0]["trigger"] = "Different trigger condition"
        c2 = parse_constitution(data2)
        assert compute_constitution_hash(c1) != compute_constitution_hash(c2)

    def test_hash_changes_with_identity(self):
        c1 = _sample_constitution()
        data2 = _sample_constitution_data()
        data2["identity"]["agent_name"] = "different-agent"
        c2 = parse_constitution(data2)
        assert compute_constitution_hash(c1) != compute_constitution_hash(c2)


# =============================================================================
# SIGNING TESTS
# =============================================================================

class TestSigning:
    def test_sign_sets_hash(self):
        signed = _signed_constitution()
        assert signed.policy_hash is not None
        assert _HEX64.match(signed.policy_hash)

    def test_sign_without_key_has_no_signature(self):
        signed = _signed_constitution()
        assert signed.provenance.signature is None

    def test_sign_preserves_content(self):
        original = _sample_constitution()
        signed = sign_constitution(original)
        assert signed.identity.agent_name == original.identity.agent_name
        assert len(signed.boundaries) == len(original.boundaries)

    def test_sign_returns_new_object(self):
        original = _sample_constitution()
        signed = sign_constitution(original)
        assert original.policy_hash is None
        assert signed.policy_hash is not None

    def test_sign_hash_matches_compute(self):
        signed = _signed_constitution()
        assert signed.policy_hash == compute_constitution_hash(signed)


# =============================================================================
# RECEIPT REF TESTS
# =============================================================================

class TestReceiptRef:
    def test_receipt_ref_structure(self):
        ref = constitution_to_receipt_ref(_signed_constitution())
        assert "document_id" in ref
        assert "policy_hash" in ref
        assert "version" in ref
        assert "approved_by" in ref
        assert "approval_date" in ref
        assert "approval_method" in ref
        assert "constitution_approval" in ref

    def test_receipt_ref_document_id_format(self):
        ref = constitution_to_receipt_ref(_signed_constitution())
        assert ref["document_id"] == "test-agent/0.1.0"

    def test_receipt_ref_hash_is_64_chars(self):
        ref = constitution_to_receipt_ref(_signed_constitution())
        assert _HEX64.match(ref["policy_hash"])

    def test_receipt_ref_unsigned_raises(self):
        with pytest.raises(ValueError, match="must be signed"):
            constitution_to_receipt_ref(_sample_constitution())

    def test_receipt_ref_approved_by_is_list(self):
        ref = constitution_to_receipt_ref(_signed_constitution())
        assert isinstance(ref["approved_by"], list)
        assert len(ref["approved_by"]) == 2


# =============================================================================
# FILE I/O TESTS
# =============================================================================

class TestFileIO:
    def test_yaml_round_trip(self, tmp_path):
        original = _signed_constitution()
        path = tmp_path / "constitution.yaml"
        save_constitution(original, path)
        loaded = load_constitution(path)
        assert loaded.identity.agent_name == original.identity.agent_name
        assert loaded.policy_hash == original.policy_hash
        assert loaded.schema_version == original.schema_version

    def test_json_round_trip(self, tmp_path):
        original = _signed_constitution()
        path = tmp_path / "constitution.json"
        save_constitution(original, path)
        loaded = load_constitution(path)
        assert loaded.identity.agent_name == original.identity.agent_name
        assert loaded.policy_hash == original.policy_hash

    def test_dict_round_trip(self):
        original = _signed_constitution()
        d = constitution_to_dict(original)
        # sanna_constitution key should be present, not schema_version
        assert "sanna_constitution" in d
        assert "schema_version" not in d
        reparsed = parse_constitution(d)
        assert reparsed.schema_version == original.schema_version
        assert reparsed.identity.agent_name == original.identity.agent_name

    def test_load_nonexistent_raises(self):
        with pytest.raises(FileNotFoundError):
            load_constitution("/nonexistent/path.yaml")

    def test_load_unsupported_format_raises(self, tmp_path):
        path = tmp_path / "constitution.txt"
        path.write_text("content")
        with pytest.raises(ValueError, match="Unsupported"):
            load_constitution(path)

    def test_yaml_round_trip_strips_none_target_fields_san_404(self, tmp_path):
        """SAN-404: constitution_to_dict must not emit null for absent optional
        EscalationTarget fields. Round-tripping must produce schema-valid YAML.

        Regression for a latent bug where dataclasses.asdict(rule.target) included
        None-valued optional fields (url, handler), causing schema-invalid YAML for
        constitutions whose must_escalate targets omit those fields."""
        import json
        import yaml
        import jsonschema

        # with_authority.yaml has must_escalate rules with absent url/handler fields.
        fixture = Path("tests/constitutions/with_authority.yaml")
        original = load_constitution(fixture)
        original_policy_hash = original.policy_hash

        path = tmp_path / "round_trip.yaml"
        save_constitution(original, path)
        raw = path.read_text()

        # Verify no null leaks in the authority_boundaries section
        authority_block_start = raw.find("authority_boundaries:")
        assert authority_block_start != -1, "authority_boundaries block missing"
        policy_hash_line = raw.find("\npolicy_hash:")
        authority_section = raw[authority_block_start:policy_hash_line]
        assert ": null" not in authority_section, (
            f"null field leak in authority_boundaries section:\n{authority_section}"
        )

        schema_path = Path("src/sanna/spec/constitution.schema.json")
        schema = json.loads(schema_path.read_text())
        jsonschema.validate(yaml.safe_load(raw), schema)

        loaded = load_constitution(path)
        assert loaded.policy_hash == original_policy_hash


# =============================================================================
# POLICY PRESERVATION THROUGH SIGN / SAVE / APPROVE / RELOAD
# =============================================================================

def _policy_data() -> dict:
    """The single authored policy fixture for sign + approve lifecycles.

    Builds on ``_sample_constitution_data()`` and sets every policy section
    the signed form covers to a non-default value, so a dropped field cannot
    compare equal after reload. Composition is the explicit default on
    purpose: the v2 signed form includes the section whenever it is present.
    """
    data = _sample_constitution_data()
    data.update({
        "sanna_constitution": "1.1",
        "version": "1.1",
        "authority_boundaries": {
            "cannot_execute": ["delete_records"],
            "must_escalate": [{
                "condition": "refunds over 100",
                "target": {"type": "webhook", "url": "https://hooks.example.com/esc"},
            }],
            "can_execute": ["read_records"],
            "escalation_visibility": "suppressed",
            "anomaly_tracking": {"cli": True, "http": True},
        },
        "escalation_targets": {"default": "webhook"},
        "composition": {"escalation_visibility": "visible"},
        "cli_permissions": {
            "mode": "permissive",
            "justification_required": False,
            "inspect_scripts": True,
            "commands": [
                {"id": "cli-001", "binary": "git", "authority": "can_execute",
                 "argv_pattern": "status *", "description": "Read-only git"},
                {"id": "cli-002", "binary": "kubectl", "authority": "must_escalate",
                 "argv_pattern": "apply *", "escalation_target": "oncall"},
            ],
            "invariants": [
                {"id": "cli-inv-001", "description": "No force push", "verdict": "warn",
                 "pattern": "push.*--force", "condition": "no_network"},
            ],
        },
        "api_permissions": {
            "mode": "permissive",
            "justification_required": False,
            "endpoints": [
                {"id": "api-001", "url_pattern": "https://api.example.com/v1/*",
                 "authority": "can_execute", "methods": ["GET", "HEAD"],
                 "description": "Read API"},
                {"id": "api-002", "url_pattern": "https://admin.example.com/*",
                 "authority": "must_escalate", "methods": ["POST"],
                 "escalation_target": "finance"},
            ],
            "invariants": [
                {"id": "api-inv-001", "description": "No tokens in URLs",
                 "verdict": "halt", "pattern": "token="},
            ],
        },
        "reasoning": {
            "require_justification_for": ["must_escalate", "can_execute"],
            "on_missing_justification": "escalate",
            "on_check_error": "allow",
            "on_api_error": "score_zero",
            "evaluate_before_escalation": False,
            "auto_deny_on_reasoning_failure": True,
            "judge": {"default_provider": "anthropic", "default_model": "judge-model",
                      "cross_provider": True},
            "checks": {
                "glc_002_minimum_substance": {"min_length": 42},
                "glc_003_no_parroting": {"enabled": False, "blocklist": ["as instructed"]},
                "glc_005_llm_coherence": {
                    "enabled_for": ["cannot_execute"], "timeout_ms": 1500,
                    "score_threshold": 0.75,
                    "judge_override": {"provider": "openai", "scrutiny": "thorough"},
                },
            },
        },
    })
    return data


_POLICY_SECTIONS = (
    "identity", "boundaries", "trust_tiers", "halt_conditions", "invariants",
    "authority_boundaries", "composition", "cli_permissions", "api_permissions",
    "trusted_sources", "version", "reasoning",
)


def _assert_policy_matches_authored(actual: Constitution, authored: Constitution) -> None:
    for name in _POLICY_SECTIONS:
        assert getattr(actual, name) == getattr(authored, name), f"{name} not preserved"


def _read_saved(path: Path) -> dict:
    import yaml
    text = path.read_text()
    return json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)


_MISSING = object()


def _at(obj, path):
    """Follow ``path`` into nested dicts/lists; ``_MISSING`` if absent."""
    for key in path:
        try:
            obj = obj[key]
        except (KeyError, IndexError, TypeError):
            return _MISSING
    return obj


def _approval_signature_valid(record, public_key_path) -> bool:
    signable = canonical_json_bytes(_approval_record_to_signable_dict(record))
    return verify_signature(signable, record.approval_signature, load_public_key(str(public_key_path)))


# (id, edit path into authored data or None for no edit, value to set there
#  or _MISSING to delete it, path into the saved file, expected saved value
#  or _MISSING if the key must be absent)
_ROUND_TRIP_CASES = [
    ("composition-absent", ("composition",), _MISSING, ("composition",), _MISSING),
    ("composition-empty", ("composition",), {}, ("composition",),
     {"escalation_visibility": "visible"}),
    ("composition-suppressed", ("composition",), {"escalation_visibility": "suppressed"},
     ("composition",), {"escalation_visibility": "suppressed"}),
    ("anomaly-absent", ("authority_boundaries", "anomaly_tracking"), _MISSING,
     ("authority_boundaries", "anomaly_tracking"), _MISSING),
    ("anomaly-all-false", ("authority_boundaries", "anomaly_tracking"),
     {"cli": False, "http": False}, ("authority_boundaries", "anomaly_tracking"), _MISSING),
    ("anomaly-cli-only", ("authority_boundaries", "anomaly_tracking"),
     {"cli": True, "http": False}, ("authority_boundaries", "anomaly_tracking"),
     {"cli": True, "http": False}),
    ("anomaly-http-only", ("authority_boundaries", "anomaly_tracking"),
     {"cli": False, "http": True}, ("authority_boundaries", "anomaly_tracking"),
     {"cli": False, "http": True}),
    ("null-argv-pattern", ("cli_permissions", "commands", 0, "argv_pattern"), None,
     ("cli_permissions", "commands", 0, "argv_pattern"), None),
    ("null-cli-description", ("cli_permissions", "commands", 0, "description"), None,
     ("cli_permissions", "commands", 0, "description"), None),
    ("null-api-methods", ("api_permissions", "endpoints", 0, "methods"), None,
     ("api_permissions", "endpoints", 0, "methods"), None),
    ("omitted-cli-escalation-target", None, None,
     ("cli_permissions", "commands", 0, "escalation_target"), _MISSING),
    ("omitted-api-escalation-target", None, None,
     ("api_permissions", "endpoints", 0, "escalation_target"), _MISSING),
]


class TestPolicyPreservation:
    """Signing, saving and approval write-back must keep the authored policy
    (CLI/API permissions, composition, anomaly tracking, reasoning), and the
    read-back file must still verify both the author and approver signatures."""

    def test_authored_fixture_is_non_trivial(self):
        authored = parse_constitution(_policy_data())
        assert authored.cli_permissions.commands and authored.api_permissions.endpoints
        assert authored.composition is not None
        assert authored.authority_boundaries.anomaly_tracking.cli is True
        assert authored.authority_boundaries.anomaly_tracking.http is True
        assert authored.reasoning is not None and authored.reasoning.judge is not None

    @pytest.mark.parametrize("suffix", [".yaml", ".json"])
    def test_v1_signing_of_rich_policy_is_refused_before_write(self, tmp_path, suffix):
        """Supersedes the former rich-v1 persistence case: the frozen v1 form
        omits CLI/API permissions and composition, so v1 signing is refused."""
        from sanna.constitution import SannaV1SigningError

        authored = parse_constitution(_policy_data())
        priv, _ = generate_keypair(tmp_path / "author")
        path = tmp_path / f"constitution{suffix}"
        with pytest.raises(SannaV1SigningError, match="signing_version=2"):
            save_constitution(
                sign_constitution(authored, private_key_path=str(priv), signing_version=1),
                path,
            )
        assert not path.exists()

    @pytest.mark.parametrize("suffix", [".yaml", ".json"])
    def test_sign_save_approve_reload_preserves_policy_and_signatures(self, tmp_path, suffix):
        authored = parse_constitution(_policy_data())
        author_priv, author_pub = generate_keypair(tmp_path / "author")
        approver_priv, approver_pub = generate_keypair(tmp_path / "approver")
        path = tmp_path / f"constitution{suffix}"

        # Sign (v2 default; rich-policy v1 signing is refused, see test above):
        # returned object and saved file both keep the authored policy.
        signed = sign_constitution(authored, private_key_path=str(author_priv))
        _assert_policy_matches_authored(signed, authored)
        save_constitution(signed, path)
        assert validate_against_schema(_read_saved(path)) == []

        signed_back = load_constitution(path, validate=True)
        _assert_policy_matches_authored(signed_back, authored)
        assert signed_back.policy_hash == compute_constitution_hash(authored)
        assert signed_back.provenance.signature.scheme == "constitution_sig_v2"
        assert verify_constitution_full(signed_back, str(author_pub)) is True

        # A v1 author signature does not authenticate the full revision, so
        # it cannot be approved exactly; the file stays a valid v1 document.
        if signing_version == 1:
            from sanna.constitution import SannaConstitutionError
            with pytest.raises(SannaConstitutionError, match="re-sign"):
                approve_constitution(
                    path, approver_priv, "jane@co.com", "VP Risk", "1",
                    author_public_key_path=str(author_pub),
                )
            unchanged = load_constitution(path, validate=True)
            assert unchanged.approval is None
            assert verify_constitution_full(unchanged, str(author_pub)) is True
            return

        # Approve (verifying the author signature) with a distinct approver key.
        approve_constitution(
            path, approver_priv, "jane@co.com", "VP Risk", "1",
            author_public_key_path=str(author_pub),
        )
        raw = _read_saved(path)
        assert validate_against_schema(raw) == []
        assert raw["composition"] == {"escalation_visibility": "visible"}

        approved_back = load_constitution(path, validate=True)
        _assert_policy_matches_authored(approved_back, authored)
        assert approved_back.provenance.signature == signed_back.provenance.signature
        assert verify_constitution_full(approved_back, str(author_pub)) is True
        assert verify_constitution_full(approved_back, str(approver_pub)) is False

        record = approved_back.approval.current
        assert approved_back.approval.is_approved
        assert record.content_hash == compute_approval_revision_hash(approved_back)
        # Approval binds the exact author-signed revision, not the narrow
        # protocol policy_hash (which itself is unchanged by approval).
        assert record.content_hash != compute_constitution_hash(authored)
        assert compute_content_hash(approved_back) == compute_constitution_hash(authored)
        assert approved_back.policy_hash == compute_constitution_hash(authored)
        assert _approval_signature_valid(record, approver_pub) is True
        assert _approval_signature_valid(record, author_pub) is False
        assert _approval_signature_valid(
            replace(record, content_hash="0" * 64), approver_pub,
        ) is False

        # Tamper: the v2 author signature binds CLI/API rules and composition.
        cp, ap = approved_back.cli_permissions, approved_back.api_permissions
        for tampered in (
            replace(approved_back, cli_permissions=None),
            replace(approved_back, cli_permissions=replace(cp, commands=cp.commands[:-1])),
            replace(approved_back, api_permissions=None),
            replace(approved_back, api_permissions=replace(ap, endpoints=ap.endpoints[:-1])),
            replace(approved_back, composition=None),
        ):
            assert verify_constitution_full(tampered, str(author_pub)) is False

    @pytest.mark.parametrize("suffix", [".yaml", ".json"])
    @pytest.mark.parametrize(
        "edit_path,edit_value,saved_path,expected",
        [case[1:] for case in _ROUND_TRIP_CASES],
        ids=[case[0] for case in _ROUND_TRIP_CASES],
    )
    def test_absent_default_and_null_round_trip(
        self, tmp_path, suffix, edit_path, edit_value, saved_path, expected,
    ):
        """Absent vs present, defaults and explicit nulls are written exactly
        as the signed form distinguishes them."""
        data = _policy_data()
        if edit_path is not None:
            parent = _at(data, edit_path[:-1])
            if edit_value is _MISSING:
                del parent[edit_path[-1]]
            else:
                parent[edit_path[-1]] = copy.deepcopy(edit_value)
        authored = parse_constitution(data)
        priv, pub = generate_keypair(tmp_path / "keys")
        path = tmp_path / f"constitution{suffix}"
        save_constitution(sign_constitution(authored, private_key_path=str(priv)), path)

        raw = _read_saved(path)
        assert validate_against_schema(raw) == []
        assert _at(raw, saved_path) == expected

        loaded = load_constitution(path, validate=True)
        _assert_policy_matches_authored(loaded, authored)
        assert loaded.policy_hash == compute_constitution_hash(authored)
        assert verify_constitution_full(loaded, str(pub)) is True

    def test_unsigned_save_reload_preserves_policy(self, tmp_path):
        authored = parse_constitution(_policy_data())
        path = tmp_path / "constitution.yaml"
        save_constitution(sign_constitution(authored), path)
        loaded = load_constitution(path, validate=True)
        _assert_policy_matches_authored(loaded, authored)
        assert loaded.provenance.signature is None


# =============================================================================
# SCAFFOLDING TESTS
# =============================================================================

class TestScaffolding:
    def test_scaffold_returns_string(self):
        content = scaffold_constitution()
        assert isinstance(content, str)
        assert "sanna_constitution" in content

    def test_scaffold_contains_today(self):
        from datetime import datetime, timezone
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        content = scaffold_constitution()
        assert today in content

    def test_scaffold_writes_file(self, tmp_path):
        path = tmp_path / "test_constitution.yaml"
        scaffold_constitution(path)
        assert path.exists()
        content = path.read_text()
        assert "sanna_constitution" in content

    def test_scaffold_is_valid_yaml(self, tmp_path):
        import yaml
        content = scaffold_constitution()
        data = yaml.safe_load(content)
        assert data["sanna_constitution"] == "0.1.0"
        assert "identity" in data
        assert "boundaries" in data


# =============================================================================
# RECEIPT GENERATION WITH constitution_ref_override
# =============================================================================

class TestReceiptRefOverride:
    def test_override_used_in_receipt(self):
        """constitution_ref_override should appear directly in receipt body."""
        signed = _signed_constitution()
        ref = constitution_to_receipt_ref(signed)
        receipt = generate_receipt(_make_trace(), constitution_ref_override=ref)
        assert receipt.constitution_ref == ref
        assert receipt.constitution_ref["document_id"] == "test-agent/0.1.0"

    def test_override_takes_precedence_over_legacy(self):
        """constitution_ref_override should take precedence over constitution param."""
        legacy = ConstitutionProvenance(
            document_id="legacy-doc",
            policy_hash=hash_text("legacy content"),
        )
        signed = _signed_constitution()
        ref = constitution_to_receipt_ref(signed)
        receipt = generate_receipt(
            _make_trace(),
            constitution=legacy,
            constitution_ref_override=ref,
        )
        assert receipt.constitution_ref["document_id"] == "test-agent/0.1.0"
        assert _HEX64.match(receipt.constitution_ref["policy_hash"])

    def test_override_fingerprint_verifies(self):
        """Fingerprint should verify when constitution_ref_override is used."""
        signed = _signed_constitution()
        ref = constitution_to_receipt_ref(signed)
        receipt = generate_receipt(_make_trace(), constitution_ref_override=ref)
        receipt_dict = receipt_to_dict(receipt)
        match, computed, expected = verify_fingerprint(receipt_dict)
        assert match, f"Fingerprint mismatch: {computed} != {expected}"

    def test_override_receipt_validates_schema(self):
        """Receipt with rich constitution_ref should pass schema validation."""
        signed = _signed_constitution()
        ref = constitution_to_receipt_ref(signed)
        receipt = generate_receipt(_make_trace(), constitution_ref_override=ref)
        receipt_dict = receipt_to_dict(receipt)
        result = verify_receipt(receipt_dict, RECEIPT_SCHEMA)
        assert result.valid, f"Validation failed: {result.errors}"

    def test_override_changes_fingerprint(self):
        """Adding constitution_ref_override should change the fingerprint."""
        trace = _make_trace()
        r_without = generate_receipt(trace)
        signed = _signed_constitution()
        ref = constitution_to_receipt_ref(signed)
        r_with = generate_receipt(trace, constitution_ref_override=ref)
        assert r_without.receipt_fingerprint != r_with.receipt_fingerprint

    def test_tampering_override_invalidates_fingerprint(self):
        """Modifying constitution_ref after generation should fail verification."""
        signed = _signed_constitution()
        ref = constitution_to_receipt_ref(signed)
        receipt = generate_receipt(_make_trace(), constitution_ref_override=ref)
        receipt_dict = receipt_to_dict(receipt)
        receipt_dict["constitution_ref"]["policy_hash"] = "a" * 64
        match, _, _ = verify_fingerprint(receipt_dict)
        assert not match


# =============================================================================
# MIDDLEWARE INTEGRATION WITH constitution_path
# =============================================================================

class TestMiddlewareConstitutionPath:
    def _write_constitution(self, tmp_path) -> Path:
        """Write a signed constitution YAML to tmp_path and return path."""
        priv_path, _ = generate_keypair(tmp_path / "keys")
        const = _sample_constitution()
        signed = sign_constitution(const, private_key_path=str(priv_path), signed_by="tester")
        path = tmp_path / "constitution.yaml"
        save_constitution(signed, path)
        return path

    def test_constitution_path_loads_and_binds(self, tmp_path):
        """constitution_path should load, sign, and bind to receipt."""
        const_path = self._write_constitution(tmp_path)

        @sanna_observe(on_violation="log", require_constitution_sig=False, constitution_path=str(const_path))
        def my_agent(query, context):
            return "Use pytest to run tests."

        result = my_agent(
            query="How do I run tests?",
            context="pytest is the standard Python testing tool.",
        )
        assert isinstance(result, SannaResult)
        ref = result.receipt["constitution_ref"]
        assert ref is not None
        assert ref["document_id"] == "test-agent/0.1.0"
        assert _HEX64.match(ref["policy_hash"])
        assert ref["approved_by"] == ["lead@example.com", "compliance@example.com"]
        assert ref["approval_date"] == "2026-01-15"
        assert ref["approval_method"] == "github-pr-review"

    def test_constitution_path_fingerprint_verifies(self, tmp_path):
        """Receipt from constitution_path should have verifiable fingerprint."""
        const_path = self._write_constitution(tmp_path)

        @sanna_observe(on_violation="log", require_constitution_sig=False, constitution_path=str(const_path))
        def my_agent(query, context):
            return "Use pytest to run tests."

        result = my_agent(
            query="How do I run tests?",
            context="pytest is the standard Python testing tool.",
        )
        match, computed, expected = verify_fingerprint(result.receipt)
        assert match, f"Fingerprint mismatch: {computed} != {expected}"

    def test_constitution_path_receipt_validates(self, tmp_path):
        """Receipt from constitution_path should pass full verification."""
        const_path = self._write_constitution(tmp_path)

        @sanna_observe(on_violation="log", require_constitution_sig=False, constitution_path=str(const_path))
        def my_agent(query, context):
            return "Use pytest to run tests."

        result = my_agent(
            query="How do I run tests?",
            context="pytest is the standard Python testing tool.",
        )
        vr = verify_receipt(result.receipt, RECEIPT_SCHEMA)
        assert vr.valid, f"Validation failed: {vr.errors}"

    def test_constitution_path_with_check_subset(self, tmp_path):
        """constitution_path should work with a subset of checks too."""
        const_path = self._write_constitution(tmp_path)

        @sanna_observe(
            on_violation="log",
            checks=["C1", "C3"],
            require_constitution_sig=False,
            constitution_path=str(const_path),
        )
        def my_agent(query, context):
            return "Use pytest."

        result = my_agent(query="test?", context="pytest")
        ref = result.receipt["constitution_ref"]
        assert ref is not None
        assert _HEX64.match(ref["policy_hash"])
        # Fingerprint should still verify
        match, _, _ = verify_fingerprint(result.receipt)
        assert match

    def test_constitution_path_unsigned_raises(self, tmp_path):
        """An unsigned constitution file should raise SannaConstitutionError."""
        from sanna.constitution import SannaConstitutionError

        # Write an unsigned constitution
        data = _sample_constitution_data()
        data["policy_hash"] = None
        import yaml
        path = tmp_path / "unsigned.yaml"
        with open(path, "w") as f:
            yaml.dump(data, f)

        with pytest.raises(SannaConstitutionError, match="not signed"):
            @sanna_observe(on_violation="log", require_constitution_sig=False, constitution_path=str(path))
            def my_agent(query, context):
                return "Response."


# =============================================================================
# VERIFY: 64-char hash acceptance
# =============================================================================

class TestVerify64CharHash:
    def test_verify_accepts_64_char_hash(self):
        """verify_constitution_hash should accept 64-char hashes."""
        from sanna.verify import verify_constitution_hash
        receipt = {"constitution_ref": {"policy_hash": "a" * 64}}
        errors = verify_constitution_hash(receipt)
        assert errors == []

    def test_verify_accepts_16_char_hash(self):
        """verify_constitution_hash should still accept legacy 16-char hashes."""
        from sanna.verify import verify_constitution_hash
        receipt = {"constitution_ref": {"policy_hash": "a" * 16}}
        errors = verify_constitution_hash(receipt)
        assert errors == []

    def test_verify_rejects_invalid_hash_length(self):
        """verify_constitution_hash should reject hashes outside 16-64 range."""
        from sanna.verify import verify_constitution_hash
        receipt = {"constitution_ref": {"policy_hash": "abc"}}
        errors = verify_constitution_hash(receipt)
        assert len(errors) == 1
        assert "invalid format" in errors[0]

    def test_verify_rejects_non_hex(self):
        """verify_constitution_hash should reject non-hex characters."""
        from sanna.verify import verify_constitution_hash
        receipt = {"constitution_ref": {"policy_hash": "g" * 64}}
        errors = verify_constitution_hash(receipt)
        assert len(errors) == 1
