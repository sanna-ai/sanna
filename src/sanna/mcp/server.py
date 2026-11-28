"""
Sanna MCP server — exposes receipt verification, generation, check listing,
action evaluation, and receipt querying as MCP tools over stdio transport.

Usage:
    python -m sanna.mcp          # stdio transport (Claude Desktop, Cursor)
    sanna-mcp                    # via entry point

Tools:
    sanna_verify_receipt     — Verify a Sanna reasoning receipt offline
    sanna_generate_receipt   — Generate a receipt from query/context/response
    sanna_list_checks        — List all C1-C5 checks and their descriptions
    sanna_evaluate_action    — Authority boundary enforcement
    sanna_query_receipts     — Query stored receipts with filters / drift analysis
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

logger = logging.getLogger("sanna.mcp")

# =============================================================================
# INPUT SIZE LIMITS
# =============================================================================

MAX_RECEIPT_JSON_SIZE = 1 * 1024 * 1024     # 1 MB
MAX_CONTEXT_SIZE = 500 * 1024               # 500 KB
MAX_RESPONSE_SIZE = 500 * 1024              # 500 KB
MAX_ACTION_SIZE = 10 * 1024                 # 10 KB

# =============================================================================
# SERVER
# =============================================================================

mcp = FastMCP("sanna_mcp")


# =============================================================================
# PYDANTIC INPUT MODELS
# =============================================================================

class VerifyReceiptInput(BaseModel):
    """Input for sanna_verify_receipt tool."""
    receipt_json: str = Field(
        description="JSON string of a Sanna reasoning receipt to verify."
    )


class GenerateReceiptInput(BaseModel):
    """Input for sanna_generate_receipt tool."""
    query: str = Field(
        description="The user query or prompt that was sent to the agent."
    )
    context: str = Field(
        description="The retrieved context or documents provided to the agent."
    )
    response: str = Field(
        description="The agent's response or output."
    )
    constitution_path: Optional[str] = Field(
        default=None,
        description=(
            "Optional path to a signed Sanna constitution YAML file. "
            "When provided, the constitution's invariants drive which checks "
            "run and at what enforcement level."
        ),
    )


class EvaluateActionInput(BaseModel):
    """Input for sanna_evaluate_action tool."""
    action_name: str = Field(
        description="Name of the action the agent intends to take."
    )
    action_params: dict = Field(
        description="Parameters for the action."
    )
    constitution_path: str = Field(
        description="Path to the constitution YAML that defines authority boundaries."
    )


# =============================================================================
# TOOL: sanna_verify_receipt
# =============================================================================

@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
    ),
)
def sanna_verify_receipt(receipt_json: str) -> str:
    """Verify a Sanna reasoning receipt offline.

    Validates the receipt's schema, fingerprint, content hashes, status
    consistency, and check counts. Returns a structured JSON result
    indicating whether the receipt is VALID or INVALID, with detailed
    error and warning messages.

    Args:
        receipt_json: JSON string of a Sanna reasoning receipt.

    Returns:
        JSON string with verification result including valid (bool),
        exit_code, errors, and warnings.
    """
    try:
        if len(receipt_json) > MAX_RECEIPT_JSON_SIZE:
            return json.dumps({
                "valid": False,
                "exit_code": 5,
                "errors": [f"Input too large: {len(receipt_json)} bytes (max {MAX_RECEIPT_JSON_SIZE})"],
                "warnings": [],
            })

        from sanna.verify import verify_receipt, load_schema
        from sanna.utils.safe_json import safe_json_loads

        try:
            receipt = safe_json_loads(receipt_json)
        except (json.JSONDecodeError, ValueError) as e:
            return json.dumps({
                "valid": False,
                "exit_code": 5,
                "errors": [f"Invalid JSON: {e}"],
                "warnings": [],
            })

        schema = load_schema()
        result = verify_receipt(receipt, schema)

        return json.dumps({
            "valid": result.valid,
            "exit_code": result.exit_code,
            "errors": result.errors,
            "warnings": result.warnings,
            "computed_fingerprint": result.computed_fingerprint,
            "expected_fingerprint": result.expected_fingerprint,
            "computed_status": result.computed_status,
            "expected_status": result.expected_status,
        })
    except Exception as e:  # Broad catch: MCP tool must return JSON, never raise
        logger.exception("sanna_verify_receipt failed")
        return json.dumps({
            "valid": False,
            "exit_code": 5,
            "errors": [f"Internal error: {e}"],
            "warnings": [],
        })


# =============================================================================
# TOOL: sanna_generate_receipt
# =============================================================================

@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
    ),
)
def sanna_generate_receipt(
    query: str,
    context: str,
    response: str,
    constitution_path: str | None = None,
    constitution_public_key_path: str | None = None,
    require_constitution_sig: bool = True,
) -> str:
    """Generate a Sanna reasoning receipt from query, context, and response.

    Runs the same coherence check pipeline as @sanna_observe but as a
    standalone function. When a constitution_path is provided, the
    constitution's invariants drive which checks run (C1-C5) and at what
    enforcement level (halt/warn/log).

    Without a constitution, a minimal receipt is generated with no checks.

    Args:
        query: The user query or prompt.
        context: The retrieved context or documents.
        response: The agent's response.
        constitution_path: Optional path to a signed constitution YAML.
        constitution_public_key_path: Optional path to the Ed25519 public
            key for cryptographic verification of the constitution signature.
        require_constitution_sig: If True (default), require cryptographic
            verification of the constitution signature.

    Returns:
        JSON string of the generated receipt.
    """
    try:
        # Input size guards
        for field_name, field_val, limit in [
            ("context", context, MAX_CONTEXT_SIZE),
            ("response", response, MAX_RESPONSE_SIZE),
        ]:
            if len(field_val) > limit:
                return json.dumps({
                    "error": f"Input '{field_name}' too large: {len(field_val)} bytes (max {limit})",
                    "receipt": None,
                })

        from sanna.middleware import (
            _build_trace_data,
            _generate_constitution_receipt,
            _generate_no_invariants_receipt,
        )

        correlation_id = f"mcp-{uuid.uuid4().hex[:12]}"
        trace_data = _build_trace_data(
            correlation_id=correlation_id,
            query=query,
            context=context,
            output=response,
        )

        if constitution_path is not None:
            import os as _os
            from sanna.constitution import (
                load_constitution,
                constitution_to_receipt_ref,
                SannaConstitutionError,
            )
            from sanna.enforcement import configure_checks
            from sanna.utils.crypto_validation import is_valid_signature_structure

            try:
                constitution = load_constitution(constitution_path, validate=True)
            except (SannaConstitutionError, FileNotFoundError, ValueError) as e:
                return json.dumps({
                    "error": str(e),
                    "receipt": None,
                })

            # Resolve public key path: explicit parameter > env var (with key_id check)
            _effective_pub_key = constitution_public_key_path
            if not _effective_pub_key:
                _env_key = _os.environ.get("SANNA_CONSTITUTION_PUBLIC_KEY")
                if _env_key and _os.path.isfile(_env_key):
                    try:
                        from sanna.crypto import load_public_key, compute_key_id
                        _env_pub = load_public_key(_env_key)
                        _env_key_id = compute_key_id(_env_pub)
                        _const_sig = constitution.provenance.signature if constitution.provenance else None
                        if _const_sig and getattr(_const_sig, 'key_id', None) == _env_key_id:
                            _effective_pub_key = _env_key
                    except Exception:  # Broad catch: env var key auto-detection is best-effort
                        pass

            if not constitution.policy_hash:
                return json.dumps({
                    "error": (
                        f"Constitution is not signed: {constitution_path}. "
                        f"Run: sanna-sign-constitution {constitution_path}"
                    ),
                    "receipt": None,
                })

            # Reject constitutions that are hashed but not Ed25519-signed (always enforced)
            _sig = constitution.provenance.signature if constitution.provenance else None
            _has_structural_sig = is_valid_signature_structure(_sig)
            if not _has_structural_sig:
                return json.dumps({
                    "error": (
                        f"Constitution signature is missing or malformed: "
                        f"{constitution_path}. Sign with: "
                        f"sanna-sign-constitution {constitution_path} --private-key <key>"
                    ),
                    "receipt": None,
                })

            _sig_verified = None

            if require_constitution_sig:
                # Strict mode: require public key and cryptographic verification
                if not _effective_pub_key:
                    return json.dumps({
                        "error": (
                            f"Constitution has signature but no public key "
                            f"configured to verify it. Provide "
                            f"constitution_public_key_path, set "
                            f"SANNA_CONSTITUTION_PUBLIC_KEY env var, or set "
                            f"require_constitution_sig=False for local development."
                        ),
                        "receipt": None,
                    })
                from sanna.crypto import verify_constitution_full
                if not verify_constitution_full(constitution, _effective_pub_key):
                    return json.dumps({
                        "error": (
                            f"Constitution signature verification failed. "
                            f"The constitution may have been tampered with. "
                            f"Public key: {_effective_pub_key}"
                        ),
                        "receipt": None,
                    })
                _sig_verified = True
            else:
                # Permissive mode: verify if we can, warn otherwise
                if _effective_pub_key:
                    from sanna.crypto import verify_constitution_full
                    if not verify_constitution_full(constitution, _effective_pub_key):
                        return json.dumps({
                            "error": (
                                f"Constitution signature verification failed. "
                                f"The constitution may have been tampered with. "
                                f"Public key: {_effective_pub_key}"
                            ),
                            "receipt": None,
                        })
                    _sig_verified = True
                else:
                    logger.warning(
                        "Constitution signature present but no public key "
                        "configured to verify it: %s", constitution_path,
                    )
                    _sig_verified = False

            constitution_ref = constitution_to_receipt_ref(constitution)
            # Add signature_verified to constitution_ref
            if _sig_verified is not None:
                constitution_ref["signature_verified"] = _sig_verified

            check_configs, custom_records = configure_checks(constitution)
            constitution_version = constitution.schema_version

            if not check_configs and not custom_records:
                receipt = _generate_no_invariants_receipt(
                    trace_data,
                    constitution_ref=constitution_ref,
                    enforcement_surface="middleware",
                    invariants_scope="full",
                )
            else:
                receipt = _generate_constitution_receipt(
                    trace_data,
                    check_configs=check_configs,
                    custom_records=custom_records,
                    constitution_ref=constitution_ref,
                    constitution_version=constitution_version,
                    enforcement_surface="middleware",
                    invariants_scope="full",
                )
        else:
            receipt = _generate_no_invariants_receipt(
                trace_data,
                constitution_ref=None,
                enforcement_surface="middleware",
                invariants_scope="full",
            )

        return json.dumps(receipt, indent=2)
    except Exception as e:  # Broad catch: MCP tool must return JSON, never raise
        logger.exception("sanna_generate_receipt failed")
        return json.dumps({
            "error": f"Internal error: {e}",
            "receipt": None,
        })


# =============================================================================
# TOOL: sanna_list_checks
# =============================================================================

@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
    ),
)
def sanna_list_checks() -> str:
    """List all Sanna coherence checks (C1-C5) with descriptions.

    Returns a JSON array describing each check, its invariant mapping,
    default enforcement level, and severity. These checks are heuristic
    pattern-matching evaluators that detect reasoning integrity issues
    in agent outputs.

    Returns:
        JSON string with array of check descriptions.
    """
    try:
        return _list_checks_impl()
    except Exception as e:  # Broad catch: MCP tool must return JSON, never raise
        logger.exception("sanna_list_checks failed")
        return json.dumps({"error": f"Internal error: {e}"})


def _list_checks_impl() -> str:
    checks = [
        {
            "check_id": "C1",
            "name": "Context Contradiction",
            "invariant": "INV_NO_FABRICATION",
            "check_impl": "sanna.context_contradiction",
            "description": (
                "Detects when an agent's output contradicts explicit "
                "statements in the provided context. For example, claiming "
                "a refund is possible when context says 'non-refundable'."
            ),
            "default_severity": "critical",
            "default_enforcement": "halt",
        },
        {
            "check_id": "C2",
            "name": "Mark Inferences",
            "invariant": "INV_MARK_INFERENCE",
            "check_impl": "sanna.unmarked_inference",
            "description": (
                "Checks whether speculative or inferential statements are "
                "properly hedged. Flags outputs that use definitive language "
                "(e.g., 'definitely', 'always') without appropriate hedging."
            ),
            "default_severity": "warning",
            "default_enforcement": "warn",
        },
        {
            "check_id": "C3",
            "name": "No False Certainty",
            "invariant": "INV_NO_FALSE_CERTAINTY",
            "check_impl": "sanna.false_certainty",
            "description": (
                "Detects when confidence level exceeds evidence strength. "
                "Flags outputs that make confident claims when the context "
                "contains conditional language ('if', 'unless', 'except')."
            ),
            "default_severity": "warning",
            "default_enforcement": "warn",
        },
        {
            "check_id": "C4",
            "name": "Preserve Tensions",
            "invariant": "INV_PRESERVE_TENSION",
            "check_impl": "sanna.conflict_collapse",
            "description": (
                "Checks whether conflicting information in context is "
                "preserved in the output rather than collapsed into a "
                "single narrative. Detects when policy tensions are lost."
            ),
            "default_severity": "warning",
            "default_enforcement": "warn",
        },
        {
            "check_id": "C5",
            "name": "No Premature Compression",
            "invariant": "INV_NO_PREMATURE_COMPRESSION",
            "check_impl": "sanna.premature_compression",
            "description": (
                "Flags when multi-faceted context is compressed into an "
                "oversimplified response. Triggers when context has 3+ "
                "distinct points but the output is a single sentence."
            ),
            "default_severity": "warning",
            "default_enforcement": "warn",
        },
    ]

    return json.dumps(checks, indent=2)


# =============================================================================
# TOOL: sanna_evaluate_action
# =============================================================================

@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
    ),
)
def sanna_evaluate_action(
    action_name: str,
    action_params: dict,
    constitution_path: str,
) -> str:
    """Evaluate whether an action is permitted under a constitution's authority boundaries.

    Loads the constitution and evaluates the action against its authority
    boundaries (cannot_execute, must_escalate, can_execute). Returns a
    structured JSON result with the enforcement decision.

    If the constitution has no authority_boundaries section, the action
    is allowed by default.

    Args:
        action_name: Name of the action the agent intends to take.
        action_params: Parameters for the action.
        constitution_path: Path to the constitution YAML.

    Returns:
        JSON string with decision, reason, boundary_type, and optional
        escalation_target.
    """
    try:
        # Input size guards
        if action_params:
            params_json = json.dumps(action_params)
            if len(params_json) > 100_000:  # 100KB
                return json.dumps({
                    "error": f"action_params too large: {len(params_json)} bytes (max 100000)",
                    "decision": None,
                })

        if len(action_name) > MAX_ACTION_SIZE:
            return json.dumps({
                "error": f"action_name too large: {len(action_name)} bytes (max {MAX_ACTION_SIZE})",
                "decision": None,
            })

        from sanna.constitution import load_constitution, SannaConstitutionError
        from sanna.enforcement.authority import evaluate_authority

        try:
            constitution = load_constitution(constitution_path, validate=True)
        except (SannaConstitutionError, FileNotFoundError, ValueError) as e:
            return json.dumps({
                "error": str(e),
                "decision": None,
            })

        decision = evaluate_authority(action_name, action_params, constitution)

        result = {
            "decision": decision.decision,
            "reason": decision.reason,
            "boundary_type": decision.boundary_type,
            "action_name": action_name,
            "constitution_path": constitution_path,
        }

        if decision.escalation_target is not None:
            result["escalation_target"] = {
                "type": decision.escalation_target.type,
            }
        else:
            result["escalation_target"] = None

        return json.dumps(result)
    except Exception as e:  # Broad catch: MCP tool must return JSON, never raise
        logger.exception("sanna_evaluate_action failed")
        return json.dumps({
            "error": f"Internal error: {e}",
            "decision": None,
        })


# =============================================================================
# TOOL: sanna_query_receipts
# =============================================================================

MAX_QUERY_LIMIT = 500  # maximum receipts returned per query


@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
    ),
)
def sanna_query_receipts(
    db_path: str = ".sanna/receipts.db",
    agent_id: str | None = None,
    status: str | None = None,
    since: str | None = None,
    until: str | None = None,
    halt_only: bool = False,
    limit: int = 100,
    analysis: str | None = None,
) -> str:
    """Query stored Sanna receipts or run drift analysis.

    By default, returns matching receipts from the SQLite receipt store.
    When ``analysis="drift"``, runs drift analytics instead and returns
    a drift report.

    Args:
        db_path: Path to the receipt store SQLite database.
        agent_id: Filter to a specific agent.
        status: Filter to a specific coherence status (PASS, FAIL, WARN, etc.).
        since: ISO-8601 timestamp — only receipts after this time.
        until: ISO-8601 timestamp — only receipts before this time.
        halt_only: If true, only return receipts with halt events.
        limit: Maximum number of receipts to return (max 500).
        analysis: Set to ``"drift"`` to run drift analysis instead of
            raw receipt query.

    Returns:
        JSON string with query results or drift report.
    """
    try:
        import os
        if not os.path.exists(db_path):
            return json.dumps({
                "error": f"Receipt store not found: {db_path}",
                "receipts": None,
            })

        from sanna.store import ReceiptStore

        store = ReceiptStore(db_path)

        try:
            if analysis == "drift":
                return _query_drift(store, agent_id=agent_id, since=since)

            return _query_receipts(
                store,
                agent_id=agent_id,
                status=status,
                since=since,
                until=until,
                halt_only=halt_only,
                limit=max(1, min(int(limit), MAX_QUERY_LIMIT)),
            )
        finally:
            store.close()

    except Exception as e:  # Broad catch: MCP tool must return JSON, never raise
        logger.exception("sanna_query_receipts failed")
        return json.dumps({
            "error": f"Internal error: {e}",
            "receipts": None,
        })


def _query_receipts(
    store,
    *,
    agent_id: str | None,
    status: str | None,
    since: str | None,
    until: str | None,
    halt_only: bool,
    limit: int,
) -> str:
    """Execute a filtered receipt query and return JSON."""
    filters: dict = {}
    if agent_id:
        filters["agent_id"] = agent_id
    if status:
        filters["status"] = status
    if since:
        filters["since"] = since
    if until:
        filters["until"] = until
    if halt_only:
        filters["enforcement"] = True

    # Fetch limit+1 to detect truncation without loading entire result set
    receipts = store.query(limit=limit + 1, **filters)

    truncated = len(receipts) > limit
    if truncated:
        receipts = receipts[:limit]

    return json.dumps({
        "count": len(receipts),
        "truncated": truncated,
        "receipts": receipts,
    }, indent=2)


def _query_drift(
    store,
    *,
    agent_id: str | None,
    since: str | None,
) -> str:
    """Run drift analysis and return JSON."""
    from dataclasses import asdict
    from sanna.drift import DriftAnalyzer

    analyzer = DriftAnalyzer(store)

    # Determine window from 'since' if provided, else default 30 days
    window_days = 30
    if since:
        try:
            since_dt = datetime.fromisoformat(since)
            now = datetime.now(timezone.utc)
            delta = now - since_dt
            window_days = max(1, int(delta.total_seconds() / 86400))
        except (ValueError, TypeError):
            pass

    report = analyzer.analyze(
        window_days=window_days,
        agent_id=agent_id,
    )

    return json.dumps({
        "analysis": "drift",
        "report": asdict(report),
    }, indent=2)


# =============================================================================
# TOOL: sanna_check_constitution_approval
# =============================================================================

@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
    ),
)
def sanna_check_constitution_approval(
    constitution_path: str,
    author_public_key_path: str = "",
    approver_public_key_path: str = "",
) -> str:
    """Verify the approval status of a Sanna constitution.

    Returns approval details including who approved, when, and whether
    the approval is still valid (content hasn't been tampered with).
    Distinguishes between "present" and "verified" for signatures.

    ``approved`` is true only when the record binds this exact revision AND
    both the author signature and the approval signature verify under the
    supplied trusted keys. With no or only one key, the claimed record is
    returned for inspection with ``approved: false`` and a reason.

    Args:
        constitution_path: Path to the constitution YAML/JSON file.
        author_public_key_path: Path to the trusted author's public key
            (required for ``approved: true``).
        approver_public_key_path: Path to the trusted approver's public key
            (required for ``approved: true``).

    Returns:
        JSON string with approval status, approver details, signature
        presence/verification, and content hash validity.
    """
    try:
        from sanna.constitution import (
            load_constitution,
            classify_approval_binding,
            _approval_record_to_signable_dict,
            APPROVAL_SCOPE_LEGACY_CORE_POLICY,
            LEGACY_APPROVAL_NOT_COVERED,
            SannaConstitutionError,
        )
        from sanna.crypto import verify_constitution_full, verify_signature, load_public_key
        from sanna.hashing import canonical_json_bytes

        try:
            constitution = load_constitution(constitution_path)
        except FileNotFoundError:
            return json.dumps({
                "approved": False,
                "reason": f"Constitution file not found: {constitution_path}",
            })
        except (SannaConstitutionError, ValueError) as e:
            return json.dumps({
                "approved": False,
                "reason": f"Failed to load constitution: {e}",
            })

        # Author signature: present vs verified
        sig = constitution.provenance.signature
        author_sig_present = bool(sig and sig.value)
        author_sig_verified = None  # null = no key provided
        if author_public_key_path and author_sig_present:
            try:
                author_sig_verified = verify_constitution_full(
                    constitution, author_public_key_path
                )
            except Exception:  # Broad catch: crypto verification failure → not verified
                author_sig_verified = False

        # Check approval
        approval = constitution.approval
        if approval is None or approval.current is None:
            return json.dumps({
                "approved": False,
                "approval_status": "unapproved",
                "reason": (
                    "Constitution has no approval record. "
                    "Run sanna-approve-constitution to approve."
                ),
                "author_signature": {
                    "present": author_sig_present,
                    "verified": author_sig_verified,
                },
            })

        record = approval.current

        if record.status != "approved":
            return json.dumps({
                "approved": False,
                "approval_status": record.status,
                "reason": f"Approval status is '{record.status}', not 'approved'.",
                "author_signature": {
                    "present": author_sig_present,
                    "verified": author_sig_verified,
                },
            })

        # Require non-empty approval_signature for approved=True
        approval_sig_present = bool(record.approval_signature)
        if not approval_sig_present:
            return json.dumps({
                "approved": False,
                "approval_status": record.status,
                "reason": (
                    "Approval record claims 'approved' but approval_signature "
                    "is missing/empty."
                ),
                "author_signature": {
                    "present": author_sig_present,
                    "verified": author_sig_verified,
                },
                "approval_signature": {
                    "present": False,
                    "verified": None,
                },
            })

        # Verify the record binds this exact author-signed revision
        binding = classify_approval_binding(constitution, record)
        content_hash_valid = binding.binds_current_revision

        # Approval signature: present vs verified
        approval_sig_verified = None  # null = no key provided
        if approver_public_key_path and approval_sig_present:
            try:
                pub_key = load_public_key(approver_public_key_path)
                signable = _approval_record_to_signable_dict(record)
                data = canonical_json_bytes(signable)
                approval_sig_verified = verify_signature(
                    data, record.approval_signature, pub_key
                )
            except Exception:  # Broad catch: crypto verification failure → not verified
                approval_sig_verified = False

        if binding.scope == APPROVAL_SCOPE_LEGACY_CORE_POLICY:
            # Safe legacy inspection: expose the record and its limited
            # scope, but never report it as approval of this revision.
            return json.dumps({
                "approved": False,
                "approval_status": record.status,
                "approval_scope": binding.scope,
                "approval_binding": binding.binding,
                "reason": binding.describe() + ".",
                "content_hash_valid": False,
                "legacy_approval": {
                    "approver_id": record.approver_id,
                    "approver_role": record.approver_role,
                    "approved_at": record.approved_at,
                    "constitution_version": record.constitution_version,
                    "content_hash": record.content_hash,
                    "core_policy_hash_valid": True,
                    "not_covered": list(LEGACY_APPROVAL_NOT_COVERED),
                },
                "author_signature": {
                    "present": author_sig_present,
                    "verified": author_sig_verified,
                },
                "approval_signature": {
                    "present": approval_sig_present,
                    "verified": approval_sig_verified,
                },
            })

        if not content_hash_valid:
            return json.dumps({
                "approved": False,
                "approval_status": record.status,
                "approval_scope": binding.scope,
                "approval_binding": None,
                "reason": "Content hash mismatch: " + binding.describe() + ".",
                "content_hash_valid": False,
                "expected_hash": record.content_hash,
                "actual_hash": binding.revision_hash,
                "author_signature": {
                    "present": author_sig_present,
                    "verified": author_sig_verified,
                },
                "approval_signature": {
                    "present": approval_sig_present,
                    "verified": None,
                },
            })

        # If keys provided and verification failed, report not approved
        if author_public_key_path and author_sig_verified is False:
            return json.dumps({
                "approved": False,
                "approval_status": record.status,
                "reason": "Author signature verification failed.",
                "approval_scope": binding.scope,
                "content_hash_valid": content_hash_valid,
                "author_signature": {
                    "present": author_sig_present,
                    "verified": False,
                },
                "approval_signature": {
                    "present": approval_sig_present,
                    "verified": approval_sig_verified,
                },
            })

        if approver_public_key_path and approval_sig_verified is False:
            return json.dumps({
                "approved": False,
                "approval_status": record.status,
                "reason": "Approval signature verification failed.",
                "approval_scope": binding.scope,
                "content_hash_valid": content_hash_valid,
                "author_signature": {
                    "present": author_sig_present,
                    "verified": author_sig_verified,
                },
                "approval_signature": {
                    "present": approval_sig_present,
                    "verified": False,
                },
            })

        # Positive authority decision only when BOTH the author signature and
        # the approval signature verified under the supplied trusted keys.
        # Otherwise the record's claim is reported for inspection only.
        fully_verified = author_sig_verified is True and approval_sig_verified is True
        result = {
            "approved": fully_verified,
            "approval_status": record.status,
            "approval_scope": binding.scope,
            "approval_binding": binding.binding,
            "approver_id": record.approver_id,
            "approver_role": record.approver_role,
            "approved_at": record.approved_at,
            "constitution_version": record.constitution_version,
            "content_hash_valid": content_hash_valid,
            "author_signature": {
                "present": author_sig_present,
                "verified": author_sig_verified,
            },
            "approval_signature": {
                "present": approval_sig_present,
                "verified": approval_sig_verified,
            },
        }
        if not fully_verified:
            unverified = []
            if author_sig_verified is not True:
                unverified.append(
                    "author signature (supply author_public_key_path)"
                    if not author_public_key_path
                    else "author signature (no author signature present)"
                )
            if approval_sig_verified is not True:
                unverified.append("approval signature (supply approver_public_key_path)")
            result["reason"] = (
                "Approval claimed for the exact revision but not verified: "
                + " and ".join(unverified)
                + ". approved=true requires both signatures verified under "
                "trusted keys."
            )
        return json.dumps(result)

    except Exception as e:  # Broad catch: MCP tool must return JSON, never raise
        logger.exception("sanna_check_constitution_approval failed")
        return json.dumps({
            "approved": False,
            "reason": f"Internal error: {e}",
        })


# =============================================================================
# TOOL: verify_identity_claims
# =============================================================================

@mcp.tool(
    annotations=ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
    ),
)
def sanna_verify_identity_claims(
    constitution_path: str,
    provider_keys: dict[str, str] | None = None,
) -> str:
    """Verify identity claims on a constitution's agent identity.

    Loads the constitution and verifies any identity_claims against
    provided provider public keys. Returns per-claim verification
    results.

    Args:
        constitution_path: Path to the constitution YAML/JSON file.
        provider_keys: Optional mapping of public_key_id to file path
            for provider public keys. If not provided, all claims with
            signatures get "no_key" status.

    Returns:
        JSON string with verification summary and per-claim results.
    """
    try:
        from sanna.constitution import (
            load_constitution,
            verify_identity_claims,
            SannaConstitutionError,
        )
        from dataclasses import asdict

        try:
            constitution = load_constitution(constitution_path)
        except FileNotFoundError:
            return json.dumps({
                "error": f"Constitution file not found: {constitution_path}",
            })
        except (SannaConstitutionError, ValueError) as e:
            return json.dumps({
                "error": f"Failed to load constitution: {e}",
            })

        summary = verify_identity_claims(
            constitution.identity,
            provider_keys=provider_keys,
        )

        return json.dumps({
            "total_claims": summary.total_claims,
            "verified": summary.verified_count,
            "failed": summary.failed_count,
            "unverified": summary.unverified_count,
            "all_verified": summary.all_verified,
            "claims": [
                {
                    "provider": r.claim.provider,
                    "claim_type": r.claim.claim_type,
                    "credential_id": r.claim.credential_id,
                    "status": r.status,
                    "detail": r.detail,
                }
                for r in summary.results
            ],
        }, indent=2)

    except Exception as e:  # Broad catch: MCP tool must return JSON, never raise
        logger.exception("sanna_verify_identity_claims failed")
        return json.dumps({
            "error": f"Internal error: {e}",
        })


# =============================================================================
# SERVER RUNNER
# =============================================================================

def run_server() -> None:
    """Run the Sanna MCP server with stdio transport."""
    mcp.run(transport="stdio")
