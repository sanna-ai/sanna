"""
Sanna Receipt offline verifier.

Validates receipts without any network access.

Exit codes:
  0 = valid
  2 = schema invalid
  3 = fingerprint mismatch
  4 = internal consistency error
  5 = other error
"""

import hashlib
import re
from dataclasses import dataclass, field as _field
from pathlib import Path
from typing import Optional

from jsonschema import validate, ValidationError

from .fingerprint import (
    compute_fingerprints,
    checks_trigger_selection_ambiguous,
    compute_null_trigger_presence_fingerprints,
)
from .hashing import (
    hash_text,
    hash_obj,
    hash_receipt_obj,
    receipt_canonical_json_bytes,
    receipt_key_orders_diverge,
    EMPTY_HASH,
    RECEIPT_PROFILE_CANONICAL,
    RECEIPT_PROFILE_LEGACY_TS_UTF16,
    RECEIPT_PROFILES,
)
from .utils.safe_json import safe_json_loads, safe_json_load

# Statuses that represent non-evaluated checks (excluded from pass/fail counting)
_NON_EVALUATED = {"NOT_CHECKED", "ERRORED"}

# Pattern for Receipt Triad hash values: bare 64 hex chars (v0.13.0+)
_TRIAD_HASH_PATTERN = re.compile(r"^[a-f0-9]{64}$")


# =============================================================================
# RECEIPT TRIAD VERIFICATION (Block I)
# =============================================================================

@dataclass
class TriadVerification:
    """Result of Receipt Triad hash verification.

    Attributes:
        present: Whether the receipt contains a gateway receipt_triad.
        input_hash_valid: Format check passed for input_hash.
        reasoning_hash_valid: Format check passed for reasoning_hash.
        action_hash_valid: Format check passed for action_hash.
        gateway_boundary_consistent: input_hash == action_hash when
            context_limitation is ``"gateway_boundary"``.
        input_recomputed: Re-computed input_hash (when tool name and
            args are recoverable from the receipt).
        input_hash_match: Whether re-computed input hash matches stored.
        context_limitation: The context_limitation value from the triad.
        errors: Verification errors (mismatches, format failures).
        warnings: Non-fatal issues (truncated content, missing fields).
    """
    present: bool = False
    input_hash_valid: bool = False
    reasoning_hash_valid: bool = False
    action_hash_valid: bool = False
    gateway_boundary_consistent: bool = False
    input_recomputed: Optional[str] = None
    input_hash_match: Optional[bool] = None
    #: Which commitment matched: TRIAD_SHAPE_PROTOCOL or TRIAD_SHAPE_HISTORICAL_TS.
    input_hash_shape: Optional[str] = None
    #: Why input_hash / action_hash were not recomputed (None when recomputed).
    input_recompute_skipped: Optional[str] = None
    context_limitation: str = ""
    errors: list = _field(default_factory=list)
    warnings: list = _field(default_factory=list)


#: Spec Section 7.2 gateway commitment: {"tool": name, "args": args}.
TRIAD_SHAPE_PROTOCOL = "protocol"
#: Commitment written by earlier TypeScript gateways: {"tool_name", "arguments"}.
TRIAD_SHAPE_HISTORICAL_TS = "historical_ts"

TRIAD_NOT_RECOMPUTED = "GATEWAY_TRIAD_NOT_RECOMPUTED"
TRIAD_HISTORICAL_TS = "GATEWAY_TRIAD_HISTORICAL_TS_SHAPE"


def _gateway_tool_call(receipt: dict, gw_v2: dict) -> tuple:
    """Tool name and arguments recorded in a gateway receipt.

    Returns ``(tool, args, ts_inputs, skip_reason)``. ``ts_inputs`` is True
    for the TypeScript gateway layout (``inputs.tool`` / ``inputs.args``);
    otherwise the Python layout is used (``action.tool`` in the gateway
    extension, JSON arguments in ``inputs.context``). ``skip_reason`` is a
    fixed description (never receipt content) when nothing can be recomputed.
    """
    inputs = receipt.get("inputs")
    if not isinstance(inputs, dict):
        inputs = {}

    if "tool" in inputs or "args" in inputs:
        tool, args = inputs.get("tool"), inputs.get("args")
        if isinstance(args, dict) and args.get("__redacted__") is True:
            return None, None, True, "inputs.args is redacted"
        if not isinstance(tool, str) or not isinstance(args, dict):
            return None, None, True, "inputs.tool / inputs.args are not a tool name and argument object"
        return tool, args, True, None

    action = gw_v2.get("action")
    tool = action.get("tool") if isinstance(action, dict) else None
    if not isinstance(tool, str) or not tool or "context" not in inputs:
        return None, None, False, "the tool call is not recorded in the receipt (e.g. hashes_only)"
    context = inputs["context"]
    if not isinstance(context, str):
        return None, None, False, "inputs.context is redacted"
    if "[TRUNCATED" in context or "[REDACTED" in context:
        return None, None, False, "stored arguments are truncated or redacted"
    if context == "":
        return tool, {}, False, None  # the Python gateway stores "" for no arguments
    try:
        args = safe_json_loads(context)
    except ValueError:
        return None, None, False, "inputs.context is not valid JSON"
    if not isinstance(args, dict):
        return None, None, False, "inputs.context is not a JSON object"
    return tool, args, False, None


def _triad_digest(obj: dict, profile: str) -> str:
    from .gateway.receipt_v2 import _coerce_floats_for_hashing
    return hashlib.sha256(
        receipt_canonical_json_bytes(_coerce_floats_for_hashing(obj), profile),
    ).hexdigest()


def verify_receipt_triad(receipt: dict, profile: Optional[str] = None) -> TriadVerification:
    """Re-compute and verify Receipt Triad hashes from receipt content.

    Checks performed:

    1. **Format** — all three hashes are bare 64-char lowercase hex.
    2. **Gateway boundary** — ``input_hash == action_hash`` when
       ``context_limitation`` is ``"gateway_boundary"`` (the gateway can
       only observe what it forwarded, not downstream execution).
    3. **Input/action re-computation** (spec Section 7.2) — when the tool
       name and arguments are in the receipt (TypeScript ``inputs.tool`` /
       ``inputs.args``, or Python ``action.tool`` + ``inputs.context``), the
       stored ``input_hash`` must equal SHA-256 of ``{"tool", "args"}``
       (``_justification`` removed). For the TypeScript layout only, the
       historical TypeScript commitment over ``{"tool_name", "arguments"}``
       is also accepted and reported with a warning. Both are encoded under
       ``profile`` -- the one canonicalization profile governing the
       receipt (selected as in :func:`verify_receipt` when omitted).
       Receipts without that material (hashes_only, redacted, truncated)
       are reported as not recomputed, never as matching.

    The reasoning hash cannot be re-computed because the justification
    is hashed and stripped before storage.  Only format validation is
    applied to the reasoning hash.

    Args:
        receipt: A Sanna receipt dict.
        profile: Receipt canonicalization profile.

    Returns:
        A ``TriadVerification`` with match results and any errors.
    """
    result = TriadVerification()

    extensions = receipt.get("extensions") or {}
    gw_v2 = extensions.get("com.sanna.gateway") or {}
    triad = gw_v2.get("receipt_triad")

    if not triad or not isinstance(triad, dict):
        return result  # No triad — v1 receipt, nothing to verify

    result.present = True
    result.context_limitation = triad.get("context_limitation", "")

    input_hash = triad.get("input_hash", "")
    reasoning_hash = triad.get("reasoning_hash", "")
    action_hash = triad.get("action_hash", "")

    # 1. Format validation
    result.input_hash_valid = bool(_TRIAD_HASH_PATTERN.match(input_hash))
    result.reasoning_hash_valid = bool(_TRIAD_HASH_PATTERN.match(reasoning_hash))
    result.action_hash_valid = bool(_TRIAD_HASH_PATTERN.match(action_hash))

    if not result.input_hash_valid:
        result.errors.append(
            f"input_hash has invalid format: '{input_hash}'"
        )
    if not result.reasoning_hash_valid:
        result.errors.append(
            f"reasoning_hash has invalid format: '{reasoning_hash}'"
        )
    if not result.action_hash_valid:
        result.errors.append(
            f"action_hash has invalid format: '{action_hash}'"
        )

    # 2. Gateway boundary constraint
    if result.context_limitation == "gateway_boundary":
        result.gateway_boundary_consistent = (input_hash == action_hash)
        if not result.gateway_boundary_consistent:
            result.errors.append(
                "Gateway boundary violation: input_hash != action_hash "
                "(at gateway boundary these must be equal)"
            )

    # 3. Input / action hash re-computation (spec Section 7.2)
    tool, args, ts_inputs, skip_reason = _gateway_tool_call(receipt, gw_v2)
    if skip_reason is not None:
        result.input_recompute_skipped = skip_reason
        result.warnings.append(
            f"{TRIAD_NOT_RECOMPUTED}: input_hash/action_hash were not "
            f"independently recomputed: {skip_reason}"
        )
        return result

    if profile is None:
        profile = (
            select_receipt_profile(receipt)
            if receipt_key_orders_diverge(receipt)
            else RECEIPT_PROFILE_CANONICAL
        )
    args_clean = {k: v for k, v in args.items() if k != "_justification"}
    try:
        result.input_recomputed = _triad_digest(
            {"tool": tool, "args": args_clean}, profile,
        )
        historical = (
            _triad_digest({"tool_name": tool, "arguments": args}, profile)
            if ts_inputs else None
        )
    except (TypeError, ValueError):
        result.input_recompute_skipped = "arguments cannot be canonicalized"
        result.warnings.append(
            f"{TRIAD_NOT_RECOMPUTED}: input_hash/action_hash were not "
            f"independently recomputed: arguments cannot be canonicalized"
        )
        return result

    if input_hash == result.input_recomputed:
        result.input_hash_shape = TRIAD_SHAPE_PROTOCOL
    elif historical is not None and input_hash == historical:
        result.input_hash_shape = TRIAD_SHAPE_HISTORICAL_TS
        result.warnings.append(
            f"{TRIAD_HISTORICAL_TS}: input_hash/action_hash match the "
            "historical TypeScript gateway commitment over "
            "{tool_name, arguments}, recomputed from inputs.tool/inputs.args; "
            "spec Section 7.2 receipts commit to {tool, args}"
        )
    result.input_hash_match = result.input_hash_shape is not None
    if not result.input_hash_match:
        result.errors.append(
            f"input_hash mismatch: stored {input_hash}, "
            f"recomputed {result.input_recomputed}"
        )

    return result


# =============================================================================
# VERIFICATION RESULT
# =============================================================================

@dataclass
class VerificationResult:
    """Result of receipt verification."""
    valid: bool
    exit_code: int
    errors: list
    warnings: list

    # Computed values for comparison
    computed_fingerprint: Optional[str] = None
    expected_fingerprint: Optional[str] = None
    computed_status: Optional[str] = None
    expected_status: Optional[str] = None

    # SAN-358: structured per-check results (session_manifest + invocation_anomaly)
    checks: list = _field(default_factory=list)


# =============================================================================
# SCHEMA LOADING
# =============================================================================

def get_schema_path() -> Path:
    """Get path to schema file."""
    script_dir = Path(__file__).parent
    candidates = [
        script_dir / "spec" / "receipt.schema.json",
        script_dir / "receipt.schema.json",
        Path("spec/schemas/receipt.schema.json"),
        Path("receipt.schema.json"),
    ]
    for path in candidates:
        if path.exists():
            return path
    raise FileNotFoundError(f"Schema not found. Tried: {[str(p) for p in candidates]}")


def load_schema(schema_path: Optional[str] = None) -> dict:
    """Load the JSON schema."""
    if schema_path:
        path = Path(schema_path)
    else:
        path = get_schema_path()
    with open(path) as f:
        return safe_json_load(f)


# =============================================================================
# VERIFICATION LOGIC
# =============================================================================

def verify_schema(receipt: dict, schema: dict | None) -> list:
    """Validate receipt against JSON schema. Returns list of errors.

    If ``schema`` is ``None``, schema validation is skipped and an empty list
    is returned. This is useful for isolated verifier testing where a caller
    wants to exercise the semantic checks without schema constraints.
    """
    if schema is None:
        return []
    errors = []
    try:
        validate(receipt, schema)
    except ValidationError as e:
        errors.append(f"Schema validation failed: {e.message}")
        if e.path:
            errors[-1] += f" (at {'.'.join(str(p) for p in e.path)})"
    return errors


#: Warning attached when a receipt's evidence holds under the historic
#: TypeScript JCS property order rather than Sanna Canonical JSON.
LEGACY_TS_UTF16_PROFILE_WARNING = (
    "LEGACY_TS_UTF16_CANONICALIZATION: receipt evidence is checked under the "
    "historic TypeScript JCS property order (UTF-16 code units), which differs "
    "from Sanna Canonical JSON (UTF-8 byte order) for this receipt's property "
    "names. Content hashes, short/full fingerprints and (when a key is "
    "supplied) the Ed25519 signature are all checked under that one profile."
)


def _receipt_integrity_holds(receipt: dict, profile: str) -> bool:
    """Content hashes and short/full fingerprint all hold under ``profile``."""
    try:
        content_errors, _ = verify_content_hashes(receipt, profile=profile)
        if content_errors:
            return False
        matches, _, _ = verify_fingerprint(receipt, profile=profile)
    except (TypeError, ValueError, AttributeError):
        return False
    return bool(matches)


def select_receipt_profile(receipt: dict, public_key=None) -> str:
    """Select the single canonicalization profile governing a receipt.

    Every content hash, both fingerprints and the Ed25519 signature of a
    receipt are verified under the profile returned here; outcomes are never
    combined across profiles. Receipts whose objects order property names
    identically under both profiles (all ordinary receipts) take the
    canonical profile without further work. Otherwise, in order:

    1. a profile under which content hashes, fingerprints and (if
       ``public_key``, a loaded Ed25519 key, is given) the signature all hold,
       canonical first;
    2. with a key, a profile under which the signature verifies, so integrity
       failures are reported against what the key actually signed;
    3. a profile under which content hashes and fingerprints hold, so a
       signature failure is reported against intact content;
    4. the canonical profile.

    The choice relies only on recomputed evidence, never on issuer, SDK or
    ordering labels carried by the receipt.
    """
    if not receipt_key_orders_diverge(receipt):
        return RECEIPT_PROFILE_CANONICAL

    integrity: dict = {}
    signed: dict = {}
    for profile in RECEIPT_PROFILES:
        integrity[profile] = _receipt_integrity_holds(receipt, profile)
        if public_key is None:
            if integrity[profile]:
                return profile
            continue
        from .crypto import _verify_receipt_with_key
        signed[profile] = _verify_receipt_with_key(receipt, public_key, profile)
        if integrity[profile] and signed[profile]:
            return profile
    for outcomes in (signed, integrity):
        for profile in RECEIPT_PROFILES:
            if outcomes.get(profile):
                return profile
    return RECEIPT_PROFILE_CANONICAL


def _load_receipt_public_key(public_key_path, public_key_pem):
    """Load the caller's receipt key (path or PEM); ``None`` if neither given."""
    from .crypto import load_public_key, load_public_key_from_pem
    if public_key_path is not None:
        return load_public_key(public_key_path)
    if public_key_pem is not None:
        return load_public_key_from_pem(public_key_pem)
    return None


def _selection_public_key(receipt: dict, public_key_path, public_key_pem):
    """Key for profile selection: only for a signed receipt and a loadable key.

    An unloadable key selects as if absent; the signature step then surfaces
    the key error exactly as before.
    """
    sig_block = receipt.get("receipt_signature")
    if not (isinstance(sig_block, dict) and sig_block.get("signature")):
        return None
    try:
        return _load_receipt_public_key(public_key_path, public_key_pem)
    except (OSError, ValueError, TypeError):
        return None


def verify_fingerprint(receipt: dict, profile: Optional[str] = None) -> tuple:
    """
    Verify receipt_fingerprint matches recomputed value.

    Supports both v0.13.0 (unified 12-field formula) and legacy
    (variable-length) fingerprint formats.

    ``profile`` fixes the receipt canonicalization profile. When omitted the
    profile is chosen by :func:`select_receipt_profile` (canonical for every
    receipt whose property-name order is profile-independent).

    Returns (matches, computed, expected)
    """
    if profile is None:
        profile = select_receipt_profile(receipt)

    # Detect v0.13.0 format — use spec_version or full_fingerprint as indicators
    # (correlation_id alone is not sufficient since legacy receipts may also use it)
    is_v013 = "spec_version" in receipt or "full_fingerprint" in receipt

    if is_v013:
        return _verify_fingerprint_v013(receipt, profile)
    else:
        return _verify_fingerprint_legacy(receipt, profile)


def _verify_fingerprint_v013(
    receipt: dict, profile: str = RECEIPT_PROFILE_CANONICAL,
) -> tuple:
    """Unified v1.0.0+ fingerprint verification.

    Delegates to compute_fingerprints in sanna.fingerprint for the
    cv-dispatched formula. Handles verifier-specific concerns: comparing
    computed against the receipt's claimed values and returning the
    (matches, computed, expected) tuple.
    """
    result = compute_fingerprints(receipt, profile)
    if result is None:
        return (False, "", "")
    expected_short = receipt.get("receipt_fingerprint", "")
    expected_full = receipt.get("full_fingerprint", "")
    if checks_trigger_selection_ambiguous(receipt):
        # Spec §4.3.1: every triggered_by is null or omitted and at least one
        # is an explicit null. Either supported selection rule may have been
        # used; the full fingerprint is REQUIRED and BOTH fingerprints must
        # match one rule's pair under this single profile.
        presence = compute_null_trigger_presence_fingerprints(receipt, profile)
        if expected_full:
            for pair in (result, presence):
                if (
                    pair is not None
                    and pair.receipt_fingerprint == expected_short
                    and pair.full_fingerprint == expected_full
                ):
                    return (True, pair.receipt_fingerprint, expected_short)
        return (False, result.receipt_fingerprint, expected_short)
    matches = result.receipt_fingerprint == expected_short
    if expected_full and result.full_fingerprint != expected_full:
        matches = False
    return (matches, result.receipt_fingerprint, expected_short)


def _verify_fingerprint_legacy(
    receipt: dict, profile: str = RECEIPT_PROFILE_CANONICAL,
) -> tuple:
    """Legacy fingerprint verification (variable-length formula)."""
    def hash_obj(obj, truncate: int = 64) -> str:
        return hash_receipt_obj(obj, truncate, profile)

    correlation_id = receipt.get("correlation_id", "")
    context_hash = receipt.get("context_hash", "")
    output_hash = receipt.get("output_hash", "")
    checks_version = receipt.get("checks_version", "")

    checks = receipt.get("checks", [])
    has_v061_fields = any(c.get("check_impl") is not None or c.get("replayable") is not None for c in checks)
    has_enforcement_fields = any(c.get("triggered_by") is not None for c in checks)
    if has_v061_fields:
        checks_data = [
            {
                "check_id": c.get("check_id", ""),
                "passed": c.get("passed"),
                "severity": c.get("severity", ""),
                "evidence": c.get("evidence"),
                "triggered_by": c.get("triggered_by"),
                "enforcement_level": c.get("enforcement_level"),
                "check_impl": c.get("check_impl"),
                "replayable": c.get("replayable"),
            }
            for c in checks
        ]
    elif has_enforcement_fields:
        checks_data = [
            {
                "check_id": c.get("check_id", ""),
                "passed": c.get("passed"),
                "severity": c.get("severity", ""),
                "evidence": c.get("evidence"),
                "triggered_by": c.get("triggered_by"),
                "enforcement_level": c.get("enforcement_level"),
            }
            for c in checks
        ]
    else:
        checks_data = [{"check_id": c.get("check_id", ""), "passed": c.get("passed"), "severity": c.get("severity", ""), "evidence": c.get("evidence")} for c in checks]
    checks_hash = hash_obj(checks_data, truncate=16)

    constitution_ref = receipt.get("constitution_ref")
    enforcement = receipt.get("enforcement")
    evaluation_coverage = receipt.get("evaluation_coverage")
    if constitution_ref:
        _cref = {k: v for k, v in constitution_ref.items() if k != "constitution_approval"}
        constitution_hash = hash_obj(_cref, truncate=16)
    else:
        constitution_hash = ""
    halt_hash = hash_obj(enforcement, truncate=16) if enforcement else ""

    if evaluation_coverage is not None:
        coverage_hash = hash_obj(evaluation_coverage, truncate=16)
        fingerprint_input = f"{correlation_id}|{context_hash}|{output_hash}|{checks_version}|{checks_hash}|{constitution_hash}|{halt_hash}|{coverage_hash}"
    else:
        fingerprint_input = f"{correlation_id}|{context_hash}|{output_hash}|{checks_version}|{checks_hash}|{constitution_hash}|{halt_hash}"

    authority_decisions = receipt.get("authority_decisions")
    escalation_events = receipt.get("escalation_events")
    source_trust_evaluations = receipt.get("source_trust_evaluations")
    if authority_decisions:
        fingerprint_input += f"|{hash_obj(authority_decisions, truncate=16)}"
    if escalation_events:
        fingerprint_input += f"|{hash_obj(escalation_events, truncate=16)}"
    if source_trust_evaluations:
        fingerprint_input += f"|{hash_obj(source_trust_evaluations, truncate=16)}"

    extensions = receipt.get("extensions")
    if extensions:
        fingerprint_input += f"|{hash_obj(extensions, truncate=16)}"

    computed = hash_text(fingerprint_input, truncate=16)
    expected = receipt.get("receipt_fingerprint", "")

    return (computed == expected, computed, expected)


def _format_spec_section_10_mismatch_error(
    enforcement_action: str,
    status_expected: str,
    status_computed: str,
) -> str:
    """Format the v1.3 spec §10 status-mismatch error (SAN-214, SAN-226).

    Used when `enforcement.action` disagrees with the recorded `status`,
    per the rules in Spec Section 4.6 / §10.

    CROSS-SDK PARITY: This text is byte-equivalent to the TypeScript verifier's
    equivalent error at sanna-ts/packages/core/src/verifier.ts:269-274. Any
    change here MUST be mirrored in sanna-ts to preserve the cross-SDK error
    text parity documented in sanna-ts/CLAUDE.md Cross-Language Compatibility.
    Third-party tooling pattern-matches on this string.
    """
    return (
        f"Status mismatch: receipt has enforcement.action='{enforcement_action}' "
        f"with status='{status_expected}' but v1.3 spec §10 requires "
        f"status='{status_computed}'. Receipt is cryptographically valid but "
        f"semantically defective: the audit trail misrepresents what governance "
        f"actually did."
    )


def verify_status_consistency(receipt: dict) -> tuple:
    """
    Verify status matches check outcomes.

    Rules:
    - FAIL if any severity=critical check failed
    - WARN if any severity=warning check failed (and no critical)
    - PASS otherwise

    Returns (matches, computed, expected)
    """
    checks = receipt.get("checks", [])
    # Exclude non-evaluated checks (NOT_CHECKED, ERRORED) from status computation
    standard_checks = [c for c in checks if c.get("status") not in _NON_EVALUATED]
    non_evaluated = [c for c in checks if c.get("status") in _NON_EVALUATED]

    # Severity hierarchy: critical/high → FAIL, warning/medium/low → WARN
    _FAIL_SEVERITIES = {"critical", "high"}
    _WARN_SEVERITIES = {"warning", "medium", "low"}
    critical_fails = sum(1 for c in standard_checks if not c.get("passed") and c.get("severity") in _FAIL_SEVERITIES)
    warning_fails = sum(1 for c in standard_checks if not c.get("passed") and c.get("severity") in _WARN_SEVERITIES)

    if critical_fails > 0:
        computed = "FAIL"
    elif warning_fails > 0:
        computed = "WARN"
    elif non_evaluated:
        computed = "PARTIAL"
    else:
        computed = "PASS"

    # Enforcement override (parity with receipt.py generate_receipt):
    # Covers all 4 enforcement.action values per Spec v1.3 Section 4.6.
    # halted → FAIL, warned → WARN, escalated → WARN (only when computed is PASS).
    # allowed → PASS is the default (no override).
    enforcement = receipt.get("enforcement")
    if enforcement and isinstance(enforcement, dict):
        _action = enforcement.get("action")
        if _action == "halted" and computed == "PASS":
            computed = "FAIL"
        elif _action == "warned" and computed == "PASS":
            computed = "WARN"
        elif _action == "escalated" and computed == "PASS":
            computed = "WARN"

    expected = receipt.get("status", "")
    return (computed == expected, computed, expected)


def verify_check_counts(receipt: dict) -> list:
    """Verify checks_passed and checks_failed match actual check results."""
    errors = []
    checks = receipt.get("checks", [])
    # Exclude non-evaluated checks (NOT_CHECKED, ERRORED) from count verification
    standard_checks = [c for c in checks if c.get("status") not in _NON_EVALUATED]

    actual_passed = sum(1 for c in standard_checks if c.get("passed"))
    actual_failed = len(standard_checks) - actual_passed

    if receipt.get("checks_passed") != actual_passed:
        errors.append(f"checks_passed mismatch: got {receipt.get('checks_passed')}, expected {actual_passed}")

    if receipt.get("checks_failed") != actual_failed:
        errors.append(f"checks_failed mismatch: got {receipt.get('checks_failed')}, expected {actual_failed}")

    return errors


def verify_hash_format(receipt: dict) -> list:
    """Verify hash fields have correct format.

    v0.13.0: receipt_id is UUID v4, hashes are 64-hex,
    receipt_fingerprint is 16-hex.
    Legacy: all fields are 16-hex.
    """
    errors = []
    is_v013 = "spec_version" in receipt or "full_fingerprint" in receipt

    if is_v013:
        # v0.13.0 format
        uuid_pattern = re.compile(
            r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
        )
        hex64_pattern = re.compile(r"^[a-f0-9]{64}$")
        hex16_pattern = re.compile(r"^[a-f0-9]{16}$")

        # receipt_id: UUID v4
        rid = receipt.get("receipt_id", "")
        if not uuid_pattern.match(rid):
            errors.append(f"receipt_id has invalid format: '{rid}' (expected UUID v4)")

        # receipt_fingerprint: 16 hex
        fp = receipt.get("receipt_fingerprint", "")
        if not hex16_pattern.match(fp):
            errors.append(f"receipt_fingerprint has invalid format: '{fp}' (expected 16 hex chars)")

        # full_fingerprint: 64 hex
        ffp = receipt.get("full_fingerprint", "")
        if ffp and not hex64_pattern.match(ffp):
            errors.append(f"full_fingerprint has invalid format: '{ffp}' (expected 64 hex chars)")

        # content hashes: 64 hex
        for field in ["context_hash", "output_hash"]:
            value = receipt.get(field, "")
            if not hex64_pattern.match(value):
                errors.append(f"{field} has invalid format: '{value}' (expected 64 hex chars)")
    else:
        # Legacy format: all 16-hex
        hex_pattern = re.compile(r"^[a-f0-9]{16}$")
        for field in ["receipt_id", "receipt_fingerprint", "context_hash", "output_hash"]:
            value = receipt.get(field, "")
            if not hex_pattern.match(value):
                errors.append(f"{field} has invalid format: '{value}' (expected 16 hex chars)")

    return errors


_REDACTION_MARKER_KEYS = frozenset({"__redacted__", "original_hash"})


def _is_redaction_marker(value: object) -> bool:
    """Return ``True`` if *value* is an exact spec section 2.11.1 marker dict.

    A valid marker has exactly the two spec fields (schema ``RedactionMarker``
    is ``additionalProperties: false``)::

        {"__redacted__": True, "original_hash": "<64-hex-sha256>"}

    Extra keys make it a malformed marker, never a redaction.
    """
    if not isinstance(value, dict):
        return False
    if set(value.keys()) != _REDACTION_MARKER_KEYS:
        return False
    if value.get("__redacted__") is not True:
        return False
    oh = value.get("original_hash", "")
    return isinstance(oh, str) and re.fullmatch(r"[a-f0-9]{64}", oh) is not None


def _collect_redacted_fields(inputs: dict, outputs: dict) -> list[str]:
    """Return JSON-path strings for every redaction marker found."""
    paths: list[str] = []
    if _is_redaction_marker((inputs or {}).get("context")):
        paths.append("inputs.context")
    if _is_redaction_marker((inputs or {}).get("query")):
        paths.append("inputs.query")
    if _is_redaction_marker((outputs or {}).get("response")):
        paths.append("outputs.response")
    return paths


# Known receipt slots that may carry a spec section 2.11.1 marker. The first two
# are the canonical (Python emitter) slots; the next two are the TypeScript
# gateway slots; inputs.query is a schema-declared marker slot (receipt.schema.json
# inputs.query oneOf RedactionMarker). Order is the deterministic error-reporting
# order.
_CANONICAL_REDACTION_SLOTS: tuple[str, ...] = ("inputs.context", "outputs.response")
_GATEWAY_REDACTION_SLOTS: tuple[str, ...] = _CANONICAL_REDACTION_SLOTS + (
    "inputs.args",
    "outputs.content",
    "inputs.query",
)

_MARKER_MALFORMED_DETAIL = (
    "malformed (expected exactly {__redacted__: true, original_hash: "
    "<64-char lowercase hex>}; missing/invalid original_hash or extra keys)"
)


def _is_protected_name_event_without_call_content(receipt: dict) -> bool:
    """Name-treated event (spec 2.14 / 2.22.5) that carries no call content.

    ``session_manifest`` and ``*_invocation_anomaly`` receipts protect names
    inside ``extensions`` (validated by ``verify_manifest``), not with spec
    section 2.11.1 call-content markers. Under ``content_mode='redacted'`` they
    need no call marker ONLY when their ``inputs`` / ``outputs`` carry nothing
    but the documented query (shared rule:
    ``verify_manifest.protected_event_retained_paths``):

    - ``session_manifest``: query absent/empty, the literal
      ``"session_manifest"`` or an exact marker;
    - anomalies: query absent/empty, an exact marker, or the treated
      ``<prefix><treated name>`` form (``verify_manifest.anomaly_query_is_treated``);
    - every other ``inputs`` / ``outputs`` value is ``None``, ``""`` or an
      exact spec section 2.11.1 marker.

    Raw call content (e.g. stringified arguments) keeps the ordinary
    call-marker requirement (and is also rejected by ``verify_manifest``).
    """
    event_type = receipt.get("event_type")
    if event_type not in _NON_CALL_EVENT_TYPES:
        return False
    if not isinstance(receipt.get("inputs"), dict) or not isinstance(receipt.get("outputs"), dict):
        return False
    from .verify_manifest import anomaly_query_is_treated, protected_event_retained_paths
    if protected_event_retained_paths(receipt):
        return False
    return anomaly_query_is_treated(receipt)


def _declared_redacted_fields(receipt: dict) -> frozenset[str] | None:
    """Return the ``redacted_fields`` declaration, or ``None`` if absent/malformed.

    ``None`` selects the historical canonical-slot rule. Malformed metadata
    (not a list, or a non-string entry) is rejected by schema validation in
    ``verify_receipt``; here it simply cannot establish redaction.
    """
    declared = receipt.get("redacted_fields")
    if not isinstance(declared, list):
        return None
    if not all(isinstance(p, str) for p in declared):
        return None
    return frozenset(declared)


def _check_gateway_redaction_markers_correct(receipt: dict) -> list[str]:
    """Verify content_mode declaration matches actual spec section 2.11.1 marker state.

    Stable umbrella error code: ``REDACTION_CLAIM_WITHOUT_MARKER`` (cross-SDK aligned
    with sanna-ts equivalent at packages/core/src/verifier-manifest.ts). The code is
    a single umbrella covering three distinct rejection cases (the fixture and the
    SDKs intentionally use one code for "redaction state mismatch" generally):

    1. ``content_mode='redacted'`` is claimed but neither ``inputs.context`` nor
       ``outputs.response`` contains a valid spec section 2.11.1 marker
       (``{__redacted__: True, original_hash: <64-hex>}``). The metadata claims
       redaction; the content shows none.
    2. ``content_mode='redacted'`` and a field has ``__redacted__: True`` but the
       marker is malformed (missing or invalid ``original_hash``). Attacker may
       have pre-populated a fake marker that bypassed FIX-12.
    3. ``content_mode='full'`` is claimed but a field IS a valid spec section 2.11.1
       marker. Claim/state mismatch the other direction (markers present without
       a corresponding metadata claim).

    Markers must be exact: the two spec fields and nothing else.

    Scope note: when ``redacted_fields`` is absent or malformed, only
    ``inputs.context`` and ``outputs.response`` are checked (the historical
    rule above, matching ``sanna.redaction._apply_redaction_markers``).
    Name-treated events (``session_manifest`` / ``*_invocation_anomaly``) that
    carry no call content are exempt from rule 1: their names are protected in
    extensions and validated by ``verify_manifest``
    (``_is_protected_name_event_without_call_content``).

    When ``redacted_fields`` is a list of strings it is a declaration that must
    be truthful against the known slots ``inputs.context``,
    ``outputs.response``, ``inputs.args``, ``outputs.content`` (the TypeScript
    gateway slots) and ``inputs.query`` (schema-declared marker slot):

    - ``content_mode='redacted'``: every declared path must be a known slot
      holding a valid marker, and at least one known slot must be declared.
      Unknown paths never establish redaction and are rejected. Undeclared
      slots are not inspected: a selective redaction leaves an unselected
      slot raw, even if its ordinary payload resembles a marker.
    - ``content_mode='full'``: a non-empty declaration is a claim/state mismatch.

    If future spec changes extend the redactable-field set, this function must
    be updated in lockstep. The
    parallel SAN-406 helper at ``verify_manifest._check_redaction_markers_correct``
    handles a different scope (com.sanna.manifest / com.sanna.anomaly redaction,
    spec sections 2.14 and 2.22.5); the two functions are complementary.

    Args:
        receipt: The receipt dict to verify.

    Returns:
        A list of error strings, each prefixed with
        ``REDACTION_CLAIM_WITHOUT_MARKER:``. Empty list if all states are consistent.
    """
    errors: list[str] = []
    content_mode = receipt.get("content_mode")
    inputs = receipt.get("inputs")
    outputs = receipt.get("outputs")
    if not isinstance(inputs, dict):
        inputs = {}
    if not isinstance(outputs, dict):
        outputs = {}
    ctx = inputs.get("context")
    resp = outputs.get("response")

    def _is_marker_attempt(v: object) -> bool:
        return isinstance(v, dict) and v.get("__redacted__") is True

    ctx_is_marker_attempt = _is_marker_attempt(ctx)
    resp_is_marker_attempt = _is_marker_attempt(resp)
    ctx_is_valid_marker = ctx_is_marker_attempt and _is_redaction_marker(ctx)
    resp_is_valid_marker = resp_is_marker_attempt and _is_redaction_marker(resp)

    declared = (
        _declared_redacted_fields(receipt)
        if content_mode in ("redacted", "full")
        else None
    )

    if content_mode == "redacted" and declared is not None:
        known = set(_GATEWAY_REDACTION_SLOTS)
        unknown = sorted(declared - known)
        if unknown:
            errors.append(
                "REDACTION_CLAIM_WITHOUT_MARKER: redacted_fields declares "
                f"unsupported path(s) {unknown}; only "
                f"{', '.join(_GATEWAY_REDACTION_SLOTS)} can carry spec section "
                "2.11.1 markers"
            )
        if not (declared & known):
            errors.append(
                "REDACTION_CLAIM_WITHOUT_MARKER: content_mode='redacted' is "
                "claimed but redacted_fields declares no known slot containing "
                "a valid spec section 2.11.1 marker"
            )
        # Only declared slots are inspected: a selective redaction leaves an
        # unselected slot raw, even if its payload happens to look like a marker.
        for path in _GATEWAY_REDACTION_SLOTS:
            if path not in declared:
                continue
            section, key = path.split(".")
            value = (inputs if section == "inputs" else outputs).get(key)
            if not _is_marker_attempt(value):
                errors.append(
                    f"REDACTION_CLAIM_WITHOUT_MARKER: redacted_fields declares "
                    f"{path} but it does not contain a spec section 2.11.1 marker"
                )
            elif not _is_redaction_marker(value):
                errors.append(
                    f"REDACTION_CLAIM_WITHOUT_MARKER: {path} marker is "
                    f"{_MARKER_MALFORMED_DETAIL}"
                )
    elif content_mode == "redacted":
        # Name-treated events (manifest / anomaly) with no call content protect
        # names in extensions, not with call markers (validated by verify_manifest).
        if not (ctx_is_valid_marker or resp_is_valid_marker) and not (
            _is_protected_name_event_without_call_content(receipt)
        ):
            errors.append(
                "REDACTION_CLAIM_WITHOUT_MARKER: content_mode='redacted' is "
                "claimed but neither inputs.context nor outputs.response contains "
                "a valid spec section 2.11.1 marker"
            )
        if ctx_is_marker_attempt and not ctx_is_valid_marker:
            errors.append(
                "REDACTION_CLAIM_WITHOUT_MARKER: inputs.context marker is "
                f"{_MARKER_MALFORMED_DETAIL}"
            )
        if resp_is_marker_attempt and not resp_is_valid_marker:
            errors.append(
                "REDACTION_CLAIM_WITHOUT_MARKER: outputs.response marker is "
                f"{_MARKER_MALFORMED_DETAIL}"
            )
    elif content_mode == "full":
        if ctx_is_valid_marker or resp_is_valid_marker:
            errors.append(
                "REDACTION_CLAIM_WITHOUT_MARKER: content_mode='full' is claimed "
                "but inputs/outputs contain spec section 2.11.1 markers "
                "(claim/state mismatch)"
            )
        if declared:
            errors.append(
                "REDACTION_CLAIM_WITHOUT_MARKER: content_mode='full' is claimed "
                "but redacted_fields declares redacted paths (claim/state mismatch)"
            )

    return errors


_NON_CALL_EVENT_TYPES = frozenset({
    "session_manifest",
    "invocation_anomaly",
    "cli_invocation_anomaly",
    "api_invocation_anomaly",
})


def _is_hashes_only_gateway_call(receipt: dict) -> bool:
    """Return ``True`` for a gateway tool-call receipt labeled ``hashes_only``.

    Manifest and anomaly receipts, and non-gateway surfaces, are excluded and
    keep the ordinary content-hash recompute.
    """
    return (
        receipt.get("content_mode") == "hashes_only"
        and receipt.get("enforcement_surface") == "gateway"
        and receipt.get("event_type") not in _NON_CALL_EVENT_TYPES
    )


#: Ordinary interceptor call events eligible for a declared hashes_only
#: content omission, keyed by the only enforcement surface that may emit them.
_INTERCEPTOR_CALL_EVENT_TYPES: dict[str, frozenset[str]] = {
    "cli_interceptor": frozenset({
        "cli_invocation_allowed", "cli_invocation_halted", "cli_invocation_escalated",
    }),
    "http_interceptor": frozenset({
        "api_invocation_allowed", "api_invocation_halted", "api_invocation_escalated",
    }),
}


def _is_hashes_only_interceptor_call(receipt: dict) -> bool:
    """Return ``True`` for an ordinary interceptor call labeled ``hashes_only``.

    Only ``cli_invocation_{allowed,halted,escalated}`` on ``cli_interceptor``
    and ``api_invocation_{allowed,halted,escalated}`` on ``http_interceptor``.
    """
    surface = receipt.get("enforcement_surface")
    event_type = receipt.get("event_type")
    if not isinstance(surface, str) or not isinstance(event_type, str):
        return False
    events = _INTERCEPTOR_CALL_EVENT_TYPES.get(surface)
    return (
        receipt.get("content_mode") == "hashes_only"
        and events is not None
        and event_type in events
    )


def _is_declared_hashes_only_interceptor_call(receipt: dict) -> bool:
    """An in-scope interceptor call carrying the exact interceptor declaration.

    Interceptor receipts without the declaration (legacy, including historic
    receipts labeled ``hashes_only`` that retain content) keep the ordinary
    content-hash recompute. A malformed declaration also keeps the recompute
    and is rejected by ``_check_hashes_only_attribution``.
    """
    if not _is_hashes_only_interceptor_call(receipt):
        return False
    present, declaration = _content_omission_declaration(
        receipt, _INTERCEPTOR_OMISSION_NAMESPACE,
    )
    return present and _is_exact_content_omission(declaration)


def _verify_hashes_only_gateway_call(
    receipt: dict, label: str = "gateway",
) -> tuple[list, list]:
    """Verify the ``hashes_only`` call shape (gateway, or declared interceptor).

    The emitter stores empty ``inputs`` / ``outputs`` objects and preserves the
    original ``context_hash`` / ``output_hash``. There is no content to rehash,
    so the digests are format-checked only; their integrity rests on the full
    fingerprint and Ed25519 signature, which are verified normally. Raw content
    on a call labeled ``hashes_only`` is rejected.
    """
    errors: list[str] = []
    warnings: list[str] = []
    inputs = receipt.get("inputs", {})
    outputs = receipt.get("outputs", {})
    if not (isinstance(inputs, dict) and not inputs and isinstance(outputs, dict) and not outputs):
        errors.append(
            f"content_mode='hashes_only' {label} call carries raw inputs/outputs "
            "(expected empty objects with preserved context_hash/output_hash)"
        )
    for field in ("context_hash", "output_hash"):
        value = receipt.get(field)
        if not (isinstance(value, str) and re.fullmatch(r"[a-f0-9]{64}", value)):
            errors.append(
                f"{field} is not a valid SHA-256 digest under "
                "content_mode='hashes_only' (expected 64-char lowercase hex)"
            )
    if not errors:
        warnings.append(
            "content_mode='hashes_only': inputs/outputs omitted; context_hash and "
            "output_hash are preserved digests and were not recomputed"
        )
    return errors, warnings


# Exact fingerprint-bound omission declaration recorded by the gateway emitter
# at extensions["com.sanna.gateway"]["content_omission"] for hashes_only call
# receipts (extensions participate in the receipt fingerprint).
_HASHES_ONLY_CONTENT_OMISSION: dict = {
    "content_mode": "hashes_only",
    "omitted_paths": ["inputs", "outputs"],
    "retained_digests": ["context_hash", "output_hash"],
    "independently_rehashable": False,
}


_GATEWAY_OMISSION_NAMESPACE = "com.sanna.gateway"
# The TypeScript CLI / HTTP interceptor writers record the same exact
# declaration at extensions["com.sanna.interceptor"]["content_omission"].
_INTERCEPTOR_OMISSION_NAMESPACE = "com.sanna.interceptor"


def _content_omission_declaration(
    receipt: dict, namespace: str = _GATEWAY_OMISSION_NAMESPACE,
) -> tuple[bool, object]:
    """Return ``(present, value)`` for ``extensions[namespace].content_omission``."""
    extensions = receipt.get("extensions")
    if not isinstance(extensions, dict):
        return False, None
    ns_ext = extensions.get(namespace)
    if not isinstance(ns_ext, dict) or "content_omission" not in ns_ext:
        return False, None
    return True, ns_ext["content_omission"]


def _is_exact_content_omission(value: object) -> bool:
    # Type-exact comparison: reject bool/int confusion (e.g. 0 for False).
    if not isinstance(value, dict) or set(value) != set(_HASHES_ONLY_CONTENT_OMISSION):
        return False
    return all(
        type(value[k]) is type(v) and value[k] == v
        for k, v in _HASHES_ONLY_CONTENT_OMISSION.items()
    )


def _is_stripped_hashes_only_gateway_call(receipt: dict) -> bool:
    if not _is_hashes_only_gateway_call(receipt):
        return False
    inputs = receipt.get("inputs")
    outputs = receipt.get("outputs")
    return isinstance(inputs, dict) and not inputs and isinstance(outputs, dict) and not outputs


def _omission_malformed_error(namespace: str) -> str:
    return (
        "HASHES_ONLY_OMISSION_DECLARATION_MALFORMED: "
        f"extensions['{namespace}'].content_omission must be exactly "
        "{content_mode: 'hashes_only', omitted_paths: ['inputs', 'outputs'], "
        "retained_digests: ['context_hash', 'output_hash'], "
        "independently_rehashable: false}"
    )


def _is_stripped_hashes_only_interceptor_call(receipt: dict) -> bool:
    if not _is_hashes_only_interceptor_call(receipt):
        return False
    inputs = receipt.get("inputs")
    outputs = receipt.get("outputs")
    return isinstance(inputs, dict) and not inputs and isinstance(outputs, dict) and not outputs


def _check_interceptor_omission_attribution(receipt: dict) -> tuple[list[str], list[str]]:
    """Attribute an interceptor hashes_only omission (declaration only).

    Interceptors have no legacy signature fallback: a receipt without the
    ``com.sanna.interceptor`` declaration is a legacy receipt verified by the
    ordinary content-hash recompute, so there is nothing to attribute.
    """
    present, declaration = _content_omission_declaration(
        receipt, _INTERCEPTOR_OMISSION_NAMESPACE,
    )
    if not present:
        return [], []
    if not _is_exact_content_omission(declaration):
        return [_omission_malformed_error(_INTERCEPTOR_OMISSION_NAMESPACE)], []
    if not _is_stripped_hashes_only_interceptor_call(receipt):
        return [
            "HASHES_ONLY_OMISSION_DECLARATION_MISMATCH: "
            "extensions['com.sanna.interceptor'].content_omission is declared but "
            "the receipt is not a content_mode='hashes_only' "
            "cli_invocation_{allowed,halted,escalated} cli_interceptor or "
            "api_invocation_{allowed,halted,escalated} http_interceptor call "
            "receipt with empty inputs/outputs (claim/state mismatch)"
        ], []
    return [], [
        "HASHES_ONLY_OMISSION_DECLARED: content omission attributed by the "
        "fingerprint-bound extensions['com.sanna.interceptor'].content_omission "
        "declaration; context_hash/output_hash were not independently recomputed"
    ]


def _check_hashes_only_attribution(
    receipt: dict, signature_verified: bool,
) -> tuple[list[str], list[str]]:
    """Attribute a hashes_only content omission to the emitter (spec 2.14).

    ``content_mode`` is unfingerprinted metadata, so on its own it cannot
    attribute the omission of ``inputs`` / ``outputs``. A stripped gateway
    call receipt is attributed when EITHER:

    - it carries the exact ``extensions["com.sanna.gateway"].content_omission``
      declaration (fingerprint-bound), OR
    - (supported legacy receipts emitted before the declaration existed) its
      Ed25519 receipt signature was verified against the caller-supplied
      trusted public key.

    Otherwise the omission is unattested and rejected. A malformed
    declaration, or a declaration on a receipt that is not a stripped
    hashes_only gateway call, is rejected regardless of signature. In every
    accepted case the retained digests are reported as not independently
    recomputed (see ``_verify_hashes_only_gateway_call``).

    Ordinary CLI / HTTP interceptor calls are attributed only by the exact
    ``extensions["com.sanna.interceptor"].content_omission`` declaration
    (``_check_interceptor_omission_attribution``). Each namespace attributes
    only its own surface: a gateway declaration on an interceptor receipt, or
    an interceptor declaration on a gateway receipt, is a mismatch.
    """
    errors, warnings = _check_gateway_omission_attribution(receipt, signature_verified)
    i_errors, i_warnings = _check_interceptor_omission_attribution(receipt)
    return errors + i_errors, warnings + i_warnings


def _check_gateway_omission_attribution(
    receipt: dict, signature_verified: bool,
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    warnings: list[str] = []
    present, declaration = _content_omission_declaration(receipt)
    stripped = _is_stripped_hashes_only_gateway_call(receipt)

    if present and not _is_exact_content_omission(declaration):
        errors.append(_omission_malformed_error(_GATEWAY_OMISSION_NAMESPACE))
        return errors, warnings
    if present and not stripped:
        errors.append(
            "HASHES_ONLY_OMISSION_DECLARATION_MISMATCH: content_omission is "
            "declared but the receipt is not a content_mode='hashes_only' gateway "
            "call receipt with empty inputs/outputs (claim/state mismatch)"
        )
        return errors, warnings
    if not stripped:
        return errors, warnings

    if present:
        warnings.append(
            "HASHES_ONLY_OMISSION_DECLARED: content omission attributed by the "
            "fingerprint-bound extensions['com.sanna.gateway'].content_omission "
            "declaration; context_hash/output_hash were not independently recomputed"
        )
    elif signature_verified:
        warnings.append(
            "HASHES_ONLY_LEGACY_SIGNED: legacy hashes_only receipt without a "
            "content_omission declaration; omission attributed via the verified "
            "trusted receipt signature; context_hash/output_hash were not "
            "independently recomputed"
        )
    else:
        errors.append(
            "HASHES_ONLY_OMISSION_UNATTESTED: content_mode='hashes_only' gateway "
            "call omits inputs/outputs without a fingerprint-bound "
            "extensions['com.sanna.gateway'].content_omission declaration and no "
            "trusted receipt signature was verified; the omission cannot be "
            "attributed to the emitter"
        )
    return errors, warnings


def verify_content_hashes(
    receipt: dict, profile: str = RECEIPT_PROFILE_CANONICAL,
) -> tuple[list, list]:
    """Verify context_hash and output_hash match actual content.

    Auto-detects hash length (16-hex legacy or 64-hex v0.13.0+). ``inputs``
    and ``outputs`` are encoded under the receipt canonicalization
    ``profile`` (``verify_receipt`` passes the one profile it selected).

    When a receipt contains redaction markers (SEC-1), the verifier
    hashes the marker-bearing ``inputs``/``outputs`` as-is (since the
    receipt was signed with markers in place) and reports which fields
    are redacted in the warnings list.

    A ``content_mode='hashes_only'`` gateway call receipt, or an ordinary
    CLI / HTTP interceptor call carrying the exact fingerprint-bound
    ``extensions["com.sanna.interceptor"].content_omission`` declaration,
    carries no content and is handled by ``_verify_hashes_only_gateway_call``
    instead. Interceptor receipts without that declaration are recomputed
    ordinarily.

    Returns:
        ``(errors, warnings)`` — two lists of strings.
    """
    if _is_hashes_only_gateway_call(receipt):
        return _verify_hashes_only_gateway_call(receipt)
    if _is_declared_hashes_only_interceptor_call(receipt):
        return _verify_hashes_only_gateway_call(receipt, label="interceptor")

    errors: list[str] = []
    warnings: list[str] = []

    inputs = receipt.get("inputs", {})
    outputs = receipt.get("outputs", {})

    stored_context_hash = receipt.get("context_hash", "")
    stored_output_hash = receipt.get("output_hash", "")

    # Detect hash length from stored hashes
    truncate = 16 if len(stored_context_hash) == 16 else 64

    computed_context_hash = hash_receipt_obj(inputs, truncate, profile)
    if computed_context_hash != stored_context_hash:
        errors.append(f"context_hash mismatch: computed {computed_context_hash}, stored {stored_context_hash} (inputs may have been tampered)")

    computed_output_hash = hash_receipt_obj(outputs, truncate, profile)
    if computed_output_hash != stored_output_hash:
        errors.append(f"output_hash mismatch: computed {computed_output_hash}, stored {stored_output_hash} (outputs may have been tampered)")

    # SEC-1: Note redacted fields in warnings
    redacted_paths = _collect_redacted_fields(inputs, outputs)
    for path in redacted_paths:
        warnings.append(f"Field '{path}' is redacted — content verified via original_hash marker")

    return errors, warnings


def verify_constitution_hash(receipt: dict) -> list:
    """Verify constitution_ref.policy_hash is a valid hex hash if present.

    Accepts both 16-char (legacy ConstitutionProvenance) and 64-char
    (full SHA-256 from constitution lifecycle) hashes.
    """
    errors = []
    constitution_ref = receipt.get("constitution_ref")
    if constitution_ref:
        doc_hash = constitution_ref.get("policy_hash", "")
        hex_pattern = re.compile(r"^[a-f0-9]{16,64}$")
        if not hex_pattern.match(doc_hash):
            errors.append(f"constitution_ref.policy_hash has invalid format: '{doc_hash}' (expected 16-64 hex chars)")
    return errors


_STATUS_EVIDENCE_HASH_PATTERN = re.compile(r"[a-f0-9]{64}")


def verify_constitution_status_binding(receipt: dict) -> list:
    """CFC-C (spec Sections 2.23.4 and 4.6): bind halt evidence to the cited policy.

    When ``enforcement.constitution_status_evidence`` is present (a non-null
    value), its ``constitution_policy_hash`` must be a 64-char lowercase
    SHA-256 hex string exactly equal to ``constitution_ref.policy_hash``. A
    malformed evidence object or a missing, malformed or different reference
    is an error. Absent or null evidence is out of scope (no errors), matching
    the schema's CFC-B/CFC-D treatment of null evidence. Purely local: no
    policy or network lookup.
    """
    enforcement = receipt.get("enforcement")
    if not isinstance(enforcement, dict):
        return []
    evidence = enforcement.get("constitution_status_evidence")
    if evidence is None:
        return []

    prefix = "CFC-C (spec Section 2.23.4): "
    if not isinstance(evidence, dict):
        return [f"{prefix}enforcement.constitution_status_evidence must be an object"]
    evidence_hash = evidence.get("constitution_policy_hash")
    if not isinstance(evidence_hash, str) or not _STATUS_EVIDENCE_HASH_PATTERN.fullmatch(evidence_hash):
        return [
            f"{prefix}enforcement.constitution_status_evidence.constitution_policy_hash "
            "is missing or malformed (expected 64 lowercase hex chars)"
        ]
    constitution_ref = receipt.get("constitution_ref")
    ref_hash = (
        constitution_ref.get("policy_hash") if isinstance(constitution_ref, dict) else None
    )
    if not isinstance(ref_hash, str) or not ref_hash:
        return [
            f"{prefix}constitution status evidence is present but the receipt has no "
            "constitution_ref.policy_hash to bind it to"
        ]
    if ref_hash != evidence_hash:
        return [
            f"{prefix}enforcement.constitution_status_evidence.constitution_policy_hash "
            f"'{evidence_hash}' does not equal constitution_ref.policy_hash '{ref_hash}'"
        ]
    return []


def verify_constitution_chain(
    receipt: dict,
    constitution_path: str,
    constitution_public_key_path: str | None = None,
    approver_public_key_path: str | None = None,
) -> tuple[list[str], list[str]]:
    """Verify the receipt-constitution chain.

    Checks:
    1. Constitution loads and policy_hash is valid.
    2. receipt.constitution_ref.policy_hash matches constitution.
    3. If public key provided, verifies constitution Ed25519 signature.
    4. If constitution_ref.key_id exists, matches constitution's key_id.
    5. If constitution has approval, verifies content_hash and (optionally) approval signature.

    Returns:
        ``(errors, warnings)`` — two lists of strings.
    """
    errors = []

    from .constitution import load_constitution, compute_constitution_hash, SannaConstitutionError

    try:
        constitution = load_constitution(constitution_path)
    except SannaConstitutionError as e:
        errors.append(f"Constitution integrity check failed: {e}")
        return errors, []
    except FileNotFoundError as e:
        errors.append(f"Constitution not found: {e}")
        return errors, []
    except ValueError as e:
        errors.append(f"Constitution validation failed: {e}")
        return errors, []

    if not constitution.policy_hash:
        errors.append("Constitution has no policy hash (not hashed or signed)")
        return errors, []

    # Warn if constitution is hashed but not Ed25519-signed
    warnings = []
    _sig = constitution.provenance.signature if constitution.provenance else None
    if not (_sig and getattr(_sig, 'value', None)):
        warnings.append(
            "Constitution is hashed but not signed (no cryptographic signature). "
            "Run: sanna-sign-constitution <path> --private-key <key>"
        )

    # Verify policy_hash matches
    computed = compute_constitution_hash(constitution)
    if computed != constitution.policy_hash:
        errors.append(
            f"Constitution policy_hash mismatch: computed {computed[:16]}..., "
            f"stored {constitution.policy_hash[:16]}..."
        )

    # Check receipt's constitution_ref matches
    const_ref = receipt.get("constitution_ref")
    if const_ref:
        receipt_hash = const_ref.get("policy_hash", "")
        if receipt_hash != constitution.policy_hash:
            errors.append(
                f"Receipt-constitution bond mismatch: receipt has policy_hash={receipt_hash[:16]}..., "
                f"constitution has {constitution.policy_hash[:16]}..."
            )

        # Verify signature value matches between receipt and constitution
        receipt_sig_value = const_ref.get("signature")
        const_sig = constitution.provenance.signature
        const_sig_value = const_sig.value if const_sig else None
        if receipt_sig_value and const_sig_value:
            if receipt_sig_value != const_sig_value:
                errors.append(
                    "Receipt references a different signed version of this constitution."
                )
            receipt_scheme = const_ref.get("scheme")
            const_scheme = const_sig.scheme if const_sig else None
            if receipt_scheme and const_scheme and receipt_scheme != const_scheme:
                errors.append(
                    f"Signature scheme mismatch: receipt has {receipt_scheme}, "
                    f"constitution has {const_scheme}"
                )

        # Verify constitution Ed25519 signature
        if constitution_public_key_path:
            sig = constitution.provenance.signature
            if not sig or not sig.value:
                errors.append("Constitution has no Ed25519 signature but --constitution-public-key was provided")
            else:
                from .crypto import verify_constitution_full
                valid = verify_constitution_full(constitution, constitution_public_key_path)
                if not valid:
                    errors.append("Constitution signature verification FAILED")

                # Check key_id matches
                ref_key_id = const_ref.get("key_id")
                if ref_key_id and sig.key_id and ref_key_id != sig.key_id:
                    errors.append(
                        f"Key ID mismatch: receipt has key_id={ref_key_id}, "
                        f"constitution has key_id={sig.key_id}"
                    )

    # v0.9.0: Verify approval chain
    approval_errors, approval_warnings = _verify_approval_chain(
        receipt, constitution, approver_public_key_path,
    )
    errors.extend(approval_errors)
    warnings.extend(approval_warnings)

    return errors, warnings


def _verify_approval_chain(
    receipt: dict,
    constitution,
    approver_public_key_path: str | None = None,
) -> tuple[list, list]:
    """Verify the constitution approval chain.

    Checks:
    1. If constitution has approval, content_hash binds the exact
       author-signed revision (error if it binds nothing; warning with
       limited scope if it is a legacy core-policy-hash record).
    2. If approver public key provided, verify approval Ed25519 signature.
       Without one, an 'approved' record must still carry a structurally
       valid Ed25519 signature (error if missing/malformed; warning that it
       is unverified otherwise).
    3. Receipt's constitution_approval matches constitution's approval.

    Returns (errors, warnings) tuple.
    """
    from .constitution import (
        classify_approval_binding,
        _approval_record_to_signable_dict,
        APPROVAL_SCOPE_LEGACY_CORE_POLICY,
        APPROVAL_SCOPE_UNBOUND,
    )
    from .hashing import canonical_json_bytes

    errors = []
    warnings = []
    approval = constitution.approval
    const_ref = receipt.get("constitution_ref") or {}
    receipt_approval = const_ref.get("constitution_approval")

    if approval is not None and approval.current is not None:
        record = approval.current

        # 1. Verify content_hash binds the exact author-signed revision.
        # Legacy records (content_hash == core policy_hash) are reported
        # with their limited scope; they never count as current approval.
        binding = classify_approval_binding(constitution, record)
        if binding.scope == APPROVAL_SCOPE_UNBOUND:
            errors.append(
                "Approval content_hash mismatch: " + binding.describe()
            )
        elif binding.scope == APPROVAL_SCOPE_LEGACY_CORE_POLICY:
            warnings.append(binding.describe())

        # 2. Verify approval status — pending/revoked are warnings, not errors
        if record.status not in ("approved", "pending", "revoked"):
            errors.append(
                f"Constitution approval status is '{record.status}' — unknown status"
            )
        elif record.status in ("pending", "revoked"):
            warnings.append(
                f"Constitution approval status is '{record.status}', not 'approved'"
            )

        # 3. Verify approval signature (if approver public key provided)
        if approver_public_key_path:
            if not record.approval_signature:
                errors.append(
                    "Constitution approval has no signature but --approver-public-key was provided"
                )
            else:
                from .crypto import verify_signature, load_public_key
                try:
                    pub_key = load_public_key(approver_public_key_path)
                    signable = _approval_record_to_signable_dict(record)
                    data = canonical_json_bytes(signable)
                    valid = verify_signature(data, record.approval_signature, pub_key)
                    if not valid:
                        errors.append("Approval signature verification FAILED")
                except (ValueError, TypeError, OSError) as e:
                    errors.append(f"Approval signature verification error: {e}")
        elif record.status == "approved":
            # Without an approver key the signature cannot be authenticated,
            # but an 'approved' record must still carry a structurally valid
            # Ed25519 signature: a missing or malformed one is never an
            # approval, whatever its binding scope.
            from .crypto import _is_well_formed_signature_b64
            if not record.approval_signature:
                errors.append(
                    "Constitution approval record claims 'approved' but "
                    "approval_signature is missing/empty"
                )
            elif not _is_well_formed_signature_b64(record.approval_signature):
                errors.append(
                    "Constitution approval record claims 'approved' but "
                    "approval_signature is not a structurally valid Ed25519 "
                    "signature (expected base64 of 64 bytes)"
                )
            else:
                warnings.append(
                    "Approval signature present but no --approver-public-key provided "
                    "— signature not verified"
                )

        # 4. Cross-check receipt's constitution_approval if present.
        # The SDK reports records that do not bind the current revision as
        # "unapproved"; that is consistent (the binding problem is reported
        # above), not a hidden approval.
        if receipt_approval and not (
            receipt_approval.get("status") == "unapproved"
            and not binding.binds_current_revision
        ):
            if receipt_approval.get("content_hash") != record.content_hash:
                errors.append(
                    "Receipt constitution_approval.content_hash does not match "
                    "constitution's approval record"
                )
            if receipt_approval.get("status") != record.status:
                errors.append(
                    "Receipt constitution_approval.status does not match "
                    "constitution's approval record"
                )
    else:
        # Constitution has no approval — receipt should say "unapproved"
        if receipt_approval:
            if receipt_approval.get("status") == "unapproved":
                pass  # Expected: unapproved constitution, receipt says unapproved
            else:
                errors.append(
                    "Receipt references a constitution_approval but constitution "
                    "has no approval block"
                )

    return errors, warnings


def verify_receipt(
    receipt: dict,
    schema: dict,
    public_key_path: str | None = None,
    public_key_pem: bytes | str | None = None,
    constitution_path: str | None = None,
    constitution_public_key_path: str | None = None,
    approver_public_key_path: str | None = None,
    *,
    receipt_profile: str | None = None,
) -> VerificationResult:
    """
    Full receipt verification.

    Args:
        receipt: The receipt dict to verify.
        schema: The JSON schema dict for validation.
        public_key_path: Path to an Ed25519 public key PEM file for signature
            verification. Mutually exclusive with ``public_key_pem``.
        public_key_pem: Ed25519 public key in PEM format (bytes or UTF-8 str)
            for signature verification. Intended for server-side callers that
            retrieve keys from a database. Mutually exclusive with
            ``public_key_path``.
        constitution_path: Path to the constitution YAML file.
        constitution_public_key_path: Path to the constitution signing public key.
        approver_public_key_path: Path to the approver public key.
        receipt_profile: Canonicalization profile already selected by the
            caller with :func:`select_receipt_profile` (e.g. a bundle that
            verifies fingerprint and signature separately). Omit to let this
            function select it.

    Exit codes:
      0 = valid
      2 = schema invalid
      3 = fingerprint mismatch
      4 = internal consistency error
      5 = other error
    """
    if public_key_path is not None and public_key_pem is not None:
        raise ValueError("Cannot specify both public_key_path and public_key_pem")

    errors = []
    warnings = []

    # SAN-226: Run semantic status-consistency BEFORE schema validation so the
    # v1.3 spec §10 reference text surfaces at the default CLI path. The v1.3
    # schema has allOf cross-field rules (receipt.schema.json allOf) that catch
    # the same status↔enforcement.action disagreement but produce the opaque
    # "'FAIL' was expected (at status)" text and exit_code=2, masking the
    # spec-referencing §10 language that SAN-214 established. This pre-empt
    # only fires when there is a genuine enforcement.action + status pair to
    # compare; any other structural issues fall through to schema validation
    # below. See SAN-226 discovery notes and test_san214.py.
    _enforcement_preempt = receipt.get("enforcement")
    _status_preempt = receipt.get("status", "")
    if (
        isinstance(_enforcement_preempt, dict)
        and _enforcement_preempt.get("action")
        and _status_preempt
    ):
        try:
            _sc_match, _sc_computed, _sc_expected = verify_status_consistency(receipt)
            if not _sc_match:
                _action = _enforcement_preempt.get("action")
                _sem_msg = _format_spec_section_10_mismatch_error(
                    enforcement_action=_action,
                    status_expected=_sc_expected,
                    status_computed=_sc_computed,
                )
                return VerificationResult(
                    valid=False,
                    exit_code=4,
                    errors=[_sem_msg],
                    warnings=[],
                    computed_status=_sc_computed,
                    expected_status=_sc_expected,
                )
        except Exception:
            # If status consistency check raises (e.g. malformed receipt),
            # fall through to schema validation which will surface the real
            # structural problem.
            pass

    # 1. Schema validation
    schema_errors = verify_schema(receipt, schema)
    if schema_errors:
        return VerificationResult(
            valid=False, exit_code=2,
            errors=schema_errors, warnings=[]
        )

    # 1b. SAN-358: event_type semantic checks (session_manifest).
    # Runs after schema validation (structural validity confirmed) but before
    # other checks so FAIL messages surface with the correct exit_code context.
    # Receipts without event_type (cv=9 / pre-v1.5 legacy) skip entirely.
    _manifest_checks: list = []
    _event_type = receipt.get("event_type")
    if _event_type == "session_manifest":
        from .verify_manifest import verify_session_manifest_receipt
        _manifest_checks = verify_session_manifest_receipt(receipt)
        for _chk in _manifest_checks:
            if _chk.status == "FAIL":
                errors.append(_chk.message)
            elif _chk.status == "WARN":
                warnings.append(_chk.message)
    # invocation_anomaly checks (check 11+12) require the receipt_set; single-receipt
    # mode emits WARN via verify_invocation_anomaly_receipt() with receipt_set=None.
    elif _event_type in ("invocation_anomaly", "cli_invocation_anomaly", "api_invocation_anomaly"):
        from .verify_manifest import verify_invocation_anomaly_receipt
        _manifest_checks = verify_invocation_anomaly_receipt(receipt, receipt_set=None)
        for _chk in _manifest_checks:
            if _chk.status == "FAIL":
                errors.append(_chk.message)
            elif _chk.status == "WARN":
                warnings.append(_chk.message)

    # 2. Hash format validation
    hash_errors = verify_hash_format(receipt)
    errors.extend(hash_errors)

    # 2a. One canonicalization profile governs the content hashes, both
    # fingerprints and the signature. Only receipts whose property-name order
    # differs between profiles need selection (canonical first, then the
    # historic TypeScript UTF-16 order).
    if not receipt_key_orders_diverge(receipt):
        receipt_profile = RECEIPT_PROFILE_CANONICAL
    elif receipt_profile is None:
        receipt_profile = select_receipt_profile(
            receipt,
            _selection_public_key(receipt, public_key_path, public_key_pem),
        )
    if receipt_profile == RECEIPT_PROFILE_LEGACY_TS_UTF16:
        warnings.append(LEGACY_TS_UTF16_PROFILE_WARNING)

    # 2b. Content hash verification (detects content tampering)
    content_hash_errors, content_hash_warnings = verify_content_hashes(
        receipt, profile=receipt_profile,
    )
    warnings.extend(content_hash_warnings)
    if content_hash_errors:
        errors.extend(content_hash_errors)
        return VerificationResult(
            valid=False, exit_code=3,
            errors=errors, warnings=warnings,
            checks=_manifest_checks,
        )

    # 2b-ii. Gateway redaction marker / content_mode consistency (SAN-516)
    errors.extend(_check_gateway_redaction_markers_correct(receipt))

    # 2c. Constitution hash format check
    constitution_errors = verify_constitution_hash(receipt)
    errors.extend(constitution_errors)

    # 2d. CFC-C halt-evidence binding (spec §2.23.4, §4.6). Only fires when
    # constitution status evidence is present; any error blocks a valid verdict.
    errors.extend(verify_constitution_status_binding(receipt))

    # 3a. v1.3+ minimum-required-fields assertion (SAN-213)
    _cv_str = receipt.get("checks_version", "")
    try:
        _cv_int = int(_cv_str)
    except (ValueError, TypeError):
        _cv_int = 0
    if _cv_int >= 10:
        # v1.5+: agent_identity required (SAN-370 / AARM R6 binding)
        agent_identity = receipt.get("agent_identity")
        if not agent_identity:
            errors.append(
                "v1.5+ receipt (checks_version >= 10) is missing required field: agent_identity"
            )
        elif not agent_identity.get("agent_session_id"):
            errors.append(
                "v1.5+ receipt agent_identity missing required sub-field: agent_session_id"
            )

    if _cv_int >= 9:
        # v1.4+: tool_name is required
        if not receipt.get("tool_name"):
            errors.append(
                "v1.4+ receipt (checks_version >= 9) is missing required field: tool_name"
            )

    # SAN-371: cv=9 receipts pass with informational warning indicating
    # partial R6 conformance only (agent_identity absent at cv<10 per spec
    # Section 2.19 line 780). cv=10 binds agent_identity for full R6.
    if _cv_int == 9:
        warnings.append(
            "CV9_LEGACY: Receipt at checks_version=9 (v1.4) verified successfully "
            "with the 20-field fingerprint formula. cv=9 receipts indicate partial "
            "R6 conformance only; agent_identity is absent. Receipts emitted at "
            "cv=10 (v1.5) bind agent_identity for full R6 conformance per spec "
            "Section 2.19. No re-emission required: existing signed cv=9 receipts "
            "remain cryptographically valid indefinitely."
        )

    if _cv_int >= 8:
        if not receipt.get("enforcement_surface"):
            errors.append(
                "v1.3+ receipt (checks_version >= 8) is missing required field: enforcement_surface"
            )
        if not receipt.get("invariants_scope"):
            errors.append(
                "v1.3+ receipt (checks_version >= 8) is missing required field: invariants_scope"
            )
        if errors:
            return VerificationResult(
                valid=False, exit_code=5,
                errors=errors, warnings=warnings,
                checks=_manifest_checks,
            )
    elif _cv_int in (6, 7):
        if not receipt.get("enforcement_surface"):
            warnings.append(
                f"Pre-v1.3 receipt (checks_version={_cv_int}): 'enforcement_surface' field "
                f"not present. This field was added in v1.3 (checks_version 8) and is not "
                f"required at this protocol version. Re-generate with SDK >=1.3 for v1.3 "
                f"integrity claims."
            )
        if not receipt.get("invariants_scope"):
            warnings.append(
                f"Pre-v1.3 receipt (checks_version={_cv_int}): 'invariants_scope' field "
                f"not present. This field was added in v1.3 (checks_version 8) and is not "
                f"required at this protocol version."
            )

    # 3. Fingerprint verification
    try:
        fp_match, fp_computed, fp_expected = verify_fingerprint(
            receipt, profile=receipt_profile,
        )
    except (TypeError, ValueError) as e:
        return VerificationResult(
            valid=False, exit_code=3,
            errors=[f"Fingerprint computation failed ({type(e).__name__}: {e}). Non-JSON-serializable data?"],
            warnings=warnings,
            checks=_manifest_checks,
        )

    # 4. Status consistency
    status_match, status_computed, status_expected = verify_status_consistency(receipt)

    # 5. Check counts
    count_errors = verify_check_counts(receipt)
    errors.extend(count_errors)

    # 6. Governance warning: FAIL with critical failure but no enforcement
    checks = receipt.get("checks", [])
    has_critical_fail = any(not c.get("passed") and c.get("severity") == "critical" for c in checks)
    receipt_status = receipt.get("status", "")
    has_enforcement = receipt.get("enforcement") is not None
    if receipt_status == "FAIL" and has_critical_fail and not has_enforcement:
        warnings.append("Receipt has FAIL status with critical check failure but no enforcement recorded")

    # 7. Receipt signature verification (if public key provided)
    signature_verified = False
    if public_key_path is not None or public_key_pem is not None:
        sig_block = receipt.get("receipt_signature")
        if not sig_block:
            errors.append("Receipt has no signature but a public key was provided")
        else:
            from .crypto import _verify_receipt_with_key
            sig_valid = _verify_receipt_with_key(
                receipt,
                _load_receipt_public_key(public_key_path, public_key_pem),
                receipt_profile,
            )
            if not sig_valid:
                errors.append("Receipt signature verification FAILED — receipt may have been tampered")
            else:
                signature_verified = True

    # 7b. hashes_only content-omission attribution (fingerprint-bound
    # declaration, or verified trusted signature for legacy receipts).
    attribution_errors, attribution_warnings = _check_hashes_only_attribution(
        receipt, signature_verified,
    )
    errors.extend(attribution_errors)
    warnings.extend(attribution_warnings)

    # 8. Constitution chain verification (if constitution path provided)
    if constitution_path:
        chain_errors, chain_warnings = verify_constitution_chain(
            receipt, constitution_path, constitution_public_key_path,
            approver_public_key_path=approver_public_key_path,
        )
        errors.extend(chain_errors)
        warnings.extend(chain_warnings)
    elif receipt.get("constitution_ref"):
        # Receipt references a constitution but none was provided for verification
        warnings.append(
            "Constitution chain NOT verified — receipt references a constitution "
            "but none was provided for verification"
        )

    # 9. Receipt Triad verification (Block I — v2 gateway receipts)
    triad_result = verify_receipt_triad(receipt, receipt_profile)
    if triad_result.present:
        errors.extend(triad_result.errors)
        warnings.extend(triad_result.warnings)

    # 9b. Interceptor assurance (SAN-765 / spec Section 7.3): an authority-only receipt with a top-level
    # Receipt Triad never ran reasoning checks, so assurance must be "partial" (not "full").
    if receipt.get("invariants_scope") == "authority_only" and any(
        isinstance(receipt.get(_h), str) for _h in ("input_hash", "reasoning_hash", "action_hash")
    ):
        if receipt.get("assurance") != "partial":
            errors.append(
                "Authority-only receipt (invariants_scope=authority_only) with a Receipt Triad "
                "must have assurance='partial' per spec Section 7.3 (no reasoning checks ran)."
            )

    # 10. Identity verification reporting (point-in-time, no re-verification)
    iv = receipt.get("identity_verification")
    if iv and isinstance(iv, dict):
        total = iv.get("total_claims", 0)
        verified = iv.get("verified", 0)
        if not iv.get("all_verified", True):
            warnings.append(
                f"Identity claims: {total} total, {verified} verified "
                f"(not all claims verified)"
            )

    # Determine result
    if not fp_match:
        errors.insert(0, f"Fingerprint mismatch: computed {fp_computed}, expected {fp_expected}")
        return VerificationResult(
            valid=False, exit_code=3,
            errors=errors, warnings=warnings,
            computed_fingerprint=fp_computed,
            expected_fingerprint=fp_expected,
            checks=_manifest_checks,
        )

    if not status_match or count_errors:
        if not status_match:
            enforcement = receipt.get("enforcement")
            enforcement_action = (
                enforcement.get("action")
                if isinstance(enforcement, dict) and enforcement.get("action")
                else None
            )
            if enforcement_action:
                msg = _format_spec_section_10_mismatch_error(
                    enforcement_action=enforcement_action,
                    status_expected=status_expected,
                    status_computed=status_computed,
                )
            else:
                msg = f"Status mismatch: computed {status_computed}, expected {status_expected}"
            errors.insert(0, msg)
        return VerificationResult(
            valid=False, exit_code=4,
            errors=errors, warnings=warnings,
            computed_status=status_computed,
            expected_status=status_expected,
            checks=_manifest_checks,
        )

    if errors:
        return VerificationResult(
            valid=False, exit_code=5,
            errors=errors, warnings=warnings,
            checks=_manifest_checks,
        )

    return VerificationResult(
        valid=True, exit_code=0,
        errors=[], warnings=warnings,
        computed_fingerprint=fp_computed,
        expected_fingerprint=fp_expected,
        computed_status=status_computed,
        expected_status=status_expected,
        checks=_manifest_checks,
    )


class DuplicateReceiptIdError(ValueError):
    """A receipt set contains repeated receipt_id values (see verify_receipt_set)."""

    def __init__(self, duplicate_ids: list):
        self.duplicate_ids = list(duplicate_ids)
        super().__init__(
            "Receipt set contains duplicate receipt_id values "
            f"({', '.join(repr(d) for d in self.duplicate_ids)}); per-receipt results "
            "cannot be reported unambiguously"
        )


def verify_receipt_set(
    receipts: list[dict],
    schema: dict | None = None,
    public_key: object | None = None,
    *,
    public_key_path: str | None = None,
    public_key_pem: bytes | str | None = None,
    constitution_path: str | None = None,
    constitution_public_key_path: str | None = None,
    approver_public_key_path: str | None = None,
) -> dict[str, "VerificationResult"]:
    """Verify a set of receipts with cross-receipt checks (SAN-358).

    Each receipt is verified individually via verify_receipt(); additionally,
    receipts with anomaly event_types get cross-receipt parent-resolution
    checks (checks 11 and 12) against the full receipt set.

    Args:
        receipts: List of receipt dicts.
        schema: JSON schema dict (optional; loaded from default path if None).
        public_key: Reserved; never used for verification. Passing anything
            other than ``None`` raises ``ValueError`` so a caller cannot
            believe signatures were checked when they were not. Use
            ``public_key_path`` or ``public_key_pem``.
        public_key_path: Trusted Ed25519 public key PEM file. Every member is
            verified against this one key exactly as :func:`verify_receipt`
            does for a single receipt (an unsigned member, or one whose
            signature does not verify, is invalid). Mutually exclusive with
            ``public_key_pem``. Per-member key resolution is not performed.
        public_key_pem: Trusted Ed25519 public key in PEM form; same
            semantics as ``public_key_path``.
        constitution_path, constitution_public_key_path,
        approver_public_key_path: Passed unchanged to
            :func:`verify_receipt` for every member (single-receipt semantics).

    Returns:
        Mapping from receipt_id to VerificationResult. Each result includes
        any cross-receipt checks merged into its checks list.

    Raises:
        DuplicateReceiptIdError: Two or more receipts share a receipt_id, so
            per-receipt results cannot be reported unambiguously.
    """
    from .verify_manifest import verify_invocation_anomaly_receipt

    if public_key is not None:
        raise ValueError(
            "verify_receipt_set(public_key=...) is not supported; pass "
            "public_key_path= or public_key_pem= to verify member signatures"
        )
    if public_key_path is not None and public_key_pem is not None:
        raise ValueError("Cannot specify both public_key_path and public_key_pem")

    # Results are keyed by receipt_id; a repeated id would overwrite one
    # member's result with another's, so reject the ambiguous input.
    seen_ids: set = set()
    duplicate_ids: list = []
    for r in receipts:
        rid = r.get("receipt_id", "")
        if rid in seen_ids and rid not in duplicate_ids:
            duplicate_ids.append(rid)
        seen_ids.add(rid)
    if duplicate_ids:
        raise DuplicateReceiptIdError(duplicate_ids)

    if schema is None:
        schema = load_schema()

    _ANOMALY_TYPES = frozenset({
        "invocation_anomaly", "cli_invocation_anomaly", "api_invocation_anomaly"
    })

    results: dict[str, VerificationResult] = {}

    for receipt in receipts:
        receipt_id = receipt.get("receipt_id", "")
        result = verify_receipt(
            receipt, schema,
            public_key_path=public_key_path,
            public_key_pem=public_key_pem,
            constitution_path=constitution_path,
            constitution_public_key_path=constitution_public_key_path,
            approver_public_key_path=approver_public_key_path,
        )

        event_type = receipt.get("event_type")
        if event_type in _ANOMALY_TYPES:
            # Run cross-receipt checks with the full receipt set. Only checks
            # 11 and 12 depend on the set; the per-receipt checks (event type,
            # redaction_markers_correct) were already counted by verify_receipt()
            # and must not be counted twice.
            from .verify_manifest import CROSS_RECEIPT_CHECK_NAMES as _CROSS_NAMES
            cross_checks = [
                c for c in verify_invocation_anomaly_receipt(receipt, receipt_set=receipts)
                if c.name in _CROSS_NAMES
            ]
            # Merge cross-receipt checks into the result, replacing the WARN
            # placeholders that verify_receipt() emitted for checks 11 and 12.
            retained = [c for c in result.checks if c.name not in _CROSS_NAMES]
            merged_checks = retained + cross_checks

            # Re-derive errors and warnings from the merged check list.
            extra_errors = [c.message for c in cross_checks if c.status == "FAIL"]
            extra_warnings = [c.message for c in cross_checks if c.status == "WARN"]
            # Remove the original WARN placeholders from warnings (they were
            # added by verify_receipt's single-receipt anomaly dispatch).
            from .verify_manifest import _CROSS_RECEIPT_SKIP_MSG
            filtered_warnings = [
                w for w in result.warnings if w != _CROSS_RECEIPT_SKIP_MSG
            ]

            new_errors = result.errors + extra_errors
            new_warnings = filtered_warnings + extra_warnings
            new_valid = result.valid and not extra_errors
            new_exit_code = result.exit_code
            if extra_errors and new_exit_code == 0:
                new_exit_code = 5

            result = VerificationResult(
                valid=new_valid,
                exit_code=new_exit_code,
                errors=new_errors,
                warnings=new_warnings,
                computed_fingerprint=result.computed_fingerprint,
                expected_fingerprint=result.expected_fingerprint,
                computed_status=result.computed_status,
                expected_status=result.expected_status,
                checks=merged_checks,
            )

        results[receipt_id] = result

    return results
