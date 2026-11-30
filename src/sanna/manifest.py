"""
Manifest Phase 1: governed capability surface receipt builder.

Reads a constitution and (optionally) an MCP tool catalog and produces a
com.sanna.manifest extension dict per v1.5 spec Section 2.20. The dict
flows into a session_manifest receipt emitted at session initialization.

This module is shared composition logic. The gateway calls it for the
MCP surface; CLI + HTTP interceptors call it for their respective surfaces
in SAN-206.
"""

from __future__ import annotations

import re
from typing import Any, Literal, Optional

from .constitution import Constitution
from .enforcement.authority import evaluate_authority


# Stable suppression_reason enum per v1.5 spec Section 2.21
SUPPRESSION_REASON_CANNOT_EXECUTE = "cannot_execute"
SUPPRESSION_REASON_POLICY_DENIED = "policy_denied"
SUPPRESSION_REASON_ESCALATION_SUPPRESSED = "escalation_suppressed"
SUPPRESSION_REASON_SERVER_DEFAULT_DENIED = "server_default_denied"
SUPPRESSION_REASON_CONSTITUTION_INVALID = "constitution_invalid"
SUPPRESSION_REASON_CONTENT_MODE_REDACTED = "content_mode_redacted"
SUPPRESSION_REASON_UNKNOWN = "unknown"

VALID_SUPPRESSION_REASONS = frozenset({
    SUPPRESSION_REASON_CANNOT_EXECUTE,
    SUPPRESSION_REASON_POLICY_DENIED,
    SUPPRESSION_REASON_ESCALATION_SUPPRESSED,
    SUPPRESSION_REASON_SERVER_DEFAULT_DENIED,
    SUPPRESSION_REASON_CONSTITUTION_INVALID,
    SUPPRESSION_REASON_CONTENT_MODE_REDACTED,
    SUPPRESSION_REASON_UNKNOWN,
})

MANIFEST_VERSION = "0.1"


def generate_manifest(
    constitution: Optional[Constitution],
    mcp_tools: Optional[list[str]] = None,
    surfaces: Optional[list[str]] = None,
    content_mode: Optional[str] = None,
    *,
    cli_interceptor_active: bool = False,
) -> dict[str, Any]:
    """Generate the com.sanna.manifest extension dict for a session.

    Args:
        constitution: The active constitution. May be None (returns a
            fail-closed empty surface with constitution_invalid reasons
            for any provided MCP tools).
        mcp_tools: Optional list of MCP tool names from the gateway's
            downstream catalog. If None, the MCP surface section is
            omitted. If provided, each tool is evaluated via
            evaluate_authority and bucketed into delivered or suppressed.
        surfaces: Optional list of surface names to include. When None
            (default), all surfaces are included. When provided, only
            listed surfaces appear in the returned dict.
        content_mode: Optional content mode. "redacted" applies
            v1.5 Section 2.14 (post-SAN-377) redaction. "hashes_only"
            replaces names with SHA-256 hex via canonical hash_text.
        cli_interceptor_active: Set only by an activated CLI interceptor
            (enforcement_surface ``cli_interceptor``). When the constitution
            declares no ``cli_permissions`` block, the evaluator allows every
            invocation, so the cli surface then describes that effective
            default: empty lists, no reasons, ``mode: "permissive"`` -- the
            same bytes (and content-mode treatment) as a declared empty
            permissive block. Default False: generic callers keep omitting
            an undeclared cli surface. No effect when the block is declared.

    Returns:
        A dict with keys: version, composition_basis, surfaces. surfaces
        contains optional sub-objects mcp / cli / http depending on what
        the constitution declares + what mcp_tools provides + the surfaces
        filter.
    """
    surfaces_dict: dict[str, Any] = {}

    if mcp_tools is not None:
        surfaces_dict["mcp"] = _generate_mcp_surface(constitution, mcp_tools)

    if constitution is not None and (constitution.cli_permissions is not None or cli_interceptor_active):
        surfaces_dict["cli"] = _generate_cli_surface(constitution)

    if constitution is not None and constitution.api_permissions is not None:
        surfaces_dict["http"] = _generate_http_surface(constitution)

    # SAN-206: surfaces filter
    if surfaces is not None:
        surfaces_dict = {k: v for k, v in surfaces_dict.items() if k in surfaces}

    # SAN-206: content_mode redaction (per v1.5 Section 2.14 + SAN-377)
    if content_mode == "redacted":
        for surface in surfaces_dict.values():
            _redact_for_redacted_mode(surface)
    elif content_mode == "hashes_only":
        for surface in surfaces_dict.values():
            _redact_for_hashes_only_mode(surface)

    return {
        "version": MANIFEST_VERSION,
        "composition_basis": "static",
        "surfaces": surfaces_dict,
    }


def _generate_mcp_surface(
    constitution: Optional[Constitution],
    mcp_tools: list[str],
) -> dict[str, Any]:
    """Build the MCP surface sub-object."""
    delivered: list[str] = []
    suppressed: list[str] = []
    suppression_reasons: dict[str, str] = {}

    if constitution is None or constitution.authority_boundaries is None:
        for name in sorted(mcp_tools):
            suppressed.append(name)
            suppression_reasons[name] = SUPPRESSION_REASON_CONSTITUTION_INVALID
        return {
            "tools_delivered": [],
            "tools_suppressed": suppressed,
            "suppression_reasons": suppression_reasons,
        }

    ab = constitution.authority_boundaries
    escalation_visibility = ab.escalation_visibility

    for name in sorted(mcp_tools):
        decision = evaluate_authority(name, {}, constitution)
        if decision.decision == "halt":
            suppressed.append(name)
            suppression_reasons[name] = SUPPRESSION_REASON_CANNOT_EXECUTE
        elif decision.decision == "escalate":
            if escalation_visibility == "suppressed":
                suppressed.append(name)
                suppression_reasons[name] = SUPPRESSION_REASON_ESCALATION_SUPPRESSED
            else:
                delivered.append(name)
        else:
            delivered.append(name)

    return {
        "tools_delivered": delivered,
        "tools_suppressed": suppressed,
        "suppression_reasons": suppression_reasons,
    }


# Separator between an executable name and a rule position in a qualified
# CLI selector (spec Section 2.20.4). Constitution validation rejects path
# separators in cli_permissions binaries, so a bare executable token never
# contains it and a qualified selector always does.
CLI_SELECTOR_SEPARATOR = "/"

# Executable names spelled out in a qualified selector: the RFC 3986
# unreserved ASCII set. Every qualified selector is therefore ASCII and
# unchanged by hash_text canonicalization (NFC, line endings, whitespace
# strip), so code point (Python) and UTF-16 (JavaScript) sorts agree and
# hashes_only entries stay distinct. Any other name, including every
# non-ASCII name, is qualified index-only as "/<index>".
_CLI_SELECTOR_SPELLED_BINARY = re.compile(r"[A-Za-z0-9._~-]+")


def _qualified_cli_selector(binary: Any, index: int) -> str:
    if isinstance(binary, str) and _CLI_SELECTOR_SPELLED_BINARY.fullmatch(binary):
        return f"{binary}{CLI_SELECTOR_SEPARATOR}{index}"
    return f"{CLI_SELECTOR_SEPARATOR}{index}"


def _cli_rule_suppression_reason(
    authority: str, escalation_visibility: str
) -> Optional[str]:
    """Suppression reason for one CLI rule, or None when it is delivered."""
    if authority == "cannot_execute":
        return SUPPRESSION_REASON_CANNOT_EXECUTE
    if authority == "must_escalate" and escalation_visibility == "suppressed":
        return SUPPRESSION_REASON_ESCALATION_SUPPRESSED
    return None


def cli_rule_selectors(
    constitution: Constitution,
) -> list[tuple[str, Optional[str]]]:
    """Session manifest selector and suppression reason for each CLI rule.

    Spec Section 2.20.4. The result is aligned by position with
    ``constitution.cli_permissions.commands``; the reason is None when the
    rule is delivered. An unreserved ASCII executable name
    (``[A-Za-z0-9._~-]+``) whose rules all share one listing (delivered, or
    suppressed for the same reason) keeps its bare name as the selector for
    each of them, which is the historical token; those rules deliberately
    share it. Otherwise each of its rules is qualified by its 0-based
    position in ``cli_permissions.commands``: ``<binary>/<index>`` when the
    name is unreserved ASCII (e.g. ``echo/2``), else index-only ``/<index>``
    (also for a non-ASCII name only one rule uses, so every selector is
    portable ASCII). Rule ids and argv patterns are
    not part of a selector. A selector names declared rules; it does not by
    itself grant or deny every argument list for the executable.
    """
    cp = constitution.cli_permissions
    if cp is None:
        return []

    ab = constitution.authority_boundaries
    escalation_visibility = ab.escalation_visibility if ab is not None else "visible"

    reasons = [
        _cli_rule_suppression_reason(
            getattr(cmd, "authority", "can_execute"), escalation_visibility
        )
        for cmd in cp.commands
    ]
    listings: dict[Any, set[Optional[str]]] = {}
    for cmd, reason in zip(cp.commands, reasons):
        listings.setdefault(cmd.binary, set()).add(reason)

    selectors: list[tuple[str, Optional[str]]] = []
    for index, (cmd, reason) in enumerate(zip(cp.commands, reasons)):
        binary = cmd.binary
        if (
            isinstance(binary, str)
            and _CLI_SELECTOR_SPELLED_BINARY.fullmatch(binary)
            and len(listings[binary]) == 1
        ):
            selector = binary
        else:
            selector = _qualified_cli_selector(binary, index)
        selectors.append((selector, reason))
    return selectors


def suppressed_cli_rule_selectors(constitution: Constitution) -> dict[int, str]:
    """Raw (untreated) selectors of suppressed CLI rules, keyed by position.

    CLI interceptor anomaly state: an invocation is an anomaly candidate only
    when the evaluator's first-matching rule (``command_index``) is a key
    here. Sourced from the constitution, never from the content-mode-treated
    manifest extension (same rationale as ``get_suppressed_patterns``).
    """
    return {
        index: selector
        for index, (selector, reason) in enumerate(cli_rule_selectors(constitution))
        if reason is not None
    }


def _generate_cli_surface(constitution: Constitution) -> dict[str, Any]:
    """Build the CLI surface sub-object from constitution.cli_permissions.

    List entries are rule selectors (spec Section 2.20.4); each selector is
    listed once.
    """
    cp = constitution.cli_permissions
    delivered: set[str] = set()
    suppressed: set[str] = set()
    suppression_reasons: dict[str, str] = {}
    for selector, reason in cli_rule_selectors(constitution):
        if reason is None:
            delivered.add(selector)
        else:
            suppressed.add(selector)
            suppression_reasons[selector] = reason

    return {
        "patterns_delivered": sorted(delivered),
        "patterns_suppressed": sorted(suppressed),
        "suppression_reasons": suppression_reasons,
        # An active interceptor without CLI declarations allows calls by default.
        "mode": cp.mode if cp is not None else "permissive",
    }


def _generate_http_surface(constitution: Constitution) -> dict[str, Any]:
    """Build the HTTP surface sub-object from constitution.api_permissions."""
    ap = constitution.api_permissions
    if ap is None:
        return {
            "patterns_delivered": [],
            "patterns_suppressed": [],
            "suppression_reasons": {},
            "mode": "strict",
        }

    ab = constitution.authority_boundaries
    escalation_visibility = ab.escalation_visibility if ab is not None else "visible"

    delivered: list[str] = []
    suppressed: list[str] = []
    suppression_reasons: dict[str, str] = {}
    for ep in ap.endpoints:
        pattern = ep.url_pattern
        authority = getattr(ep, "authority", "can_execute")
        if authority == "cannot_execute":
            suppressed.append(pattern)
            suppression_reasons[pattern] = SUPPRESSION_REASON_CANNOT_EXECUTE
        elif authority == "must_escalate":
            if escalation_visibility == "suppressed":
                suppressed.append(pattern)
                suppression_reasons[pattern] = SUPPRESSION_REASON_ESCALATION_SUPPRESSED
            else:
                delivered.append(pattern)
        else:
            delivered.append(pattern)

    return {
        "patterns_delivered": sorted(delivered),
        "patterns_suppressed": sorted(suppressed),
        "suppression_reasons": suppression_reasons,
        "mode": ap.mode,
    }


def get_suppressed_patterns(
    constitution: Constitution,
    surface: Literal["cli", "http"],
) -> set[str]:
    """SAN-487: return the RAW (unredacted) set of suppressed patterns from
    constitution data, for use as interceptor enforcement state.

    MUST be called by CLI/HTTP interceptors instead of reading
    patterns_suppressed from generate_manifest(...) output -- because that
    output is subject to content_mode redaction (under redacted mode,
    patterns_suppressed becomes ["<redacted>"], breaking enforcement).

    Mirrors the gateway's pattern (server.py:2079-2111 sources
    self._suppressed_tool_names directly from constitution policies).

    Suppression rules (same as _generate_cli_surface / _generate_http_surface):
    - cannot_execute authority -> suppressed
    - must_escalate authority + escalation_visibility == "suppressed" -> suppressed
    - any other case -> NOT suppressed (delivered or N/A)

    For "cli" this returns the raw ``binary`` of every suppressed rule, a
    coarser view than the manifest's per-rule selectors (Section 2.20.4):
    an executable with both allowed and suppressed argv rules is returned
    here even though some of its invocations are allowed, and its names are
    not manifest list entries (the manifest may spell them ``echo/1`` or
    index-only ``/1``). Do not match these against manifest lists or treat
    membership as "every invocation is denied". The CLI interceptor keys
    anomaly decisions on the evaluator's matched rule via
    ``suppressed_cli_rule_selectors``; this helper is unchanged for existing
    callers.

    Args:
        constitution: The constitution dataclass with cli_permissions /
            api_permissions / authority_boundaries.
        surface: One of "cli" or "http".

    Returns:
        Set of pattern strings (binaries for cli, URL patterns for http) that
        are suppressed under the constitution's authority rules. Empty set if
        the constitution has no relevant permissions section, or no patterns
        meet the suppression criteria.
    """
    ab = constitution.authority_boundaries
    escalation_visibility = ab.escalation_visibility if ab is not None else "visible"

    suppressed: set[str] = set()

    if surface == "cli":
        cp = constitution.cli_permissions
        if cp is None:
            return suppressed
        for cmd in cp.commands:
            authority = getattr(cmd, "authority", "can_execute")
            if authority == "cannot_execute":
                suppressed.add(cmd.binary)
            elif authority == "must_escalate" and escalation_visibility == "suppressed":
                suppressed.add(cmd.binary)
        return suppressed

    if surface == "http":
        ap = constitution.api_permissions
        if ap is None:
            return suppressed
        for ep in ap.endpoints:
            authority = getattr(ep, "authority", "can_execute")
            if authority == "cannot_execute":
                suppressed.add(ep.url_pattern)
            elif authority == "must_escalate" and escalation_visibility == "suppressed":
                suppressed.add(ep.url_pattern)
        return suppressed

    raise ValueError(f"unknown surface {surface!r}; expected 'cli' or 'http'")


def _redact_for_redacted_mode(surface: dict[str, Any]) -> None:
    """v1.5 Section 2.14 + SAN-377 content_mode=redacted transform.

    Order critical for cross-SDK reproducibility: capture aggregate BEFORE
    redaction, then redact, then drop suppression_reasons and add aggregate.
    The suppressed list (already sorted) drives aggregate index alignment.
    """
    suppressed_list = (
        surface.get("tools_suppressed") or surface.get("patterns_suppressed") or []
    )
    sup_reasons_dict = surface.get("suppression_reasons", {})
    aggregate = [sup_reasons_dict.get(name, "unknown") for name in suppressed_list]

    for list_field in (
        "tools_delivered", "tools_suppressed",
        "patterns_delivered", "patterns_suppressed",
    ):
        if list_field in surface:
            count = len(surface[list_field])
            surface[list_field] = ["<redacted>"] * count

    surface.pop("suppression_reasons", None)
    if aggregate:
        surface["aggregate_suppression_reasons"] = aggregate


def _redact_for_hashes_only_mode(surface: dict[str, Any]) -> None:
    """v1.5 Section 2.14 + SAN-377 content_mode=hashes_only transform.

    Names hashed via canonical hash_text helper. Lists re-sorted by hash
    alphabetically after hashing. suppression_reasons keys also hashed;
    values remain cleartext.
    """
    from .hashing import hash_text

    for list_field in (
        "tools_delivered", "tools_suppressed",
        "patterns_delivered", "patterns_suppressed",
    ):
        if list_field in surface:
            hashed = [hash_text(name) for name in surface[list_field]]
            surface[list_field] = sorted(hashed)

    sup_reasons = surface.get("suppression_reasons")
    if sup_reasons:
        surface["suppression_reasons"] = {
            hash_text(k): v for k, v in sup_reasons.items()
        }
