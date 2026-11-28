"""
Sanna evidence bundle — self-contained verification archives.

A bundle is a zip archive containing a receipt, the constitution that
drove its evaluation, and the public key(s) needed for offline Ed25519
signature verification.  It is the "handover moment" artifact — what
auditors, regulators, and third parties receive.

Bundle structure::

    receipt.json
    constitution.yaml
    public_keys/{key_id}.pub
    metadata.json
"""

from __future__ import annotations

import json
import logging
import tempfile
import zipfile
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Optional

from .utils.safe_json import safe_json_loads

logger = logging.getLogger("sanna.bundle")

BUNDLE_FORMAT_VERSION = "1.0.0"

# Safety limits for bundle verification
MAX_BUNDLE_MEMBERS = 10
MAX_BUNDLE_FILE_SIZE = 10 * 1024 * 1024  # 10 MB per member
_EXPECTED_MEMBERS = {"receipt.json", "constitution.yaml", "metadata.json"}
_EXPECTED_PREFIX = "public_keys/"


# =============================================================================
# DATA CLASSES
# =============================================================================

@dataclass
class BundleCheck:
    """Single verification step result."""
    name: str
    passed: bool
    detail: str


@dataclass
class BundleVerificationResult:
    """Result of bundle verification with per-step checks."""
    valid: bool
    checks: list[BundleCheck]
    receipt_summary: Optional[dict]
    errors: list[str] = field(default_factory=list)
    trust_anchored: bool = False
    """True iff the verdict was evaluated against an externally supplied trust
    anchor (regardless of whether the bundle's key_ids passed the anchor
    check). False when no anchor was supplied (verdict is self-consistent
    only)."""
    warnings: list[str] = field(default_factory=list)
    """Non-fatal standalone receipt verification notices (legacy protocol
    versions, redacted fields, omitted ``hashes_only`` content). They do not
    affect ``valid``; they are also echoed in the "Receipt schema" detail."""


# Standalone ``verify_receipt`` diagnostics that the bundle reports through its
# own dedicated step and therefore must not be duplicated by step 2.
_STANDALONE_FINGERPRINT_ERROR_PREFIXES = (
    "Fingerprint mismatch:",           # bundle step 3 reports the mismatch
    "Fingerprint computation failed",  # bundle step 3 reports the error
)
# The bundle verifies the receipt->constitution binding itself (steps 4-5), so
# the standalone "no constitution supplied" notice does not apply.
_STANDALONE_CHAIN_SKIPPED_WARNING_PREFIX = "Constitution chain NOT verified"
# When the receipt key is trust-anchored, standalone also checks the receipt
# signature (it is what lets standalone attribute a legacy ``hashes_only``
# omission to the signer). Bundle step 6 reports the signature verdict itself,
# so these standalone signature diagnostics are not repeated by step 2.
_STANDALONE_SIGNATURE_ERROR_PREFIXES = (
    "Receipt signature verification FAILED",
    "Receipt has no signature but a public key was provided",
)


def _trusted_receipt_key_path(
    receipt_pub_key_path: str,
    trusted_key_ids: Optional[set[str]],
) -> Optional[str]:
    """The receipt key path iff that key is independently trust-anchored.

    The key_id is computed from the key material itself; the bundle's file
    name and the receipt's claimed ``receipt_signature.key_id`` are
    bundle-provided and prove only self-consistency, so they never qualify a
    key as externally trusted. Without an anchor nothing is trusted.
    """
    if not trusted_key_ids:
        return None
    from .crypto import compute_key_id, load_public_key
    try:
        actual_key_id = compute_key_id(load_public_key(receipt_pub_key_path))
    except (ValueError, TypeError, OSError):
        return None
    return receipt_pub_key_path if actual_key_id in trusted_key_ids else None


# =============================================================================
# BUNDLE CREATION
# =============================================================================

def create_bundle(
    receipt_path: str | Path,
    constitution_path: str | Path,
    public_key_path: str | Path,
    output_path: str | Path,
    description: Optional[str] = None,
    approver_public_key_path: Optional[str | Path] = None,
    constitution_public_key_path: Optional[str | Path] = None,
) -> Path:
    """Create an evidence bundle zip archive.

    Args:
        receipt_path: Path to a signed receipt JSON file.
        constitution_path: Path to a signed constitution YAML/JSON file.
        public_key_path: Path to the Ed25519 public key PEM file (for receipt).
        output_path: Output path for the bundle zip.
        description: Optional human-readable note for metadata.
        approver_public_key_path: Path to the approver's Ed25519 public key
            PEM file. When provided, included in the bundle for offline
            approval verification.
        constitution_public_key_path: Path to the constitution author's Ed25519
            public key PEM file. When the constitution was signed by a different
            key than the receipt, provide this so the bundle includes both keys.
            It (else ``public_key_path``) is the author key used to verify the
            author-to-approver chain in ``governance_summary``.

    ``metadata.governance_summary`` for a constitution with an approval record reports
    ``constitution_approval_signature_verified`` (approver signature only),
    ``constitution_author_signature_verified`` (author signature only) and
    ``constitution_approval_verified`` — True only when both verify.

    Returns:
        Path to the created bundle.

    Raises:
        FileNotFoundError: If any input file does not exist.
        ValueError: If receipt is not valid JSON or is unsigned, or
            if constitution has no policy_hash.
    """
    receipt_path = Path(receipt_path)
    constitution_path = Path(constitution_path)
    public_key_path = Path(public_key_path)
    output_path = Path(output_path)

    # Validate inputs exist
    for p, label in [
        (receipt_path, "Receipt"),
        (constitution_path, "Constitution"),
        (public_key_path, "Public key"),
    ]:
        if not p.exists():
            raise FileNotFoundError(f"{label} not found: {p}")

    # Validate receipt
    try:
        receipt_text = receipt_path.read_text(encoding="utf-8")
        receipt = safe_json_loads(receipt_text)
    except (json.JSONDecodeError, ValueError) as e:
        raise ValueError(f"Receipt is not valid JSON: {e}") from e

    if "receipt_signature" not in receipt:
        raise ValueError(
            "Receipt is not signed (no receipt_signature). "
            "Sign with: sign_receipt(receipt, private_key_path)"
        )

    # Validate constitution has policy_hash
    constitution_text = constitution_path.read_text(encoding="utf-8")
    if constitution_path.suffix in (".yaml", ".yml"):
        from .utils.safe_yaml import safe_yaml_load
        const_data = safe_yaml_load(constitution_text)
    else:
        const_data = safe_json_loads(constitution_text)

    if not const_data.get("policy_hash"):
        raise ValueError(
            f"Constitution is not signed (no policy_hash): {constitution_path}. "
            f"Run: sanna-sign-constitution {constitution_path}"
        )

    # Require Ed25519 signature (not just hash)
    prov = const_data.get("provenance") or {}
    sig = prov.get("signature") or {}
    if not sig.get("value") or not sig.get("key_id"):
        raise ValueError(
            f"Constitution is not Ed25519-signed (missing signature.value or key_id): "
            f"{constitution_path}. Run: sanna-sign-constitution {constitution_path} --private-key <key>"
        )

    # Load public key and compute key_id
    from .crypto import load_public_key, compute_key_id
    public_key = load_public_key(public_key_path)
    key_id = compute_key_id(public_key)

    # Build metadata
    from .receipt import TOOL_VERSION
    metadata = {
        "bundle_format_version": BUNDLE_FORMAT_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "tool_version": TOOL_VERSION,
        "description": description or "",
    }

    # v0.9.0: Add approval metadata
    approval_block = const_data.get("approval")
    if approval_block and approval_block.get("records"):
        current = approval_block["records"][-1]
        metadata["approval_status"] = current.get("status", "unapproved")
        metadata["approver_id"] = current.get("approver_id")
        metadata["approver_role"] = current.get("approver_role")
        metadata["approved_at"] = current.get("approved_at")
        metadata["constitution_version"] = current.get("constitution_version")
        metadata["content_hash"] = current.get("content_hash")
        # The author key is the separately supplied constitution key, else
        # the receipt key (same author for both).
        author_key_path = (
            constitution_public_key_path
            if constitution_public_key_path is not None
            else public_key_path
        )
        (
            metadata["approval_scope"], approval_sig_valid, author_sig_valid,
        ) = _approval_state_for_file(
            constitution_path, approver_public_key_path, author_key_path,
        )
        if approval_sig_valid is False:
            raise ValueError(
                "Approval signature does not verify with the supplied approver "
                f"public key: {approver_public_key_path}. Supply the approver's "
                "actual public key, or omit it to bundle the approval unverified."
            )
    else:
        metadata["approval_status"] = "unapproved"
        approval_sig_valid = None
        author_sig_valid = False

    # v0.9.0: Build governance_summary. Only an approval that binds this
    # exact author-signed revision is summarised as an approval.
    #   constitution_approval_signature_verified: the approver's Ed25519
    #       signature verified with the supplied approver key (only).
    #   constitution_author_signature_verified: the author signature over the
    #       approved revision verified with the supplied author key.
    #   constitution_approval_verified: the full author-to-approver chain —
    #       True only after BOTH keys verify.
    from .constitution import APPROVAL_SCOPE_EXACT_REVISION
    approval_scope = metadata.get("approval_scope")
    binds_revision = approval_scope == APPROVAL_SCOPE_EXACT_REVISION
    governance_summary = {
        "constitution_author": prov.get("authored_by"),
    }
    if approval_scope is not None:
        governance_summary["constitution_approval_scope"] = approval_scope
    is_exact_approval = metadata["approval_status"] == "approved" and binds_revision
    if is_exact_approval:
        approver = metadata.get("approver_id", "")
        role = metadata.get("approver_role", "")
        governance_summary["constitution_approved_by"] = f"{approver} ({role})" if role else approver
        governance_summary["constitution_version"] = metadata.get("constitution_version")
        governance_summary["approval_date"] = metadata.get("approved_at")
    approver_sig_verified = is_exact_approval and approval_sig_valid is True
    if approval_scope is not None:
        governance_summary["constitution_approval_signature_verified"] = approver_sig_verified
        governance_summary["constitution_author_signature_verified"] = author_sig_valid is True
    governance_summary["constitution_approval_verified"] = (
        approver_sig_verified and author_sig_valid is True
    )

    # v0.9.1: Identity verification in governance_summary
    iv = receipt.get("identity_verification")
    if iv and isinstance(iv, dict):
        governance_summary["identity_claims_total"] = iv.get("total_claims", 0)
        governance_summary["identity_claims_verified"] = iv.get("verified", 0)
        governance_summary["identity_claims_all_verified"] = iv.get("all_verified", False)

    metadata["governance_summary"] = governance_summary

    # Create zip archive
    with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("receipt.json", receipt_text)
        zf.writestr("constitution.yaml", constitution_text)
        zf.writestr(
            f"public_keys/{key_id}.pub",
            public_key_path.read_text(encoding="utf-8"),
        )

        # v0.9.0: Include constitution author's public key if different
        if constitution_public_key_path is not None:
            const_pub_path = Path(constitution_public_key_path)
            if const_pub_path.exists():
                const_pub_key = load_public_key(const_pub_path)
                const_key_id = compute_key_id(const_pub_key)
                if const_key_id != key_id:
                    zf.writestr(
                        f"public_keys/{const_key_id}.pub",
                        const_pub_path.read_text(encoding="utf-8"),
                    )

        # v0.9.0: Include approver's public key if provided
        if approver_public_key_path is not None:
            approver_pub_path = Path(approver_public_key_path)
            if approver_pub_path.exists():
                approver_pub_key = load_public_key(approver_pub_path)
                approver_key_id = compute_key_id(approver_pub_key)
                if approver_key_id != key_id:
                    zf.writestr(
                        f"public_keys/{approver_key_id}.pub",
                        approver_pub_path.read_text(encoding="utf-8"),
                    )

        zf.writestr("metadata.json", json.dumps(metadata, indent=2))

    logger.info("Bundle created: %s (key_id=%s)", output_path, key_id[:16])
    return output_path


# =============================================================================
# BUNDLE VERIFICATION
# =============================================================================

def verify_bundle(
    bundle_path: str | Path,
    strict: bool = True,
    trusted_key_ids: set[str] | None = None,
) -> BundleVerificationResult:
    """Verify an evidence bundle's integrity.

    Runs seven verification steps plus an optional trust anchor check:

    1. **Bundle structure** - required files present in the zip.
    2. **Receipt schema** - receipt validates against JSON schema and passes
       standalone ``verify_receipt`` (content hashes, redaction/privacy
       claims, status and count consistency). Standalone failures fail this
       step; standalone warnings are kept on ``warnings``. The receipt key is
       handed to standalone (so it may rely on the receipt signature, e.g. to
       attribute a legacy ``hashes_only`` omission) only when its computed
       key_id is in ``trusted_key_ids``; signature diagnostics stay in step 6.
    3. **Receipt fingerprint** - deterministic fingerprint matches.
    4. **Constitution signature** - Ed25519 signature valid.
    5. **Provenance chain** - receipt->constitution binding intact.
    6. **Receipt signature** - Ed25519 signature valid.
    7. **Approval verification** - approval content hash and signature.
    8. **Trust anchor** - key_ids validated against out-of-band allowlist
       (only when ``trusted_key_ids`` is supplied).

    Args:
        bundle_path: Path to the bundle zip file.
        strict: If True (default), all checks must pass for
            ``valid=True``.  If False, returns partial results.
        trusted_key_ids: Optional out-of-band allowlist of trusted Ed25519
            key_ids. Semantics:

            - ``None``: no anchor; verdict is self-consistent only;
              ``trust_anchored=False`` on the result.
            - ``frozenset()`` / ``set()`` (empty): explicit "trust nothing"
              signal; all bundles fail the trust check;
              ``trust_anchored=True``.
            - non-empty set: receipt key_id AND the constitution signature
              key_id must appear in the set; otherwise the trust check
              fails. ``trust_anchored=True``.

            When an exact-revision approval signature verifies with a
            bundled key, the key_id of that actual matching approver key
            must also appear in the set. An approval whose signature no
            bundled key verifies is never trust-anchored (the check detail
            says so); legacy records are inspected only and are not anchored.

    Returns:
        BundleVerificationResult with per-step checks and summary.
        ``trust_anchored`` is True iff an anchor was evaluated (regardless
        of pass/fail).
    """
    bundle_path = Path(bundle_path)
    if not bundle_path.exists():
        raise FileNotFoundError(f"Bundle not found: {bundle_path}")

    checks: list[BundleCheck] = []
    errors: list[str] = []
    result_warnings: list[str] = []
    receipt_summary: Optional[dict] = None
    trust_anchored: bool = False

    # ---- Open zip safely ----
    try:
        zf = zipfile.ZipFile(bundle_path, "r")
    except zipfile.BadZipFile:
        return BundleVerificationResult(
            valid=False,
            checks=[BundleCheck("Bundle structure", False, "Not a valid zip file")],
            receipt_summary=None,
            errors=["Not a valid zip file"],
        )

    with tempfile.TemporaryDirectory(prefix="sanna_bundle_") as tmp_dir:
        tmp = Path(tmp_dir)

        # ---- Safe extraction: no extractall(), read members individually ----
        members = zf.namelist()

        # Guard: max member count
        if len(members) > MAX_BUNDLE_MEMBERS:
            zf.close()
            detail = f"Too many members: {len(members)} (max {MAX_BUNDLE_MEMBERS})"
            checks.append(BundleCheck("Bundle structure", False, detail))
            return BundleVerificationResult(
                valid=False, checks=checks,
                receipt_summary=None,
                errors=[f"Bundle structure invalid: {detail}"],
            )

        # Guard: reject unsafe paths (zip slip) and unexpected members
        for name in members:
            # Reject absolute paths
            if PurePosixPath(name).is_absolute() or (len(name) > 0 and name[0] == '/'):
                zf.close()
                detail = f"Zip member has absolute path: '{name}'"
                checks.append(BundleCheck("Bundle structure", False, detail))
                return BundleVerificationResult(
                    valid=False, checks=checks,
                    receipt_summary=None,
                    errors=[f"Bundle structure invalid: {detail}"],
                )
            # Reject backslashes (Windows path separator abuse)
            if '\\' in name:
                zf.close()
                detail = f"Zip member contains backslash: '{name}'"
                checks.append(BundleCheck("Bundle structure", False, detail))
                return BundleVerificationResult(
                    valid=False, checks=checks,
                    receipt_summary=None,
                    errors=[f"Bundle structure invalid: {detail}"],
                )
            # Reject parent-directory traversal (belt-and-suspenders)
            if ".." in name:
                zf.close()
                detail = f"Unsafe path in bundle: '{name}'"
                checks.append(BundleCheck("Bundle structure", False, detail))
                return BundleVerificationResult(
                    valid=False, checks=checks,
                    receipt_summary=None,
                    errors=[f"Bundle structure invalid: {detail}"],
                )
            if name not in _EXPECTED_MEMBERS and not (
                name.startswith(_EXPECTED_PREFIX) and name.endswith(".pub")
            ):
                zf.close()
                detail = f"Unexpected member in bundle: '{name}'"
                checks.append(BundleCheck("Bundle structure", False, detail))
                return BundleVerificationResult(
                    valid=False, checks=checks,
                    receipt_summary=None,
                    errors=[f"Bundle structure invalid: {detail}"],
                )

        # Read each member individually with size check
        for name in members:
            info = zf.getinfo(name)
            if info.file_size > MAX_BUNDLE_FILE_SIZE:
                zf.close()
                detail = f"Member '{name}' too large: {info.file_size} bytes (max {MAX_BUNDLE_FILE_SIZE})"
                checks.append(BundleCheck("Bundle structure", False, detail))
                return BundleVerificationResult(
                    valid=False, checks=checks,
                    receipt_summary=None,
                    errors=[f"Bundle structure invalid: {detail}"],
                )
            dest = (tmp / name).resolve()
            # Final defense: resolved path must stay within temp dir
            if not dest.is_relative_to(tmp.resolve()):
                zf.close()
                detail = f"Zip member escapes temp directory: '{name}'"
                checks.append(BundleCheck("Bundle structure", False, detail))
                return BundleVerificationResult(
                    valid=False, checks=checks,
                    receipt_summary=None,
                    errors=[f"Bundle structure invalid: {detail}"],
                )
            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(name) as src:
                data = src.read(MAX_BUNDLE_FILE_SIZE + 1)
                if len(data) > MAX_BUNDLE_FILE_SIZE:
                    zf.close()
                    detail = f"Member '{name}' exceeds size limit during read"
                    checks.append(BundleCheck("Bundle structure", False, detail))
                    return BundleVerificationResult(
                        valid=False, checks=checks,
                        receipt_summary=None,
                        errors=[f"Bundle structure invalid: {detail}"],
                    )
                dest.write_bytes(data)
        zf.close()

        # ---- Step 1: Bundle structure ----
        receipt_file = tmp / "receipt.json"
        constitution_file = tmp / "constitution.yaml"
        public_keys_dir = tmp / "public_keys"

        missing = []
        if not receipt_file.exists():
            missing.append("receipt.json")
        if not constitution_file.exists():
            missing.append("constitution.yaml")
        if not public_keys_dir.exists() or not list(public_keys_dir.glob("*.pub")):
            missing.append("public_keys/*.pub")

        if missing:
            detail = f"Missing: {', '.join(missing)}"
            checks.append(BundleCheck("Bundle structure", False, detail))
            return BundleVerificationResult(
                valid=False, checks=checks,
                receipt_summary=None,
                errors=[f"Bundle structure invalid: {detail}"],
            )
        checks.append(BundleCheck("Bundle structure", True, "All required files present"))

        # Load receipt
        try:
            receipt = safe_json_loads(receipt_file.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, ValueError) as e:
            checks.append(BundleCheck("Receipt schema", False, f"Invalid JSON: {e}"))
            return BundleVerificationResult(
                valid=False, checks=checks,
                receipt_summary=None,
                errors=[f"Receipt is not valid JSON: {e}"],
            )

        # Build receipt summary (supports both v0.13.0 and legacy field names)
        const_ref = receipt.get("constitution_ref") or {}
        receipt_summary = {
            "correlation_id": receipt.get("correlation_id"),
            "status": receipt.get("status"),
            "agent_name": const_ref.get("document_id", "").split("/")[0] if const_ref.get("document_id") else None,
            "constitution_version": const_ref.get("version"),
        }

        # Resolve public keys independently by key_id
        pub_key_files = list(public_keys_dir.glob("*.pub"))

        def _resolve_key(key_id: str) -> Optional[str]:
            """Find a public key file matching the given key_id."""
            if key_id:
                for pkf in pub_key_files:
                    if pkf.stem == key_id:
                        return str(pkf)
            return None

        # Receipt key — from receipt_signature.key_id
        sig_block = receipt.get("receipt_signature") or {}
        receipt_key_id = sig_block.get("key_id", "")
        receipt_pub_key_path = _resolve_key(receipt_key_id)
        if receipt_pub_key_path is None:
            # Fallback to first .pub file
            receipt_pub_key_path = str(pub_key_files[0])

        # One receipt canonicalization profile for every receipt evidence check
        # below (standalone verification, fingerprint, signature); never a mix.
        # Only receipts whose property-name order differs between profiles
        # need selection. The bundled key only chooses which encoding is
        # recomputed; it confers no trust (step 8 anchors trust).
        from .hashing import RECEIPT_PROFILE_CANONICAL, receipt_key_orders_diverge
        from .verify import select_receipt_profile
        receipt_profile = RECEIPT_PROFILE_CANONICAL
        if receipt_key_orders_diverge(receipt):
            selection_key = None
            if sig_block.get("signature"):
                from .crypto import load_public_key as _load_public_key
                try:
                    selection_key = _load_public_key(receipt_pub_key_path)
                except (ValueError, TypeError, OSError):
                    selection_key = None
            receipt_profile = select_receipt_profile(receipt, selection_key)

        # ---- Step 2: Receipt schema ----
        from .verify import load_schema, verify_receipt as _verify_receipt
        schema = load_schema()
        # Standalone may only rely on the receipt signature (e.g. to attribute
        # a legacy hashes_only omission that no fingerprint-bound declaration
        # covers) when the resolved receipt key is externally trusted, i.e.
        # its computed key_id is in the caller's out-of-band anchor. An
        # unanchored bundle is verified exactly as standalone would verify the
        # receipt without a key.
        trusted_receipt_key = _trusted_receipt_key_path(
            receipt_pub_key_path, trusted_key_ids,
        )
        receipt_result = _verify_receipt(
            receipt, schema, public_key_path=trusted_receipt_key,
            receipt_profile=receipt_profile,
        )

        # Surface every standalone warning (legacy/informational notices,
        # redacted fields, omitted hashes_only content) except the
        # chain-not-supplied notice, which steps 4-5 make inapplicable.
        receipt_warnings = [
            w for w in receipt_result.warnings
            if not w.startswith(_STANDALONE_CHAIN_SKIPPED_WARNING_PREFIX)
        ]
        result_warnings.extend(receipt_warnings)
        warning_note = (
            "; WARNING: " + "; ".join(receipt_warnings) if receipt_warnings else ""
        )

        if receipt_result.valid:
            checks.append(BundleCheck(
                "Receipt schema", True,
                "Schema valid, fingerprint intact, status consistent" + warning_note,
            ))
        elif receipt_result.exit_code == 2:
            detail = "; ".join(receipt_result.errors)
            checks.append(BundleCheck("Receipt schema", False, detail))
            errors.extend(receipt_result.errors)
        else:
            # Schema passed but standalone verification failed (content hash,
            # redaction/privacy claim, status/count consistency, hash format,
            # required fields...). The bundle verdict must be at least as
            # strict as standalone verification of the same receipt bytes.
            # Fingerprint diagnostics are reported once, by step 3, and
            # signature diagnostics once, by step 6. Any other consequence of
            # an unverified signature (e.g. an omission that therefore cannot
            # be attributed) is kept here.
            standalone_errors = [
                e for e in receipt_result.errors
                if not e.startswith(_STANDALONE_FINGERPRINT_ERROR_PREFIXES)
                and not e.startswith(_STANDALONE_SIGNATURE_ERROR_PREFIXES)
            ]
            if standalone_errors:
                checks.append(BundleCheck(
                    "Receipt schema", False,
                    "Schema valid; receipt verification failed: "
                    + "; ".join(standalone_errors) + warning_note,
                ))
                errors.extend(standalone_errors)
            else:
                checks.append(BundleCheck(
                    "Receipt schema", True, "Schema valid" + warning_note,
                ))

        # ---- Step 3: Receipt fingerprint ----
        from .verify import verify_fingerprint
        _fp_error = False
        try:
            fp_match, fp_computed, fp_expected = verify_fingerprint(
                receipt, profile=receipt_profile,
            )
        except (TypeError, ValueError) as e:
            checks.append(BundleCheck(
                "Receipt fingerprint", False,
                f"Fingerprint computation failed (invalid data in receipt): {e}",
            ))
            errors.append(f"Receipt fingerprint error: {e}")
            fp_match = False
            _fp_error = True
        if not _fp_error:
            if fp_match:
                checks.append(BundleCheck(
                    "Receipt fingerprint", True,
                    f"Fingerprint intact: {fp_expected}",
                ))
            else:
                detail = f"Mismatch: computed {fp_computed}, expected {fp_expected}"
                checks.append(BundleCheck("Receipt fingerprint", False, detail))
                errors.append(f"Receipt fingerprint mismatch: {detail}")

        # ---- Step 4: Constitution signature ----
        from .constitution import load_constitution, SannaConstitutionError
        from .crypto import verify_constitution_full

        try:
            constitution = load_constitution(str(constitution_file))
        except (SannaConstitutionError, ValueError) as e:
            checks.append(BundleCheck(
                "Constitution signature", False,
                f"Failed to load constitution: {e}",
            ))
            errors.append(f"Constitution load failed: {e}")
            constitution = None

        # True only after a real Ed25519 check of the author signature.
        author_sig_verified = False
        if constitution is not None:
            sig = constitution.provenance.signature
            if sig and sig.value:
                # Resolve constitution key by its own key_id
                const_key_id = sig.key_id or ""
                const_pub_key_path = _resolve_key(const_key_id)
                if const_pub_key_path is None:
                    # Fallback to receipt key (same author for both)
                    const_pub_key_path = receipt_pub_key_path

                try:
                    const_valid = verify_constitution_full(constitution, const_pub_key_path)
                except (ValueError, TypeError, OSError) as e:
                    const_valid = False

                if const_valid:
                    author_sig_verified = True
                    signed_by = sig.signed_by or "unknown"
                    checks.append(BundleCheck(
                        "Constitution signature", True,
                        f"Valid (signed by: {signed_by})",
                    ))
                else:
                    checks.append(BundleCheck(
                        "Constitution signature", False,
                        "Ed25519 signature verification failed",
                    ))
                    errors.append("Constitution signature verification failed")
            else:
                checks.append(BundleCheck(
                    "Constitution signature", False,
                    "Constitution has no signature",
                ))
                errors.append("Constitution is not signed")

        # ---- Step 5: Provenance chain ----
        if constitution is not None:
            chain_errors = _verify_provenance_chain(receipt, constitution)
            if not chain_errors:
                checks.append(BundleCheck(
                    "Provenance chain", True,
                    "Receipt-to-constitution binding intact",
                ))
            else:
                detail = "; ".join(chain_errors)
                checks.append(BundleCheck("Provenance chain", False, detail))
                errors.extend(chain_errors)
        else:
            checks.append(BundleCheck(
                "Provenance chain", False,
                "Cannot verify: constitution failed to load",
            ))

        # ---- Step 6: Receipt signature ----
        from .crypto import _verify_receipt_with_key, load_public_key
        sig_block = receipt.get("receipt_signature")
        if sig_block and sig_block.get("signature"):
            try:
                receipt_sig_valid = _verify_receipt_with_key(
                    receipt, load_public_key(receipt_pub_key_path), receipt_profile,
                )
            except (ValueError, TypeError, OSError):
                receipt_sig_valid = False

            if receipt_sig_valid:
                checks.append(BundleCheck(
                    "Receipt signature", True,
                    "Ed25519 signature valid",
                ))
            else:
                checks.append(BundleCheck(
                    "Receipt signature", False,
                    "Ed25519 signature verification failed",
                ))
                errors.append("Receipt signature verification failed")
        else:
            checks.append(BundleCheck(
                "Receipt signature", False,
                "Receipt has no signature",
            ))
            errors.append("Receipt is not signed")

        # ---- Step 7: Approval verification (v0.9.0) ----
        # approver_key_id: the bundled key that actually verified an
        # exact-revision approval signature (None when nothing was verified).
        approver_key_id: Optional[str] = None
        approval_unverified = False
        if constitution is not None:
            _const_sig = constitution.provenance.signature
            approval_check, approver_key_id = _evaluate_approval_in_bundle(
                constitution, public_keys_dir,
                known_key_ids=(receipt_key_id, _const_sig.key_id if _const_sig else None),
                author_signature_verified=author_sig_verified,
            )
            checks.append(approval_check)
            _rec = constitution.approval.current if constitution.approval else None
            approval_unverified = (
                _rec is not None and _rec.status == "approved"
                and approver_key_id is None
            )

        # ---- Step 8: Trust anchor (SAN-403) ----
        # receipt_key_id is set earlier during key resolution (may be "").
        # Constitution is single-sig; collect its key_id if available.
        # When an exact-revision approval is presented as signature-verified,
        # the actual matching approver key must also be in the anchor.
        constitution_key_ids: list[str] = []
        if constitution is not None:
            const_sig = constitution.provenance.signature
            if const_sig and const_sig.key_id:
                constitution_key_ids.append(const_sig.key_id)

        if trusted_key_ids is not None:
            trust_anchored = True
            untrusted: list[tuple[str, str]] = []
            if receipt_key_id and receipt_key_id not in trusted_key_ids:
                untrusted.append(("receipt", receipt_key_id))
            for cid in constitution_key_ids:
                if cid not in trusted_key_ids:
                    untrusted.append(("constitution", cid))
            if approver_key_id and approver_key_id not in trusted_key_ids:
                untrusted.append(("approver", approver_key_id))

            if untrusted:
                detail = "; ".join(
                    f"{role} key_id {kid[:16]}... not in trust anchor"
                    for role, kid in untrusted
                )
                checks.append(BundleCheck("Trust anchor", False, detail))
                errors.extend(
                    f"Trust anchor: {role} key_id {kid[:16]}... not in trust anchor"
                    for role, kid in untrusted
                )
            else:
                n_const = len(constitution_key_ids)
                n_anchor = len(trusted_key_ids)
                approver_note = " + approver key_id" if approver_key_id else ""
                detail = (
                    f"Receipt + {n_const} constitution key_id(s){approver_note} "
                    f"all in trust anchor ({n_anchor} keys total)"
                )
                if approval_unverified:
                    detail += (
                        "; approval signature not verified by a bundled key — "
                        "approval is NOT trust-anchored"
                    )
                checks.append(BundleCheck("Trust anchor", True, detail))
        else:
            checks.append(BundleCheck(
                "Trust anchor", True,
                "WARNING: no trust anchor supplied; verdict is self-consistent only. "
                "Pass trusted_key_ids or set SANNA_TRUSTED_KEY_IDS for an authoritative verdict.",
            ))
            # trust_anchored stays False (initialized above)

    # ---- Compute verdict ----
    if strict:
        valid = all(c.passed for c in checks)
    else:
        # Non-strict: valid if structure + fingerprint pass
        valid = not errors or all(
            c.passed for c in checks
            if c.name in ("Bundle structure", "Receipt fingerprint")
        )

    return BundleVerificationResult(
        valid=valid,
        checks=checks,
        receipt_summary=receipt_summary,
        errors=errors,
        trust_anchored=trust_anchored,
        warnings=result_warnings,
    )


# =============================================================================
# INTERNAL HELPERS
# =============================================================================

def _approval_signature_valid(record, public_key_path) -> bool:
    """Real Ed25519 check of an approval record against one public key."""
    from .constitution import _approval_record_to_signable_dict
    from .crypto import verify_signature, load_public_key
    from .hashing import canonical_json_bytes
    if not record.approval_signature:
        return False
    try:
        data = canonical_json_bytes(_approval_record_to_signable_dict(record))
        return verify_signature(data, record.approval_signature, load_public_key(str(public_key_path)))
    except (ValueError, TypeError, OSError):
        return False


def _approval_state_for_file(
    constitution_path: Path,
    approver_public_key_path: Optional[str | Path],
    author_public_key_path: Optional[str | Path] = None,
) -> tuple[str, Optional[bool], bool]:
    """(binding scope, approval signature validity, author signature validity)
    of the file's current record.

    Approval signature validity is None when no approver key was supplied or
    the record is not 'approved' (nothing to confirm), else the Ed25519
    result. Author signature validity is True only after a real Ed25519
    check of the constitution signature with ``author_public_key_path``.
    Scope fails closed to ``APPROVAL_SCOPE_UNBOUND`` when the file cannot be
    loaded/classified (e.g. integrity failure).
    """
    from .constitution import (
        load_constitution, classify_approval_binding, APPROVAL_SCOPE_UNBOUND,
        SannaConstitutionError,
    )
    try:
        constitution = load_constitution(str(constitution_path))
        binding = classify_approval_binding(constitution)
    except (SannaConstitutionError, ValueError, TypeError, OSError):
        return APPROVAL_SCOPE_UNBOUND, None, False
    if binding is None:
        return APPROVAL_SCOPE_UNBOUND, None, False
    record = constitution.approval.current
    sig_valid = None
    if approver_public_key_path is not None and record.status == "approved":
        sig_valid = _approval_signature_valid(record, approver_public_key_path)
    author_valid = False
    if author_public_key_path is not None:
        from .crypto import verify_constitution_full
        try:
            author_valid = verify_constitution_full(
                constitution, str(author_public_key_path),
            ) is True
        except (ValueError, TypeError, OSError):
            author_valid = False
    return binding.scope, sig_valid, author_valid

def _verify_approval_in_bundle(
    constitution, public_keys_dir: Path, known_key_ids=(),
    author_signature_verified: Optional[bool] = None,
) -> BundleCheck:
    """Verify the constitution approval within a bundle.

    Checks:
    1. If constitution has approval, content_hash binds the exact
       author-signed revision. A record that binds nothing fails; a legacy
       core-policy-hash record passes only as limited-scope inspection and is
       never reported as approval of this revision.
    2. An 'approved' record must carry a structurally valid Ed25519
       signature, even when no approver key is bundled.
    3. Verifies the approval signature with the bundled keys. Valid →
       "signature verified"; no approver key bundled → passes with a
       "not verified" warning; approver key(s) bundled (any key not in
       ``known_key_ids``) but none verifies → fails.
    4. The author-to-approver chain is reported as authenticated only when
       ``author_signature_verified`` is True as well; a verified approver
       signature over a revision whose author signature did not verify fails.

    Returns a single BundleCheck.
    """
    return _evaluate_approval_in_bundle(
        constitution, public_keys_dir, known_key_ids, author_signature_verified,
    )[0]


def _evaluate_approval_in_bundle(
    constitution, public_keys_dir: Path, known_key_ids=(),
    author_signature_verified: Optional[bool] = None,
) -> tuple[BundleCheck, Optional[str]]:
    """``_verify_approval_in_bundle`` plus the key_id of the bundled key that
    actually verified an exact-revision approval signature (else None).

    The trust anchor step requires that key_id whenever the bundle presents
    an exact-revision approval as signature-verified.
    """
    from .constitution import (
        classify_approval_binding,
        APPROVAL_BINDING_REVISION_V1,
        APPROVAL_SCOPE_UNBOUND,
    )
    from .crypto import _is_well_formed_signature_b64

    approval = constitution.approval
    if approval is None or approval.current is None:
        return BundleCheck(
            "Approval verification", True,
            "Constitution has no approval block (not required)",
        ), None

    record = approval.current

    if record.status != "approved":
        return BundleCheck(
            "Approval verification", False,
            f"Approval status is '{record.status}', not 'approved'",
        ), None

    # CRITICAL: Require non-empty approval_signature when status=="approved"
    if not record.approval_signature:
        return BundleCheck(
            "Approval verification", False,
            "Approval record claims 'approved' but approval_signature is missing/empty",
        ), None

    # ... and it must be structurally an Ed25519 signature, key or no key.
    if not _is_well_formed_signature_b64(record.approval_signature):
        return BundleCheck(
            "Approval verification", False,
            "Approval record claims 'approved' but approval_signature is not a "
            "structurally valid Ed25519 signature (expected base64 of 64 bytes)",
        ), None

    # Verify content_hash binds this exact author-signed revision
    binding = classify_approval_binding(constitution, record)
    if binding.scope == APPROVAL_SCOPE_UNBOUND:
        return BundleCheck(
            "Approval verification", False,
            "Content hash mismatch: " + binding.describe(),
        ), None

    # Try to verify approval signature with available public keys. Keys that
    # are neither the receipt nor the constitution author key were supplied
    # as approver keys: if any exist and none verifies, that is an invalid
    # supplied-key verification (fail), distinct from a missing key (warn).
    sig_verified = False
    matched_key_id: Optional[str] = None
    supplied_approver_keys = 0
    if public_keys_dir.exists():
        from .crypto import load_public_key, compute_key_id
        known = {k for k in known_key_ids if k}
        for pkf in sorted(public_keys_dir.glob("*.pub")):
            try:
                kid = compute_key_id(load_public_key(str(pkf)))
            except (ValueError, TypeError, OSError):
                kid = None
            if kid is None or kid not in known:
                supplied_approver_keys += 1
            if kid is not None and _approval_signature_valid(record, pkf):
                sig_verified = True
                matched_key_id = kid
                break

    if not sig_verified and supplied_approver_keys:
        return BundleCheck(
            "Approval verification", False,
            f"Approval signature does not verify with the supplied approver "
            f"public key(s) ({supplied_approver_keys} in bundle) — invalid approval "
            f"signature or wrong approver key",
        ), None

    if binding.is_legacy:
        sig_note = (
            "legacy record signature valid"
            if sig_verified
            else "legacy record signature not verified (no matching key in bundle)"
        )
        return BundleCheck(
            "Approval verification", True,
            f"WARNING: {binding.describe()}. Record by {record.approver_id} is "
            f"not an approval of this exact revision ({sig_note}).",
        ), None

    if sig_verified:
        approver = record.approver_id
        role = record.approver_role
        if author_signature_verified is not True:
            # The approver signed this digest, but the revision it binds is
            # not author-authenticated: the chain is not authenticated.
            return BundleCheck(
                "Approval verification", False,
                f"Approver signature by {approver} ({role}) verified, but the "
                f"constitution author signature did not verify — author-to-approver "
                f"chain NOT authenticated; approval not verified",
            ), matched_key_id
        return BundleCheck(
            "Approval verification", True,
            f"Approved by {approver} ({role}), content hash binds exact revision "
            f"({APPROVAL_BINDING_REVISION_V1}), signature verified; "
            f"author-to-approver chain authenticated "
            f"(approver key_id {matched_key_id[:16]}...)",
        ), matched_key_id

    return BundleCheck(
        "Approval verification", True,
        f"Approved by {record.approver_id}, content hash binds exact revision. "
        f"WARNING: Approval signature present but no approver public key in bundle "
        f"— signature not verified. Include approver key for full verification.",
    ), None


def _verify_provenance_chain(receipt: dict, constitution) -> list[str]:
    """Verify receipt-to-constitution provenance binding.

    Checks:
    1. policy_hash matches between receipt.constitution_ref and constitution.
    2. Signature value matches between receipt.constitution_ref and constitution.
    """
    errors = []
    const_ref = receipt.get("constitution_ref")
    if not const_ref:
        errors.append("Receipt has no constitution_ref")
        return errors

    # Check policy_hash
    receipt_hash = const_ref.get("policy_hash", "")
    if receipt_hash != constitution.policy_hash:
        errors.append(
            f"policy_hash mismatch: receipt has {receipt_hash[:16]}..., "
            f"constitution has {constitution.policy_hash[:16]}..."
        )

    # Check signature value
    receipt_sig = const_ref.get("signature")
    const_sig = constitution.provenance.signature
    if receipt_sig and const_sig and const_sig.value:
        if receipt_sig != const_sig.value:
            errors.append("Receipt references a different signed version of this constitution")

    return errors
