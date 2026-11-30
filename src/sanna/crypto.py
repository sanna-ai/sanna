"""
Sanna cryptographic operations — Ed25519 signing and verification.

Provides key generation, signing, and verification for constitutions
and receipts using Ed25519 asymmetric signatures.

v0.6.3: Constitution signature covers full document (not just the hash).
Receipt signature includes the receipt_signature metadata block (with
``signature`` set to ``""``).  Both carry a ``scheme`` field for
forward compatibility.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import re

from .utils.safe_json import safe_json_loads
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from .fingerprint import compute_fingerprints
from .hashing import (
    canonical_json_bytes,
    ensure_receipt_integers_interoperable,
    hash_receipt_obj,
    receipt_canonical_json_bytes,
    receipt_key_orders_diverge,
    RECEIPT_PROFILE_CANONICAL,
    RECEIPT_PROFILE_LEGACY_TS_UTF16,
)

logger = logging.getLogger(__name__)

# =============================================================================
# SANITIZATION
# =============================================================================

def sanitize_for_signing(obj, path: str = "$"):
    """Sanitize a dict/list tree for canonical JSON signing.

    Walks *obj* recursively.  Floats that are exact integer values
    (e.g. ``71.0``) are silently converted to ``int``.  Non-integer floats
    (e.g. ``71.43``) raise ``ValueError`` with the JSON-path so the caller
    can fix the data (use integer basis-points or a string representation).

    Returns a new object tree — the original is not mutated.
    """
    if isinstance(obj, float):
        import math
        if not math.isfinite(obj):
            raise ValueError(
                f"Non-integer float not allowed in signed content: {obj!r} at path "
                f"{path} is not finite (NaN or Infinity). "
                f"Use integer basis points or string representation."
            )
        if obj == int(obj):
            return int(obj)
        raise ValueError(
            f"Non-integer float not allowed in signed content: {obj!r} at path "
            f"{path} cannot be losslessly converted to int. "
            f"Use integer basis points or string representation."
        )
    if isinstance(obj, dict):
        return {k: sanitize_for_signing(v, f"{path}.{k}") for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [sanitize_for_signing(v, f"{path}[{i}]") for i, v in enumerate(obj)]
    return obj


# =============================================================================
# KEY MANAGEMENT
# =============================================================================

def generate_keypair(
    output_dir: str | Path = ".",
    signed_by: Optional[str] = None,
    write_metadata: bool = False,
    label: Optional[str] = None,
) -> tuple[Path, Path]:
    """Generate an Ed25519 keypair and write to PEM files.

    Key files are named by their key_id (SHA-256 of the public key):
    ``<key_id>.key``, ``<key_id>.pub``, and ``<key_id>.meta.json``.

    A metadata sidecar ``<key_id>.meta.json`` is always created,
    containing ``key_id``, ``created_at``, ``algorithm``, and optionally
    ``label`` and ``signed_by``.

    Args:
        output_dir: Directory for key files.
        signed_by: Human-readable signer identity (stored in meta.json).
        write_metadata: Legacy parameter, ignored. Meta.json is always written.
        label: Human-friendly label for the keypair (e.g. "author", "approver").

    Returns (private_key_path, public_key_path).
    """
    output_dir = Path(output_dir)
    from sanna.utils.safe_io import ensure_secure_dir
    ensure_secure_dir(str(output_dir), 0o700)

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    key_id = compute_key_id(public_key)

    private_path = output_dir / f"{key_id}.key"
    public_path = output_dir / f"{key_id}.pub"

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    from sanna.utils.safe_io import atomic_write_sync

    # Private key: atomic write with restricted permissions (0o600)
    atomic_write_sync(private_path, private_bytes, mode=0o600)
    # Public key: readable by others (0o644)
    atomic_write_sync(public_path, public_bytes, mode=0o644)

    # Always write metadata sidecar atomically
    meta: dict = {
        "key_id": key_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "algorithm": "Ed25519",
    }
    if label:
        meta["label"] = label
    if signed_by:
        meta["signed_by"] = signed_by
    meta_path = output_dir / f"{key_id}.meta.json"
    atomic_write_sync(meta_path, json.dumps(meta, indent=2), mode=0o644)

    return private_path, public_path


def load_key_metadata(key_path: str | Path) -> dict | None:
    """Read the .meta.json sidecar for a key file, if it exists.

    Args:
        key_path: Path to a ``.key`` or ``.pub`` file.

    Returns the parsed metadata dict, or None if the sidecar is missing.
    """
    key_path = Path(key_path)
    # Derive meta path: replace .key/.pub extension with .meta.json
    stem = key_path.stem
    meta_path = key_path.parent / f"{stem}.meta.json"
    if meta_path.exists():
        return safe_json_loads(meta_path.read_text())
    return None


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from a PEM file."""
    path = Path(path)
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except UnsupportedAlgorithm as e:
        raise ValueError(f"Unsupported key algorithm in {path}: {e}") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"Expected Ed25519 private key, got {type(key).__name__}")
    return key


def load_private_key_from_pem(pem: bytes | str) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM bytes or string."""
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    try:
        key = load_pem_private_key(pem, password=None)
    except (ValueError, UnsupportedAlgorithm, TypeError) as e:
        raise ValueError(f"Invalid PEM private key: {e}") from e
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(
            f"Expected Ed25519 private key, got {type(key).__name__}"
        )
    return key


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    """Load an Ed25519 public key from a PEM file."""
    path = Path(path)
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except UnsupportedAlgorithm as e:
        raise ValueError(f"Unsupported key algorithm in {path}: {e}") from e
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"Expected Ed25519 public key, got {type(key).__name__}")
    return key


def load_public_key_from_pem(pem: bytes | str) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM bytes or string."""
    if isinstance(pem, str):
        pem = pem.encode("utf-8")
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm) as e:
        raise ValueError(f"Invalid PEM public key: {e}") from e
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(
            f"Expected Ed25519 public key, got {type(key).__name__}"
        )
    return key


def compute_key_id(public_key: Ed25519PublicKey) -> str:
    """Compute the full SHA-256 hex fingerprint of a public key (64 chars)."""
    raw_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw_bytes).hexdigest()


# =============================================================================
# SIGNING
# =============================================================================

def sign_bytes(data: bytes, private_key: Ed25519PrivateKey) -> str:
    """Sign data with Ed25519 and return base64-encoded signature."""
    signature = private_key.sign(data)
    return base64.b64encode(signature).decode("ascii")


def verify_signature(data: bytes, signature_b64: str, public_key: Ed25519PublicKey) -> bool:
    """Verify an Ed25519 signature. Returns True if valid.

    Uses strict base64 decoding (validate=True) with whitespace
    stripping for predictable cross-language behavior.
    """
    try:
        sig_clean = re.sub(r"\s+", "", signature_b64)
        signature = base64.b64decode(sig_clean, validate=True)
        public_key.verify(signature, data)
        return True
    except (binascii.Error, ValueError, InvalidSignature, UnsupportedAlgorithm):
        return False


#: Raw length of an Ed25519 signature (RFC 8032).
_ED25519_SIGNATURE_LEN = 64

#: Spec section 5.1: the only whitespace a Base64 value may carry.
_B64_ASCII_WHITESPACE_RE = re.compile(r"[\t\n\r ]")

#: RFC 4648 section 4 standard alphabet in complete 4-character groups, with
#: the required "=" padding and only at the end.
_STANDARD_PADDED_B64_RE = re.compile(
    r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
)


def _is_standard_padded_b64(value) -> bool:
    """True iff ``value`` is spec section 5.1 Base64 text.

    After removing only TAB, LF, CR and SPACE, the value must be non-empty
    standard-alphabet Base64 with correct padding. Other whitespace
    (``\\v``, ``\\f``, NBSP, ...), Base64url, missing or excess padding and
    embedded ``=`` are refused; ``re.sub(r"\\s+", ...)`` plus
    ``b64decode(validate=True)`` alone admits some of them.
    """
    if not isinstance(value, str):
        return False
    stripped = _B64_ASCII_WHITESPACE_RE.sub("", value)
    return bool(stripped) and _STANDARD_PADDED_B64_RE.fullmatch(stripped) is not None


def _is_well_formed_signature_b64(signature_b64) -> bool:
    """True iff ``signature_b64`` is structurally an Ed25519 signature.

    Uses the same decoding rules as ``verify_signature`` (whitespace
    stripped, strict base64) and requires exactly 64 raw bytes. This is a
    structural check only — it proves nothing about who signed.
    """
    if not isinstance(signature_b64, str) or not signature_b64.strip():
        return False
    try:
        raw = base64.b64decode(re.sub(r"\s+", "", signature_b64), validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(raw) == _ED25519_SIGNATURE_LEN


# =============================================================================
# CONSTITUTION SIGNING (v0.6.3: full-document)
# =============================================================================

def _parse_signing_version(scheme: str) -> int:
    PREFIX = "constitution_sig_v"
    if not scheme.startswith(PREFIX):
        raise ValueError(f"Unrecognized signature scheme: {scheme!r}")
    suffix = scheme[len(PREFIX):]
    try:
        return int(suffix)
    except ValueError:
        raise ValueError(f"Malformed signature scheme version: {scheme!r}") from None


def sign_constitution_full(
    constitution,
    private_key_path: str | Path,
    signed_by: Optional[str] = None,
    signing_version: int = 2,
):
    """Sign a constitution's full document with Ed25519.

    Returns a ConstitutionSignature dataclass with value, key_id,
    signed_by, signed_at, and scheme populated.

    The signed material is the canonical JSON of the full constitution
    (via constitution_to_signable_dict), which includes provenance and
    signer metadata.  Only provenance.signature.value is excluded
    (set to "").

    Raises:
        SannaV1SigningError: signing_version=1 and the constitution authors
            sections the frozen v1 form does not sign (CLI/API permissions,
            composition). Raised before the private key is loaded.
    """
    from .constitution import (
        ConstitutionSignature, constitution_to_signable_dict, ensure_v1_signable,
    )

    if signing_version == 1:
        ensure_v1_signable(constitution)

    private_key = load_private_key(private_key_path)
    public_key = private_key.public_key()
    key_id = compute_key_id(public_key)
    signed_at = datetime.now(timezone.utc).isoformat()

    # Build a ConstitutionSignature with all metadata but no value yet
    placeholder_sig = ConstitutionSignature(
        value="",  # placeholder — excluded from signing
        key_id=key_id,
        signed_by=signed_by or "",
        signed_at=signed_at,
        scheme=f"constitution_sig_v{signing_version}",
    )

    # Attach placeholder to constitution's provenance for signable dict.
    # dataclasses.replace keeps every policy field (cli_permissions,
    # api_permissions, composition, ...) in the signed material.
    import dataclasses
    signing_constitution = dataclasses.replace(
        constitution,
        provenance=dataclasses.replace(constitution.provenance, signature=placeholder_sig),
    )

    signable_dict = constitution_to_signable_dict(signing_constitution, signing_version=signing_version)
    signable_dict = sanitize_for_signing(signable_dict)
    data = canonical_json_bytes(signable_dict)
    signature_b64 = sign_bytes(data, private_key)

    return ConstitutionSignature(
        value=signature_b64,
        key_id=key_id,
        signed_by=signed_by or "",
        signed_at=signed_at,
        scheme=f"constitution_sig_v{signing_version}",
    )


def verify_constitution_full(
    constitution,
    public_key_path: str | Path,
) -> bool:
    """Verify a constitution's Ed25519 signature (full-document scheme).

    Reconstructs the signable dict (with provenance.signature.value=""),
    canonicalizes it, and verifies against the stored signature.
    Also checks that the key_id matches the public key.
    Reads provenance.signature.scheme to dispatch to the correct canonicalization.

    A ``constitution_sig_v1`` signature never covers CLI/API permissions or
    composition, so a v1-signed constitution that carries any of them fails
    verification (those rules are unsigned). Genuine historical v1 policies,
    which never carry them, verify unchanged.
    """
    from .constitution import constitution_to_signable_dict, sections_unsigned_by_v1

    sig = constitution.provenance.signature
    if sig is None or not sig.value:
        return False

    public_key = load_public_key(public_key_path)

    # Check key_id matches
    expected_key_id = compute_key_id(public_key)
    if sig.key_id != expected_key_id:
        return False

    signing_version = _parse_signing_version(sig.scheme)
    if signing_version == 1:
        unsigned = sections_unsigned_by_v1(constitution)
        if unsigned:
            logger.warning(
                "constitution_sig_v1 signature does not cover %s; refusing to "
                "trust unsigned rules. Re-sign with constitution_sig_v2.",
                ", ".join(unsigned),
            )
            return False
    signable_dict = constitution_to_signable_dict(constitution, signing_version=signing_version)
    signable_dict = sanitize_for_signing(signable_dict)
    data = canonical_json_bytes(signable_dict)
    return verify_signature(data, sig.value, public_key)


# =============================================================================
# RECEIPT SIGNING (v0.6.3: metadata-binding)
# =============================================================================

#: A commitment that cannot be recomputed under a profile (missing or
#: malformed subject). One shared object, so "unavailable under both
#: profiles" compares equal and is profile-neutral.
_COMMITMENT_UNAVAILABLE = object()


def _receipt_commitments(receipt: dict, profile: str) -> dict:
    """Recompute a receipt's stored content and fingerprint commitments.

    Uses the same primitives as the verifier (``hash_receipt_obj`` and
    ``compute_fingerprints``) under one ``profile``. A commitment whose
    subject cannot be recomputed is ``_COMMITMENT_UNAVAILABLE``: it is
    evidence for neither profile. Any genuine encoding error still surfaces
    from the signing encode that follows.
    """
    def recompute(fn):
        try:
            return fn()
        except (TypeError, ValueError, AttributeError):
            return _COMMITMENT_UNAVAILABLE

    out: dict = {}
    for field, subject in (("context_hash", "inputs"), ("output_hash", "outputs")):
        stored = receipt.get(field)
        truncate = 16 if isinstance(stored, str) and len(stored) == 16 else 64
        out[field] = recompute(
            lambda s=subject, t=truncate: hash_receipt_obj(receipt.get(s, {}), t, profile)
        )

    # Only the v0.13+ fingerprint formula is shared below the verifier; the
    # pre-v0.13 variable formula is not recomputed here (neutral).
    if "spec_version" in receipt or "full_fingerprint" in receipt:
        def fingerprint():
            pair = compute_fingerprints(receipt, profile)
            if pair is None:
                return _COMMITMENT_UNAVAILABLE
            full = pair.full_fingerprint if receipt.get("full_fingerprint") else None
            return (pair.receipt_fingerprint, full)
        out["fingerprint"] = recompute(fingerprint)
    return out


def _stored_commitments(receipt: dict) -> dict:
    return {
        "context_hash": receipt.get("context_hash"),
        "output_hash": receipt.get("output_hash"),
        "fingerprint": (
            receipt.get("receipt_fingerprint"),
            receipt.get("full_fingerprint") or None,
        ),
    }


def _receipt_signing_profile(signable: dict) -> str:
    """Canonicalization profile for a new receipt signature.

    Every brand-new receipt is signed in Sanna Canonical JSON (UTF-8 order).
    The historic TypeScript UTF-16 order is used only when re-signing
    existing evidence that requires it: the receipt has a property-name order
    that differs between profiles, and every stored content hash and
    fingerprint whose recomputation depends on the profile matches the
    legacy profile and not the canonical one. Canonical wins whenever its
    commitments fit; incoherent or mixed evidence is signed canonically (it
    stays invalid, exactly as before). The decision uses recomputed evidence
    only, never producer or SDK labels, so the signature is always over the
    same profile as the receipt's commitments.
    """
    if not receipt_key_orders_diverge(signable):
        return RECEIPT_PROFILE_CANONICAL
    canonical = _receipt_commitments(signable, RECEIPT_PROFILE_CANONICAL)
    legacy = _receipt_commitments(signable, RECEIPT_PROFILE_LEGACY_TS_UTF16)
    stored = _stored_commitments(signable)
    dependent = [name for name in canonical if canonical[name] != legacy[name]]
    if not dependent or all(stored[n] == canonical[n] for n in dependent):
        return RECEIPT_PROFILE_CANONICAL
    if all(stored[n] == legacy[n] for n in dependent):
        return RECEIPT_PROFILE_LEGACY_TS_UTF16
    return RECEIPT_PROFILE_CANONICAL


def _sign_receipt_with_key(
    receipt_dict: dict,
    private_key: Ed25519PrivateKey,
    signed_by: Optional[str] = None,
) -> dict:
    """Core receipt signing with a loaded private key object.

    The signed bytes use the profile chosen by ``_receipt_signing_profile``:
    Sanna Canonical JSON for every new receipt; the historic TypeScript order
    only when re-signing a copy of existing legacy evidence whose content
    hashes and fingerprints were committed in it.
    """
    import copy

    public_key = private_key.public_key()
    key_id = compute_key_id(public_key)

    sig_block = {
        "signature": "",
        "key_id": key_id,
        "signed_by": signed_by or "",
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "scheme": "receipt_sig_v1",
    }

    signable = copy.deepcopy(receipt_dict)
    signable["receipt_signature"] = sig_block
    signable = sanitize_for_signing(signable)
    # No receipt signature over numbers another SDK cannot read exactly.
    ensure_receipt_integers_interoperable(signable)
    data = receipt_canonical_json_bytes(signable, _receipt_signing_profile(signable))

    signature_b64 = sign_bytes(data, private_key)
    sig_block["signature"] = signature_b64

    receipt_dict["receipt_signature"] = sig_block
    return receipt_dict


def sign_receipt(
    receipt_dict: dict,
    private_key_path: str | Path,
    signed_by: Optional[str] = None,
) -> dict:
    """Sign a receipt and add receipt_signature block.

    v0.6.3: The receipt_signature block is included in the signed material
    with ``signature`` set to ``""`` (placeholder).  This binds the signer
    metadata (key_id, signed_by, signed_at) into the signature.

    New receipts are signed in Sanna Canonical JSON. Re-signing a copy of a
    historic TypeScript receipt whose content hashes and fingerprints were
    committed in UTF-16 property order signs in that same order, so the
    result verifies under one profile. Receipt id, hashes and fingerprints
    are never rewritten.

    Raises ``ValueError`` (receipt left unchanged) when any number in the
    receipt is outside -(2**53 - 1)..2**53 - 1, the range every SDK reads
    exactly; see ``sanna.hashing.ensure_receipt_integers_interoperable``.
    """
    private_key = load_private_key(private_key_path)
    return _sign_receipt_with_key(receipt_dict, private_key, signed_by)


def sign_receipt_from_pem(
    receipt_dict: dict,
    private_key_pem: bytes | str,
    signed_by: Optional[str] = None,
) -> dict:
    """Sign a receipt using an in-memory PEM private key.

    Equivalent to sign_receipt but accepts PEM bytes or string instead of
    a file path. Intended for server-side callers that generate or store
    keys outside the filesystem.

    Args:
        receipt_dict: The receipt dict to sign (modified in place).
        private_key_pem: Ed25519 private key in PEM format (bytes or UTF-8 str).
        signed_by: Optional signer identifier embedded in the signature block.

    Returns:
        The receipt dict with ``receipt_signature`` added.

    Raises:
        ValueError: If the PEM is invalid or not an Ed25519 key.
    """
    private_key = load_private_key_from_pem(private_key_pem)
    return _sign_receipt_with_key(receipt_dict, private_key, signed_by)


def _verify_receipt_with_key(
    receipt_dict: dict,
    public_key: Ed25519PublicKey,
    profile: str = RECEIPT_PROFILE_CANONICAL,
) -> bool:
    """Core Ed25519 receipt verification against a loaded key object.

    The signed material is rebuilt exactly as at signing time (placeholder
    ``signature``, then ``sanitize_for_signing``) and encoded under the one
    receipt canonicalization ``profile`` given.
    """
    import copy

    sig_block = receipt_dict.get("receipt_signature")
    if not sig_block:
        return False

    signature_b64 = sig_block.get("signature", "")
    if not signature_b64:
        return False
    # Receipt intake: the signature must be spec section 5.1 Base64.
    if not _is_standard_padded_b64(signature_b64):
        return False

    # Check key_id matches
    expected_key_id = compute_key_id(public_key)
    if sig_block.get("key_id") != expected_key_id:
        return False

    # Reconstruct signable form
    signable = copy.deepcopy(receipt_dict)
    signable["receipt_signature"]["signature"] = ""
    try:
        signable = sanitize_for_signing(signable)
        data = receipt_canonical_json_bytes(signable, profile)
    except (ValueError, TypeError) as e:
        import logging
        logging.getLogger("sanna.crypto").warning(
            "Receipt contains invalid data for signing: %s", e
        )
        return False

    return verify_signature(data, signature_b64, public_key)


def _verify_receipt_any_profile(receipt_dict: dict, public_key: Ed25519PublicKey) -> bool:
    """Verify under the canonical profile, then (only when the receipt has an
    object whose property-name order differs between profiles) under the
    historic TypeScript UTF-16 profile.

    Both encodings are injective, so either success proves the key signed
    this exact JSON content. Which profile then governs the receipt's content
    hashes and fingerprints is decided by ``sanna.verify``; this returns the
    signature outcome of that same selection.
    """
    if _verify_receipt_with_key(receipt_dict, public_key):
        return True
    if not receipt_key_orders_diverge(receipt_dict):
        return False
    return _verify_receipt_with_key(
        receipt_dict, public_key, RECEIPT_PROFILE_LEGACY_TS_UTF16,
    )


def verify_receipt_signature(
    receipt_dict: dict,
    public_key_path: str | Path,
) -> bool:
    """Verify a receipt's Ed25519 signature.

    Reconstructs the signed material by setting
    ``receipt_signature.signature`` to ``""`` (the placeholder used during
    signing), then verifies the Ed25519 signature against the provided
    public key.  Also checks that ``receipt_signature.key_id`` matches.

    Returns:
        ``True`` if the signature is valid.  ``False`` on any failure,
        including: missing or empty signature block, key-id mismatch,
        non-canonicalizable data (e.g. non-integer floats), or
        cryptographic verification failure.

    Historic TypeScript receipts whose JCS property order (UTF-16 code
    units) differs from Sanna Canonical JSON are recognised as well; see
    ``_verify_receipt_any_profile``.
    """
    public_key = load_public_key(public_key_path)
    return _verify_receipt_any_profile(receipt_dict, public_key)


def verify_receipt_signature_from_pem(
    receipt_dict: dict,
    public_key_pem: bytes | str,
) -> bool:
    """Verify a receipt's Ed25519 signature using an in-memory PEM public key.

    Equivalent to verify_receipt_signature but accepts PEM bytes or string
    instead of a file path. Intended for server-side callers (e.g., Sanna Cloud)
    that retrieve the public key from a database column rather than a file.

    Returns:
        ``True`` if the signature is valid. ``False`` on any failure.

    Raises:
        ValueError: If the PEM is invalid or not an Ed25519 key.
    """
    public_key = load_public_key_from_pem(public_key_pem)
    return _verify_receipt_any_profile(receipt_dict, public_key)
