"""Manifest signing helper.

The engine calls this after a run converges. The private key is supplied by the
caller and is never stored in this package.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from .schema import TRUST_LOCAL, TRUST_OFFICIAL, canonical_bytes, validate_manifest


def public_key_b64(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def fingerprint_b64(public_key: str) -> str:
    raw = base64.b64decode(public_key, validate=True)
    return hashlib.sha256(raw).hexdigest()


def append_signature(
    payload: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    trust: str,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Return a complete manifest with an Ed25519 signature over the payload."""

    if trust not in (TRUST_OFFICIAL, TRUST_LOCAL):
        raise ValueError(f"unknown trust tier: {trust!r}")
    if "signature" in payload:
        raise ValueError("payload already has a signature")
    public_key = public_key_b64(private_key)
    if trust == TRUST_LOCAL:
        resolved_id = fingerprint_b64(public_key)
        if key_id is not None and key_id != resolved_id:
            raise ValueError("local_workstation key id must be the SHA-256 of its public key")
    else:
        if not key_id:
            raise ValueError("official_benchmark signing needs the official key id")
        resolved_id = key_id
    signature_bytes = private_key.sign(canonical_bytes(payload))
    manifest = dict(payload)
    manifest["signature"] = {
        "trust": trust,
        "ed25519_public_key_id": resolved_id,
        "ed25519_public_key": public_key,
        "ed25519_signature": base64.b64encode(signature_bytes).decode("ascii"),
    }
    validate_manifest(manifest)
    return manifest


def generate_private_key() -> Ed25519PrivateKey:
    """Create a fresh Ed25519 key. Used by the engine for local workstation keys."""

    return Ed25519PrivateKey.generate()


def private_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    """Serialise a private key for the caller's own storage."""

    return private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


__all__ = [
    "append_signature",
    "fingerprint_b64",
    "generate_private_key",
    "private_key_bytes",
    "public_key_b64",
]
