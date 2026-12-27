"""Trust store for `.cproof` verification.

Two tiers only:

- `official_benchmark`: signed by the Canvass CFD Official Benchmark root key,
  looked up by id in `data/official_benchmark_keys.json`.
- `local_workstation`: signed by a per-licence key whose public half travels in
  the receipt; the licence hash is checked against `data/leaked_licenses.json`.

No private key lives in this repository.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from .schema import TRUST_LOCAL, TRUST_OFFICIAL, SchemaError

PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64


@dataclass(frozen=True, slots=True)
class OfficialKey:
    key_id: str
    public_key_b64: str
    note: str = ""

    @property
    def public_bytes(self) -> bytes:
        return base64.b64decode(self.public_key_b64, validate=True)


@dataclass(frozen=True, slots=True)
class LeakedLicence:
    licence_sha256: str
    note: str = ""


@dataclass(frozen=True, slots=True)
class TrustStore:
    official_keys: dict[str, OfficialKey]
    leaked_licences: dict[str, LeakedLicence]

    def official(self, key_id: str) -> OfficialKey | None:
        return self.official_keys.get(key_id)

    def is_leaked(self, licence_sha256: str | None) -> LeakedLicence | None:
        if not licence_sha256:
            return None
        return self.leaked_licences.get(licence_sha256.lower())


def public_key_fingerprint(public_key_b64: str) -> str:
    """SHA-256 hex of the raw 32-byte Ed25519 public key."""

    raw = base64.b64decode(public_key_b64, validate=True)
    if len(raw) != PUBLIC_KEY_BYTES:
        raise SchemaError("Ed25519 public key must be 32 bytes")
    return hashlib.sha256(raw).hexdigest()


def short_hash(digest: str, *, head: int = 6, tail: int = 4) -> str:
    text = digest.lower()
    if len(text) <= head + tail:
        return text
    return f"{text[:head]}...{text[-tail:]}"


def _read_data(name: str) -> dict[str, Any]:
    text = resources.files("cproof").joinpath("data", name).read_text(encoding="utf-8")
    return json.loads(text)


def load_official_keys(path: Path | None = None) -> dict[str, OfficialKey]:
    payload = _read_data("official_benchmark_keys.json") if path is None else json.loads(
        path.read_text(encoding="utf-8")
    )
    keys: dict[str, OfficialKey] = {}
    for entry in payload.get("keys", []):
        key_id = entry.get("id")
        public_key = entry.get("public_key")
        if not isinstance(key_id, str) or not key_id:
            raise SchemaError("official key entry needs a non-empty id")
        if not isinstance(public_key, str):
            raise SchemaError(f"official key {key_id!r} needs a base64 public_key")
        raw = base64.b64decode(public_key, validate=True)
        if len(raw) != PUBLIC_KEY_BYTES:
            raise SchemaError(f"official key {key_id!r} must be a 32-byte Ed25519 public key")
        keys[key_id] = OfficialKey(key_id=key_id, public_key_b64=public_key, note=str(entry.get("note", "")))
    return keys


def load_leaked_licences(path: Path | None = None) -> dict[str, LeakedLicence]:
    payload = _read_data("leaked_licenses.json") if path is None else json.loads(
        path.read_text(encoding="utf-8")
    )
    leaked: dict[str, LeakedLicence] = {}
    for entry in payload.get("leaked", []):
        digest = entry.get("licence_sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            raise SchemaError("leaked_licenses entry needs a 64-character licence_sha256")
        leaked[digest.lower()] = LeakedLicence(licence_sha256=digest.lower(), note=str(entry.get("note", "")))
    return leaked


def default_trust_store() -> TrustStore:
    return TrustStore(
        official_keys=load_official_keys(),
        leaked_licences=load_leaked_licences(),
    )


__all__ = [
    "LeakedLicence",
    "OfficialKey",
    "TrustStore",
    "TRUST_LOCAL",
    "TRUST_OFFICIAL",
    "default_trust_store",
    "load_leaked_licences",
    "load_official_keys",
    "public_key_fingerprint",
    "short_hash",
]
