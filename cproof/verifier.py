"""Offline verifier for `.cproof` receipts."""

from __future__ import annotations

import base64
import hashlib
import json
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .keys import (
    TrustStore,
    default_trust_store,
    public_key_fingerprint,
    short_hash,
)
from .schema import (
    COEFFICIENT_KEYS,
    DEFAULT_CONSERVATION_LIMIT,
    DEFAULT_GATE_RMS,
    TRUST_LOCAL,
    TRUST_OFFICIAL,
    SchemaError,
    canonical_bytes,
    validate_manifest,
    validate_signature_block,
)

MANIFEST_ENTRY = "manifest.json"
ERROR_TOLERANCE_PP = 0.05


class BundleError(ValueError):
    """The file is not a readable `.cproof` bundle."""


@dataclass(slots=True)
class VerificationResult:
    path: Path
    ok: bool
    reason: str
    signer: str = ""
    signature_line: str = ""
    fail_stage: str = ""
    manifest: dict[str, Any] | None = None
    licence: dict[str, Any] | None = None
    step: dict[str, Any] | None = None
    convergence: dict[str, Any] | None = None
    conservation: dict[str, Any] | None = None
    reference: list[dict[str, Any]] | None = None


@dataclass(slots=True)
class _Loaded:
    manifest: dict[str, Any]
    payload: dict[str, Any]
    signature: dict[str, Any]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_receipt(path: Path) -> _Loaded:
    """Read a `.cproof` (ZIP with manifest.json) or `.cproof.json` file."""

    if not path.is_file():
        raise BundleError(f"file not found: {path}")
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as archive:
                names = archive.namelist()
                if names != [MANIFEST_ENTRY]:
                    raise BundleError(
                        f"archive must contain only {MANIFEST_ENTRY}, found: {', '.join(names) or 'nothing'}"
                    )
                raw = archive.read(MANIFEST_ENTRY)
        else:
            raw = path.read_bytes()
        manifest = json.loads(raw.decode("utf-8"))
    except BundleError:
        raise
    except Exception as error:
        raise BundleError(f"not a valid receipt: {error}") from error
    if not isinstance(manifest, dict):
        raise BundleError("manifest must be a JSON object")
    if "signature" not in manifest or not isinstance(manifest["signature"], dict):
        raise BundleError("manifest is missing its signature block")
    signature = manifest["signature"]
    payload = {key: value for key, value in manifest.items() if key != "signature"}
    return _Loaded(manifest=manifest, payload=payload, signature=signature)


def _signer_label(trust: str, public_key: str, key_id: str) -> str:
    if trust == TRUST_OFFICIAL:
        return f"Canvass CFD Official Benchmark Key ({key_id})"
    try:
        fingerprint = public_key_fingerprint(public_key)
    except Exception:
        return "Local Workstation Key (invalid public key)"
    return f"Local Workstation Key (sha256:{short_hash(fingerprint)})"


def _verify_signature(
    loaded: _Loaded, store: TrustStore
) -> tuple[bool, str, str]:
    """Return (ok, signer label, detail)."""

    signature = loaded.signature
    trust = signature.get("trust")
    key_id = str(signature.get("ed25519_public_key_id", ""))
    embedded_public = signature.get("ed25519_public_key")
    public_key_b64 = ""

    if trust == TRUST_OFFICIAL:
        official = store.official(key_id)
        if official is None:
            return (
                False,
                f"Canvass CFD Official Benchmark Key (UNKNOWN id {key_id!r})",
                "unknown official benchmark key",
            )
        if embedded_public is not None and embedded_public != official.public_key_b64:
            return (
                False,
                f"Canvass CFD Official Benchmark Key ({key_id})",
                "embedded public key does not match the trusted root key",
            )
        public_key_b64 = official.public_key_b64
        label = f"Canvass CFD Official Benchmark Key ({key_id})"
    elif trust == TRUST_LOCAL:
        if not isinstance(embedded_public, str) or not embedded_public:
            return False, "Local Workstation Key (missing public key)", "missing public key"
        try:
            fingerprint = public_key_fingerprint(embedded_public)
        except Exception:
            return False, "Local Workstation Key (invalid public key)", "invalid public key"
        if key_id != fingerprint:
            return (
                False,
                f"Local Workstation Key (sha256:{short_hash(fingerprint)})",
                "public key id does not match the embedded public key",
            )
        public_key_b64 = embedded_public
        label = f"Local Workstation Key (sha256:{short_hash(fingerprint)})"
    else:
        return False, "Unknown signer", f"unknown trust tier {trust!r}"

    try:
        raw_public = base64.b64decode(public_key_b64, validate=True)
        raw_signature = base64.b64decode(
            str(signature.get("ed25519_signature", "")), validate=True
        )
        if len(raw_public) != 32 or len(raw_signature) != 64:
            return False, label, "wrong Ed25519 key or signature length"
        public = Ed25519PublicKey.from_public_bytes(raw_public)
        public.verify(raw_signature, canonical_bytes(loaded.payload))
    except InvalidSignature:
        return False, label, "Ed25519 verification failed — payload modified after export"
    except Exception as error:
        return False, label, f"signature check failed: {error}"

    if trust == TRUST_OFFICIAL:
        label = f"Canvass CFD Official Benchmark Key (VERIFIED)"
    return True, label, "VALID (Ed25519)"


def _fail(
    result: VerificationResult,
    stage: str,
    reason: str,
) -> VerificationResult:
    result.ok = False
    result.fail_stage = stage
    result.reason = reason
    return result


def verify_receipt(
    path: str | Path,
    *,
    step_path: str | Path | None = None,
    allow_unconverged: bool = False,
    trust_store: TrustStore | None = None,
) -> VerificationResult:
    """Verify one `.cproof` receipt offline. Never runs a solver."""

    target = Path(path)
    store = trust_store or default_trust_store()
    result = VerificationResult(path=target, ok=False, reason="")

    try:
        loaded = load_receipt(target)
    except BundleError as error:
        return _fail(result, "container", f"FAIL — Cannot read receipt: {error}")

    signature = loaded.signature
    trust_hint = str(signature.get("trust", ""))
    public_hint = str(signature.get("ed25519_public_key", ""))
    key_hint = str(signature.get("ed25519_public_key_id", ""))
    if trust_hint in (TRUST_OFFICIAL, TRUST_LOCAL):
        result.signer = _signer_label(trust_hint, public_hint, key_hint)
    else:
        result.signer = "Unknown signer"

    sig_ok, signer_label, detail = _verify_signature(loaded, store)
    result.signer = signer_label
    if not sig_ok:
        result.signature_line = f"INVALID ({detail})"
        return _fail(result, "signature", "FAIL — File integrity broken. Do not trust these results.")
    result.signature_line = detail

    try:
        validate_manifest(loaded.manifest)
    except SchemaError as error:
        return _fail(result, "schema", f"FAIL — Invalid receipt schema: {error}")

    manifest = loaded.manifest
    result.manifest = manifest
    metadata = manifest["metadata"]
    inputs = manifest["inputs"]
    convergence = manifest["convergence"]
    results = manifest["results"]

    licence_sha = inputs.get("licence_sha256")
    if isinstance(licence_sha, str):
        leaked = store.is_leaked(licence_sha)
        if leaked is not None:
            result.licence = {
                "status": "CRACKED / LEAKED",
                "sha": licence_sha,
                "note": "listed in leaked_licenses",
            }
        else:
            result.licence = {"status": "ACTIVE", "sha": licence_sha}

    gate_rms = float(convergence.get("gate_rms", DEFAULT_GATE_RMS))
    final_rms = float(convergence["final_rms"])
    converged = final_rms <= gate_rms
    result.convergence = {
        "converged": converged,
        "initial_rms": float(convergence["initial_rms"]),
        "final_rms": final_rms,
        "gate_rms": gate_rms,
        "iterations": int(convergence["iterations"]),
        "allow_unconverged": allow_unconverged,
    }

    if result.licence and result.licence["status"] == "CRACKED / LEAKED":
        return _fail(
            result,
            "licence",
            "FAIL — Generated with a leaked/cracked licence key (canvass.cfd/pricing).",
        )

    if not converged and not allow_unconverged:
        return _fail(result, "convergence", "FAIL — Solver did not meet convergence gate.")

    expected_step = str(inputs["step_sha256"]).lower()
    if step_path is not None:
        given = Path(step_path)
        if not given.is_file():
            return _fail(result, "step", f"FAIL — STEP file not found: {given}")
        actual_step = sha256_file(given)
        result.step = {
            "status": "MATCH" if actual_step == expected_step else "MISMATCH",
            "expected": expected_step,
            "actual": actual_step,
            "expected_name": target.with_suffix(".stp").name,
            "actual_name": given.name,
            "given_name": given.name,
        }
        if actual_step != expected_step:
            return _fail(
                result,
                "step",
                f"FAIL — Receipt was NOT generated from {given.name}.",
            )
    else:
        result.step = {"status": "UNCHECKED", "expected": expected_step}

    defect = convergence["conservation_defect"]
    momentum = max(abs(float(value)) for value in defect["momentum_xyz"])
    limit = float(convergence.get("conservation_limit", DEFAULT_CONSERVATION_LIMIT))
    mass = float(defect["mass"])
    energy = float(defect["energy"])
    result.conservation = {
        "mass": mass,
        "momentum": momentum,
        "energy": energy,
        "limit": limit,
    }
    worst = max(mass, momentum, energy)
    if worst > limit:
        return _fail(
            result,
            "conservation",
            f"FAIL — Conservation audit failed (worst defect {worst:.2e} > limit {limit:.2e}).",
        )

    if "reference" in manifest:
        if trust_hint != TRUST_OFFICIAL:
            return _fail(
                result,
                "reference",
                "FAIL — A benchmark reference requires the official_benchmark signer.",
            )
        reference = manifest["reference"]
        tolerances = reference["tolerance_pct"]
        reference_values = reference["reference_values"]
        stored_errors = reference["computed_error_pct"]
        rows: list[dict[str, Any]] = []
        failing: list[str] = []
        for key in COEFFICIENT_KEYS:
            if key not in reference_values:
                continue
            computed = float(results[key])
            ref_value = float(reference_values[key])
            tolerance = float(tolerances[key])
            error_pct = (computed - ref_value) / abs(ref_value) * 100.0
            stored = float(stored_errors[key])
            arithmetic_ok = abs(error_pct - stored) <= ERROR_TOLERANCE_PP
            within = abs(error_pct) <= tolerance + 1e-9
            if not within:
                failing.append(key)
            rows.append(
                {
                    "key": key,
                    "computed": computed,
                    "reference": ref_value,
                    "error_pct": error_pct,
                    "stored_error_pct": stored,
                    "arithmetic_ok": arithmetic_ok,
                    "tolerance_pct": tolerance,
                    "within": within,
                }
            )
        result.reference = rows
        if not all(row["arithmetic_ok"] for row in rows):
            return _fail(
                result,
                "reference",
                "FAIL — Reference error arithmetic in the receipt does not match results and reference values.",
            )
        status_ok = (reference["status"] == "PASS") == (not failing)
        if not status_ok:
            return _fail(
                result,
                "reference",
                "FAIL — Reference status does not match the stated tolerances.",
            )
        if failing:
            return _fail(result, "reference", "FAIL — Official Canvass benchmark outside tolerance.")

    if trust_hint == TRUST_OFFICIAL:
        result.ok = True
        result.fail_stage = ""
        result.reason = "PASS — Official Canvass benchmark within tolerance."
    else:
        result.ok = True
        result.fail_stage = ""
        result.reason = "PASS — Unmodified local simulation receipt."
    return result


__all__ = [
    "BundleError",
    "VerificationResult",
    "load_receipt",
    "sha256_bytes",
    "sha256_file",
    "verify_receipt",
]
