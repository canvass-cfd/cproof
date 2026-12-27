"""The `.cproof` schema: the single source of truth.

The verifier, the signer helper and the JSON Schema dump all read the constants
and checks in this module. Change the format here first.
"""

from __future__ import annotations

import base64
import json
import re
from datetime import datetime
from typing import Any

SCHEMA_VERSION = 1
FORMAT_TAG = "cproof"
BUNDLE_EXTENSIONS = (".cproof", ".cproof.json")

TRUST_OFFICIAL = "official_benchmark"
TRUST_LOCAL = "local_workstation"
TRUST_TIERS = (TRUST_OFFICIAL, TRUST_LOCAL)

TURBULENCE_MODELS = ("none", "sst")
REFERENCE_STATUSES = ("PASS", "FAIL")
DISCRETISATIONS = ("cut-cell-dg",)

TOP_LEVEL_ORDER = ("format", "metadata", "inputs", "convergence", "results", "reference", "signature")
REQUIRED_SECTIONS = ("format", "metadata", "inputs", "convergence", "results", "signature")

DEFAULT_GATE_RMS = 1.0e-6
DEFAULT_CONSERVATION_LIMIT = 1.0e-10

COEFFICIENT_KEYS = ("cd", "cl", "cm", "cd_pressure", "cd_viscous")

METADATA_KEYS = (
    "schema_version",
    "canvass_version",
    "git_commit",
    "timestamp_utc",
    "discretisation",
    "turbulence_model",
    "spatial_order",
    "octree_max_level",
    "active_leaves",
)
METADATA_REQUIRED = METADATA_KEYS

FREESTREAM_KEYS = ("mach", "re", "aoa_deg", "t_inf", "p_inf", "rho", "speed")
FREESTREAM_REQUIRED = FREESTREAM_KEYS

INPUTS_KEYS = (
    "step_sha256",
    "licence_sha256",
    "freestream",
    "reference_area",
    "reference_length",
    "boundary_conditions",
)
INPUTS_REQUIRED = ("step_sha256", "freestream", "reference_area", "reference_length")

CONVERGENCE_KEYS = (
    "gate_rms",
    "initial_rms",
    "final_rms",
    "iterations",
    "residual_history",
    "conservation_limit",
    "conservation_defect",
)
CONVERGENCE_REQUIRED = (
    "initial_rms",
    "final_rms",
    "iterations",
    "residual_history",
    "conservation_defect",
)

RESULTS_KEYS = (
    "cd",
    "cl",
    "cm",
    "cd_pressure",
    "cd_viscous",
    "cp",
    "cf",
)
RESULTS_REQUIRED = RESULTS_KEYS

REFERENCE_KEYS = (
    "experiment_name",
    "citation",
    "tolerance_pct",
    "reference_values",
    "computed_error_pct",
    "status",
)
REFERENCE_REQUIRED = REFERENCE_KEYS

SIGNATURE_KEYS = (
    "trust",
    "ed25519_public_key_id",
    "ed25519_public_key",
    "ed25519_signature",
)
SIGNATURE_REQUIRED = ("trust", "ed25519_public_key_id", "ed25519_signature")

SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class SchemaError(ValueError):
    """The bundle does not match the `.cproof` schema."""


def _fail(message: str) -> None:
    raise SchemaError(message)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_mapping(value: Any, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{where} must be an object")
    return value


def _require_keys(
    section: dict[str, Any],
    where: str,
    required: tuple[str, ...],
    allowed: tuple[str, ...],
) -> None:
    missing = [key for key in required if key not in section]
    if missing:
        _fail(f"{where} is missing required field(s): {', '.join(missing)}")
    unknown = [key for key in section if key not in allowed]
    if unknown:
        _fail(f"{where} has unknown field(s): {', '.join(sorted(unknown))}")


def _require_number(value: Any, where: str) -> float:
    if not _is_number(value):
        _fail(f"{where} must be a number")
    number = float(value)
    if number != number or number in (float("inf"), float("-inf")):
        _fail(f"{where} must be finite")
    return number


def _require_non_negative(value: Any, where: str) -> float:
    number = _require_number(value, where)
    if number < 0:
        _fail(f"{where} must be non-negative")
    return number


def _require_int(value: Any, where: str, minimum: int = 0) -> int:
    if not _is_int(value):
        _fail(f"{where} must be an integer")
    if value < minimum:
        _fail(f"{where} must be >= {minimum}")
    return value


def _require_string(value: Any, where: str, *, non_empty: bool = True) -> str:
    if not isinstance(value, str):
        _fail(f"{where} must be a string")
    if non_empty and not value.strip():
        _fail(f"{where} must not be empty")
    return value


def _require_sha256(value: Any, where: str) -> str:
    text = _require_string(value, where)
    if not SHA256_RE.match(text):
        _fail(f"{where} must be a 64-character SHA-256 hex digest")
    return text.lower()


def _require_b64(value: Any, where: str, length: int | None = None) -> bytes:
    text = _require_string(value, where)
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        _fail(f"{where} must be base64")
    if length is not None and len(raw) != length:
        _fail(f"{where} must decode to {length} bytes")
    return raw


def validate_signature_block(signature: Any) -> dict[str, Any]:
    section = _require_mapping(signature, "signature")
    _require_keys(section, "signature", SIGNATURE_REQUIRED, SIGNATURE_KEYS)
    trust = _require_string(section["trust"], "signature.trust")
    if trust not in TRUST_TIERS:
        _fail(f"signature.trust must be one of {', '.join(TRUST_TIERS)}")
    _require_string(section["ed25519_public_key_id"], "signature.ed25519_public_key_id")
    _require_b64(section["ed25519_signature"], "signature.ed25519_signature", 64)
    if trust == TRUST_LOCAL:
        if "ed25519_public_key" not in section:
            _fail("signature.ed25519_public_key is required for local_workstation receipts")
    if "ed25519_public_key" in section:
        raw = _require_b64(section["ed25519_public_key"], "signature.ed25519_public_key", 32)
        if trust == TRUST_LOCAL:
            import hashlib

            derived = hashlib.sha256(raw).hexdigest()
            if section["ed25519_public_key_id"] != derived:
                _fail("signature.ed25519_public_key_id must be the SHA-256 of ed25519_public_key")
    return section


def validate_metadata(metadata: Any) -> dict[str, Any]:
    section = _require_mapping(metadata, "metadata")
    _require_keys(section, "metadata", METADATA_REQUIRED, METADATA_KEYS)
    if _require_int(section["schema_version"], "metadata.schema_version") != SCHEMA_VERSION:
        _fail(f"unsupported schema_version: {section['schema_version']!r} (this verifier reads {SCHEMA_VERSION})")
    _require_string(section["canvass_version"], "metadata.canvass_version")
    _require_string(section["git_commit"], "metadata.git_commit")
    _require_string(section["timestamp_utc"], "metadata.timestamp_utc")
    _require_string(section["discretisation"], "metadata.discretisation")
    if section["discretisation"] not in DISCRETISATIONS:
        _fail(f"metadata.discretisation must be one of {', '.join(DISCRETISATIONS)}")
    try:
        datetime.fromisoformat(str(section["timestamp_utc"]).replace("Z", "+00:00"))
    except ValueError:
        _fail("metadata.timestamp_utc must be an ISO-8601 UTC timestamp")
    if section["turbulence_model"] not in TURBULENCE_MODELS:
        _fail(f"metadata.turbulence_model must be one of {', '.join(TURBULENCE_MODELS)}")
    _require_int(section["spatial_order"], "metadata.spatial_order", minimum=1)
    _require_int(section["octree_max_level"], "metadata.octree_max_level", minimum=1)
    _require_int(section["active_leaves"], "metadata.active_leaves", minimum=1)
    return section


def validate_inputs(inputs: Any) -> dict[str, Any]:
    section = _require_mapping(inputs, "inputs")
    _require_keys(section, "inputs", INPUTS_REQUIRED, INPUTS_KEYS)
    _require_sha256(section["step_sha256"], "inputs.step_sha256")
    if "licence_sha256" in section and section["licence_sha256"] is not None:
        _require_sha256(section["licence_sha256"], "inputs.licence_sha256")
    freestream = _require_mapping(section["freestream"], "inputs.freestream")
    _require_keys(freestream, "inputs.freestream", FREESTREAM_REQUIRED, FREESTREAM_KEYS)
    for key in FREESTREAM_KEYS:
        _require_non_negative(freestream[key], f"inputs.freestream.{key}")
    _require_number(section["reference_area"], "inputs.reference_area")
    _require_number(section["reference_length"], "inputs.reference_length")
    conditions = section.get("boundary_conditions", [])
    if not isinstance(conditions, list):
        _fail("inputs.boundary_conditions must be an array")
    for index, item in enumerate(conditions):
        where = f"inputs.boundary_conditions[{index}]"
        entry = _require_mapping(item, where)
        _require_keys(entry, where, ("name", "type", "value"), ("name", "type", "value"))
        _require_string(entry["name"], f"{where}.name")
        _require_string(entry["type"], f"{where}.type")
        if not isinstance(entry["value"], (int, float, str)) or isinstance(entry["value"], bool):
            _fail(f"{where}.value must be a number or string")
    return section


def validate_convergence(convergence: Any) -> dict[str, Any]:
    section = _require_mapping(convergence, "convergence")
    _require_keys(section, "convergence", CONVERGENCE_REQUIRED, CONVERGENCE_KEYS)
    _require_non_negative(section.get("gate_rms", DEFAULT_GATE_RMS), "convergence.gate_rms")
    _require_non_negative(section["initial_rms"], "convergence.initial_rms")
    _require_non_negative(section["final_rms"], "convergence.final_rms")
    _require_int(section["iterations"], "convergence.iterations", minimum=1)
    _require_non_negative(
        section.get("conservation_limit", DEFAULT_CONSERVATION_LIMIT),
        "convergence.conservation_limit",
    )
    history = section["residual_history"]
    if not isinstance(history, list):
        _fail("convergence.residual_history must be an array")
    for index, item in enumerate(history):
        where = f"convergence.residual_history[{index}]"
        entry = _require_mapping(item, where)
        _require_keys(entry, where, ("iteration", "rms"), ("iteration", "rms"))
        _require_int(entry["iteration"], f"{where}.iteration", minimum=1)
        _require_non_negative(entry["rms"], f"{where}.rms")
    defect = _require_mapping(section["conservation_defect"], "convergence.conservation_defect")
    _require_keys(
        defect,
        "convergence.conservation_defect",
        ("mass", "momentum_xyz", "energy"),
        ("mass", "momentum_xyz", "energy"),
    )
    _require_non_negative(defect["mass"], "convergence.conservation_defect.mass")
    _require_non_negative(defect["energy"], "convergence.conservation_defect.energy")
    momentum = defect["momentum_xyz"]
    if not isinstance(momentum, list) or len(momentum) != 3:
        _fail("convergence.conservation_defect.momentum_xyz must be an array of 3 numbers")
    for index, value in enumerate(momentum):
        _require_non_negative(value, f"convergence.conservation_defect.momentum_xyz[{index}]")
    return section


def validate_results(results: Any) -> dict[str, Any]:
    section = _require_mapping(results, "results")
    _require_keys(section, "results", RESULTS_REQUIRED, RESULTS_KEYS)
    for key in COEFFICIENT_KEYS:
        _require_number(section[key], f"results.{key}")
    for key in ("cp", "cf"):
        stations = section[key]
        if not isinstance(stations, list):
            _fail(f"results.{key} must be an array")
        for index, item in enumerate(stations):
            where = f"results.{key}[{index}]"
            entry = _require_mapping(item, where)
            _require_keys(entry, where, ("station", "value"), ("station", "value"))
            _require_string(entry["station"], f"{where}.station")
            _require_number(entry["value"], f"{where}.value")
    return section


def validate_reference(reference: Any, results: dict[str, Any]) -> dict[str, Any]:
    section = _require_mapping(reference, "reference")
    _require_keys(section, "reference", REFERENCE_REQUIRED, REFERENCE_KEYS)
    _require_string(section["experiment_name"], "reference.experiment_name")
    _require_string(section["citation"], "reference.citation")
    tolerances = _require_mapping(section["tolerance_pct"], "reference.tolerance_pct")
    reference_values = _require_mapping(section["reference_values"], "reference.reference_values")
    errors = _require_mapping(section["computed_error_pct"], "reference.computed_error_pct")
    if not reference_values:
        _fail("reference.reference_values must not be empty")
    for key, value in reference_values.items():
        if key not in COEFFICIENT_KEYS:
            _fail(f"reference.reference_values has unknown coefficient {key!r}")
        if key not in results:
            _fail(f"reference.reference_values.{key} has no computed value in results")
        _require_number(value, f"reference.reference_values.{key}")
        if float(value) == 0.0:
            _fail(f"reference.reference_values.{key} must not be zero")
        if key not in tolerances:
            _fail(f"reference.tolerance_pct is missing {key!r}")
        tolerance = _require_number(tolerances[key], f"reference.tolerance_pct.{key}")
        if tolerance <= 0:
            _fail(f"reference.tolerance_pct.{key} must be positive")
    if set(errors) != set(reference_values):
        _fail("reference.computed_error_pct must have the same keys as reference.reference_values")
    for key in errors:
        _require_number(errors[key], f"reference.computed_error_pct.{key}")
    if section["status"] not in REFERENCE_STATUSES:
        _fail(f"reference.status must be one of {', '.join(REFERENCE_STATUSES)}")
    return section


def validate_manifest(manifest: Any) -> dict[str, Any]:
    """Validate a full manifest, signature included. Raises SchemaError."""

    document = _require_mapping(manifest, "manifest")
    _require_keys(document, "manifest", REQUIRED_SECTIONS, TOP_LEVEL_ORDER)
    if document["format"] != FORMAT_TAG:
        _fail(f"manifest.format must be {FORMAT_TAG!r}")
    validate_metadata(document["metadata"])
    validate_inputs(document["inputs"])
    validate_convergence(document["convergence"])
    results = validate_results(document["results"])
    if "reference" in document:
        validate_reference(document["reference"], results)
    validate_signature_block(document["signature"])
    return document


def canonical_bytes(payload: dict[str, Any]) -> bytes:
    """Bytes that are signed and verified: compact, sorted keys, UTF-8."""

    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def ordered_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return the manifest with keys in schema order, for canonical file writes."""

    ordered: dict[str, Any] = {}
    for key in TOP_LEVEL_ORDER:
        if key in manifest:
            ordered[key] = manifest[key]
    return ordered


def dump_manifest(manifest: dict[str, Any]) -> str:
    """Canonical on-disk form of manifest.json: two-space indent, trailing newline."""

    return json.dumps(ordered_manifest(manifest), indent=2, ensure_ascii=False) + "\n"


def describe_schema() -> dict[str, Any]:
    """Machine-readable description of the schema, derived from this module."""

    return {
        "format": FORMAT_TAG,
        "schema_version": SCHEMA_VERSION,
        "bundle_extensions": list(BUNDLE_EXTENSIONS),
        "canonical_signature_bytes": "UTF-8 JSON, sorted keys, separators (',', ':'), signature excluded",
        "trust_tiers": list(TRUST_TIERS),
        "top_level_order": list(TOP_LEVEL_ORDER),
        "required_sections": list(REQUIRED_SECTIONS),
        "metadata": {"required": list(METADATA_REQUIRED), "allowed": list(METADATA_KEYS)},
        "inputs": {
            "required": list(INPUTS_REQUIRED),
            "allowed": list(INPUTS_KEYS),
            "freestream_required": list(FREESTREAM_REQUIRED),
        },
        "convergence": {
            "required": list(CONVERGENCE_REQUIRED),
            "allowed": list(CONVERGENCE_KEYS),
            "default_gate_rms": DEFAULT_GATE_RMS,
            "default_conservation_limit": DEFAULT_CONSERVATION_LIMIT,
        },
        "results": {"required": list(RESULTS_REQUIRED), "coefficients": list(COEFFICIENT_KEYS)},
        "reference": {"required": list(REFERENCE_REQUIRED), "statuses": list(REFERENCE_STATUSES)},
        "signature": {"required": list(SIGNATURE_REQUIRED), "allowed": list(SIGNATURE_KEYS)},
    }
