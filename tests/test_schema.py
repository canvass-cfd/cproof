from __future__ import annotations

import json

import pytest

from cproof.schema import (
    SCHEMA_VERSION,
    SchemaError,
    canonical_bytes,
    describe_schema,
    dump_manifest,
    validate_manifest,
)
from cproof.signing import append_signature, generate_private_key

from conftest import base_payload, local_manifest


def test_schema_description_is_json_serialisable() -> None:
    description = describe_schema()
    assert description["format"] == "cproof"
    assert description["schema_version"] == SCHEMA_VERSION
    assert json.loads(json.dumps(description)) == description
    assert "signature" in description["required_sections"]


def test_canonical_bytes_are_stable_and_sorted() -> None:
    payload = base_payload()
    assert canonical_bytes(payload) == canonical_bytes(dict(reversed(list(payload.items()))))
    assert b" " not in canonical_bytes(payload)
    assert canonical_bytes(payload).startswith(b'{"convergence":')


def test_dump_manifest_is_canonical_with_trailing_newline() -> None:
    manifest = local_manifest(generate_private_key())
    first = dump_manifest(manifest)
    second = dump_manifest(json.loads(first))
    assert first == second
    assert first.endswith("\n")
    assert list(json.loads(first))[0] == "format"


def test_valid_manifest_passes() -> None:
    manifest = local_manifest(generate_private_key())
    assert validate_manifest(manifest) is manifest


def test_unknown_field_is_refused() -> None:
    manifest = local_manifest(generate_private_key())
    manifest["metadata"]["internal_ref"] = "nope"
    with pytest.raises(SchemaError, match="unknown field"):
        validate_manifest(manifest)


def test_unsupported_schema_version_is_refused() -> None:
    payload = base_payload()
    payload["metadata"]["schema_version"] = 2
    with pytest.raises(SchemaError, match="unsupported schema_version"):
        append_signature(payload, generate_private_key(), trust="local_workstation")


def test_step_hash_must_be_sha256_hex() -> None:
    payload = base_payload()
    payload["inputs"]["step_sha256"] = "not-a-hash"
    with pytest.raises(SchemaError, match="SHA-256"):
        append_signature(payload, generate_private_key(), trust="local_workstation")


def test_reference_requires_tolerance_for_every_reference_value() -> None:
    payload = base_payload()
    payload["results"]["cl"] = 1.0842
    payload["reference"] = {
        "experiment_name": "NACA 0012",
        "citation": "Ladson (1988)",
        "tolerance_pct": {"cl": 2.0},
        "reference_values": {"cl": 1.0909, "cd": 0.0122},
        "computed_error_pct": {"cl": -0.61, "cd": 1.64},
        "status": "PASS",
    }
    with pytest.raises(SchemaError, match="tolerance_pct"):
        append_signature(payload, generate_private_key(), trust="local_workstation")
