from __future__ import annotations

import base64
import hashlib
import zipfile
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cproof.keys import LeakedLicence, OfficialKey, TrustStore
from cproof.schema import dump_manifest
from cproof.signing import append_signature, fingerprint_b64, public_key_b64

LICENCE_BYTES = b"example-licence-file-bytes"
LEAKED_BYTES = b"leaked-licence-file-bytes"
STEP_BYTES = b"ISO-10303-21;\nHEADER;\nENDSEC;\n"


@pytest.fixture()
def local_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture()
def official_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


@pytest.fixture()
def store(official_key: Ed25519PrivateKey) -> TrustStore:
    public = public_key_b64(official_key)
    return TrustStore(
        official_keys={
            "canvass-benchmark-test": OfficialKey(
                key_id="canvass-benchmark-test",
                public_key_b64=public,
            )
        },
        leaked_licences={
            hashlib.sha256(LEAKED_BYTES).hexdigest(): LeakedLicence(
                licence_sha256=hashlib.sha256(LEAKED_BYTES).hexdigest(),
                note="test",
            )
        },
    )


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def base_payload(*, converged: bool = True, licence_bytes: bytes = LICENCE_BYTES) -> dict[str, Any]:
    final_rms = 6.84e-9 if converged else 1.49e-2
    return {
        "format": "cproof",
        "metadata": {
            "schema_version": 1,
            "canvass_version": "0.9.4",
            "git_commit": "369c031",
            "timestamp_utc": "2026-12-26T12:00:00Z",
            "discretisation": "cut-cell-dg",
            "turbulence_model": "sst",
            "spatial_order": 2,
            "octree_max_level": 9,
            "active_leaves": 1482910,
        },
        "inputs": {
            "step_sha256": sha256(STEP_BYTES),
            "licence_sha256": sha256(licence_bytes),
            "freestream": {
                "mach": 0.088,
                "re": 1.85e6,
                "aoa_deg": 6.0,
                "t_inf": 288.15,
                "p_inf": 101325.0,
                "rho": 1.225,
                "speed": 30.0,
            },
            "reference_area": 0.5,
            "reference_length": 0.3,
            "boundary_conditions": [
                {"name": "inlet", "type": "velocity_inlet", "value": 30.0},
                {"name": "outlet", "type": "pressure_outlet", "value": 0.0},
            ],
        },
        "convergence": {
            "gate_rms": 1.0e-6,
            "initial_rms": 1.42e-1,
            "final_rms": final_rms,
            "iterations": 42,
            "residual_history": [
                {"iteration": 1, "rms": 1.42e-1},
                {"iteration": 42, "rms": final_rms},
            ],
            "conservation_limit": 1.0e-10,
            "conservation_defect": {
                "mass": 3.1e-16,
                "momentum_xyz": [8.4e-16, 1.0e-16, 2.0e-16],
                "energy": 5.2e-16,
            },
        },
        "results": {
            "cd": 0.1842,
            "cl": -1.4120,
            "cm": -0.3105,
            "cd_pressure": 0.1610,
            "cd_viscous": 0.0232,
            "cp": [{"station": "chord-0.25", "value": -0.82}],
            "cf": [{"station": "chord-0.50", "value": 0.0041}],
        },
    }


def with_reference(payload: dict[str, Any]) -> dict[str, Any]:
    payload["results"]["cl"] = 1.0842
    payload["results"]["cd"] = 0.0124
    payload["reference"] = {
        "experiment_name": "NACA 0012 Re = 6.0e6 AoA 10 deg",
        "citation": "Ladson (1988) NASA TM-4074 (80-grit tripped wind tunnel)",
        "tolerance_pct": {"cl": 2.0, "cd": 3.0},
        "reference_values": {"cl": 1.0909, "cd": 0.0122},
        "computed_error_pct": {"cl": -0.61, "cd": 1.64},
        "status": "PASS",
    }
    return payload


def write_zip(path: Path, manifest: dict[str, Any]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", dump_manifest(manifest))
    return path


def write_json(path: Path, manifest: dict[str, Any]) -> Path:
    path.write_text(dump_manifest(manifest), encoding="utf-8")
    return path


def local_manifest(key: Ed25519PrivateKey, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    return append_signature(payload or base_payload(), key, trust="local_workstation")


def official_manifest(key: Ed25519PrivateKey, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    return append_signature(
        payload or with_reference(base_payload()),
        key,
        trust="official_benchmark",
        key_id="canvass-benchmark-test",
    )
