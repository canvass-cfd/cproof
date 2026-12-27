"""Demo receipts: generate one sample per verifier outcome.

`cproof demo` writes a directory of sample `.cproof` files and runs the offline
verifier on each one, printing the report. All keys and trust data here are
generated for the demo only; they are not real Canvass data.
"""

from __future__ import annotations

import base64
import hashlib
import shlex
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import __version__
from .keys import LeakedLicence, OfficialKey, TrustStore
from .schema import TRUST_LOCAL, TRUST_OFFICIAL, canonical_bytes, dump_manifest
from .signing import append_signature, fingerprint_b64, public_key_b64
from .verifier import VerificationResult, verify_receipt

DEMO_OFFICIAL_KEY_ID = "demo-benchmark-key"
DEMO_STEP = (
    b"ISO-10303-21;\n"
    b"HEADER;\n"
    b"FILE_DESCRIPTION(('cproof demo STEP placeholder'),'2;1');\n"
    b"ENDSEC;\n"
    b"END-ISO-10303-21;\n"
)
DEMO_WRONG_STEP = (
    b"ISO-10303-21;\n"
    b"HEADER;\n"
    b"FILE_DESCRIPTION(('cproof demo different STEP placeholder'),'2;1');\n"
    b"ENDSEC;\n"
    b"END-ISO-10303-21;\n"
)
DEMO_LICENCE = b"cproof-demo licence placeholder\n"
DEMO_LEAKED_LICENCE = b"cproof-demo leaked licence placeholder\n"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _base_payload(*, converged: bool = True, licence_bytes: bytes = DEMO_LICENCE) -> dict[str, Any]:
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
            "step_sha256": _sha256(DEMO_STEP),
            "licence_sha256": _sha256(licence_bytes),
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


def _reference_payload(
    *,
    cl: float = 1.0842,
    cd: float = 0.0124,
    ref_cl: float = 1.0909,
    ref_cd: float = 0.0122,
    tol_cl: float = 2.0,
    tol_cd: float = 3.0,
    status: str = "PASS",
    stored_cl: float | None = None,
    stored_cd: float | None = None,
) -> dict[str, Any]:
    payload = _base_payload()
    payload["results"]["cl"] = cl
    payload["results"]["cd"] = cd
    err_cl = (cl - ref_cl) / abs(ref_cl) * 100.0
    err_cd = (cd - ref_cd) / abs(ref_cd) * 100.0
    payload["reference"] = {
        "experiment_name": "NACA 0012 Re = 6.0e6 AoA 10 deg",
        "citation": "Ladson (1988) NASA TM-4074 (80-grit tripped wind tunnel)",
        "tolerance_pct": {"cl": tol_cl, "cd": tol_cd},
        "reference_values": {"cl": ref_cl, "cd": ref_cd},
        "computed_error_pct": {
            "cl": round(err_cl, 2) if stored_cl is None else stored_cl,
            "cd": round(err_cd, 2) if stored_cd is None else stored_cd,
        },
        "status": status,
    }
    return payload


def _sign_unchecked(
    payload: dict[str, Any],
    key: Ed25519PrivateKey,
    *,
    trust: str = TRUST_LOCAL,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Sign a payload without schema validation, to build an invalid-schema case."""

    public_key = public_key_b64(key)
    resolved_id = fingerprint_b64(public_key) if trust == TRUST_LOCAL else str(key_id)
    manifest = dict(payload)
    manifest["signature"] = {
        "trust": trust,
        "ed25519_public_key_id": resolved_id,
        "ed25519_public_key": public_key,
        "ed25519_signature": base64.b64encode(key.sign(canonical_bytes(payload))).decode(
            "ascii"
        ),
    }
    return manifest


def _write_zip(path: Path, manifest: dict[str, Any], extra: dict[str, str] | None = None) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", dump_manifest(manifest))
        for name, text in (extra or {}).items():
            archive.writestr(name, text)
    return path


def _write_json(path: Path, manifest: dict[str, Any]) -> Path:
    path.write_text(dump_manifest(manifest), encoding="utf-8")
    return path


@dataclass(frozen=True, slots=True)
class DemoCase:
    slug: str
    title: str
    receipt: Path
    expected_exit: int
    step: Path | None = None
    allow_unconverged: bool = False


def demo_trust_store() -> tuple[TrustStore, Ed25519PrivateKey]:
    """Ephemeral trust store with one demo official key and one leaked licence."""

    official_key = Ed25519PrivateKey.generate()
    store = TrustStore(
        official_keys={
            DEMO_OFFICIAL_KEY_ID: OfficialKey(
                key_id=DEMO_OFFICIAL_KEY_ID,
                public_key_b64=public_key_b64(official_key),
                note="demo only",
            )
        },
        leaked_licences={
            _sha256(DEMO_LEAKED_LICENCE): LeakedLicence(
                licence_sha256=_sha256(DEMO_LEAKED_LICENCE),
                note="demo only",
            )
        },
    )
    return store, official_key


def build_demo_cases(out_dir: Path) -> tuple[list[DemoCase], TrustStore]:
    """Write the sample files into `out_dir` and return the cases to verify."""

    out_dir.mkdir(parents=True, exist_ok=True)
    store, official_key = demo_trust_store()
    local_key = Ed25519PrivateKey.generate()

    step = out_dir / "model.stp"
    step.write_bytes(DEMO_STEP)
    wrong_step = out_dir / "wrong.stp"
    wrong_step.write_bytes(DEMO_WRONG_STEP)

    local_valid = _write_zip(
        out_dir / "local_valid.cproof",
        append_signature(_base_payload(), local_key, trust=TRUST_LOCAL),
    )
    local_valid_json = _write_json(
        out_dir / "local_valid.cproof.json",
        append_signature(_base_payload(), local_key, trust=TRUST_LOCAL),
    )
    official_valid = _write_zip(
        out_dir / "official_valid.cproof",
        append_signature(
            _reference_payload(), official_key, trust=TRUST_OFFICIAL, key_id=DEMO_OFFICIAL_KEY_ID
        ),
    )

    tampered_manifest = append_signature(_base_payload(), local_key, trust=TRUST_LOCAL)
    tampered_manifest["results"]["cd"] = 0.9
    tampered = _write_zip(out_dir / "tampered.cproof", tampered_manifest)

    unconverged = _write_zip(
        out_dir / "unconverged.cproof",
        append_signature(
            _base_payload(converged=False), local_key, trust=TRUST_LOCAL
        ),
    )

    leaked = _write_zip(
        out_dir / "leaked_licence.cproof",
        append_signature(
            _base_payload(licence_bytes=DEMO_LEAKED_LICENCE), local_key, trust=TRUST_LOCAL
        ),
    )

    defect_payload = _base_payload()
    defect_payload["convergence"]["conservation_defect"]["mass"] = 2.5e-8
    conservation = _write_zip(
        out_dir / "conservation_defect.cproof",
        append_signature(defect_payload, local_key, trust=TRUST_LOCAL),
    )

    out_of_tolerance = _write_zip(
        out_dir / "benchmark_out_of_tolerance.cproof",
        append_signature(
            _reference_payload(cl=1.12, status="FAIL"),
            official_key,
            trust=TRUST_OFFICIAL,
            key_id=DEMO_OFFICIAL_KEY_ID,
        ),
    )
    arithmetic_mismatch = _write_zip(
        out_dir / "benchmark_arithmetic_mismatch.cproof",
        append_signature(
            _reference_payload(stored_cl=0.50),
            official_key,
            trust=TRUST_OFFICIAL,
            key_id=DEMO_OFFICIAL_KEY_ID,
        ),
    )
    status_mismatch = _write_zip(
        out_dir / "benchmark_status_mismatch.cproof",
        append_signature(
            _reference_payload(status="FAIL"),
            official_key,
            trust=TRUST_OFFICIAL,
            key_id=DEMO_OFFICIAL_KEY_ID,
        ),
    )
    local_reference_claim = _write_zip(
        out_dir / "local_reference_claim.cproof",
        append_signature(_reference_payload(), local_key, trust=TRUST_LOCAL),
    )

    missing_field = _base_payload()
    del missing_field["results"]["cm"]
    schema_missing = _write_zip(
        out_dir / "schema_missing_field.cproof",
        _sign_unchecked(missing_field, local_key),
    )

    unknown_official = _write_zip(
        out_dir / "official_unknown_key.cproof",
        append_signature(
            _reference_payload(),
            official_key,
            trust=TRUST_OFFICIAL,
            key_id="unknown-demo-key",
        ),
    )

    container_extra = _write_zip(
        out_dir / "container_extra_entry.cproof",
        append_signature(_base_payload(), local_key, trust=TRUST_LOCAL),
        extra={"extra.txt": "not allowed in a .cproof archive\n"},
    )

    unreadable = out_dir / "unreadable.cproof"
    unreadable.write_bytes(b"this is not a json receipt\n")

    cases = [
        DemoCase("local_valid", "Valid local receipt (ZIP, matching STEP file)", local_valid, 0, step=step),
        DemoCase("local_valid_json", "Valid local receipt (plain .cproof.json)", local_valid_json, 0),
        DemoCase("official_valid", "Valid official benchmark receipt within tolerance", official_valid, 0),
        DemoCase("tampered", "Payload edited after signing", tampered, 1),
        DemoCase("wrong_step", "Wrong STEP file passed with --step", local_valid, 1, step=wrong_step),
        DemoCase("unconverged", "Unconverged receipt without --allow-unconverged", unconverged, 1),
        DemoCase(
            "unconverged_allow",
            "Unconverged receipt accepted with --allow-unconverged",
            unconverged,
            0,
            allow_unconverged=True,
        ),
        DemoCase("leaked_licence", "Licence hash listed in leaked_licenses", leaked, 1),
        DemoCase("conservation", "Conservation defect above limit", conservation, 1),
        DemoCase("benchmark_out_of_tolerance", "Official benchmark outside tolerance", out_of_tolerance, 1),
        DemoCase(
            "benchmark_arithmetic_mismatch",
            "Stored error does not match results and reference values",
            arithmetic_mismatch,
            1,
        ),
        DemoCase(
            "benchmark_status_mismatch",
            "Stored PASS/FAIL status does not match tolerances",
            status_mismatch,
            1,
        ),
        DemoCase(
            "local_reference_claim",
            "Local receipt carries a benchmark reference block",
            local_reference_claim,
            1,
        ),
        DemoCase("schema_missing_field", "Signed receipt with a missing schema field", schema_missing, 1),
        DemoCase(
            "official_unknown_key",
            "Official benchmark key id is not in the trust store",
            unknown_official,
            1,
        ),
        DemoCase(
            "container_extra_entry",
            "Archive holds an extra entry besides manifest.json",
            container_extra,
            1,
        ),
        DemoCase("unreadable", "File is not a readable receipt", unreadable, 1),
    ]
    return cases, store


def _command(case: DemoCase) -> str:
    parts = ["cproof", "verify", str(case.receipt)]
    if case.step is not None:
        parts.extend(["--step", str(case.step)])
    if case.allow_unconverged:
        parts.append("--allow-unconverged")
    return " ".join(shlex.quote(part) for part in parts)


def run_demo(out_dir: str | Path = "cproof-demo", *, stream: TextIO | None = None) -> int:
    """Write sample receipts, verify each case, print the output, return exit code."""

    import sys

    from .cli import render

    target_out = stream or sys.stdout
    out = Path(out_dir)
    cases, store = build_demo_cases(out)
    total = len(cases)
    mismatches: list[str] = []

    def emit(text: str = "") -> None:
        print(text, file=target_out)

    emit(f"cproof v{__version__} — demo receipts (ephemeral demo keys, not real Canvass data)")
    emit(f"files: {out}")
    emit("")

    for index, case in enumerate(cases, start=1):
        result: VerificationResult = verify_receipt(
            case.receipt,
            step_path=case.step,
            allow_unconverged=case.allow_unconverged,
            trust_store=store,
        )
        code = 0 if result.ok else 1
        if code != case.expected_exit:
            mismatches.append(case.slug)
        emit("=" * 78)
        emit(f"case {index}/{total} — {case.title}")
        emit(f"command: {_command(case)}")
        emit(f"exit: {code} (expected {case.expected_exit})")
        emit("-" * 78)
        emit(render(result))
        emit("")

    emit("=" * 78)
    if mismatches:
        emit(f"demo: {len(mismatches)} of {total} cases did not match the expected exit code")
        emit("demo: unexpected cases: " + ", ".join(mismatches))
        return 1
    emit(f"demo: all {total} cases matched the expected exit code")
    emit(f"demo: sample files are in {out}")
    return 0


__all__ = ["DemoCase", "build_demo_cases", "demo_trust_store", "run_demo"]
