from __future__ import annotations

import zipfile
from pathlib import Path

from cproof.keys import TrustStore
from cproof.verifier import verify_receipt

from conftest import (
    LEAKED_BYTES,
    STEP_BYTES,
    base_payload,
    local_manifest,
    official_manifest,
    write_json,
    write_zip,
)


def test_local_receipt_passes_with_matching_step(tmp_path: Path, local_key, store: TrustStore) -> None:
    receipt = write_zip(tmp_path / "rear_wing_v4.cproof", local_manifest(local_key))
    step = tmp_path / "rear_wing_v4.stp"
    step.write_bytes(STEP_BYTES)

    result = verify_receipt(receipt, step_path=step, trust_store=store)

    assert result.ok is True
    assert result.reason == "PASS — Unmodified local simulation receipt."
    assert result.signature_line == "VALID (Ed25519)"
    assert result.step is not None and result.step["status"] == "MATCH"
    assert result.licence is not None and result.licence["status"] == "ACTIVE"


def test_json_receipt_passes(tmp_path: Path, local_key, store: TrustStore) -> None:
    receipt = write_json(tmp_path / "run.cproof.json", local_manifest(local_key))
    result = verify_receipt(receipt, trust_store=store)
    assert result.ok is True
    assert result.step is not None and result.step["status"] == "UNCHECKED"


def test_official_benchmark_passes(tmp_path: Path, official_key, store: TrustStore) -> None:
    receipt = write_zip(tmp_path / "naca0012.cproof", official_manifest(official_key))
    result = verify_receipt(receipt, trust_store=store)

    assert result.ok is True
    assert result.reason == "PASS — Official Canvass benchmark within tolerance."
    assert result.reference is not None
    assert all(row["within"] is True for row in result.reference)


def test_tampered_payload_fails(tmp_path: Path, local_key, store: TrustStore) -> None:
    manifest = local_manifest(local_key)
    manifest["results"]["cd"] = 0.1111
    receipt = write_zip(tmp_path / "edited.cproof", manifest)

    result = verify_receipt(receipt, trust_store=store)

    assert result.ok is False
    assert result.fail_stage == "signature"
    assert "INVALID" in result.signature_line
    assert result.reason == "FAIL — File integrity broken. Do not trust these results."


def test_wrong_step_fails(tmp_path: Path, local_key, store: TrustStore) -> None:
    receipt = write_zip(tmp_path / "rear_wing_v4.cproof", local_manifest(local_key))
    wrong = tmp_path / "rear_wing_v5_final.stp"
    wrong.write_bytes(b"different geometry")

    result = verify_receipt(receipt, step_path=wrong, trust_store=store)

    assert result.ok is False
    assert result.fail_stage == "step"
    assert result.step is not None and result.step["status"] == "MISMATCH"
    assert result.reason == "FAIL — Receipt was NOT generated from rear_wing_v5_final.stp."


def test_unconverged_fails_unless_allowed(tmp_path: Path, local_key, store: TrustStore) -> None:
    receipt = write_zip(
        tmp_path / "unconverged.cproof",
        local_manifest(local_key, base_payload(converged=False)),
    )

    failed = verify_receipt(receipt, trust_store=store)
    assert failed.ok is False
    assert failed.fail_stage == "convergence"
    assert failed.reason == "FAIL — Solver did not meet convergence gate."

    allowed = verify_receipt(receipt, allow_unconverged=True, trust_store=store)
    assert allowed.ok is True
    assert allowed.convergence is not None and allowed.convergence["converged"] is False


def test_leaked_licence_fails(tmp_path: Path, local_key, store: TrustStore) -> None:
    receipt = write_zip(
        tmp_path / "leaked.cproof",
        local_manifest(local_key, base_payload(licence_bytes=LEAKED_BYTES)),
    )
    result = verify_receipt(receipt, trust_store=store)

    assert result.ok is False
    assert result.fail_stage == "licence"
    assert result.licence is not None and result.licence["status"] == "CRACKED / LEAKED"
    assert "leaked/cracked licence key (canvass.cfd/pricing)" in result.reason


def test_unknown_official_key_fails(tmp_path: Path, official_key, store: TrustStore) -> None:
    manifest = official_manifest(official_key)
    manifest["signature"]["ed25519_public_key_id"] = "unknown-id"
    receipt = write_zip(tmp_path / "wrong_signer.cproof", manifest)

    result = verify_receipt(receipt, trust_store=store)

    assert result.ok is False
    assert result.fail_stage == "signature"
    assert "UNKNOWN" in result.signer


def test_benchmark_reference_from_local_key_fails(tmp_path: Path, local_key, store: TrustStore) -> None:
    payload = base_payload()
    payload["results"]["cl"] = 1.0842
    payload["results"]["cd"] = 0.0124
    payload["reference"] = {
        "experiment_name": "NACA 0012",
        "citation": "Ladson (1988)",
        "tolerance_pct": {"cl": 2.0, "cd": 3.0},
        "reference_values": {"cl": 1.0909, "cd": 0.0122},
        "computed_error_pct": {"cl": -0.61, "cd": 1.64},
        "status": "PASS",
    }
    receipt = write_json(tmp_path / "local_bench.cproof.json", local_manifest(local_key, payload))

    result = verify_receipt(receipt, trust_store=store)

    assert result.ok is False
    assert result.fail_stage == "reference"
    assert "official_benchmark" in result.reason


def test_official_reference_outside_tolerance_fails(tmp_path: Path, official_key, store: TrustStore) -> None:
    manifest = official_manifest(official_key)
    payload = {key: value for key, value in manifest.items() if key != "signature"}
    payload["results"]["cd"] = 0.0200
    payload["reference"]["computed_error_pct"]["cd"] = 63.93
    payload["reference"]["status"] = "FAIL"
    from cproof.signing import append_signature

    signed = append_signature(
        payload, official_key, trust="official_benchmark", key_id="canvass-benchmark-test"
    )
    receipt = write_zip(tmp_path / "bad_bench.cproof", signed)

    result = verify_receipt(receipt, trust_store=store)

    assert result.ok is False
    assert result.fail_stage == "reference"
    assert "outside tolerance" in result.reason


def test_official_reference_status_mismatch_fails(tmp_path: Path, official_key, store: TrustStore) -> None:
    manifest = official_manifest(official_key)
    payload = {key: value for key, value in manifest.items() if key != "signature"}
    payload["results"]["cd"] = 0.0200
    payload["reference"]["computed_error_pct"]["cd"] = 63.93
    from cproof.signing import append_signature

    signed = append_signature(
        payload, official_key, trust="official_benchmark", key_id="canvass-benchmark-test"
    )
    receipt = write_zip(tmp_path / "bad_status.cproof", signed)

    result = verify_receipt(receipt, trust_store=store)

    assert result.ok is False
    assert result.fail_stage == "reference"
    assert "status does not match" in result.reason


def test_archive_rejects_extra_entries(tmp_path: Path, local_key, store: TrustStore) -> None:
    receipt = tmp_path / "extra.cproof"
    manifest = local_manifest(local_key)
    from cproof.schema import dump_manifest

    with zipfile.ZipFile(receipt, "w") as archive:
        archive.writestr("manifest.json", dump_manifest(manifest))
        archive.writestr("hidden.txt", "nope")

    result = verify_receipt(receipt, trust_store=store)
    assert result.ok is False
    assert result.fail_stage == "container"


def test_missing_file_fails(tmp_path: Path, store: TrustStore) -> None:
    result = verify_receipt(tmp_path / "missing.cproof", trust_store=store)
    assert result.ok is False
    assert result.fail_stage == "container"
