from __future__ import annotations

import json
from pathlib import Path

from cproof import __version__
from cproof.cli import main

from conftest import (
    LEAKED_BYTES,
    STEP_BYTES,
    base_payload,
    local_manifest,
    official_manifest,
    write_zip,
)


def test_cli_verify_local_pass(tmp_path: Path, local_key, store, capsys) -> None:
    receipt = write_zip(tmp_path / "rear_wing_v4.cproof", local_manifest(local_key))
    step = tmp_path / "rear_wing_v4.stp"
    step.write_bytes(STEP_BYTES)

    code = main(["verify", str(receipt), "--step", str(step)], trust_store=store)
    output = capsys.readouterr().out

    assert code == 0
    assert f"cproof v{__version__} — Canvass CFD Result Verifier (MIT)" in output
    assert "Licence       ACTIVE" in output
    assert "Signature     VALID (Ed25519)" in output
    assert "STEP Hash     MATCH" in output
    assert "Convergence   CONVERGED" in output
    assert "Conservation  Mass" in output
    assert "Result        PASS — Unmodified local simulation receipt." in output


def test_cli_verify_official_pass(tmp_path: Path, official_key, store, capsys) -> None:
    receipt = write_zip(tmp_path / "naca0012_re6e6_aoa10.cproof", official_manifest(official_key))

    code = main(["verify", str(receipt)], trust_store=store)
    output = capsys.readouterr().out

    assert code == 0
    assert "Canvass CFD Official Benchmark Key (VERIFIED)" in output
    assert "Reference" in output
    assert "delta -0.61%" in output
    assert "Result        PASS — Official Canvass benchmark within tolerance." in output


def test_cli_tampered_exit_one(tmp_path: Path, local_key, store, capsys) -> None:
    manifest = local_manifest(local_key)
    manifest["results"]["cd"] = 0.9
    receipt = write_zip(tmp_path / "edited.cproof", manifest)

    code = main(["verify", str(receipt)], trust_store=store)
    output = capsys.readouterr().out

    assert code == 1
    assert "INVALID (Ed25519 verification failed" in output
    assert "FAIL — File integrity broken." in output


def test_cli_leaked_licence_exit_one(tmp_path: Path, local_key, store, capsys) -> None:
    receipt = write_zip(
        tmp_path / "leaked.cproof",
        local_manifest(local_key, base_payload(licence_bytes=LEAKED_BYTES)),
    )

    code = main(["verify", str(receipt)], trust_store=store)
    output = capsys.readouterr().out

    assert code == 1
    assert "CRACKED / LEAKED" in output
    assert "canvass.cfd/pricing" in output


def test_cli_schema_prints_json(capsys) -> None:
    code = main(["schema"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["format"] == "cproof"
    assert payload["schema_version"] == 1
