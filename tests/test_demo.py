from __future__ import annotations

from pathlib import Path

from cproof.cli import main


def test_demo_prints_every_outcome(tmp_path: Path, capsys) -> None:
    out_dir = tmp_path / "demo"

    code = main(["demo", "--out", str(out_dir)])
    output = capsys.readouterr().out

    assert code == 0
    assert "demo: all 17 cases matched the expected exit code" in output
    assert "PASS — Unmodified local simulation receipt." in output
    assert "PASS — Official Canvass benchmark within tolerance." in output
    assert "FAIL — File integrity broken. Do not trust these results." in output
    assert "FAIL — Receipt was NOT generated from wrong.stp." in output
    assert "FAIL — Solver did not meet convergence gate." in output
    assert "FAIL — Generated with a leaked/cracked licence key (canvass.cfd/pricing)." in output
    assert "FAIL — Conservation audit failed" in output
    assert "FAIL — Official Canvass benchmark outside tolerance." in output
    assert "FAIL — Reference error arithmetic in the receipt does not match" in output
    assert "FAIL — Reference status does not match the stated tolerances." in output
    assert "FAIL — A benchmark reference requires the official_benchmark signer." in output
    assert "FAIL — Invalid receipt schema:" in output
    assert "unknown official benchmark key" in output
    assert "FAIL — Cannot read receipt:" in output
    assert "(expected 0)" in output
    assert "(expected 1)" in output

    for name in (
        "model.stp",
        "wrong.stp",
        "local_valid.cproof",
        "local_valid.cproof.json",
        "official_valid.cproof",
        "tampered.cproof",
        "unconverged.cproof",
        "leaked_licence.cproof",
        "conservation_defect.cproof",
        "benchmark_out_of_tolerance.cproof",
        "benchmark_arithmetic_mismatch.cproof",
        "benchmark_status_mismatch.cproof",
        "local_reference_claim.cproof",
        "schema_missing_field.cproof",
        "official_unknown_key.cproof",
        "container_extra_entry.cproof",
        "unreadable.cproof",
    ):
        assert (out_dir / name).is_file(), name
