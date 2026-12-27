"""Command line interface: `cproof verify`, `cproof schema`."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from . import __version__
from .schema import describe_schema
from .verifier import VerificationResult, verify_receipt

HEADER = f"cproof v{__version__} — Canvass CFD Result Verifier (MIT)"
LABEL_WIDTH = 14


def _line(label: str, text: str) -> str:
    return f"  {label:<{LABEL_WIDTH}}{text}"


def _sci(value: float, digits: int = 2) -> str:
    text = f"{value:.{digits}e}"
    mantissa, exponent = text.split("e")
    sign = "-" if exponent.startswith("-") else ""
    number = int(exponent.lstrip("+-"))
    return f"{mantissa}e{sign}{number}"


def _short(digest: str | None) -> str:
    if not digest:
        return ""
    text = digest.lower()
    return f"sha256:{text[:6]}...{text[-4:]}"


def _discretisation(value: str) -> str:
    return value.replace("-dg", " DG").replace("-", " ")


def _turbulence(value: str) -> str:
    return "k-omega SST" if value == "sst" else value


def _solver_line(metadata: dict[str, Any]) -> str:
    commit = str(metadata["git_commit"])[:7]
    return (
        f"Canvass {metadata['canvass_version']} (commit {commit}, "
        f"{_discretisation(metadata['discretisation'])}, {_turbulence(metadata['turbulence_model'])})"
    )


def _conditions_line(inputs: dict[str, Any]) -> str:
    free = inputs["freestream"]
    return (
        f"Mach {float(free['mach']):.3f} | Re {_sci(float(free['re']))} | "
        f"AoA {float(free['aoa_deg']):.1f} deg | rho {float(free['rho']):.3f} kg/m3"
    )


def render(result: VerificationResult) -> str:
    lines = [HEADER, "", _line("File", result.path.name)]
    if result.signer:
        lines.append(_line("Signer", result.signer))

    if result.fail_stage in ("signature", "container"):
        if result.signature_line:
            lines.append(_line("Signature", result.signature_line))
        lines.extend(["", _line("Result", result.reason)])
        return "\n".join(lines)

    if result.licence is not None:
        if result.licence["status"] == "CRACKED / LEAKED":
            lines.append(
                _line(
                    "Licence",
                    f"CRACKED / LEAKED ({_short(result.licence['sha'])} — listed in leaked_licenses)",
                )
            )
        else:
            lines.append(_line("Licence", f"ACTIVE ({_short(result.licence['sha'])})"))

    if result.fail_stage == "schema" or result.manifest is None:
        lines.append(_line("Signature", "VALID (Ed25519)"))
        lines.extend(["", _line("Result", result.reason)])
        return "\n".join(lines)

    lines.append(_line("Signature", result.signature_line))

    convergence = result.convergence
    if result.fail_stage == "convergence" and convergence is not None:
        lines.append(
            _line(
                "Convergence",
                f"UNCONVERGED (final rms {_sci(convergence['final_rms'])} > "
                f"required {_sci(convergence['gate_rms'])})",
            )
        )
        lines.extend(["", _line("Result", result.reason)])
        return "\n".join(lines)

    if result.step is not None:
        step = result.step
        if step["status"] == "MATCH":
            name = step.get("given_name", step.get("expected_name", ""))
            lines.append(_line("STEP Hash", f"MATCH ({_short(step['expected'])} == {name})"))
        elif step["status"] == "MISMATCH":
            lines.append(_line("STEP Hash", "MISMATCH"))
            lines.append(f"                  Expected : {_short(step['expected'])} ({step['expected_name']})")
            lines.append(f"                  Actual   : {_short(step['actual'])} ({step['actual_name']})")
            lines.extend(["", _line("Result", result.reason)])
            return "\n".join(lines)
        else:
            lines.append(
                _line(
                    "STEP Hash",
                    f"NOT CHECKED ({_short(step['expected'])}; pass --step FILE to compare)",
                )
            )

    manifest = result.manifest
    metadata = manifest["metadata"]
    inputs = manifest["inputs"]
    results = manifest["results"]

    if result.fail_stage == "licence":
        lines.extend(["", _line("Solver", _solver_line(metadata))])
        lines.append(_line("Conditions", _conditions_line(inputs)))
        if convergence is not None:
            lines.append(
                _line(
                    "Convergence",
                    f"CONVERGED (rms {_sci(convergence['initial_rms'])} -> "
                    f"{_sci(convergence['final_rms'])} in {convergence['iterations']} iterations)",
                )
            )
        lines.extend(["", _line("Forces", _forces_line(manifest))])
        lines.extend(["", _line("Result", result.reason)])
        return "\n".join(lines)

    lines.append("")
    lines.append(_line("Solver", _solver_line(metadata)))
    lines.append(
        _line(
            "Grid",
            f"Adaptive Octree L{metadata['octree_max_level']} "
            f"({int(metadata['active_leaves']):,} active leaves)",
        )
    )
    lines.append(_line("Conditions", _conditions_line(inputs)))

    if convergence is not None:
        state = "CONVERGED" if convergence["converged"] else "UNCONVERGED (accepted)"
        lines.append("")
        lines.append(
            _line(
                "Convergence",
                f"{state} (rms {_sci(convergence['initial_rms'])} -> "
                f"{_sci(convergence['final_rms'])} in {convergence['iterations']} iterations)",
            )
        )

    if result.conservation is not None:
        cons = result.conservation
        lines.append(
            _line(
                "Conservation",
                f"Mass {_sci(cons['mass'])} | Momentum {_sci(cons['momentum'])} | "
                f"Energy {_sci(cons['energy'])}",
            )
        )

    if result.fail_stage == "conservation":
        lines.extend(["", _line("Result", result.reason)])
        return "\n".join(lines)

    if result.reference is not None:
        reference = manifest["reference"]
        lines.append("")
        lines.append(
            _line("Reference", f"{reference['experiment_name']} ({reference['citation']})")
        )
        for row in result.reference:
            label = row["key"].capitalize()
            delta = row["error_pct"]
            sign = "+" if delta >= 0 else ""
            lines.append(
                " " * (2 + LABEL_WIDTH)
                + f"{label}  = {row['computed']:.4f}  (ref {row['reference']:.4f}, "
                f"delta {sign}{delta:.2f}%, tol +/- {row['tolerance_pct']:.1f}%)"
            )
    else:
        lines.append("")
        for offset, text in enumerate(_forces_lines(manifest)):
            lines.append(_line("Forces" if offset == 0 else "", text))

    lines.extend(["", _line("Result", result.reason)])
    return "\n".join(lines)


def _forces_line(manifest: dict[str, Any]) -> str:
    return _forces_lines(manifest)[0]


def _forces_lines(manifest: dict[str, Any]) -> list[str]:
    results = manifest["results"]
    inputs = manifest["inputs"]
    free = inputs["freestream"]
    rho = float(free["rho"])
    speed = float(free["speed"])
    area = float(inputs["reference_area"])
    cd = float(results["cd"])
    cl = float(results["cl"])
    cm = float(results["cm"])
    downforce = 0.5 * rho * speed * speed * area * abs(cl)
    return [
        f"Cd  = {cd:.4f}  (pressure {float(results['cd_pressure']):.4f}, "
        f"viscous {float(results['cd_viscous']):.4f})",
        f"Cl  = {cl:.4f} ({'downforce' if cl < 0 else 'lift'} "
        f"{downforce:,.1f} N @ {speed:g} m/s)",
        f"Cm  = {cm:.4f}",
    ]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cproof",
        description="Canvass CFD cryptographic simulation and wind-tunnel receipt verifier (MIT)",
    )
    parser.add_argument("--version", action="version", version=f"cproof {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    verify = subparsers.add_parser("verify", help="verify a .cproof receipt offline")
    verify.add_argument("receipt", help="path to a .cproof or .cproof.json file")
    verify.add_argument("--step", help="path to the input STEP file to hash and compare")
    verify.add_argument(
        "--allow-unconverged",
        action="store_true",
        help="do not fail an unconverged receipt (still reports it)",
    )

    subparsers.add_parser("schema", help="print the machine-readable .cproof schema")

    demo = subparsers.add_parser(
        "demo", help="write sample receipts and print the verifier output for each case"
    )
    demo.add_argument(
        "--out",
        default="cproof-demo",
        help="directory for the sample receipts (default: cproof-demo)",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    trust_store: Any = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "schema":
        print(json.dumps(describe_schema(), indent=2))
        return 0

    if args.command == "demo":
        from .demo import run_demo

        return run_demo(args.out)

    if args.command == "verify":
        result = verify_receipt(
            args.receipt,
            step_path=args.step,
            allow_unconverged=bool(args.allow_unconverged),
            trust_store=trust_store,
        )
        print(render(result))
        return 0 if result.ok else 1

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
