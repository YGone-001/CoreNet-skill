#!/usr/bin/env python3
"""Executable EPC Golden Capture regression over normalized artifacts.

The case under ``benchmarks/epc-golden`` is fixture-level: it holds sanitized,
normalized Protocol and accepted Domain artifacts, never raw capture content.
The regression executes the production ``epc-idle-mobility`` Domain entrypoint
and compares the produced analysis and timeline byte-for-byte with the committed
expected artifacts. Input and expected SHA-256 values are pinned in ``case.json``.

The Paging case also exercises the production Review and Failure Boundary CLIs.

Exit codes:
  0  the case reproduced exactly
  1  a hash or artifact mismatch
  5  missing or invalid case input
  7  output or execution failure
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from epc_golden_downstream import run_downstream

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CASE = ROOT / "benchmarks" / "epc-golden"
ANALYZE_SCRIPT = (
    ROOT / "skills" / "domain" / "epc-procedures" / "scripts" / "analyze_epc_idle_mobility.py"
)
EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_INPUT = 5
EXIT_OUTPUT = 7

REQUIRED_INPUTS = (
    "s1ap-events.jsonl",
    "nas-events.jsonl",
    "gtpv2-events.jsonl",
    "gtpu-events.jsonl",
    "gtpv2-transactions.json",
    "epc-session-identity.json",
    "epc-bearer-lifecycle.json",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_case(case_dir: Path) -> dict:
    case_path = case_dir / "case.json"
    if not case_path.is_file():
        raise ValueError(f"case.json is missing: {case_path}")
    try:
        document = json.loads(case_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"case.json is unreadable: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError("case.json must be an object")
    return document


def run_analysis(fixtures: Path, output: Path, timeline: Path, *,
                 s1ap: Path | None = None, nas: Path | None = None) -> None:
    command = [
        sys.executable, str(ANALYZE_SCRIPT),
        "--s1ap", str(s1ap if s1ap is not None else fixtures / "s1ap-events.jsonl"),
        "--nas", str(nas if nas is not None else fixtures / "nas-events.jsonl"),
        "--gtpv2", str(fixtures / "gtpv2-events.jsonl"),
        "--gtpu", str(fixtures / "gtpu-events.jsonl"),
        "--transactions", str(fixtures / "gtpv2-transactions.json"),
        "--session-identity", str(fixtures / "epc-session-identity.json"),
        "--bearer-lifecycle", str(fixtures / "epc-bearer-lifecycle.json"),
        "--output", str(output),
        "--timeline-output", str(timeline),
    ]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise OSError(
            f"analysis entrypoint exited with {completed.returncode}: {completed.stderr.strip()}"
        )


def run(case_dir: Path, case: dict) -> list[str]:
    fixtures = case_dir / "fixtures"
    failures: list[str] = []
    pinned = case.get("input_sha256") or {}
    for name in REQUIRED_INPUTS:
        path = fixtures / name
        if not path.is_file():
            raise ValueError(f"fixture is missing: {name}")
        actual = sha256_file(path)
        if pinned.get(name) != actual:
            failures.append(f"input hash mismatch: {name}")
    output_name = case.get("expected_output")
    timeline_name = case.get("expected_timeline")
    if not isinstance(output_name, str) or not isinstance(timeline_name, str):
        raise ValueError("case.json does not declare the expected artifacts")
    expected_output = case_dir / output_name
    expected_timeline = case_dir / timeline_name
    for path in (expected_output, expected_timeline):
        if not path.is_file():
            raise ValueError(f"expected artifact is missing: {path.name}")
    if sha256_file(expected_output) != case.get("expected_output_sha256"):
        failures.append("committed expected analysis hash does not match case.json")
    if sha256_file(expected_timeline) != case.get("expected_timeline_sha256"):
        failures.append("committed expected timeline hash does not match case.json")

    with tempfile.TemporaryDirectory() as directory:
        produced_output = Path(directory) / "analysis.json"
        produced_timeline = Path(directory) / "timeline.jsonl"
        run_analysis(fixtures, produced_output, produced_timeline)
        if produced_output.read_bytes() != expected_output.read_bytes():
            failures.append("produced analysis differs from the committed expected artifact")
        if produced_timeline.read_bytes() != expected_timeline.read_bytes():
            failures.append("produced timeline differs from the committed expected artifact")
        produced_hash = sha256_file(produced_output)
        if not failures and "paging_downstream_sha256" in case:
            failures.extend(run_downstream(
                Path(directory), fixtures, produced_output, case["paging_downstream_sha256"],
                analyze=run_analysis, digest=sha256_file,
            ))
    print(f"case {case.get('case_id')}: produced analysis sha256 {produced_hash}")
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case-dir", type=Path, default=DEFAULT_CASE)
    args = parser.parse_args(argv)
    try:
        case = load_case(args.case_dir)
        failures = run(args.case_dir, case)
    except ValueError as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    except OSError as exc:
        print(f"execution error: {exc}", file=sys.stderr)
        return EXIT_OUTPUT
    if failures:
        print("epc golden regression failed:", file=sys.stderr)
        print("\n".join(f"- {item}" for item in failures), file=sys.stderr)
        return EXIT_MISMATCH
    print("epc golden regression passed.")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
