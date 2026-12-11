#!/usr/bin/env python3
"""Analyze bounded EPC idle-mode, service-recovery and mobility evidence.

Consumes accepted detailed S1AP and NAS-EPS events plus, optionally, detailed
GTPv2-C events, the accepted GTPv2-C transaction correlation and the accepted
EPC session-identity and bearer-lifecycle analyses. It never decodes a capture,
never rebuilds a transaction correlation, never re-derives identity and never
publishes subscriber identity.

Exit codes:
  0  analysis written with at least one procedure record
  5  malformed or missing required input
  6  analysis written but no procedure record could be constructed
  7  output failure, including a refused overwrite
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from epc_idle_mobility_model import (
    EXIT_MALFORMED_INPUT,
    EXIT_NO_SUBJECTS,
    EXIT_OUTPUT_FAILURE,
    InputError,
    MobilityInputError,
    analyze,
)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--s1ap", type=Path, help="detailed S1AP event JSONL")
    result.add_argument("--nas", type=Path, help="detailed NAS-EPS event JSONL")
    result.add_argument("--gtpv2", type=Path, help="detailed GTPv2-C event JSONL")
    result.add_argument("--gtpu", type=Path, help="detailed GTP-U event JSONL")
    result.add_argument(
        "--transactions", type=Path, help="accepted GTPv2-C transaction correlation JSON"
    )
    result.add_argument(
        "--session-identity", type=Path, help="accepted EPC session-identity analysis JSON"
    )
    result.add_argument(
        "--bearer-lifecycle", type=Path, help="accepted EPC bearer-lifecycle analysis JSON"
    )
    result.add_argument("--output", type=Path, required=True, help="analysis JSON destination")
    result.add_argument("--timeline-output", type=Path, help="procedure timeline JSONL destination")
    result.add_argument("--force", action="store_true", help="explicitly replace existing outputs")
    return result


def _check(sources: list[Path], destination: Path, force: bool) -> None:
    resolved = destination.resolve()
    for source in sources:
        if source.resolve() == resolved:
            raise OSError("output must not replace an input artifact")
    if destination.exists() and not force:
        raise OSError(f"output already exists: {destination}; use --force to replace it")
    if not destination.parent.is_dir():
        raise OSError(f"output directory does not exist: {destination.parent}")


def _write(path: Path, text: str) -> None:
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            delete=False,
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            newline="\n",
        ) as temporary:
            temporary_name = temporary.name
            temporary.write(text)
        os.replace(temporary_name, path)
        temporary_name = None
    finally:
        if temporary_name:
            Path(temporary_name).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    sources = [
        path
        for path in (
            args.s1ap,
            args.nas,
            args.gtpv2,
            args.gtpu,
            args.transactions,
            args.session_identity,
            args.bearer_lifecycle,
        )
        if path is not None
    ]
    try:
        analysis, timeline = analyze(
            s1ap_path=args.s1ap,
            nas_path=args.nas,
            gtpv2_path=args.gtpv2,
            transactions_path=args.transactions,
            identity_path=args.session_identity,
            lifecycle_path=args.bearer_lifecycle,
            gtpu_path=args.gtpu,
        )
        _check(sources, args.output, args.force)
        if args.timeline_output is not None:
            _check(sources, args.timeline_output, args.force)
        _write(args.output, json.dumps(analysis, indent=2, sort_keys=True) + "\n")
        if args.timeline_output is not None:
            rows = "".join(
                json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
                for row in timeline
            )
            _write(args.timeline_output, rows)
            print(f"wrote {len(timeline)} procedure timeline row(s) to {args.timeline_output.name}")
        print(
            f"wrote {analysis['counts']['procedure_record_count']} EPC idle/mobility procedure "
            f"record(s) and {analysis['counts']['relationship_count']} relationship(s) to "
            f"{args.output.name}"
        )
        return 0 if analysis["counts"]["procedure_record_count"] else EXIT_NO_SUBJECTS
    except (MobilityInputError, InputError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return EXIT_MALFORMED_INPUT
    except OSError as exc:
        print(f"output error: {exc}", file=sys.stderr)
        return EXIT_OUTPUT_FAILURE


if __name__ == "__main__":
    raise SystemExit(main())
