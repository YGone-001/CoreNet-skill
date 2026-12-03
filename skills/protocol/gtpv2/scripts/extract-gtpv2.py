#!/usr/bin/env python3
"""Extract bounded GTPv2-C session-control events from a capture, PDML or fields JSONL.

Direct capture input is decoded by the installed `tshark` dissector in PDML
form so that grouped Bearer Context boundaries are preserved. Structured input
never requires TShark.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gtpv2_model import (
    EXIT_MALFORMED_INPUT,
    EXIT_NO_EVENTS,
    EXIT_OUTPUT_FAILURE,
    EXIT_TOOL_UNAVAILABLE,
    EXIT_TSHARK_FAILURE,
    InputError,
    TsharkError,
    ToolUnavailable,
    events_for_input,
    project_trace_event,
    tshark_version,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="PCAP/PCAPNG capture, PDML document or GTPv2-C fields JSONL")
    parser.add_argument(
        "--input-format",
        choices=("auto", "capture", "pdml", "fields-jsonl"),
        default="auto",
        help="input interpretation; auto uses the file extension",
    )
    parser.add_argument("--output", type=Path, help="detailed GTPv2-C event JSONL destination")
    parser.add_argument("--trace-output", type=Path, help="shared trace-event JSONL projection destination")
    parser.add_argument(
        "--endpoint-key-file",
        type=Path,
        help="owner-only 32-byte local key for capture-scoped TFT endpoint references",
    )
    parser.add_argument(
        "--capture-sha256",
        help="capture SHA-256 bound into TFT endpoint references",
    )
    parser.add_argument("--force", action="store_true", help="explicitly replace existing output files")
    return parser


def _tft_context(args: argparse.Namespace) -> dict | None:
    """Build the optional TFT endpoint projection context without exposing keys."""
    if args.endpoint_key_file is None and args.capture_sha256 is None:
        return None
    if args.endpoint_key_file is None or args.capture_sha256 is None:
        raise InputError(
            "TFT endpoint references require both --endpoint-key-file and --capture-sha256"
        )
    if not re.fullmatch(r"[0-9a-f]{64}", args.capture_sha256):
        raise InputError("--capture-sha256 must be 64 lowercase hexadecimal characters")
    path = args.endpoint_key_file
    try:
        file_stat = path.stat()
        key = path.read_bytes()
    except OSError:
        raise InputError("endpoint key file is missing or unreadable") from None
    if not path.is_file():
        raise InputError("endpoint key path is not a regular file")
    if os.name == "posix" and file_stat.st_mode & 0o077:
        raise InputError("endpoint key file must be owner-only (0600)")
    if len(key) != 32:
        raise InputError("endpoint key file must contain exactly 32 bytes")
    return {"key": key, "capture_sha256": args.capture_sha256}


def check_destination(source: Path, destination: Path, force: bool) -> None:
    if destination.exists() and destination.resolve() == source.resolve():
        raise OSError("output must not replace the input artifact")
    if destination.exists() and not force:
        raise OSError(f"output already exists: {destination}; use --force to replace it")
    if not destination.parent.is_dir():
        raise OSError(f"output directory does not exist: {destination.parent}")


def write_jsonl(destination: Path, rows: list[dict]) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            delete=False,
            dir=destination.parent,
            prefix=f".{destination.name}.",
            suffix=".tmp",
            newline="\n",
        ) as handle:
            temporary = handle.name
            for row in rows:
                handle.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
        os.replace(temporary, destination)
        temporary = None
    finally:
        if temporary:
            Path(temporary).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.output is None and args.trace_output is None:
        print("no destination requested; pass --output and/or --trace-output", file=sys.stderr)
        return EXIT_OUTPUT_FAILURE

    try:
        tft_context = _tft_context(args)
        events, decoder = events_for_input(
            args.input, args.input_format, tft_context=tft_context
        )
        collected = list(events)
        if not collected:
            raise InputError("input contains no GTPv2-C records")
        if decoder is not None:
            print(f"decoder: {decoder}", file=sys.stderr)
        if args.output is not None:
            check_destination(args.input, args.output, args.force)
            write_jsonl(args.output, collected)
            print(f"wrote {len(collected)} detailed GTPv2-C event(s) to {args.output.name}")
        if args.trace_output is not None:
            check_destination(args.input, args.trace_output, args.force)
            write_jsonl(args.trace_output, [project_trace_event(event) for event in collected])
            print(f"wrote {len(collected)} trace-event projection(s) to {args.trace_output.name}")
    except ToolUnavailable as exc:
        print(f"tool unavailable: {exc}", file=sys.stderr)
        return EXIT_TOOL_UNAVAILABLE
    except TsharkError as exc:
        print(f"tshark failure: {exc}", file=sys.stderr)
        return EXIT_TSHARK_FAILURE
    except InputError as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return EXIT_NO_EVENTS if "no GTPv2-C records" in str(exc) else EXIT_MALFORMED_INPUT
    except (json.JSONDecodeError, OSError) as exc:
        print(f"output error: {exc}", file=sys.stderr)
        return EXIT_OUTPUT_FAILURE
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
