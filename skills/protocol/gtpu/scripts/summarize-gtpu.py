#!/usr/bin/env python3
"""Protocol-local GTP-U directed stream summary.

Groups observed GTP-U events into directed tunnel contexts scoped by
capture, outer source endpoint, outer destination endpoint and TEID. A TEID
alone never identifies a global tunnel, and opposite directions are always
separate contexts.

This is an observation summary, not PDU Session state and not a delivery or
success verdict. Packet and byte counts count what was observed at the
capture point. Sequence gaps produce at most a non-conclusive
discontinuity candidate; they never produce a packet-loss conclusion.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gtpu_model import (
    EXIT_MALFORMED_INPUT,
    EXIT_NO_EVENTS,
    EXIT_OUTPUT_FAILURE,
    InputError,
    directed_path_key,
    optional_int,
)

BYTE_COUNT_DEFINITION = "sum of the GTP-U Length field (payload octets following the mandatory header part)"

G_PDU_CODE = 255
END_MARKER_CODE = 254
ERROR_INDICATION_CODE = 26

# Shared versioned endpoint projection. Reproduced locally so this Protocol Skill
# keeps its standard-library-only package contract.
ENDPOINT_DOMAIN = b"corenet-sdp-rtp-endpoint:v1"
ENDPOINT_PREFIX = "endpoint-hmac-sha256:v1:"
TUNNEL_PATH_PREFIX = "gtpu-path-hmac-sha256:v1:"
TUNNEL_PATH_DOMAIN = b"corenet-gtpu-path:v1"
CAPTURE_SHA_PATTERN = re.compile(r"^[0-9a-f]{64}$")
INNER_FLOW_LIMIT = 16


def _sha256_bytes(capture_sha256: str) -> bytes:
    """Decode a validated hexadecimal capture digest without a packet decoder."""
    return bytes(
        int(capture_sha256[index : index + 2], 16) for index in range(0, 64, 2)
    )


def endpoint_reference(
    key: bytes, capture_sha256: str, address: str, port: int
) -> str:
    parsed = ipaddress.ip_address(address)
    material = (
        bytes([1])
        + bytes([parsed.version])
        + _sha256_bytes(capture_sha256)
        + parsed.packed
        + int(port).to_bytes(2, "big")
    )
    digest = hmac.new(
        key, ENDPOINT_DOMAIN + b"\x00" + material, hashlib.sha256
    ).hexdigest()
    return ENDPOINT_PREFIX + digest


def tunnel_path_reference(
    key: bytes,
    capture_sha256: str,
    outer_source: str,
    outer_destination: str,
    teid: int,
) -> str:
    material = (
        _sha256_bytes(capture_sha256)
        + ipaddress.ip_address(outer_source).packed
        + ipaddress.ip_address(outer_destination).packed
        + int(teid).to_bytes(4, "big")
    )
    digest = hmac.new(
        key, TUNNEL_PATH_DOMAIN + b"\x00" + material, hashlib.sha256
    ).hexdigest()
    return TUNNEL_PATH_PREFIX + digest


def _load_projection(args: argparse.Namespace) -> dict[str, object] | None:
    if args.endpoint_key_file is None and args.capture_sha256 is None:
        return None
    if args.endpoint_key_file is None or args.capture_sha256 is None:
        raise InputError(
            "inner-flow projection requires both --endpoint-key-file and --capture-sha256"
        )
    if not CAPTURE_SHA_PATTERN.fullmatch(args.capture_sha256):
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


def read_events(path: Path) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    with path.open("r", encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise InputError(f"invalid JSON at line {line_number}: {exc.msg}") from exc
            if not isinstance(event, dict):
                raise InputError(f"event at line {line_number} is not an object")
            if "frame_number" not in event or "capture_file" not in event:
                raise InputError(f"event at line {line_number} lacks frame provenance")
            events.append(event)
    if not events:
        raise InputError("no detailed GTP-U events found")
    return events


def _header(event: dict[str, object]) -> dict[str, object]:
    header = event.get("header")
    return header if isinstance(header, dict) else {}


def _has_directed_context(event: dict[str, object]) -> bool:
    outer = event.get("outer")
    if not isinstance(outer, dict):
        return False
    return outer.get("source_address") is not None and outer.get("destination_address") is not None


def _sequence_discontinuity(sequences: list[int]) -> bool | None:
    """Non-conclusive candidate flag over observed sequence numbers."""
    if len(sequences) < 2:
        return None
    ordered = sorted(set(sequences))
    for index in range(1, len(ordered)):
        if ordered[index] != ordered[index - 1] + 1:
            return True
    return False


def summarize(
    events: list[dict[str, object]],
    projection: dict[str, object] | None = None,
) -> dict[str, object]:
    """Group events into directed observed user-plane contexts."""
    capture_file: str | None = None
    streams: dict[str, dict[str, object]] = {}
    unbound_events: list[dict[str, object]] = []

    ordered = sorted(events, key=lambda item: (str(item.get("timestamp")), item.get("frame_number") or 0))

    for event in ordered:
        if capture_file is None and event.get("capture_file") is not None:
            capture_file = str(event["capture_file"])
        header = _header(event)
        code = optional_int(header.get("message_type_code"))
        if code is None or not _has_directed_context(event):
            unbound_events.append({
                "frame_number": event.get("frame_number"),
                "timestamp": event.get("timestamp"),
                "message_type": header.get("message_type"),
                "support_status": event.get("support_status"),
                "limitation": "no outer endpoint evidence; no directed tunnel context could be built",
            })
            continue
        key = directed_path_key(event)
        outer = event.get("outer") if isinstance(event.get("outer"), dict) else {}
        stream = streams.setdefault(key, {
            "stream_key": key,
            "capture_file": event.get("capture_file"),
            "outer_source": outer.get("source_address"),
            "outer_destination": outer.get("destination_address"),
            "udp_source_port": outer.get("source_port"),
            "udp_destination_port": outer.get("destination_port"),
            "teid": optional_int(header.get("teid")),
            "frames": [],
            "timestamps": [],
            "g_pdu_frames": [],
            "g_pdu_bytes": 0,
            "qfi_values": [],
            "sequence_numbers": [],
            "sequence_frames": {},
            "end_marker_frames": [],
            "error_indication_refs": [],
            "inner_flows": {},
            "limitations": [],
        })
        frame = event.get("frame_number")
        stream["frames"].append(frame)
        stream["timestamps"].append(event.get("timestamp"))

        if code == G_PDU_CODE:
            stream["g_pdu_frames"].append(frame)
            length = optional_int(header.get("message_length"))
            stream["g_pdu_bytes"] += length if length is not None else 0
            container = event.get("pdu_session_container")
            if isinstance(container, dict) and container.get("qfi") is not None:
                qfi = int(container["qfi"])
                if qfi not in stream["qfi_values"]:
                    stream["qfi_values"].append(qfi)
            if header.get("s_flag") is True and header.get("sequence_number") is not None:
                sequence = int(header["sequence_number"])
                stream["sequence_numbers"].append(sequence)
                stream["sequence_frames"].setdefault(sequence, []).append(frame)
            inner = event.get("inner_packet")
            if (
                isinstance(inner, dict)
                and not inner.get("opaque")
                and inner.get("protocol") == 17
                and inner.get("source_address")
                and inner.get("destination_address")
            ):
                inner_key = (
                    str(inner.get("source_address")),
                    inner.get("source_port"),
                    str(inner.get("destination_address")),
                    inner.get("destination_port"),
                )
                entry = stream["inner_flows"].setdefault(
                    inner_key,
                    {"count": 0, "frames": [], "protocol": 17},
                )
                entry["count"] += 1
                if frame is not None:
                    entry["frames"].append(frame)
        elif code == END_MARKER_CODE:
            stream["end_marker_frames"].append(frame)
        elif code == ERROR_INDICATION_CODE:
            stream["error_indication_refs"].append(frame)

    rendered: list[dict[str, object]] = []
    limitations: list[str] = []
    for key in sorted(streams):
        stream = streams[key]
        frames = [frame for frame in stream["frames"] if frame is not None]
        timestamps = sorted(str(value) for value in stream["timestamps"] if value)
        sequences = sorted(stream["sequence_numbers"])
        duplicates = sorted(
            frame for sequence, frames_for_sequence in stream["sequence_frames"].items() if len(frames_for_sequence) > 1
            for frame in frames_for_sequence[1:]
        )
        if duplicates:
            stream["limitations"].append("identical sequence numbers observed more than once; duplicate-observation candidate only, every frame preserved")
        if sequences:
            stream["limitations"].append("sequence numbers are optional in GTP-U; gaps are not a packet-loss conclusion")
        if not stream["g_pdu_frames"]:
            stream["limitations"].append("no G-PDU observed in this directed context inside the capture window")
        inner_observations: list[dict[str, object]] = []
        for inner_key, entry in sorted(stream["inner_flows"].items())[:INNER_FLOW_LIMIT]:
            source_address, source_port, destination_address, destination_port = inner_key
            source_reference = None
            destination_reference = None
            reference_status = "UNAVAILABLE_KEY"
            if projection is not None:
                if source_port is not None and destination_port is not None:
                    try:
                        source_reference = endpoint_reference(
                            projection["key"],
                            projection["capture_sha256"],
                            source_address,
                            int(source_port),
                        )
                        destination_reference = endpoint_reference(
                            projection["key"],
                            projection["capture_sha256"],
                            destination_address,
                            int(destination_port),
                        )
                        reference_status = "ESTABLISHED"
                    except (TypeError, ValueError):
                        reference_status = "UNSUPPORTED_ENDPOINT"
                else:
                    reference_status = "INCOMPLETE_ENDPOINT"
            inner_observations.append(
                {
                    "protocol": entry["protocol"],
                    "observation_count": entry["count"],
                    "first_frame": min(entry["frames"]) if entry["frames"] else None,
                    "last_frame": max(entry["frames"]) if entry["frames"] else None,
                    "source_endpoint_reference": source_reference,
                    "destination_endpoint_reference": destination_reference,
                    "endpoint_reference_status": reference_status,
                    "raw_values_published": False,
                }
            )
        path_reference = None
        if (
            projection is not None
            and stream["outer_source"]
            and stream["outer_destination"]
            and stream["teid"] is not None
        ):
            try:
                path_reference = tunnel_path_reference(
                    projection["key"],
                    projection["capture_sha256"],
                    stream["outer_source"],
                    stream["outer_destination"],
                    int(stream["teid"]),
                )
            except (TypeError, ValueError):
                path_reference = None
        rendered.append({
            "stream_key": key,
            "capture_file": stream["capture_file"],
            "outer_source": stream["outer_source"],
            "outer_destination": stream["outer_destination"],
            "udp_source_port": stream["udp_source_port"],
            "udp_destination_port": stream["udp_destination_port"],
            "teid": stream["teid"],
            "first_frame": min(frames) if frames else None,
            "last_frame": max(frames) if frames else None,
            "first_timestamp": timestamps[0] if timestamps else None,
            "last_timestamp": timestamps[-1] if timestamps else None,
            "observed_g_pdu_packet_count": len(stream["g_pdu_frames"]),
            "observed_payload_byte_count": stream["g_pdu_bytes"],
            "byte_count_definition": BYTE_COUNT_DEFINITION,
            "qfi_values": sorted(stream["qfi_values"]),
            "sequence_numbers": sequences,
            "sequence_discontinuity_candidate": _sequence_discontinuity(sequences),
            "end_marker_frames": sorted(frame for frame in stream["end_marker_frames"] if frame is not None),
            "error_indication_refs": sorted(frame for frame in stream["error_indication_refs"] if frame is not None),
            "duplicate_observation_candidates": duplicates,
            "limitations": stream["limitations"],
            "tunnel_path_reference": path_reference,
            "inner_flow_projection_status": (
                "ESTABLISHED"
                if projection is not None
                else "UNAVAILABLE_KEY"
                if stream["inner_flows"]
                else "NOT_OBSERVED"
            ),
            "inner_flow_observations": inner_observations,
        })

    if unbound_events:
        limitations.append("some events carried no outer endpoint evidence and were left unbound")
    limitations.append("counts describe packets observed at this capture point only; they are not end-to-end delivery counts")
    return {
        "capture_file": capture_file,
        "streams": rendered,
        "unbound_events": unbound_events,
        "limitations": limitations,
    }


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("input", type=Path, help="detailed GTP-U event JSONL")
    result.add_argument("--output", type=Path, required=True, help="stream summary JSON destination")
    result.add_argument(
        "--endpoint-key-file",
        type=Path,
        help="owner-only 32-byte key for capture-scoped inner-flow projections",
    )
    result.add_argument(
        "--capture-sha256",
        help="capture SHA-256 bound into inner-flow and tunnel-path references",
    )
    result.add_argument("--force", action="store_true", help="explicitly replace an existing output file")
    return result


def write_summary(
    input_path: Path,
    output: Path,
    force: bool,
    projection: dict[str, object] | None = None,
) -> int:
    if input_path.resolve() == output.resolve():
        raise OSError("output must not replace the input artifact")
    if output.exists() and not force:
        raise OSError(f"output already exists: {output}; use --force to replace it")
    if not output.parent.is_dir():
        raise OSError(f"output directory does not exist: {output.parent}")
    summary = summarize(read_events(input_path), projection)
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False, dir=output.parent, prefix=f".{output.name}.", suffix=".tmp") as temporary:
            temporary_name = temporary.name
            temporary.write(json.dumps(summary, sort_keys=True, indent=2) + "\n")
        os.replace(temporary_name, output)
        temporary_name = None
    finally:
        if temporary_name:
            Path(temporary_name).unlink(missing_ok=True)
    return len(summary["streams"])


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        projection = _load_projection(args)
        stream_count = write_summary(args.input, args.output, args.force, projection)
    except InputError as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return EXIT_NO_EVENTS if "no detailed GTP-U events" in str(exc) else EXIT_MALFORMED_INPUT
    except OSError as exc:
        print(f"output error: {exc}", file=sys.stderr)
        return EXIT_OUTPUT_FAILURE
    print(f"summarized {stream_count} directed stream(s) -> {args.output.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
