#!/usr/bin/env python3
"""Bounded Rx-to-SDP/RTP flow association for the IMS review pack.

Consumes accepted Rx flow evidence (capture-scoped HMAC endpoint references),
accepted SDP media transport endpoints and accepted SDP/RTP transport-correlation
records. It never parses SIP, SDP, RTP or Diameter and never correlates by
timestamp or by joining a Diameter Session-Id to a SIP Call-ID.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_FLOWS = 256
MAX_CANDIDATES = 32


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _reference_frame(reference: Any) -> int | None:
    if not isinstance(reference, str):
        return None
    token = reference.rsplit(":", 1)[-1]
    first = token.split(".", 1)[0]
    return int(first) if first.isdigit() else None


def _endpoint_set(*values: Any) -> set[str]:
    return {value for value in values if isinstance(value, str) and value.startswith("endpoint-hmac-sha256:v1:")}


def _captures(document: dict[str, Any]) -> set[str]:
    provenance = _dict(document.get("input_provenance"))
    captures: set[str] = set()
    for value in _list(provenance.get("capture_files")):
        if isinstance(value, str) and value:
            captures.add(value)
    sha = provenance.get("capture_sha256")
    if isinstance(sha, str) and sha:
        captures.add(f"sha256:{sha}")
    return captures


def _direction_status(sdp_direction: Any, flow_direction: Any) -> str:
    """Classify direction evidence without inventing an SDP owner role.

    SDP media direction is relative to the SDP sender, while Flow-Description
    direction is relative to the IP-CAN bearer. The accepted SDP artifact does not
    publish a proven offer/answer owner, so a restrictive direction can only
    qualify an association as a candidate; it can never confirm one.
    """
    if flow_direction not in ("in", "out"):
        return "NOT_AVAILABLE"
    if sdp_direction == "sendrecv":
        return "COMPATIBLE"
    if sdp_direction == "inactive":
        return "MISMATCH"
    if sdp_direction in ("sendonly", "recvonly"):
        return "NOT_PROVEN"
    return "NOT_AVAILABLE"


def _sdp_index(sdp_document: dict[str, Any]) -> list[dict[str, Any]]:
    index: list[dict[str, Any]] = []
    for message in _list(sdp_document.get("messages")):
        if not isinstance(message, dict):
            continue
        message_reference = message.get("source_reference")
        for media in _list(message.get("media_sections")):
            if not isinstance(media, dict):
                continue
            endpoint = _dict(media.get("transport_endpoint"))
            index.append(
                {
                    "message_reference": message_reference,
                    "frame_number": message.get("frame_number"),
                    "media_index": media.get("index"),
                    "media_type": media.get("media_type"),
                    "mid": media.get("mid"),
                    "direction": media.get("direction"),
                    "endpoint_reference": endpoint.get("endpoint_reference"),
                    "endpoint_status": endpoint.get("endpoint_status"),
                }
            )
    return index


def _correlation_index(transport_document: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for correlation in _list(transport_document.get("correlations")):
        if not isinstance(correlation, dict):
            continue
        if correlation.get("association_status") != "MATCHED_ENDPOINT":
            continue
        records.append(
            {
                "correlation_reference": correlation.get("correlation_reference"),
                "endpoint_references": _list(correlation.get("endpoint_references")),
                "sdp_media_sections": _list(correlation.get("sdp_media_sections")),
                "rtp_udp_stream_references": _list(correlation.get("rtp_udp_stream_references")),
                "match_directions": _list(correlation.get("match_directions")),
            }
        )
    return records


def build_rx_association(rx_document: dict[str, Any] | None, sdp_document: dict[str, Any] | None,
                         transport_document: dict[str, Any] | None) -> dict[str, Any]:
    """Return per-flow Rx-to-SDP/RTP association evidence."""
    if rx_document is None:
        return {
            "status": "NOT_OBSERVED",
            "flow_count": 0,
            "flows": [],
            "interpretation": "No accepted Rx analysis artifact was supplied.",
        }
    flows = _list(_dict(rx_document.get("flow_inventory")).get("flows"))[:MAX_FLOWS]
    sdp_entries = _sdp_index(_dict(sdp_document))
    correlations = _correlation_index(_dict(transport_document))
    rx_captures = _captures(rx_document)
    sdp_captures = _captures(_dict(sdp_document))
    transport_captures = _captures(_dict(transport_document))
    peer_captures = (sdp_captures or transport_captures) if (sdp_captures or transport_captures) else set()
    cross_capture = bool(rx_captures and peer_captures and not (rx_captures & peer_captures))
    results: list[dict[str, Any]] = []
    for flow in flows:
        if not isinstance(flow, dict):
            continue
        reference = flow.get("flow_reference")
        endpoints = _endpoint_set(flow.get("source_endpoint_reference"), flow.get("destination_endpoint_reference"))
        if cross_capture:
            results.append(
                {
                    "flow_reference": reference,
                    "flow_direction": flow.get("direction"),
                    "direction_status": "NOT_EVALUATED",
                    "sdp_association_status": "NOT_ESTABLISHED",
                    "sdp_reason_code": "CROSS_CAPTURE_REFERENCE",
                    "sdp_candidates": [],
                    "rtp_association_status": "NOT_ESTABLISHED",
                    "rtp_reason_code": "CROSS_CAPTURE_REFERENCE",
                    "rtp_stream_references": [],
                    "media_flow_association": "NOT_ESTABLISHED",
                    "source_event_reference": flow.get("source_event_reference"),
                    "source_frame": _reference_frame(flow.get("source_event_reference")),
                }
            )
            continue
        if not endpoints:
            results.append(
                {
                    "flow_reference": reference,
                    "flow_direction": flow.get("direction"),
                    "direction_status": "NOT_EVALUATED",
                    "sdp_association_status": "INSUFFICIENT_EVIDENCE",
                    "sdp_reason_code": "FLOW_ENDPOINT_REFERENCE_UNAVAILABLE",
                    "sdp_candidates": [],
                    "rtp_association_status": "INSUFFICIENT_EVIDENCE",
                    "rtp_reason_code": "FLOW_ENDPOINT_REFERENCE_UNAVAILABLE",
                    "rtp_stream_references": [],
                    "media_flow_association": "NOT_ESTABLISHED",
                    "source_event_reference": flow.get("source_event_reference"),
                    "source_frame": _reference_frame(flow.get("source_event_reference")),
                }
            )
            continue
        candidates = [
            entry for entry in sdp_entries
            if entry.get("endpoint_reference") in endpoints
        ]
        compatible = [
            entry for entry in candidates
            if _direction_status(entry.get("direction"), flow.get("direction")) != "MISMATCH"
        ]
        direction_status = "NOT_AVAILABLE"
        if candidates:
            direction_status = _direction_status(candidates[0].get("direction"), flow.get("direction"))
            if compatible:
                direction_status = _direction_status(compatible[0].get("direction"), flow.get("direction"))
            else:
                direction_status = "MISMATCH"
        sdp_candidates = compatible[:MAX_CANDIDATES]
        if len(sdp_candidates) == 1 and direction_status in ("COMPATIBLE", "NOT_AVAILABLE"):
            sdp_status = "MATCHED"
            sdp_reason = "EXACT_CAPTURE_SCOPED_ENDPOINT_MATCH"
        elif len(sdp_candidates) == 1 and direction_status == "NOT_PROVEN":
            sdp_status = "CANDIDATE"
            sdp_reason = "SDP_DIRECTION_REQUIRES_OWNER_EVIDENCE"
        elif len(sdp_candidates) > 1:
            sdp_status = "AMBIGUOUS"
            sdp_reason = "MULTIPLE_SDP_MEDIA_CANDIDATES"
        elif candidates and direction_status == "MISMATCH":
            sdp_status = "NOT_ESTABLISHED"
            sdp_reason = "SDP_DIRECTION_INACTIVE"
        else:
            sdp_status = "NOT_ESTABLISHED"
            sdp_reason = "NO_SDP_MEDIA_ENDPOINT_MATCH"
        rtp_streams: list[str] = []
        if sdp_candidates:
            matched_sections = {
                (item.get("message_reference"), item.get("media_index")) for item in sdp_candidates
            }
            for correlation in correlations:
                for section in correlation.get("sdp_media_sections") or []:
                    if (section.get("message_reference"), section.get("media_index")) in matched_sections:
                        rtp_streams.extend(correlation.get("rtp_udp_stream_references") or [])
        rtp_streams = sorted(set(rtp_streams))[:MAX_CANDIDATES]
        if rtp_streams and sdp_status == "MATCHED":
            rtp_status = "MATCHED"
            rtp_reason = "RTP_SOURCE_STREAM_OBSERVED_FOR_MATCHED_SDP_MEDIA"
        elif sdp_status in ("MATCHED", "AMBIGUOUS"):
            rtp_status = "NOT_OBSERVED"
            rtp_reason = "NO_RTP_SOURCE_STREAM_FOR_MATCHED_SDP_MEDIA"
        else:
            rtp_status = "NOT_ESTABLISHED"
            rtp_reason = "SDP_ASSOCIATION_NOT_ESTABLISHED"
        media_flow = (
            "MEDIA_FLOW_ASSOCIATION_ESTABLISHED"
            if sdp_status == "MATCHED" and rtp_status == "MATCHED"
            else "MEDIA_FLOW_ASSOCIATION_NOT_ESTABLISHED"
        )
        results.append(
            {
                "flow_reference": reference,
                "flow_direction": flow.get("direction"),
                "direction_status": direction_status,
                "sdp_association_status": sdp_status,
                "sdp_reason_code": sdp_reason,
                "sdp_candidates": [
                    {
                        "message_reference": item.get("message_reference"),
                        "frame_number": item.get("frame_number"),
                        "media_index": item.get("media_index"),
                        "media_type": item.get("media_type"),
                        "mid": item.get("mid"),
                    }
                    for item in sdp_candidates
                ],
                "rtp_association_status": rtp_status,
                "rtp_reason_code": rtp_reason,
                "rtp_stream_references": rtp_streams,
                "media_flow_association": media_flow,
                "source_event_reference": flow.get("source_event_reference"),
                "source_frame": _reference_frame(flow.get("source_event_reference")),
            }
        )
    association_counts: dict[str, int] = {}
    for item in results:
        association_counts[item["sdp_association_status"]] = association_counts.get(item["sdp_association_status"], 0) + 1
    return {
        "status": (
            "CROSS_CAPTURE_CONTAMINATION"
            if cross_capture
            else ("COMPLETED" if results else "NOT_ESTABLISHED")
        ),
        "flow_count": len(flows),
        "published_flow_count": len(results),
        "flows": results,
        "sdp_association_counts": dict(sorted(association_counts.items())),
        "rx_authorization_reported": bool(_list(rx_document.get("observations"))),
        "rx_to_sdp_association": (
            "VERIFIED"
            if any(item["sdp_association_status"] == "MATCHED" for item in results)
            else "NOT_ESTABLISHED"
        ),
        "rx_to_rtp_association": (
            "VERIFIED"
            if any(
                item["media_flow_association"] == "MEDIA_FLOW_ASSOCIATION_ESTABLISHED"
                for item in results
            )
            else "NOT_ESTABLISHED"
        ),
        "interpretation": [
            "RX_AUTHORIZATION_REPORTED is not RTP_FLOW_OBSERVED and is not MEDIA_FLOW_ASSOCIATION_ESTABLISHED.",
            "An association requires exact capture-scoped endpoint equality and a unique SDP media candidate.",
            "No association is made by timestamp proximity or by joining a Diameter Session-Id to a SIP Call-ID.",
        ],
    }


def load_optional(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None