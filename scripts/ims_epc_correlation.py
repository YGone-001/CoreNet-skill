#!/usr/bin/env python3
"""Bounded IMS-EPC cross-layer evidence correlation.

This module is an application-level evidence producer. It consumes accepted SIP,
SDP, RTP, Diameter Rx, Diameter Gx, GTPv2-C, S1AP, NAS-EPS, EPC dedicated-bearer
and GTP-U artifacts. It never decodes a packet, never rebuilds an upstream
transaction or Dialog, and never rewrites an accepted producer conclusion.

The output is an evidence graph with explicit proof states. A proven edge is
limited to the relationship its proof dimensions actually support:

* Rx-to-Gx establishes flow compatibility, never PCRF causation.
* Gx-rule-to-bearer establishes a scoped TFT/QoS association, never rule
  enforcement, bearer acceptance or user-plane delivery.
* Bearer-to-tunnel establishes control-plane provenance, never traffic delivery.
* Tunnel-to-RTP requires decoder-proven inner-flow and stream evidence.

Every relationship keeps identity, ownership, compatibility, lifecycle,
observed outcome, causal attribution and interpretation separate.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import ims_rx_correlation

ANALYSIS_NAME = "ims-epc-correlation"
ANALYSIS_VERSION = "1.0.0"
SCHEMA_VERSION = "1.0.0"

ENDPOINT_PREFIX = "endpoint-hmac-sha256:v1:"

MAX_FLOWS = 256
MAX_ENTITIES = 512
MAX_RELATIONSHIPS = 512
MAX_CANDIDATES = 32
MAX_CHAINS = 64
MAX_ITEMS = 64
MAX_TEXT = 320

STATUS_ESTABLISHED = "ESTABLISHED"
STATUS_CANDIDATE = "CANDIDATE"
STATUS_AMBIGUOUS = "AMBIGUOUS"
STATUS_INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
STATUS_CONTRADICTORY = "CONTRADICTORY_EVIDENCE"
STATUS_NOT_OBSERVED = "NOT_OBSERVED"
STATUS_NOT_APPLICABLE = "NOT_APPLICABLE"
STATUS_UNSUPPORTED = "UNSUPPORTED"
STATUS_INVALID_SOURCE = "INVALID_SOURCE"

# TS 29.214 clause 5.3.8 (Flow-Description AVP 507): the direction "in" refers
# to uplink IP flows and "out" refers to downlink IP flows. TS 29.212 clause
# 5.3.65 (Flow-Direction AVP 1080): DOWNLINK applies to traffic to the UE and
# UPLINK to traffic from the UE. Neither value proves the SDP media owner.
RX_TO_GX_DIRECTION = {"in": "UPLINK", "out": "DOWNLINK"}
# TFT packet-filter direction uses the same bearer-relative sense.
TFT_TO_GX_DIRECTION = {"DOWNLINK": "DOWNLINK", "UPLINK": "UPLINK"}


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned[:limit] if cleaned else None


def _int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _reference_frame(reference: Any) -> int | None:
    if not isinstance(reference, str):
        return None
    token = reference.rsplit(":", 1)[-1]
    first = token.split(".", 1)[0]
    return int(first) if first.isdigit() else None


def _frame_of(*values: Any) -> int | None:
    for value in values:
        frame = _int(value)
        if frame is not None:
            return frame
        frame = _reference_frame(value)
        if frame is not None:
            return frame
    return None


def _endpoint(value: Any) -> str | None:
    if isinstance(value, str) and value.startswith(ENDPOINT_PREFIX):
        return value
    return None


def _status_from_attribution(value: Any) -> str:
    mapping = {
        "ESTABLISHED_BY_EVIDENCE": STATUS_ESTABLISHED,
        "ENDPOINT_CORRESPONDENCE_ONLY": STATUS_CANDIDATE,
        "CANDIDATE_UNCONFIRMED": STATUS_CANDIDATE,
        "AMBIGUOUS": STATUS_AMBIGUOUS,
        "NOT_ESTABLISHED": STATUS_NOT_OBSERVED,
        "NOT_OBSERVED": STATUS_NOT_OBSERVED,
        "NOT_EVALUATED": STATUS_NOT_APPLICABLE,
    }
    return mapping.get(value, STATUS_INSUFFICIENT)


def _doc_capture_identity(document: dict[str, Any]) -> tuple[set[str], set[str]]:
    provenance = _dict(document.get("input_provenance"))
    names: set[str] = set()
    shas: set[str] = set()
    for value in _list(provenance.get("capture_files")):
        if isinstance(value, str) and value:
            names.add(value)
    sha = provenance.get("capture_sha256")
    if isinstance(sha, str) and sha:
        shas.add(sha)
    capture = _dict(document.get("capture"))
    if isinstance(capture.get("sha256"), str):
        shas.add(capture["sha256"])
    if isinstance(capture.get("name"), str):
        names.add(capture["name"])
    return names, shas


def _artifact_sha256(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


# ---------------------------------------------------------------------------
# Entities
# ---------------------------------------------------------------------------


def _entity(reference: str, entity_type: str, **fields: Any) -> dict[str, Any]:
    entity = {
        "entity_reference": reference,
        "entity_type": entity_type,
        "capture_scope": "CAPTURE_LOCAL",
    }
    for key, value in fields.items():
        if value is not None:
            entity[key] = value
    return entity


def _sdp_media_entities(sdp: dict[str, Any] | None, capture: str) -> list[dict[str, Any]]:
    entities: list[dict[str, Any]] = []
    if not sdp:
        return entities
    for message in _list(sdp.get("messages")):
        if not isinstance(message, dict):
            continue
        frame = _int(message.get("frame_number"))
        if frame is None:
            continue
        for section in _list(message.get("media_sections")):
            if not isinstance(section, dict):
                continue
            index = _int(section.get("index"))
            if index is None:
                continue
            endpoint = _dict(section.get("transport_endpoint"))
            entities.append(
                _entity(
                    f"sdp-media:{capture}:{frame}.{index}",
                    "SDP_MEDIA_SECTION",
                    frame_number=frame,
                    media_index=index,
                    media_type=_text(section.get("media_type")),
                    direction=_text(section.get("direction")),
                    protocol=_text(section.get("protocol")),
                    endpoint_reference=_endpoint(endpoint.get("endpoint_reference")),
                    endpoint_status=_text(endpoint.get("endpoint_status")),
                    evidence_class="OBSERVED",
                )
            )
    return entities


def _rx_entities(rx: dict[str, Any] | None) -> list[dict[str, Any]]:
    entities: list[dict[str, Any]] = []
    if not rx:
        return entities
    for flow in _list(_dict(rx.get("flow_inventory")).get("flows"))[:MAX_FLOWS]:
        if not isinstance(flow, dict):
            continue
        reference = _text(flow.get("flow_reference"))
        if not reference:
            continue
        entities.append(
            _entity(
                reference,
                "RX_MEDIA_FLOW",
                direction=_text(flow.get("direction")),
                protocol=_int(flow.get("protocol")),
                media_component_number=_int(flow.get("media_component_number")),
                flow_number=_int(flow.get("flow_number")),
                source_endpoint_reference=_endpoint(flow.get("source_endpoint_reference")),
                destination_endpoint_reference=_endpoint(
                    flow.get("destination_endpoint_reference")
                ),
                endpoint_reference_status=_text(flow.get("endpoint_reference_status")),
                source_event_reference=_text(flow.get("source_event_reference")),
                source_frame=_reference_frame(flow.get("source_event_reference")),
                evidence_class="OBSERVED",
            )
        )
    return entities


def _gx_entities(gx: dict[str, Any] | None) -> list[dict[str, Any]]:
    entities: list[dict[str, Any]] = []
    if not gx:
        return entities
    for session in _list(gx.get("sessions"))[:MAX_ITEMS]:
        if isinstance(session, dict) and _text(session.get("session_reference")):
            entities.append(
                _entity(
                    session["session_reference"],
                    "GX_IP_CAN_SESSION",
                    lifecycle_status=_text(session.get("lifecycle_status")),
                    identity_status=_text(session.get("identity_status")),
                    first_frame=_int(session.get("first_frame")),
                    last_frame=_int(session.get("last_frame")),
                    evidence_class="DERIVED",
                )
            )
    for rule in _list(_dict(gx.get("rule_inventory")).get("rules"))[:MAX_ITEMS]:
        if not isinstance(rule, dict):
            continue
        reference = _text(rule.get("rule_reference"))
        if not reference:
            continue
        install_frames = [_int(value) for value in _list(rule.get("install_frames"))]
        remove_frames = [_int(value) for value in _list(rule.get("remove_frames"))]
        entities.append(
            _entity(
                reference,
                "GX_PCC_RULE",
                rule_identity_kind=_text(rule.get("rule_identity_kind")),
                rule_origin=_text(rule.get("rule_origin")),
                session_references=_list(rule.get("session_references"))[:MAX_CANDIDATES],
                install_frames=[value for value in install_frames if value is not None][
                    :MAX_CANDIDATES
                ],
                remove_frames=[value for value in remove_frames if value is not None][
                    :MAX_CANDIDATES
                ],
                enforcement_status=_text(rule.get("enforcement_status")),
                resource_release_status=_text(rule.get("resource_release_status")),
                failure_codes=_list(rule.get("failure_codes"))[:MAX_CANDIDATES],
                evidence_class="OBSERVED",
            )
        )
    for flow in _list(_dict(gx.get("flow_inventory")).get("flows"))[:MAX_FLOWS]:
        if not isinstance(flow, dict):
            continue
        reference = _text(flow.get("flow_reference"))
        if not reference:
            continue
        entities.append(
            _entity(
                reference,
                "GX_RULE_FLOW",
                direction=_text(flow.get("direction")),
                protocol=_int(flow.get("protocol")),
                action=_text(flow.get("action")),
                source_endpoint_reference=_endpoint(flow.get("source_endpoint_reference")),
                destination_endpoint_reference=_endpoint(
                    flow.get("destination_endpoint_reference")
                ),
                endpoint_reference_status=_text(flow.get("endpoint_reference_status")),
                flow_description_status=_text(flow.get("flow_description_status")),
                source_event_reference=_text(flow.get("source_event_reference")),
                source_frame=_frame_of(flow.get("source_event_reference")),
                evidence_class="OBSERVED",
            )
        )
    return entities


def _bearer_entities(epc: dict[str, Any] | None) -> list[dict[str, Any]]:
    entities: list[dict[str, Any]] = []
    if not epc:
        return entities
    top_ebi_by_transaction: dict[str, int] = {}
    for transaction in _list(epc.get("control_transactions"))[:MAX_ITEMS]:
        if not isinstance(transaction, dict):
            continue
        reference = _text(transaction.get("transaction_reference"))
        if not reference:
            continue
        top_ebis = [
            _reference_frame(item)
            for item in _list(transaction.get("request_top_level_ebi_references"))
        ]
        ebis = [value for value in top_ebis if value is not None]
        if ebis:
            top_ebi_by_transaction[reference] = ebis[0]
        request = _dict(transaction.get("request"))
        response = _dict(transaction.get("response"))
        entities.append(
            _entity(
                reference,
                "EPC_BEARER_PROCEDURE",
                procedure_family=_text(transaction.get("procedure_family")),
                request_frame=_int(request.get("frame_number")),
                response_frame=_int(response.get("frame_number")),
                request_message_type=_text(request.get("message_type")),
                response_message_type=_text(response.get("message_type")),
                transaction_outcome=_text(transaction.get("transaction_outcome")),
                message_outcome=_text(_dict(transaction.get("message_outcome")).get("status")),
                bearer_identity_scope="CAPTURE_LOCAL_TRANSACTION_AND_F_TEID",
                top_level_ebi=ebis[0] if ebis else None,
                evidence_class="OBSERVED",
            )
        )
    for item in _list(epc.get("bearer_item_observations"))[:MAX_ITEMS]:
        if not isinstance(item, dict):
            continue
        reference = _text(item.get("item_reference"))
        if not reference:
            continue
        transaction_reference = _text(item.get("transaction_reference"))
        qos = _dict(item.get("qos"))
        tft = _dict(item.get("tft"))
        supported_filters = [
            packet_filter
            for packet_filter in _list(tft.get("filters"))
            if isinstance(packet_filter, dict)
            and packet_filter.get("filter_status") == "SUPPORTED"
            and packet_filter.get("endpoint_reference_status") == "ESTABLISHED"
        ]
        entities.append(
            _entity(
                reference,
                "EPS_BEARER_ITEM",
                transaction_reference=transaction_reference,
                procedure_family=_text(item.get("procedure_family")),
                side=_text(item.get("side")),
                frame_number=_int(item.get("frame_number")),
                ebi=_int(item.get("ebi")),
                ebi_status=_text(item.get("ebi_status")),
                top_level_ebi=top_ebi_by_transaction.get(transaction_reference or ""),
                qci=_int(qos.get("qci")),
                gbr_uplink_kbps=_int(qos.get("gbr_uplink_kbps")),
                gbr_downlink_kbps=_int(qos.get("gbr_downlink_kbps")),
                mbr_uplink_kbps=_int(qos.get("mbr_uplink_kbps")),
                mbr_downlink_kbps=_int(qos.get("mbr_downlink_kbps")),
                tft_filter_count=len(supported_filters),
                tft_filters=supported_filters[:MAX_CANDIDATES],
                item_outcome=_text(item.get("item_outcome")),
                evidence_class="OBSERVED",
            )
        )
    return entities


def _generation_entities(lifecycle: dict[str, Any] | None) -> list[dict[str, Any]]:
    entities: list[dict[str, Any]] = []
    if not lifecycle:
        return entities
    for subject in _list(lifecycle.get("lifecycle_subjects"))[:MAX_ITEMS]:
        if not isinstance(subject, dict):
            continue
        reference = _text(subject.get("generation_reference"))
        if not reference:
            continue
        refs = _list(subject.get("evidence_refs"))
        frames = sorted(
            {
                frame
                for frame in (_int(_dict(item).get("frame_number")) for item in refs)
                if frame is not None
            }
        )
        entities.append(
            _entity(
                reference,
                "GTP_U_TUNNEL_GENERATION",
                generation_state=_text(subject.get("generation_state")),
                receiving_endpoint_role=_text(subject.get("receiving_endpoint_role")),
                receiving_endpoint_teid=_int(subject.get("receiving_endpoint_teid")),
                reviewed_interface_type=_int(subject.get("reviewed_interface_type")),
                observation_window=_dict(subject.get("observation_window")) or None,
                evidence_frames=frames[:MAX_CANDIDATES],
                evidence_class="DERIVED",
            )
        )
    return entities


def _rtp_entities(rtp: dict[str, Any] | None) -> list[dict[str, Any]]:
    entities: list[dict[str, Any]] = []
    if not rtp:
        return entities
    for stream in _list(rtp.get("source_streams"))[:MAX_ITEMS]:
        if not isinstance(stream, dict):
            continue
        reference = _text(stream.get("source_stream_reference"))
        if not reference:
            continue
        entities.append(
            _entity(
                reference,
                "RTP_SOURCE_STREAM",
                ssrc_reference=_text(stream.get("ssrc_reference")),
                source_endpoint_references=[
                    value
                    for value in (
                        _endpoint(item) for item in _list(stream.get("source_endpoint_references"))
                    )
                    if value
                ][:MAX_CANDIDATES],
                destination_endpoint_references=[
                    value
                    for value in (
                        _endpoint(item)
                        for item in _list(stream.get("destination_endpoint_references"))
                    )
                    if value
                ][:MAX_CANDIDATES],
                rtp_packet_count=_int(stream.get("rtp_packet_count")),
                first_frame_number=_int(stream.get("first_frame_number")),
                last_frame_number=_int(stream.get("last_frame_number")),
                evidence_class="OBSERVED",
            )
        )
    return entities


def _logical_call_entities(
    diagnostics: dict[str, Any] | None, capture: str
) -> list[dict[str, Any]]:
    entities: list[dict[str, Any]] = []
    if not diagnostics:
        return entities
    for index, call in enumerate(_list(diagnostics.get("logical_calls"))[:MAX_ITEMS]):
        if not isinstance(call, dict):
            continue
        reference = _text(call.get("logical_call_reference")) or f"logical-call:{capture}:{index}"
        entities.append(
            _entity(
                reference,
                "IMS_LOGICAL_CALL",
                ownership_status=_text(call.get("ownership_status")),
                grouping_status=_text(call.get("grouping_status")),
                member_ims_attempt_references=[
                    value
                    for value in (
                        _text(item) for item in _list(call.get("member_ims_attempt_references"))
                    )
                    if value
                ][:MAX_CANDIDATES],
                dialog_branch_references=[
                    value
                    for value in (
                        _text(item) for item in _list(call.get("dialog_branch_references"))
                    )
                    if value
                ][:MAX_CANDIDATES],
                accepted_media_sections=_list(call.get("accepted_media_sections"))[
                    :MAX_CANDIDATES
                ],
                source_stream_references=_list(call.get("source_stream_references"))[
                    :MAX_CANDIDATES
                ],
                evidence_class="DERIVED",
            )
        )
    return entities


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------


def _relationship(
    index: int,
    relationship_type: str,
    source: str,
    target: str,
    capture_sha256: str,
    status: str,
    proof_dimensions: dict[str, Any],
    *,
    candidates: list[str] | None = None,
    supporting_references: list[str] | None = None,
    source_frames: list[int] | None = None,
    rejection_reason: str | None = None,
    lifecycle_scope: str | None = None,
    unsupported_conclusions: list[str] | None = None,
    observed_outcome: str | None = None,
    causal_attribution: str = "NOT_ESTABLISHED",
) -> dict[str, Any]:
    return {
        "relationship_reference": f"ims-epc-rel:{index:04d}",
        "relationship_type": relationship_type,
        "source_entity_reference": source,
        "target_entity_reference": target,
        "capture_sha256": capture_sha256,
        "status": status,
        "proof_dimensions": proof_dimensions,
        "candidate_references": (candidates or [])[:MAX_CANDIDATES],
        "supporting_source_references": (supporting_references or [])[:MAX_CANDIDATES],
        "source_frames": sorted({frame for frame in (source_frames or []) if frame is not None})[
            :MAX_CANDIDATES
        ],
        "rejection_reason": rejection_reason,
        "lifecycle_scope": lifecycle_scope,
        "observed_outcome": observed_outcome,
        "causal_attribution": causal_attribution,
        "unsupported_conclusions": (unsupported_conclusions or [])[:MAX_CANDIDATES],
    }


def _build_rx_gx_relationships(
    rx: dict[str, Any] | None,
    gx: dict[str, Any] | None,
    capture_sha256: str,
    identity_compatible: bool,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Flow-compatibility relationships between Rx and Gx media flows."""
    relationships: list[dict[str, Any]] = []
    counters = {"produced": 0, "established": 0, "candidate": 0, "ambiguous": 0, "rejected": 0}
    if not rx or not gx:
        return relationships, counters
    gx_index: dict[tuple[frozenset[str], int | None], list[dict[str, Any]]] = {}
    for flow in _list(_dict(gx.get("flow_inventory")).get("flows")):
        if not isinstance(flow, dict):
            continue
        endpoints = frozenset(
            value
            for value in (
                _endpoint(flow.get("source_endpoint_reference")),
                _endpoint(flow.get("destination_endpoint_reference")),
            )
            if value
        )
        if len(endpoints) != 2:
            continue
        gx_index.setdefault((endpoints, _int(flow.get("protocol"))), []).append(flow)

    for flow in _list(_dict(rx.get("flow_inventory")).get("flows"))[:MAX_FLOWS]:
        if not isinstance(flow, dict):
            continue
        reference = _text(flow.get("flow_reference"))
        if not reference:
            continue
        counters["produced"] += 1
        endpoints = frozenset(
            value
            for value in (
                _endpoint(flow.get("source_endpoint_reference")),
                _endpoint(flow.get("destination_endpoint_reference")),
            )
            if value
        )
        protocol = _int(flow.get("protocol"))
        source_frame = _reference_frame(flow.get("source_event_reference"))
        if not identity_compatible:
            status = STATUS_INVALID_SOURCE
            reason = "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
            candidates: list[dict[str, Any]] = []
            direction_status = "NOT_EVALUATED"
        elif len(endpoints) != 2 or protocol is None:
            status = STATUS_INSUFFICIENT
            reason = "RX_FLOW_ENDPOINT_REFERENCE_UNAVAILABLE"
            candidates = []
            direction_status = "NOT_AVAILABLE"
        else:
            paired = gx_index.get((endpoints, protocol), [])
            desired = RX_TO_GX_DIRECTION.get(_text(flow.get("direction")) or "")
            compatible = [
                candidate
                for candidate in paired
                if desired is not None and _text(candidate.get("direction")) == desired
            ]
            candidates = compatible if compatible else paired
            if not paired:
                status = STATUS_NOT_OBSERVED
                reason = "NO_COMPATIBLE_GX_FLOW"
                direction_status = "NOT_AVAILABLE"
            elif compatible and len(compatible) == 1:
                status = STATUS_ESTABLISHED
                reason = None
                direction_status = "COMPATIBLE"
            elif len(compatible) > 1:
                status = STATUS_AMBIGUOUS
                reason = "MULTIPLE_DIRECTION_COMPATIBLE_GX_FLOWS"
                direction_status = "COMPATIBLE"
            elif len(paired) > 1:
                status = STATUS_AMBIGUOUS
                reason = "MULTIPLE_GX_FLOW_CANDIDATES_DIRECTION_NOT_PROVEN"
                direction_status = "NOT_PROVEN"
            else:
                status = STATUS_CANDIDATE
                reason = "DIRECTION_COMPATIBILITY_NOT_PROVEN"
                direction_status = "NOT_PROVEN"
        candidate_references = [
            value for value in (_text(item.get("flow_reference")) for item in candidates) if value
        ]
        relationship = _relationship(
            start_index + len(relationships),
            "RX_MEDIA_FLOW_TO_GX_PCC_FLOW",
            reference,
            candidate_references[0] if candidate_references else "",
            capture_sha256,
            status,
            {
                "capture_identity": identity_compatible,
                "endpoint_pair_equality": len(endpoints) == 2,
                "protocol_equality": protocol is not None,
                "direction_compatibility": direction_status,
                "flow_compatibility_only": True,
            },
            candidates=candidate_references,
            supporting_references=[
                value
                for value in (
                    _text(flow.get("source_event_reference")),
                    _text(candidates[0].get("source_event_reference")) if candidates else None,
                )
                if value
            ],
            source_frames=[
                frame
                for frame in (
                    source_frame,
                    _frame_of(candidates[0].get("source_event_reference")) if candidates else None,
                )
                if frame is not None
            ],
            rejection_reason=reason,
            lifecycle_scope="CAPTURE_OBSERVATION_ONLY",
            unsupported_conclusions=[
                "RX_REQUEST_CAUSED_PCC_RULE",
                "PCC_RULE_ENFORCEMENT",
                "PCRF_INTERNAL_DECISION",
                "MEDIA_DELIVERY",
            ],
        )
        if status == STATUS_ESTABLISHED:
            counters["established"] += 1
        elif status == STATUS_CANDIDATE:
            counters["candidate"] += 1
        elif status == STATUS_AMBIGUOUS:
            counters["ambiguous"] += 1
        else:
            counters["rejected"] += 1
        relationships.append(relationship)
    return relationships, counters


def _qos_compatible(rule_qos: dict[str, Any] | None, item: dict[str, Any]) -> bool:
    """QoS consistency is supporting evidence, never an identity key."""
    if not isinstance(rule_qos, dict):
        return False
    qos = _dict(item.get("qos"))
    qci = _int(qos.get("qci"))
    if qci is None or qci != _int(rule_qos.get("qci")):
        return False
    if _int(qos.get("gbr_uplink_kbps")) is None or _int(qos.get("gbr_downlink_kbps")) is None:
        return False
    # Gx publishes bits per second; GTPv2-C publishes kilobits per second.
    for rule_key, item_key in (
        ("gbr_uplink_bps", "gbr_uplink_kbps"),
        ("gbr_downlink_bps", "gbr_downlink_kbps"),
        ("mbr_uplink_bps", "mbr_uplink_kbps"),
        ("mbr_downlink_bps", "mbr_downlink_kbps"),
    ):
        rule_value = _int(rule_qos.get(rule_key))
        item_value = _int(qos.get(item_key))
        if rule_value is not None and item_value is not None and rule_value != item_value * 1000:
            return False
    # TS 29.213 clause 5.4 also requires the same ARP for bearer binding. Only the
    # priority level is compared; the one-bit GTPv2 PCI/PVI encoding is not
    # treated as a comparable representation of the AVP enumerations.
    rule_priority = _int(rule_qos.get("priority_level"))
    item_priority = _int(qos.get("priority_level"))
    if rule_priority is not None and item_priority is not None and rule_priority != item_priority:
        return False
    return True


def _build_gx_bearer_relationships(
    gx: dict[str, Any] | None,
    epc: dict[str, Any] | None,
    capture_sha256: str,
    identity_compatible: bool,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Scoped PCC-rule to EPS-bearer-procedure associations."""
    relationships: list[dict[str, Any]] = []
    counters = {"produced": 0, "established": 0, "candidate": 0, "ambiguous": 0, "rejected": 0}
    if not gx or not epc:
        return relationships, counters
    rules = [rule for rule in _list(_dict(gx.get("rule_inventory")).get("rules")) if isinstance(rule, dict)]
    top_ebi_by_transaction: dict[str, int] = {}
    for transaction in _list(epc.get("control_transactions")):
        if not isinstance(transaction, dict):
            continue
        reference = _text(transaction.get("transaction_reference"))
        values = [
            value
            for value in (
                _reference_frame(item)
                for item in _list(transaction.get("request_top_level_ebi_references"))
            )
            if value is not None
        ]
        if reference and values:
            top_ebi_by_transaction[reference] = values[0]
    rule_qos: dict[str, dict[str, Any]] = {}
    for observation in _list(_dict(gx.get("qos_inventory")).get("qos_observations")):
        if not isinstance(observation, dict):
            continue
        rule_reference = _text(observation.get("rule_reference"))
        qci = _int(_dict(observation.get("qos_class_identifier")).get("code"))
        if rule_reference and qci is not None:
            rule_qos.setdefault(
                rule_reference,
                {
                    "qci": qci,
                    "gbr_uplink_bps": _int(observation.get("guaranteed_bitrate_ul")),
                    "gbr_downlink_bps": _int(observation.get("guaranteed_bitrate_dl")),
                    "mbr_uplink_bps": _int(observation.get("max_requested_bandwidth_ul")),
                    "mbr_downlink_bps": _int(observation.get("max_requested_bandwidth_dl")),
                    "priority_level": _int(
                        _dict(observation.get("allocation_retention_priority")).get(
                            "priority_level"
                        )
                    ),
                },
            )

    # Index rule flows by their install frame so a rule epoch and a bearer
    # transaction are joined by shared capture provenance, not by timing.
    flows_by_install: dict[int, list[dict[str, Any]]] = {}
    for flow in _list(_dict(gx.get("flow_inventory")).get("flows")):
        if not isinstance(flow, dict):
            continue
        frame = _frame_of(flow.get("source_event_reference"))
        if frame is not None:
            flows_by_install.setdefault(frame, []).append(flow)

    for item in _list(epc.get("bearer_item_observations"))[:MAX_ITEMS]:
        if not isinstance(item, dict):
            continue
        item_reference = _text(item.get("item_reference"))
        transaction_reference = _text(item.get("transaction_reference"))
        tft = _dict(item.get("tft"))
        supported_filters = [
            packet_filter
            for packet_filter in _list(tft.get("filters"))
            if isinstance(packet_filter, dict)
            and packet_filter.get("filter_status") == "SUPPORTED"
            and packet_filter.get("endpoint_reference_status") == "ESTABLISHED"
        ]
        if not item_reference or not transaction_reference or not supported_filters:
            continue
        ebi = _int(item.get("top_level_ebi"))
        if ebi is None:
            ebi = top_ebi_by_transaction.get(transaction_reference)
        scoped_identity = ebi is not None and 1 <= ebi <= 15
        matches: list[tuple[dict[str, Any], int]] = []
        for rule in rules:
            rule_reference = _text(rule.get("rule_reference"))
            if not rule_reference:
                continue
            install_frames = [_int(value) for value in _list(rule.get("install_frames"))]
            rule_flow_pool: list[dict[str, Any]] = []
            for frame in install_frames:
                if frame is not None:
                    rule_flow_pool.extend(flows_by_install.get(frame, []))
            matched = 0
            for packet_filter in supported_filters:
                for flow in rule_flow_pool:
                    if _int(flow.get("protocol")) != _int(packet_filter.get("protocol")):
                        continue
                    if _text(flow.get("direction")) != TFT_TO_GX_DIRECTION.get(
                        _text(packet_filter.get("direction")) or ""
                    ):
                        continue
                    flow_endpoints = {
                        value
                        for value in (
                            _endpoint(flow.get("source_endpoint_reference")),
                            _endpoint(flow.get("destination_endpoint_reference")),
                        )
                        if value
                    }
                    filter_endpoints = {
                        value
                        for value in (
                            _endpoint(packet_filter.get("local_endpoint_reference")),
                            _endpoint(packet_filter.get("remote_endpoint_reference")),
                        )
                        if value
                    }
                    if len(flow_endpoints) == 2 and flow_endpoints == filter_endpoints:
                        matched += 1
                        break
            if matched:
                matches.append((rule, matched))
        counters["produced"] += 1
        matched_rule = None
        matched_count = 0
        target = ""
        if not identity_compatible:
            status = STATUS_INVALID_SOURCE
            reason = "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
        elif not matches:
            status = STATUS_NOT_OBSERVED
            reason = "NO_RULE_FLOW_TFT_CORRESPONDENCE"
        elif len(matches) > 1:
            status = STATUS_AMBIGUOUS
            reason = "MULTIPLE_RULE_TFT_CANDIDATES"
            target = _text(matches[0][0].get("rule_reference")) or ""
        else:
            matched_rule, matched_count = matches[0]
            target = _text(matched_rule.get("rule_reference")) or ""
            qos_ok = _qos_compatible(rule_qos.get(target), item)
            if scoped_identity and qos_ok:
                status = STATUS_ESTABLISHED
                reason = None
            else:
                status = STATUS_CANDIDATE
                reason = (
                    "BEARER_IDENTITY_SCOPE_NOT_PROVEN"
                    if not scoped_identity
                    else "QOS_CONSISTENCY_NOT_OBSERVED"
                )
        install_frames = [
            frame
            for frame in (
                _int(value)
                for value in _list(_dict(matched_rule).get("install_frames"))
            )
            if frame is not None
        ]
        relationship = _relationship(
            start_index + len(relationships),
            "EPS_BEARER_TO_GX_PCC_RULE",
            item_reference,
            target,
            capture_sha256,
            status,
            {
                "capture_identity": identity_compatible,
                "tft_flow_correspondence": matched_count > 0,
                "matched_filter_count": matched_count,
                "qos_consistency": bool(matched_rule and _qos_compatible(rule_qos.get(target), item)),
                "scoped_bearer_identity": scoped_identity,
                "identity_basis": "CAPTURE_LOCAL_TOP_LEVEL_EBI_TRANSACTION_F_TEID",
                "policy_association_only": True,
            },
            candidates=[value for value in (_text(rule.get("rule_reference")) for rule, _ in matches) if value],
            supporting_references=[transaction_reference],
            source_frames=install_frames[:1],
            lifecycle_scope="RULE_INSTRUCTION_EPOCH_TO_BEARER_PROCEDURE",
            observed_outcome=_text(_dict(item.get("item_outcome"))),
            unsupported_conclusions=[
                "PCC_RULE_ENFORCEMENT",
                "BEARER_ESTABLISHMENT_PROVEN",
                "USER_PLANE_DELIVERY_PROVEN",
                "PCRF_INTERNAL_DECISION",
                "ONE_RULE_REQUIRES_ONE_BEARER",
            ],
        )
        if status == STATUS_ESTABLISHED:
            counters["established"] += 1
        elif status == STATUS_CANDIDATE:
            counters["candidate"] += 1
        elif status == STATUS_AMBIGUOUS:
            counters["ambiguous"] += 1
        else:
            counters["rejected"] += 1
        relationships.append(relationship)
    return relationships, counters


def _build_rx_sdp_relationships(
    rx: dict[str, Any] | None,
    sdp: dict[str, Any] | None,
    transport: dict[str, Any] | None,
    capture_sha256: str,
    capture: str,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    relationships: list[dict[str, Any]] = []
    counters = {"produced": 0, "established": 0, "candidate": 0, "ambiguous": 0, "rejected": 0}
    association = ims_rx_correlation.build_rx_association(rx, sdp, transport)
    for flow in _list(association.get("flows"))[:MAX_FLOWS]:
        if not isinstance(flow, dict):
            continue
        reference = _text(flow.get("flow_reference"))
        if not reference:
            continue
        counters["produced"] += 1
        if flow.get("sdp_reason_code") == "CROSS_CAPTURE_REFERENCE":
            status = STATUS_INVALID_SOURCE
        else:
            status = {
                "MATCHED": STATUS_ESTABLISHED,
                "CANDIDATE": STATUS_CANDIDATE,
                "AMBIGUOUS": STATUS_AMBIGUOUS,
                "INSUFFICIENT_EVIDENCE": STATUS_INSUFFICIENT,
                "NOT_ESTABLISHED": STATUS_NOT_OBSERVED,
            }.get(flow.get("sdp_association_status"), STATUS_INSUFFICIENT)
        candidates = _list(flow.get("sdp_candidates"))
        candidate_references = [
            f"sdp-media:{capture}:{item.get('frame_number')}.{item.get('media_index')}"
            for item in candidates
            if isinstance(item, dict)
            and _int(item.get("frame_number")) is not None
            and _int(item.get("media_index")) is not None
        ]
        relationship = _relationship(
            start_index + len(relationships),
            "RX_MEDIA_FLOW_TO_SDP_MEDIA",
            reference,
            candidate_references[0] if candidate_references else "",
            capture_sha256,
            status,
            {
                "capture_scoped_endpoint_match": status == STATUS_ESTABLISHED,
                "direction_status": _text(flow.get("direction_status")),
                "media_ownership": "NOT_ESTABLISHED",
            },
            candidates=candidate_references,
            supporting_references=[
                value
                for value in (_text(flow.get("source_event_reference")),)
                if value
            ],
            source_frames=[
                frame
                for frame in (_int(flow.get("source_frame")),)
                if frame is not None
            ],
            rejection_reason=_text(flow.get("sdp_reason_code")),
            lifecycle_scope="CAPTURE_OBSERVATION_ONLY",
            unsupported_conclusions=[
                "SDP_MEDIA_OWNERSHIP",
                "IMS_CALL_IDENTITY",
                "MEDIA_DELIVERY",
                "TWO_WAY_AUDIO",
            ],
        )
        if status == STATUS_ESTABLISHED:
            counters["established"] += 1
        elif status == STATUS_CANDIDATE:
            counters["candidate"] += 1
        elif status == STATUS_AMBIGUOUS:
            counters["ambiguous"] += 1
        else:
            counters["rejected"] += 1
        relationships.append(relationship)
    return relationships, counters


def _build_attribution_relationships(
    attribution: dict[str, Any] | None,
    capture_sha256: str,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    relationships: list[dict[str, Any]] = []
    counters = {"produced": 0, "established": 0, "candidate": 0, "ambiguous": 0, "rejected": 0}
    if not attribution:
        return relationships, counters
    for entry in _list(attribution.get("attribution_entries"))[:MAX_ITEMS]:
        if not isinstance(entry, dict):
            continue
        transaction_reference = _text(entry.get("control_transaction_reference"))
        if not transaction_reference:
            continue
        links = _list(entry.get("established_links"))
        control_session = _dict(entry.get("control_session"))
        session_status = _status_from_attribution(control_session.get("status"))
        # One control-session relationship plus the explicit E-RAB and NAS
        # missing-relationship records for this entry.
        counters["produced"] += 3
        relationship = _relationship(
            start_index + len(relationships),
            "EPS_BEARER_TO_CONTROL_SESSION_CONTEXT",
            transaction_reference,
            transaction_reference,
            capture_sha256,
            session_status,
            {
                "control_session_status": _text(control_session.get("status")),
                "control_to_session_link": "CONTROL_TO_SESSION" in links,
                "access_ownership": "NOT_ESTABLISHED",
            },
            supporting_references=[
                value
                for value in (_text(control_session.get("session_context_reference")),)
                if value
            ],
            source_frames=[
                frame
                for frame in (
                    _int(entry.get("request_frame")),
                    _int(entry.get("response_frame")),
                )
                if frame is not None
            ],
            rejection_reason=(
                None
                if session_status == STATUS_ESTABLISHED
                else "CONTROL_TO_SESSION_NOT_ESTABLISHED"
            ),
            lifecycle_scope="CONTROL_PROCEDURE_TO_SESSION_CONTEXT",
            unsupported_conclusions=["ERAB_OWNERSHIP", "NAS_ACTIVATION"],
        )
        if session_status == STATUS_ESTABLISHED:
            counters["established"] += 1
        elif session_status == STATUS_CANDIDATE:
            counters["candidate"] += 1
        elif session_status == STATUS_AMBIGUOUS:
            counters["ambiguous"] += 1
        else:
            counters["rejected"] += 1
        relationships.append(relationship)

        entry_frames = [
            frame
            for frame in (
                _int(entry.get("request_frame")),
                _int(entry.get("response_frame")),
            )
            if frame is not None
        ]
        erab_status = (
            STATUS_ESTABLISHED if "CONTROL_TO_ERAB" in links else STATUS_NOT_OBSERVED
        )
        relationships.append(
            _relationship(
                start_index + len(relationships),
                "EPS_BEARER_TO_ERAB",
                transaction_reference,
                transaction_reference,
                capture_sha256,
                erab_status,
                {
                    "control_to_erab_link": "CONTROL_TO_ERAB" in links,
                    "s1ap_access_status": _text(_dict(entry.get("s1ap_access")).get("status")),
                },
                supporting_references=[],
                source_frames=entry_frames,
                rejection_reason=None if erab_status == STATUS_ESTABLISHED else "ERAB_LINK_NOT_ESTABLISHED",
                lifecycle_scope="CONTROL_PROCEDURE_TO_ACCESS",
                unsupported_conclusions=["ERAB_ESTABLISHMENT_PROVEN", "NAS_ACTIVATION"],
            )
        )
        if erab_status == STATUS_ESTABLISHED:
            counters["established"] += 1
        else:
            counters["rejected"] += 1
        nas_status = STATUS_ESTABLISHED if "NAS_TO_S1AP" in links else STATUS_NOT_OBSERVED
        relationships.append(
            _relationship(
                start_index + len(relationships),
                "ERAB_TO_NAS_EPS_BEARER",
                transaction_reference,
                transaction_reference,
                capture_sha256,
                nas_status,
                {
                    "nas_to_s1ap_link": "NAS_TO_S1AP" in links,
                    "nas_access_status": _text(_dict(entry.get("nas_access")).get("status")),
                },
                supporting_references=[],
                source_frames=entry_frames,
                rejection_reason=None if nas_status == STATUS_ESTABLISHED else "NAS_LINK_NOT_ESTABLISHED",
                lifecycle_scope="ACCESS_TO_NAS",
                unsupported_conclusions=["NAS_BEARER_ACTIVATION_PROVEN"],
            )
        )
        if nas_status == STATUS_ESTABLISHED:
            counters["established"] += 1
        else:
            counters["rejected"] += 1
    return relationships, counters


def _build_bearer_generation_relationships(
    epc: dict[str, Any] | None,
    lifecycle: dict[str, Any] | None,
    capture_sha256: str,
    identity_compatible: bool,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    relationships: list[dict[str, Any]] = []
    counters = {"produced": 0, "established": 0, "candidate": 0, "ambiguous": 0, "rejected": 0}
    if not epc or not lifecycle:
        return relationships, counters
    subjects = [item for item in _list(lifecycle.get("lifecycle_subjects")) if isinstance(item, dict)]
    if not subjects:
        return relationships, counters
    frame_index: dict[int, list[dict[str, Any]]] = {}
    for subject in subjects:
        for reference in _list(subject.get("evidence_refs")):
            frame = _int(_dict(reference).get("frame_number"))
            if frame is not None:
                frame_index.setdefault(frame, []).append(subject)
    for transaction in _list(epc.get("control_transactions"))[:MAX_ITEMS]:
        if not isinstance(transaction, dict):
            continue
        reference = _text(transaction.get("transaction_reference"))
        if not reference:
            continue
        counters["produced"] += 1
        frames = [
            frame
            for frame in (
                _int(_dict(transaction.get("request")).get("frame_number")),
                _int(_dict(transaction.get("response")).get("frame_number")),
            )
            if frame is not None
        ]
        candidates: list[dict[str, Any]] = []
        for frame in frames:
            candidates.extend(frame_index.get(frame, []))
        unique = {
            _text(subject.get("generation_reference")): subject
            for subject in candidates
            if _text(subject.get("generation_reference"))
        }
        candidate_references = sorted(unique)
        if not identity_compatible:
            status = STATUS_INVALID_SOURCE
            reason = "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
        elif len(candidate_references) == 1:
            status = STATUS_ESTABLISHED
            reason = None
        elif len(candidate_references) > 1:
            status = STATUS_AMBIGUOUS
            reason = "MULTIPLE_GENERATIONS_SHARE_THE_CONTROL_TRANSACTION"
        else:
            status = STATUS_NOT_OBSERVED
            reason = "NO_GENERATION_ADVERTISED_BY_THIS_TRANSACTION"
        relationships.append(
            _relationship(
                start_index + len(relationships),
                "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION",
                reference,
                candidate_references[0] if candidate_references else "",
                capture_sha256,
                status,
                {
                    "shared_control_transaction_frame": bool(candidate_references),
                    "generation_identity_basis": "CAPTURE_LOCAL_F_TEID_GENERATION",
                    "user_plane_delivery": "NOT_ESTABLISHED",
                },
                candidates=candidate_references,
                supporting_references=[reference],
                source_frames=frames,
                rejection_reason=reason,
                lifecycle_scope="BEARER_PROCEDURE_TO_TUNNEL_GENERATION",
                unsupported_conclusions=[
                    "TUNNEL_ESTABLISHED",
                    "TUNNEL_RELEASED",
                    "USER_PLANE_DELIVERY_PROVEN",
                ],
            )
        )
        if status == STATUS_ESTABLISHED:
            counters["established"] += 1
        elif status == STATUS_AMBIGUOUS:
            counters["ambiguous"] += 1
        else:
            counters["rejected"] += 1
    return relationships, counters


def _build_generation_rtp_relationships(
    lifecycle: dict[str, Any] | None,
    rtp: dict[str, Any] | None,
    capture_sha256: str,
    identity_compatible: bool,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    relationships: list[dict[str, Any]] = []
    counters = {"produced": 0, "established": 0, "candidate": 0, "ambiguous": 0, "rejected": 0}
    if not lifecycle or not rtp:
        return relationships, counters
    rtp_streams = {
        _text(stream.get("source_stream_reference")): stream
        for stream in _list(rtp.get("source_streams"))
        if isinstance(stream, dict) and _text(stream.get("source_stream_reference"))
    }
    if not rtp_streams:
        return relationships, counters
    for observation in _list(lifecycle.get("generation_scoped_s1u_observations"))[:MAX_ITEMS]:
        if not isinstance(observation, dict):
            continue
        stream_reference = _text(observation.get("source_stream_reference"))
        generation_reference = _text(observation.get("generation_reference"))
        if not stream_reference or not generation_reference:
            continue
        counters["produced"] += 1
        # An S1-U stream identifier is not an RTP source-stream identity. Media
        # ownership requires a decoder-proven inner flow and a matching accepted
        # RTP stream; neither can be inferred from the outer tunnel stream name.
        status = STATUS_INSUFFICIENT if identity_compatible else STATUS_INVALID_SOURCE
        relationships.append(
            _relationship(
                start_index + len(relationships),
                "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM",
                generation_reference,
                "",
                capture_sha256,
                status,
                {
                    "generation_scoped_user_plane_observed": True,
                    "decoder_proven_inner_flow": False,
                    "rtp_stream_identity_match": False,
                },
                candidates=sorted(
                    value for value in rtp_streams if value and value == stream_reference
                ),
                supporting_references=[stream_reference],
                source_frames=[
                    frame
                    for frame in (
                        _int(observation.get("first_observed_frame")),
                        _int(observation.get("last_observed_frame")),
                    )
                    if frame is not None
                ],
                rejection_reason=(
                    "INNER_RTP_FLOW_AND_STREAM_IDENTITY_NOT_PROVEN"
                    if identity_compatible
                    else "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
                ),
                lifecycle_scope="TUNNEL_GENERATION_TO_MEDIA_OBSERVATION",
                unsupported_conclusions=[
                    "RTP_DELIVERY",
                    "TWO_WAY_AUDIO",
                    "IMS_CALL_SUCCESS",
                    "MOS",
                ],
            )
        )
        counters["rejected"] += 1
    return relationships, counters


def _build_call_media_relationships(
    diagnostics: dict[str, Any] | None,
    capture_sha256: str,
    capture: str,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    relationships: list[dict[str, Any]] = []
    counters = {"produced": 0, "established": 0, "candidate": 0, "ambiguous": 0, "rejected": 0}
    if not diagnostics:
        return relationships, counters
    names, shas = _doc_capture_identity(diagnostics)
    if shas:
        compatible = capture_sha256 in shas
    elif names:
        compatible = capture in names
    else:
        compatible = True
    for call in _list(diagnostics.get("logical_calls"))[:MAX_ITEMS]:
        if not isinstance(call, dict):
            continue
        call_reference = _text(call.get("logical_call_reference"))
        if not call_reference:
            continue
        ownership = _text(call.get("ownership_status"))
        sections = [item for item in _list(call.get("accepted_media_sections")) if isinstance(item, dict)]
        for section in sections:
            message_reference = _text(section.get("message_reference"))
            media_index = _int(section.get("media_index"))
            if not message_reference or media_index is None:
                continue
            frame = _reference_frame(message_reference)
            if frame is None:
                continue
            counters["produced"] += 1
            established = ownership in ("ESTABLISHED", "LOGICAL_CALL_MEDIA_OWNERSHIP_ESTABLISHED")
            relationship_status = (
                STATUS_INVALID_SOURCE
                if not compatible
                else STATUS_ESTABLISHED
                if established
                else STATUS_CANDIDATE
            )
            relationships.append(
                _relationship(
                    start_index + len(relationships),
                    "IMS_LOGICAL_CALL_TO_SDP_MEDIA",
                    call_reference,
                    f"sdp-media:{capture}:{frame}.{media_index}",
                    capture_sha256,
                    relationship_status,
                    {
                        "accepted_media_section": True,
                        "logical_call_ownership_status": ownership,
                        "dialog_ownership": bool(_list(call.get("dialog_branch_references"))),
                    },
                    supporting_references=[message_reference],
                    source_frames=[frame],
                    rejection_reason=(
                        None
                        if relationship_status == STATUS_ESTABLISHED
                        else "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
                        if relationship_status == STATUS_INVALID_SOURCE
                        else "LOGICAL_CALL_MEDIA_OWNERSHIP_NOT_ESTABLISHED"
                    ),
                    lifecycle_scope="LOGICAL_CALL_TO_MEDIA_SECTION",
                    unsupported_conclusions=[
                        "RTP_DELIVERY",
                        "TWO_WAY_AUDIO",
                        "IMS_CALL_SUCCESS",
                    ],
                )
            )
            if relationship_status == STATUS_ESTABLISHED:
                counters["established"] += 1
            elif relationship_status == STATUS_CANDIDATE:
                counters["candidate"] += 1
            else:
                counters["rejected"] += 1
    return relationships, counters


# ---------------------------------------------------------------------------
# Boundaries and chains
# ---------------------------------------------------------------------------


def _boundary(
    name: str,
    stage_status: str | None,
    observed: list[str],
    negative: list[str],
    missing: list[str],
    next_checks: list[str],
    *,
    source_frames: list[int] | None = None,
    relationship_references: list[str] | None = None,
    competing: list[str] | None = None,
    unsupported: list[str] | None = None,
) -> dict[str, Any]:
    if negative:
        classification = "OBSERVED_NEGATIVE_OUTCOME"
    elif missing:
        classification = "MISSING_OBSERVATION"
    elif observed:
        classification = "OBSERVED_SUPPORTED_EVIDENCE"
    else:
        classification = "NOT_OBSERVED"
    return {
        "boundary_name": name,
        "stage_status": stage_status,
        "classification": classification,
        "observed_outcome": observed[:MAX_CANDIDATES],
        "negative_evidence": negative[:MAX_CANDIDATES],
        "missing_proof": missing[:MAX_CANDIDATES],
        "competing_candidates": (competing or [])[:MAX_CANDIDATES],
        "relationship_references": (relationship_references or [])[:MAX_CANDIDATES],
        "source_frames": sorted({frame for frame in (source_frames or []) if frame is not None})[
            :MAX_CANDIDATES
        ],
        "unsupported_conclusions": (unsupported or [])[:MAX_CANDIDATES],
        "next_local_checks": next_checks[:MAX_CANDIDATES],
    }


def _build_boundaries(
    documents: dict[str, Any],
    relationships: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    boundaries: list[dict[str, Any]] = []
    gx = documents.get("gx")
    rx = documents.get("rx")
    dedicated = documents.get("epc_dedicated_bearer")
    lifecycle = documents.get("epc_lifecycle")
    rtp = documents.get("rtp_stream")
    call_diagnostics = documents.get("ims_call_diagnostics")

    def refs_of(kind: str) -> list[str]:
        return [
            item["relationship_reference"]
            for item in relationships
            if item["relationship_type"] == kind
        ]

    established_rx_gx = [
        item
        for item in relationships
        if item["relationship_type"] == "RX_MEDIA_FLOW_TO_GX_PCC_FLOW"
        and item["status"] == STATUS_ESTABLISHED
    ]
    boundaries.append(
        _boundary(
            "IMS_SIGNALING",
            "COMPLETED" if documents.get("sip_dialogs") else "NOT_OBSERVED",
            ["SIP Dialog and IMS Session artifacts consumed"] if documents.get("sip_dialogs") else [],
            [],
            [] if documents.get("sip_dialogs") else ["SIP_DIALOG_EVIDENCE_NOT_OBSERVED"],
            ["Provide a capture with plaintext SIP if IMS signaling is required."],
            relationship_references=refs_of("IMS_LOGICAL_CALL_TO_SDP_MEDIA"),
            unsupported=["IMS_CALL_SUCCESS", "TWO_WAY_AUDIO"],
        )
    )
    boundaries.append(
        _boundary(
            "MEDIA_NEGOTIATION",
            "COMPLETED" if documents.get("sdp") else "NOT_OBSERVED",
            ["SDP media sections consumed"] if documents.get("sdp") else [],
            [],
            [] if documents.get("sdp") else ["SDP_EVIDENCE_NOT_OBSERVED"],
            ["Provide the SDP offer/answer bodies required for media-section ownership."],
            relationship_references=refs_of("RX_MEDIA_FLOW_TO_SDP_MEDIA"),
            unsupported=["CODEC_NEGOTIATION_COMPATIBILITY", "MEDIA_OWNERSHIP"],
        )
    )
    observed_rx: list[str] = []
    negative_rx: list[str] = []
    if rx:
        for observation in _list(rx.get("observations")):
            if not isinstance(observation, dict):
                continue
            outcome = _text(observation.get("procedure_outcome"))
            if outcome:
                if outcome.endswith("NOT_OBSERVED") or "ERROR" in outcome:
                    negative_rx.append(outcome)
                else:
                    observed_rx.append(outcome)
    boundaries.append(
        _boundary(
            "RX_AUTHORIZATION",
            "COMPLETED" if rx else "NOT_OBSERVED",
            sorted(set(observed_rx)),
            sorted(set(negative_rx)),
            [] if rx else ["RX_EVIDENCE_NOT_OBSERVED"],
            ["Provide a capture that exposes the Rx AAR/AAA exchange."],
            relationship_references=refs_of("RX_MEDIA_FLOW_TO_SDP_MEDIA"),
            unsupported=["BEARER_ESTABLISHMENT", "RTP_DELIVERY", "CALL_SUCCESS"],
        )
    )
    gx_rules = [
        rule
        for rule in _list(_dict(_dict(gx or {}).get("rule_inventory")).get("rules"))
        if isinstance(rule, dict)
    ]
    gx_negative = [
        code
        for rule in gx_rules
        for code in _list(rule.get("failure_codes"))
    ]
    boundaries.append(
        _boundary(
            "PCC_POLICY",
            "COMPLETED" if gx else "NOT_OBSERVED",
            [f"{len(gx_rules)} PCC rule(s) reviewed"] if gx_rules else [],
            sorted(set(gx_negative)),
            [] if gx_rules else ["PCC_RULE_INSTRUCTION_NOT_OBSERVED"],
            ["Provide a capture containing the Gx CCR/CCA policy exchange."],
            relationship_references=refs_of("RX_MEDIA_FLOW_TO_GX_PCC_FLOW")
            + refs_of("EPS_BEARER_TO_GX_PCC_RULE"),
            source_frames=[
                frame
                for rule in gx_rules
                for frame in (_int(value) for value in _list(rule.get("install_frames")))
                if frame is not None
            ],
            unsupported=["PCC_RULE_ENFORCEMENT", "PCRF_INTERNAL_DECISION"],
        )
    )
    bearer_negative: list[str] = []
    bearer_frames: list[int] = []
    if dedicated:
        for transaction in _list(dedicated.get("control_transactions")):
            if not isinstance(transaction, dict):
                continue
            outcome = _text(transaction.get("transaction_outcome"))
            if outcome and outcome != "CONTROL_ACCEPTED_OBSERVED":
                bearer_negative.append(outcome)
            frame = _int(_dict(transaction.get("request")).get("frame_number"))
            if frame is not None:
                bearer_frames.append(frame)
    boundaries.append(
        _boundary(
            "EPC_BEARER_PROCEDURE",
            "COMPLETED" if dedicated else "NOT_OBSERVED",
            [f"{len(_list(_dict(dedicated or {}).get('control_transactions')))} bearer procedure observation(s)"]
            if dedicated
            else [],
            sorted(set(bearer_negative)),
            [] if dedicated else ["GTPV2C_DEDICATED_BEARER_NOT_OBSERVED"],
            ["Provide the GTPv2-C Create/Update Bearer exchange with its final cause."],
            relationship_references=refs_of("EPS_BEARER_TO_GX_PCC_RULE")
            + refs_of("EPS_BEARER_TO_CONTROL_SESSION_CONTEXT")
            + refs_of("EPS_BEARER_TO_ERAB"),
            source_frames=sorted(set(bearer_frames)),
            unsupported=["BEARER_ACCEPTANCE", "ERAB_ESTABLISHMENT", "NAS_ACTIVATION"],
        )
    )
    boundaries.append(
        _boundary(
            "ACCESS_BEARER",
            "COMPLETED" if documents.get("epc_attribution") else "NOT_OBSERVED",
            [
                f"established links: {', '.join(f'{k}={v}' for k, v in sorted(_dict(_dict(documents.get('epc_attribution')).get('established_link_counts')).items()))}"
            ]
            if documents.get("epc_attribution")
            else [],
            [],
            [
                "ERAB_OR_NAS_OWNERSHIP_NOT_ESTABLISHED"
            ]
            if documents.get("epc_attribution")
            and not any(
                _int(value)
                for value in _dict(
                    _dict(documents.get("epc_attribution")).get("established_link_counts")
                ).values()
            )
            else [],
            ["Provide explicit S1AP/NAS ownership evidence for the same UE context."],
            relationship_references=refs_of("EPS_BEARER_TO_ERAB") + refs_of("ERAB_TO_NAS_EPS_BEARER"),
            unsupported=["ERAB_ESTABLISHMENT_PROVEN", "NAS_BEARER_ACTIVATION_PROVEN"],
        )
    )
    boundaries.append(
        _boundary(
            "USER_PLANE",
            "COMPLETED" if lifecycle else "NOT_OBSERVED",
            [
                f"{len(_list(_dict(lifecycle or {}).get('generation_scoped_s1u_observations')))} generation-scoped S1-U observation(s)"
            ]
            if lifecycle
            else [],
            [],
            [] if lifecycle else ["GTP_U_OBSERVATION_NOT_OBSERVED"],
            ["Provide a capture containing GTP-U G-PDU frames for the bearer generation."],
            relationship_references=refs_of("EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION")
            + refs_of("GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM"),
            unsupported=["USER_PLANE_DELIVERY_PROVEN"],
        )
    )
    boundaries.append(
        _boundary(
            "MEDIA_OBSERVATION",
            "COMPLETED" if rtp else "NOT_OBSERVED",
            [f"{len(_list(_dict(rtp or {}).get('source_streams')))} RTP source stream(s)"] if rtp else [],
            [],
            [] if rtp else ["RTP_STREAM_NOT_OBSERVED"],
            ["Provide a capture containing RTP media if media observation is required."],
            relationship_references=refs_of("GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM"),
            unsupported=["RTP_DELIVERY", "TWO_WAY_AUDIO", "MOS", "IMS_CALL_SUCCESS"],
        )
    )
    # Only a negative boundary with established ownership may be selected.
    if established_rx_gx:
        boundaries.append(
            _boundary(
                "FIRST_ESTABLISHED_POLICY_BOUNDARY",
                "EVALUATED",
                ["Rx-to-Gx flow compatibility established"],
                [],
                [],
                ["Review the bearer procedure outcome for the associated rule epoch."],
                source_frames=[
                    frame
                    for item in established_rx_gx
                    for frame in item.get("source_frames") or []
                ],
                relationship_references=[item["relationship_reference"] for item in established_rx_gx],
                unsupported=["ROOT_CAUSE"],
            )
        )
    return boundaries


def _build_chains(
    entities: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
    capture: str,
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []
    rule_entities = [entity for entity in entities if entity["entity_type"] == "GX_PCC_RULE"]
    for rule in rule_entities[:MAX_CHAINS]:
        rule_reference = rule["entity_reference"]
        edges = [
            item
            for item in relationships
            if item["source_entity_reference"] == rule_reference
            or item["target_entity_reference"] == rule_reference
        ]
        if not edges:
            continue
        proven = [item for item in edges if item["status"] == STATUS_ESTABLISHED]
        candidate = [item for item in edges if item["status"] == STATUS_CANDIDATE]
        ambiguous = [item for item in edges if item["status"] == STATUS_AMBIGUOUS]
        missing = [
            item
            for item in edges
            if item["status"] in (STATUS_NOT_OBSERVED, STATUS_INSUFFICIENT)
        ]
        contradictions = [item for item in edges if item["status"] == STATUS_CONTRADICTORY]
        chains.append(
            {
                "chain_reference": f"ims-epc-chain:{capture}:rule:{len(chains)}",
                "chain_scope": "GX_RULE_EPOCH",
                "anchor_entity_reference": rule_reference,
                "entities": sorted(
                    {
                        rule_reference,
                        *[item["source_entity_reference"] for item in edges],
                        *[item["target_entity_reference"] for item in edges],
                    }
                    - {""}
                )[:MAX_ENTITIES],
                "proven_edges": [item["relationship_reference"] for item in proven][:MAX_CANDIDATES],
                "candidate_edges": [item["relationship_reference"] for item in candidate][:MAX_CANDIDATES],
                "ambiguous_edges": [item["relationship_reference"] for item in ambiguous][:MAX_CANDIDATES],
                "missing_relationships": [item["relationship_reference"] for item in missing][:MAX_CANDIDATES],
                "contradictory_evidence": [item["relationship_reference"] for item in contradictions][:MAX_CANDIDATES],
                "first_missing_proof_boundary": (
                    missing[0]["relationship_reference"] if missing else None
                ),
                "evidence_completeness": (
                    "COMPLETE_FOR_OBSERVED_EDGES"
                    if proven and not candidate and not ambiguous and not missing
                    else "PARTIAL"
                    if proven or candidate or ambiguous
                    else "INSUFFICIENT"
                ),
                "unsupported_conclusions": [
                    "END_TO_END_CALL_SUCCESS",
                    "ROOT_CAUSE",
                ],
            }
        )
    return chains


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------


def _source_inventory(documents: dict[str, Any], artifact_paths: dict[str, Any]) -> list[dict[str, Any]]:
    inventory: list[dict[str, Any]] = []
    for kind in sorted(documents):
        document = documents[kind]
        path = artifact_paths.get(kind)
        inventory.append(
            {
                "source_kind": kind,
                "status": "SUPPLIED" if isinstance(document, dict) else "NOT_SUPPLIED",
                "artifact_basename": Path(path).name if isinstance(path, (str, Path)) else None,
                "artifact_sha256": _artifact_sha256(Path(path))
                if isinstance(path, (str, Path))
                else None,
                "producer_name": _text(_dict(document).get("analysis_name"))
                if isinstance(document, dict)
                else None,
                "producer_version": _text(_dict(document).get("analysis_version"))
                if isinstance(document, dict)
                else None,
            }
        )
    return inventory


def build_analysis(
    documents: dict[str, Any],
    *,
    capture_name: str,
    capture_sha256: str,
    artifact_paths: dict[str, Any] | None = None,
    producer_invocations: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Build the bounded cross-layer evidence document from accepted artifacts."""
    artifact_paths = artifact_paths or {}
    capture = _text(capture_name) or "unknown-capture"
    documents = {key: value for key, value in documents.items() if value is not None}

    participating: list[str] = []
    incompatible: list[str] = []
    endpoint_key_observed = False
    for kind, document in documents.items():
        if not isinstance(document, dict):
            continue
        names, shas = _doc_capture_identity(document)
        if shas and capture_sha256 not in shas:
            incompatible.append(kind)
        elif names and capture not in names and not shas:
            incompatible.append(kind)
        else:
            participating.append(kind)
        serialized = json.dumps(document)
        if ENDPOINT_PREFIX in serialized:
            endpoint_key_observed = True

    identity_compatible = not incompatible
    identity_domain = {
        "status": (
            "COMPATIBLE_CAPTURE_SCOPED_HMAC_SHA256_V1"
            if identity_compatible and endpoint_key_observed
            else "CAPTURE_SCOPED_HMAC_SHA256_V1_WITHOUT_OBSERVED_ENDPOINTS"
            if identity_compatible
            else "INCOMPATIBLE_SOURCE_CAPTURE_OR_KEY_DOMAIN"
        ),
        "capture_sha256": capture_sha256,
        "capture_name": capture,
        "key_prefix": ENDPOINT_PREFIX,
        "key_domain_observed": endpoint_key_observed,
        "compatible_source_kinds": sorted(participating),
        "incompatible_source_kinds": sorted(incompatible),
        "cross_capture_linkage": "PROHIBITED",
    }

    entities: list[dict[str, Any]] = []
    entities.extend(_logical_call_entities(documents.get("ims_call_diagnostics"), capture))
    entities.extend(_sdp_media_entities(documents.get("sdp"), capture))
    entities.extend(_rx_entities(documents.get("rx")))
    entities.extend(_gx_entities(documents.get("gx")))
    entities.extend(_bearer_entities(documents.get("epc_dedicated_bearer")))
    entities.extend(_generation_entities(documents.get("epc_lifecycle")))
    entities.extend(_rtp_entities(documents.get("rtp_stream")))

    relationships: list[dict[str, Any]] = []
    family_counters: dict[str, dict[str, Any]] = {}

    def append(result: tuple[list[dict[str, Any]], dict[str, Any]], family: str) -> None:
        rels, counters = result
        relationships.extend(rels)
        family_counters[family] = counters

    append(
        _build_call_media_relationships(
            documents.get("ims_call_diagnostics"),
            capture_sha256,
            capture,
            len(relationships),
        ),
        "IMS_LOGICAL_CALL_TO_SDP_MEDIA",
    )
    append(
        _build_rx_sdp_relationships(
            documents.get("rx"),
            documents.get("sdp"),
            documents.get("transport_correlation"),
            capture_sha256,
            capture,
            len(relationships),
        ),
        "RX_MEDIA_FLOW_TO_SDP_MEDIA",
    )
    append(
        _build_rx_gx_relationships(
            documents.get("rx"),
            documents.get("gx"),
            capture_sha256,
            identity_compatible,
            len(relationships),
        ),
        "RX_MEDIA_FLOW_TO_GX_PCC_FLOW",
    )
    append(
        _build_gx_bearer_relationships(
            documents.get("gx"),
            documents.get("epc_dedicated_bearer"),
            capture_sha256,
            identity_compatible,
            len(relationships),
        ),
        "EPS_BEARER_TO_GX_PCC_RULE",
    )
    append(
        _build_attribution_relationships(
            documents.get("epc_attribution"), capture_sha256, len(relationships)
        ),
        "BEARER_ACCESS_ATTRIBUTION",
    )
    append(
        _build_bearer_generation_relationships(
            documents.get("epc_dedicated_bearer"),
            documents.get("epc_lifecycle"),
            capture_sha256,
            identity_compatible,
            len(relationships),
        ),
        "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION",
    )
    append(
        _build_generation_rtp_relationships(
            documents.get("epc_lifecycle"),
            documents.get("rtp_stream"),
            capture_sha256,
            identity_compatible,
            len(relationships),
        ),
        "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM",
    )

    entities = sorted(
        {entity["entity_reference"]: entity for entity in entities}.values(),
        key=lambda item: (item["entity_type"], item["entity_reference"]),
    )
    relationships = sorted(
        relationships, key=lambda item: item["relationship_reference"]
    )

    produced = sum(counter["produced"] for counter in family_counters.values())
    published = len(relationships)
    omitted = max(0, produced - published)
    incompatibility_reasons = {
        kind: ["CAPTURE_SHA256_OR_KEY_DOMAIN_MISMATCH"] for kind in incompatible
    }
    boundaries = _build_boundaries(documents, relationships)
    chains = _build_chains(entities, relationships, capture)
    established = sum(1 for item in relationships if item["status"] == STATUS_ESTABLISHED)

    document = {
        "analysis_name": ANALYSIS_NAME,
        "analysis_version": ANALYSIS_VERSION,
        "schema_version": SCHEMA_VERSION,
        "capture": {
            "name": capture,
            "sha256": capture_sha256,
        },
        "input_provenance": {
            "source_inventory": _source_inventory(documents, artifact_paths),
            "producer_invocations": dict(sorted((producer_invocations or {}).items())),
            "rejected_source_kinds": sorted(incompatible),
            "unavailable_source_kinds": sorted(
                kind
                for kind, document in documents.items()
                if not isinstance(document, dict)
            ),
        },
        "identity_domain": {
            **identity_domain,
            "incompatibility_reasons": incompatibility_reasons,
        },
        "completeness": {
            "relationship_produced_count": produced,
            "relationship_published_count": published,
            "relationship_omitted_count": omitted,
            "established_relationship_count": established,
            "entity_count": len(entities),
            "chain_count": len(chains),
            "family_counts": family_counters,
            "conservation": produced == published + omitted,
        },
        "entities": entities[:MAX_ENTITIES],
        "relationships": relationships[:MAX_RELATIONSHIPS],
        "chains": chains,
        "boundaries": boundaries,
        "privacy": {
            "raw_endpoints_published": False,
            "raw_identities_published": False,
            "endpoint_reference_only": True,
            "key_material_published": False,
            "intermediate_artifacts_are_local_only": True,
        },
        "limitations": [
            "The producer consumes accepted artifacts and never decodes packets.",
            "Flow compatibility is not policy causation and not rule enforcement.",
            "Rule-to-bearer association is not bearer acceptance or user-plane delivery.",
            "RTP observation is not two-way audio, media delivery or call success.",
            "Capture-local identities are never linked across captures.",
        ],
        "not_confirmed": [
            "PCC_RULE_ENFORCEMENT",
            "PCRF_INTERNAL_DECISION",
            "BEARER_ESTABLISHMENT_PROVEN",
            "USER_PLANE_DELIVERY_PROVEN",
            "RTP_DELIVERY",
            "TWO_WAY_AUDIO",
            "IMS_CALL_SUCCESS",
            "MOS",
            "ROOT_CAUSE",
        ],
        "interpretation": {
            "relationship_scope": (
                "Each relationship publishes the proof dimensions it satisfies. "
                "A weaker edge is never promoted through transitive inference."
            ),
            "absence_scope": (
                "An unobserved relationship is missing evidence, not a network failure."
            ),
        },
    }
    return document


def render_report(document: dict[str, Any]) -> str:
    """Render a concise operator-readable cross-layer evidence report."""
    lines: list[str] = []
    lines.append("IMS-EPC Cross-Layer Evidence Correlation")
    lines.append("========================================")
    lines.append("")
    lines.append(f"Capture        : {_text(_dict(document.get('capture')).get('name'))}")
    lines.append(f"Capture SHA-256: {_text(_dict(document.get('capture')).get('sha256'))}")
    identity = _dict(document.get("identity_domain"))
    lines.append(f"Identity domain: {_text(identity.get('status'))}")
    completeness = _dict(document.get("completeness"))
    lines.append(
        "Relationships  : "
        f"produced={completeness.get('relationship_produced_count', 0)} "
        f"published={completeness.get('relationship_published_count', 0)} "
        f"omitted={completeness.get('relationship_omitted_count', 0)} "
        f"established={completeness.get('established_relationship_count', 0)}"
    )
    lines.append("")
    lines.append("Relationship families")
    lines.append("---------------------")
    for family, counters in sorted(_dict(completeness.get("family_counts")).items()):
        lines.append(
            f"  {family}: produced={counters.get('produced', 0)} "
            f"established={counters.get('established', 0)} "
            f"candidate={counters.get('candidate', 0)} "
            f"ambiguous={counters.get('ambiguous', 0)} "
            f"rejected={counters.get('rejected', 0)}"
        )
    lines.append("")
    lines.append("Established relationships")
    lines.append("-------------------------")
    established = [
        item for item in _list(document.get("relationships")) if item.get("status") == STATUS_ESTABLISHED
    ]
    if not established:
        lines.append("  none")
    for item in established:
        lines.append(
            f"  {item.get('relationship_reference')} {item.get('relationship_type')}"
        )
        lines.append(f"    source: {item.get('source_entity_reference')}")
        lines.append(f"    target: {item.get('target_entity_reference')}")
        frames = ", ".join(str(frame) for frame in item.get("source_frames") or [])
        lines.append(f"    frames: {frames or 'none'}")
        dimensions = _dict(item.get("proof_dimensions"))
        lines.append(
            "    proof : "
            + ", ".join(f"{key}={value}" for key, value in sorted(dimensions.items()))
        )
    lines.append("")
    lines.append("Boundaries")
    lines.append("----------")
    for boundary in _list(document.get("boundaries")):
        lines.append(
            f"  {boundary.get('boundary_name')}: {boundary.get('classification')}"
        )
        for missing in _list(boundary.get("missing_proof")):
            lines.append(f"    missing: {missing}")
        for negative in _list(boundary.get("negative_evidence")):
            lines.append(f"    negative: {negative}")
    lines.append("")
    lines.append("Limitations")
    lines.append("-----------")
    for item in _list(document.get("limitations")):
        lines.append(f"  - {item}")
    return "\n".join(lines) + "\n"
