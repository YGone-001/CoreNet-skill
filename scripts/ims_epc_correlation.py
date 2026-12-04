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
ANALYSIS_VERSION = "2.2.0"
SCHEMA_VERSION = "2.2.0"
SUPPORTED_SCHEMA_VERSIONS = ("2.0.0", "2.1.0", "2.2.0")

RELATIONSHIP_SCOPE_COMPATIBILITY = "FLOW_COMPATIBILITY"
RELATIONSHIP_SCOPE_PROCEDURE = "BEARER_PROCEDURE_ITEM"
RELATIONSHIP_SCOPE_PDN = "PDN_CONTEXT"
RELATIONSHIP_SCOPE_IDENTITY = "EPS_BEARER_IDENTITY"
RELATIONSHIP_SCOPE_GENERATION = "EPS_BEARER_GENERATION"
RELATIONSHIP_SCOPE_ACCESS = "ACCESS_BEARER"
RELATIONSHIP_SCOPE_TUNNEL = "TUNNEL_GENERATION"
RELATIONSHIP_SCOPE_MEDIA = "MEDIA_OBSERVATION"
RELATIONSHIP_SCOPE_CALL = "LOGICAL_CALL_MEDIA"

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

# EPS bearer identity value domain (TS 24.007 11.2.3.1.5, TS 24.301 6.5.0/
# 9.3.2, TS 29.274 8.8). The standardized field is four bits and never carries
# a value above 15. Value 0 means no assigned EPS bearer identity; 5-15 is the
# conventional assignable range; 1-4 is the fifteen-bearer extended range and
# additionally depends on applicable UE/MME capability evidence. The extended
# capability permits 1-4 under conditions; it never creates values above 15.
EBI_DOMAIN_UNASSIGNED = "UNASSIGNED"
EBI_DOMAIN_EXTENDED_RANGE = "EXTENDED_RANGE"
EBI_DOMAIN_CONVENTIONAL = "CONVENTIONAL"
EBI_DOMAIN_INVALID = "INVALID"

EBI_CAPABILITY_SUPPORTED = "SUPPORTED"
EBI_CAPABILITY_NOT_OBSERVED = "NOT_OBSERVED"
EBI_CAPABILITY_UNSUPPORTED = "UNSUPPORTED"
EBI_CAPABILITY_CONFLICTING = "CONFLICTING"
EBI_CAPABILITY_PRODUCER_UNSUPPORTED = "PRODUCER_DOES_NOT_EXTRACT_CAPABILITY"
EBI_CAPABILITY_NOT_APPLICABLE = "NOT_APPLICABLE"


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
    relationship_scope: str,
    source: str,
    target: str,
    capture_sha256: str,
    status: str,
    proof_dimensions: dict[str, Any],
    *,
    proof_requirements: list[str] | None = None,
    candidates: list[str] | None = None,
    source_evidence_references: list[str] | None = None,
    target_evidence_references: list[str] | None = None,
    source_frames: list[int] | None = None,
    target_frames: list[int] | None = None,
    rejection_reason: str | None = None,
    lifecycle_scope: str | None = None,
    unsupported_conclusions: list[str] | None = None,
    observed_outcome: str | None = None,
    causal_attribution: str = "NOT_ESTABLISHED",
) -> dict[str, Any]:
    source_frames = sorted(
        {frame for frame in (source_frames or []) if frame is not None}
    )[:MAX_CANDIDATES]
    target_frames = sorted(
        {frame for frame in (target_frames or []) if frame is not None}
    )[:MAX_CANDIDATES]
    supporting_frames = sorted(set(source_frames) | set(target_frames))[
        :MAX_CANDIDATES
    ]
    relationship = {
        "relationship_reference": f"ims-epc-rel:{index:04d}",
        "relationship_type": relationship_type,
        "relationship_scope": relationship_scope,
        "source_entity_reference": source,
        "target_entity_reference": target,
        "capture_sha256": capture_sha256,
        "status": status,
        "proof_dimensions": proof_dimensions,
        "proof_requirements": (proof_requirements or [])[:MAX_CANDIDATES],
        "candidate_references": (candidates or [])[:MAX_CANDIDATES],
        "source_evidence_references": (source_evidence_references or [])[
            :MAX_CANDIDATES
        ],
        "target_evidence_references": (target_evidence_references or [])[
            :MAX_CANDIDATES
        ],
        "source_frames": source_frames,
        "target_frames": target_frames,
        "supporting_frames": supporting_frames,
        "rejection_reason": rejection_reason,
        "lifecycle_scope": lifecycle_scope,
        "observed_outcome": observed_outcome,
        "causal_attribution": causal_attribution,
        "unsupported_conclusions": (unsupported_conclusions or [])[:MAX_CANDIDATES],
    }
    # Bilateral source provenance is mandatory for an established relationship.
    if (
        relationship["status"] == STATUS_ESTABLISHED
        and (not source_frames or not target_frames)
    ):
        relationship["status"] = STATUS_INSUFFICIENT
        relationship["rejection_reason"] = "BILATERAL_SOURCE_FRAME_PROVENANCE_INCOMPLETE"
    return relationship


def _empty_counter() -> dict[str, int]:
    return {"produced": 0, "established": 0, "candidate": 0, "ambiguous": 0, "rejected": 0}


def _count_status(counter: dict[str, int], status: str) -> None:
    if status == STATUS_ESTABLISHED:
        counter["established"] += 1
    elif status == STATUS_CANDIDATE:
        counter["candidate"] += 1
    elif status == STATUS_AMBIGUOUS:
        counter["ambiguous"] += 1
    else:
        counter["rejected"] += 1


def _build_rx_gx_relationships(
    rx: dict[str, Any] | None,
    gx: dict[str, Any] | None,
    capture_sha256: str,
    identity_compatible: bool,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Compatibility, shared-context and ownership relationships between Rx and Gx flows.

    A unique compatible endpoint pair proves flow compatibility only. Shared
    policy context additionally requires an explicit capture-local context
    reference present on both sides; policy ownership additionally requires a
    unique Gx rule. None of these proves PCRF causation.
    """
    relationships: list[dict[str, Any]] = []
    counters = {
        "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY": _empty_counter(),
        "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT": _empty_counter(),
        "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP": _empty_counter(),
    }
    if not rx or not gx:
        return relationships, {"_families": counters}
    gx_index: dict[tuple[frozenset[str], int | None], list[dict[str, Any]]] = {}
    rule_by_install_frame: dict[int, list[str]] = {}
    for rule in _list(_dict(gx.get("rule_inventory")).get("rules")):
        if not isinstance(rule, dict):
            continue
        rule_reference = _text(rule.get("rule_reference"))
        if not rule_reference:
            continue
        for frame in _list(rule.get("install_frames")):
            if _int(frame) is not None:
                rule_by_install_frame.setdefault(int(frame), []).append(rule_reference)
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
        source_references = [
            value
            for value in (_text(flow.get("source_event_reference")),)
            if value
        ]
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
            value
            for value in (_text(item.get("flow_reference")) for item in candidates)
            if value
        ]
        target_flow = candidates[0] if candidates else None
        target_references = [
            value
            for value in (
                _text(target_flow.get("source_event_reference")) if target_flow else None,
            )
            if value
        ]
        target_frames = [
            frame
            for frame in (
                _frame_of(target_flow.get("source_event_reference")) if target_flow else None,
            )
            if frame is not None
        ]
        compatibility = _relationship(
            start_index + len(relationships),
            "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY",
            RELATIONSHIP_SCOPE_COMPATIBILITY,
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
            proof_requirements=[
                "CAPTURE_AND_KEY_DOMAIN_COMPATIBILITY",
                "ENDPOINT_PAIR_EQUALITY",
                "PROTOCOL_EQUALITY",
                "DIRECTION_COMPATIBILITY",
            ],
            candidates=candidate_references,
            source_evidence_references=source_references,
            target_evidence_references=target_references,
            source_frames=[source_frame] if source_frame else [],
            target_frames=target_frames,
            rejection_reason=reason,
            lifecycle_scope="CAPTURE_OBSERVATION_ONLY",
            unsupported_conclusions=[
                "RX_REQUEST_CAUSED_PCC_RULE",
                "SHARED_POLICY_CONTEXT",
                "PCC_RULE_ENFORCEMENT",
                "PCRF_INTERNAL_DECISION",
                "MEDIA_DELIVERY",
            ],
        )
        relationships.append(compatibility)
        counters["RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY"]["produced"] += 1
        _count_status(counters["RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY"], compatibility["status"])

        context_status: str
        context_reason: str | None
        context_candidates = candidate_references
        if status != STATUS_ESTABLISHED:
            context_status = STATUS_NOT_OBSERVED
            context_reason = "FLOW_COMPATIBILITY_NOT_ESTABLISHED"
        else:
            rx_context = _text(flow.get("policy_context_reference"))
            gx_context = _text(target_flow.get("policy_context_reference")) if target_flow else None
            if rx_context and gx_context:
                if rx_context == gx_context:
                    context_status = STATUS_ESTABLISHED
                    context_reason = None
                else:
                    context_status = STATUS_NOT_OBSERVED
                    context_reason = "CONFLICTING_POLICY_CONTEXT_REFERENCE"
            elif len(candidate_references) > 1:
                context_status = STATUS_AMBIGUOUS
                context_reason = "MULTIPLE_POLICY_CONTEXT_CANDIDATES"
            else:
                context_status = STATUS_CANDIDATE
                context_reason = "NO_SHARED_POLICY_CONTEXT_BRIDGE"
        context_relationship = _relationship(
            start_index + len(relationships),
            "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT",
            RELATIONSHIP_SCOPE_COMPATIBILITY,
            reference,
            candidate_references[0] if candidate_references else "",
            capture_sha256,
            context_status,
            {
                "flow_compatibility": status == STATUS_ESTABLISHED,
                "explicit_context_reference_present": bool(
                    _text(flow.get("policy_context_reference"))
                    and target_flow
                    and _text(target_flow.get("policy_context_reference"))
                ),
                "explicit_context_reference_equal": bool(
                    _text(flow.get("policy_context_reference"))
                    and target_flow
                    and _text(flow.get("policy_context_reference"))
                    == _text(target_flow.get("policy_context_reference"))
                ),
                "endpoint_equality_alone_sufficient": False,
            },
            proof_requirements=[
                "FLOW_COMPATIBILITY_ESTABLISHED",
                "CAPTURE_LOCAL_SHARED_POLICY_CONTEXT_REFERENCE",
            ],
            candidates=context_candidates,
            source_evidence_references=source_references,
            target_evidence_references=target_references,
            source_frames=[source_frame] if source_frame else [],
            target_frames=target_frames,
            rejection_reason=context_reason,
            lifecycle_scope="CAPTURE_OBSERVATION_ONLY",
            unsupported_conclusions=[
                "POLICY_OWNERSHIP",
                "RX_REQUEST_CAUSED_PCC_RULE",
                "PCRF_INTERNAL_DECISION",
            ],
        )
        relationships.append(context_relationship)
        counters["RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT"]["produced"] += 1
        _count_status(
            counters["RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT"],
            context_relationship["status"],
        )

        install_frame = _frame_of(target_flow.get("source_event_reference")) if target_flow else None
        rule_references = sorted(set(rule_by_install_frame.get(install_frame or -1, [])))
        if context_relationship["status"] == STATUS_ESTABLISHED and len(rule_references) == 1:
            ownership_status = STATUS_ESTABLISHED
            ownership_reason = None
        elif context_relationship["status"] == STATUS_ESTABLISHED and len(rule_references) > 1:
            ownership_status = STATUS_AMBIGUOUS
            ownership_reason = "MULTIPLE_RULES_SHARE_THE_POLICY_CONTEXT"
        else:
            ownership_status = STATUS_NOT_OBSERVED
            ownership_reason = "POLICY_CONTEXT_OWNERSHIP_NOT_ESTABLISHED"
        ownership = _relationship(
            start_index + len(relationships),
            "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP",
            RELATIONSHIP_SCOPE_COMPATIBILITY,
            reference,
            rule_references[0] if rule_references else "",
            capture_sha256,
            ownership_status,
            {
                "shared_policy_context": context_relationship["status"] == STATUS_ESTABLISHED,
                "unique_gx_rule": len(rule_references) == 1,
                "causal_attribution": "NOT_ESTABLISHED",
            },
            proof_requirements=[
                "SHARED_POLICY_CONTEXT_ESTABLISHED",
                "UNIQUE_GX_RULE_OWNERSHIP",
            ],
            candidates=rule_references,
            source_evidence_references=source_references,
            target_evidence_references=target_references,
            source_frames=[source_frame] if source_frame else [],
            target_frames=target_frames,
            rejection_reason=ownership_reason,
            lifecycle_scope="CAPTURE_OBSERVATION_ONLY",
            unsupported_conclusions=[
                "RX_REQUEST_CAUSED_PCC_RULE",
                "PCRF_INTERNAL_DECISION",
                "PCC_RULE_ENFORCEMENT",
                "MEDIA_DELIVERY",
            ],
        )
        relationships.append(ownership)
        counters["RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP"]["produced"] += 1
        _count_status(
            counters["RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP"], ownership["status"]
        )
    return relationships, {"_families": counters}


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


def _bearer_rules_by_tft(
    rules: list[dict[str, Any]],
    flows_by_install: dict[int, list[dict[str, Any]]],
    supported_filters: list[dict[str, Any]],
) -> list[tuple[dict[str, Any], int]]:
    matches: list[tuple[dict[str, Any], int]] = []
    for rule in rules:
        rule_reference = _text(rule.get("rule_reference"))
        if not rule_reference:
            continue
        rule_flow_pool: list[dict[str, Any]] = []
        for frame in _list(rule.get("install_frames")):
            if _int(frame) is not None:
                rule_flow_pool.extend(flows_by_install.get(int(frame), []))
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
    return matches


def _ebi_capability_status(item: dict[str, Any]) -> str:
    """Classify observed fifteen-bearer capability evidence without inventing it."""
    if item.get("extended_ebi_conflict") is True:
        return EBI_CAPABILITY_CONFLICTING
    declared = _text(item.get("extended_ebi_capability"))
    if declared:
        key = declared.upper()
        if key in (
            EBI_CAPABILITY_SUPPORTED,
            EBI_CAPABILITY_UNSUPPORTED,
            EBI_CAPABILITY_CONFLICTING,
            EBI_CAPABILITY_NOT_OBSERVED,
            EBI_CAPABILITY_PRODUCER_UNSUPPORTED,
        ):
            return key
    if isinstance(item.get("extended_ebi_supported"), bool):
        return (
            EBI_CAPABILITY_SUPPORTED
            if item["extended_ebi_supported"]
            else EBI_CAPABILITY_UNSUPPORTED
        )
    observed = item.get("extended_ebi_capability_observed")
    if isinstance(observed, bool):
        return EBI_CAPABILITY_SUPPORTED if observed else EBI_CAPABILITY_NOT_OBSERVED
    if _text(item.get("ebi_capability_extraction")) == "NOT_SUPPORTED":
        return EBI_CAPABILITY_PRODUCER_UNSUPPORTED
    return EBI_CAPABILITY_NOT_OBSERVED


def _transaction_is_accepted(transaction: dict[str, Any]) -> bool:
    outcome = _text(transaction.get("transaction_outcome"))
    message_status = _text(_dict(transaction.get("message_outcome")).get("status"))
    return outcome == "CONTROL_ACCEPTED_OBSERVED" or message_status in (
        "MESSAGE_ACCEPTED_OBSERVED",
        "MESSAGE_OUTCOME_ACCEPTED",
    )


def _generation_matches_response(
    lifecycle: dict[str, Any] | None,
    response_frame: int | None,
    receiving_teids: set[int],
) -> list[dict[str, Any]]:
    if not lifecycle or response_frame is None or not receiving_teids:
        return []
    matches: list[dict[str, Any]] = []
    for subject in _list(lifecycle.get("lifecycle_subjects")):
        if not isinstance(subject, dict):
            continue
        if _int(subject.get("receiving_endpoint_teid")) not in receiving_teids:
            continue
        frames = {
            _int(_dict(reference).get("frame_number"))
            for reference in _list(subject.get("evidence_refs"))
        }
        if response_frame in frames:
            matches.append(subject)
    return matches


def _build_gx_bearer_relationships(
    gx: dict[str, Any] | None,
    epc: dict[str, Any] | None,
    lifecycle: dict[str, Any] | None,
    capture_sha256: str,
    identity_compatible: bool,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Independent PCC-rule scopes: procedure item, PDN context, bearer identity, generation."""
    relationships: list[dict[str, Any]] = []
    counters = {
        "PCC_RULE_TO_BEARER_PROCEDURE_ITEM": _empty_counter(),
        "PCC_RULE_TO_PDN_CONTEXT": _empty_counter(),
        "PCC_RULE_TO_EPS_BEARER_IDENTITY": _empty_counter(),
        "PCC_RULE_TO_EPS_BEARER_GENERATION": _empty_counter(),
    }
    if not gx or not epc:
        return relationships, {"_families": counters}
    rules = [
        rule
        for rule in _list(_dict(gx.get("rule_inventory")).get("rules"))
        if isinstance(rule, dict)
    ]
    transactions: dict[str, dict[str, Any]] = {}
    linked_ebi_by_transaction: dict[str, int] = {}
    for transaction in _list(epc.get("control_transactions")):
        if not isinstance(transaction, dict):
            continue
        reference = _text(transaction.get("transaction_reference"))
        if not reference:
            continue
        transactions[reference] = transaction
        values = [
            value
            for value in (
                _reference_frame(item)
                for item in _list(transaction.get("request_top_level_ebi_references"))
            )
            if value is not None
        ]
        if values:
            linked_ebi_by_transaction[reference] = values[0]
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
    flows_by_install: dict[int, list[dict[str, Any]]] = {}
    for flow in _list(_dict(gx.get("flow_inventory")).get("flows")):
        if not isinstance(flow, dict):
            continue
        frame = _frame_of(flow.get("source_event_reference"))
        if frame is not None:
            flows_by_install.setdefault(frame, []).append(flow)
    response_items_by_transaction: dict[str, list[dict[str, Any]]] = {}
    for item in _list(epc.get("bearer_item_observations")):
        if isinstance(item, dict) and _text(item.get("side")) == "RESPONSE":
            reference = _text(item.get("transaction_reference"))
            if reference:
                response_items_by_transaction.setdefault(reference, []).append(item)

    for item in _list(epc.get("bearer_item_observations"))[:MAX_ITEMS]:
        if not isinstance(item, dict):
            continue
        item_reference = _text(item.get("item_reference"))
        transaction_reference = _text(item.get("transaction_reference"))
        if not item_reference or not transaction_reference:
            continue
        tft = _dict(item.get("tft"))
        supported_filters = [
            packet_filter
            for packet_filter in _list(tft.get("filters"))
            if isinstance(packet_filter, dict)
            and packet_filter.get("filter_status") == "SUPPORTED"
            and packet_filter.get("endpoint_reference_status") == "ESTABLISHED"
        ]
        if not supported_filters:
            continue
        transaction = transactions.get(transaction_reference, {})
        matches = _bearer_rules_by_tft(rules, flows_by_install, supported_filters)
        target_rule: dict[str, Any] | None = None
        matched_count = 0
        target = ""
        if len(matches) == 1:
            target_rule, matched_count = matches[0]
            target = _text(target_rule.get("rule_reference")) or ""
        elif len(matches) > 1:
            target = _text(matches[0][0].get("rule_reference")) or ""
        install_frames = [
            frame
            for frame in (
                _int(value)
                for value in _list(_dict(target_rule).get("install_frames"))
            )
            if frame is not None
        ]
        item_frame = _int(item.get("frame_number"))
        candidate_references = [
            value
            for value in (_text(rule.get("rule_reference")) for rule, _ in matches)
            if value
        ]
        source_references = (
            [target] if target else []
        ) + [
            value
            for value in (_text(session) for session in _list(_dict(target_rule).get("session_references")))
            if value
        ]
        target_references = [item_reference, transaction_reference]
        qos_consistency = bool(
            target_rule and _qos_compatible(rule_qos.get(target), item)
        )

        # 1. Procedure-item correspondence: TFT evidence only.
        if not identity_compatible:
            procedure_status = STATUS_INVALID_SOURCE
            procedure_reason = "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
        elif not matches:
            procedure_status = STATUS_NOT_OBSERVED
            procedure_reason = "NO_RULE_FLOW_TFT_CORRESPONDENCE"
        elif len(matches) > 1:
            procedure_status = STATUS_AMBIGUOUS
            procedure_reason = "MULTIPLE_RULE_TFT_CANDIDATES"
        else:
            procedure_status = STATUS_ESTABLISHED
            procedure_reason = None
        procedure = _relationship(
            start_index + len(relationships),
            "PCC_RULE_TO_BEARER_PROCEDURE_ITEM",
            RELATIONSHIP_SCOPE_PROCEDURE,
            target,
            item_reference,
            capture_sha256,
            procedure_status,
            {
                "capture_identity": identity_compatible,
                "tft_flow_correspondence": matched_count > 0,
                "matched_filter_count": matched_count,
                "qos_consistency_supporting": qos_consistency,
                "bearer_identity_claimed": False,
            },
            proof_requirements=[
                "CAPTURE_AND_KEY_DOMAIN_COMPATIBILITY",
                "DIRECTION_COMPATIBLE_TFT_FLOW_CORRESPONDENCE",
                "CAPTURE_LOCAL_PROCEDURE_ITEM_IDENTITY",
            ],
            candidates=candidate_references,
            source_evidence_references=source_references,
            target_evidence_references=target_references,
            source_frames=install_frames,
            target_frames=[item_frame] if item_frame else [],
            rejection_reason=procedure_reason,
            lifecycle_scope="RULE_INSTRUCTION_EPOCH_TO_BEARER_PROCEDURE_ITEM",
            observed_outcome=_text(item.get("item_outcome")),
            unsupported_conclusions=[
                "DEDICATED_BEARER_IDENTITY",
                "BEARER_GENERATION",
                "BEARER_ACCEPTANCE",
                "PCC_RULE_ENFORCEMENT",
                "USER_PLANE_DELIVERY_PROVEN",
                "ONE_RULE_REQUIRES_ONE_BEARER",
            ],
        )
        relationships.append(procedure)
        counters["PCC_RULE_TO_BEARER_PROCEDURE_ITEM"]["produced"] += 1
        _count_status(counters["PCC_RULE_TO_BEARER_PROCEDURE_ITEM"], procedure["status"])

        # 2. PDN context: Linked EBI identifies the default bearer of the PDN.
        linked_ebi = linked_ebi_by_transaction.get(transaction_reference)
        if procedure["status"] != STATUS_ESTABLISHED:
            pdn_status = STATUS_NOT_OBSERVED
            pdn_reason = "PROCEDURE_ITEM_NOT_ESTABLISHED"
        elif linked_ebi is None:
            pdn_status = STATUS_INSUFFICIENT
            pdn_reason = "LINKED_EBI_NOT_OBSERVED"
        else:
            pdn_status = STATUS_CANDIDATE
            pdn_reason = "DEFAULT_BEARER_CONTEXT_FOR_LINKED_EBI_NOT_PROVEN"
        pdn = _relationship(
            start_index + len(relationships),
            "PCC_RULE_TO_PDN_CONTEXT",
            RELATIONSHIP_SCOPE_PDN,
            target,
            item_reference,
            capture_sha256,
            pdn_status,
            {
                "linked_ebi": linked_ebi,
                "linked_ebi_is_dedicated_bearer_identity": False,
                "default_bearer_context_proven": False,
                "ue_pdn_context_proven": False,
            },
            proof_requirements=[
                "PROCEDURE_ITEM_ESTABLISHED",
                "LINKED_EBI_TO_PROVEN_DEFAULT_BEARER_CONTEXT",
            ],
            candidates=candidate_references,
            source_evidence_references=source_references,
            target_evidence_references=target_references,
            source_frames=install_frames,
            target_frames=[item_frame] if item_frame else [],
            rejection_reason=pdn_reason,
            lifecycle_scope="RULE_INSTRUCTION_EPOCH_TO_PDN_CONTEXT",
            unsupported_conclusions=[
                "LINKED_EBI_IS_ASSIGNED_DEDICATED_BEARER",
                "PDN_CONTEXT_OWNERSHIP",
            ],
        )
        relationships.append(pdn)
        counters["PCC_RULE_TO_PDN_CONTEXT"]["produced"] += 1
        _count_status(counters["PCC_RULE_TO_PDN_CONTEXT"], pdn["status"])

        # 3. Assigned dedicated bearer identity: only a valid Bearer Context EBI.
        ebi = _int(item.get("ebi"))
        capability = _ebi_capability_status(item)
        if ebi is None or ebi < 0:
            ebi_domain = EBI_DOMAIN_INVALID
        elif ebi == 0:
            ebi_domain = EBI_DOMAIN_UNASSIGNED
        elif 1 <= ebi <= 4:
            ebi_domain = EBI_DOMAIN_EXTENDED_RANGE
        elif 5 <= ebi <= 15:
            ebi_domain = EBI_DOMAIN_CONVENTIONAL
        else:
            ebi_domain = EBI_DOMAIN_INVALID
        ebi_valid = (
            isinstance(item.get("ebi_valid"), bool)
            and item.get("ebi_valid") is True
            and ebi_domain in (EBI_DOMAIN_CONVENTIONAL, EBI_DOMAIN_EXTENDED_RANGE)
        )
        identity_range_qualified = ebi_domain == EBI_DOMAIN_CONVENTIONAL or (
            ebi_domain == EBI_DOMAIN_EXTENDED_RANGE
            and capability == EBI_CAPABILITY_SUPPORTED
        )
        if not identity_compatible:
            identity_status = STATUS_INVALID_SOURCE
            identity_reason = "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
        elif ebi_domain == EBI_DOMAIN_INVALID:
            identity_status = STATUS_NOT_OBSERVED
            identity_reason = (
                "BEARER_CONTEXT_EBI_OUT_OF_ENCODED_DOMAIN"
                if ebi is not None and ebi > 15
                else "BEARER_CONTEXT_EBI_INVALID"
            )
        elif ebi_domain == EBI_DOMAIN_UNASSIGNED:
            identity_status = STATUS_NOT_OBSERVED
            identity_reason = "BEARER_CONTEXT_EBI_NOT_ASSIGNED"
        elif not ebi_valid:
            identity_status = STATUS_NOT_OBSERVED
            identity_reason = "BEARER_CONTEXT_EBI_NOT_ASSIGNED"
        elif ebi_domain == EBI_DOMAIN_EXTENDED_RANGE and capability == EBI_CAPABILITY_CONFLICTING:
            identity_status = STATUS_CONTRADICTORY
            identity_reason = "EXTENDED_EBI_CAPABILITY_CONFLICT"
        elif ebi_domain == EBI_DOMAIN_EXTENDED_RANGE and capability == EBI_CAPABILITY_UNSUPPORTED:
            identity_status = STATUS_NOT_OBSERVED
            identity_reason = "EXTENDED_EBI_CAPABILITY_UNSUPPORTED"
        elif ebi_domain == EBI_DOMAIN_EXTENDED_RANGE and capability != EBI_CAPABILITY_SUPPORTED:
            identity_status = STATUS_CANDIDATE
            identity_reason = (
                "EXTENDED_EBI_CAPABILITY_PRODUCER_UNSUPPORTED"
                if capability == EBI_CAPABILITY_PRODUCER_UNSUPPORTED
                else "EXTENDED_EBI_CAPABILITY_NOT_ESTABLISHED"
            )
        elif procedure["status"] != STATUS_ESTABLISHED:
            identity_status = STATUS_NOT_OBSERVED
            identity_reason = "PROCEDURE_ITEM_NOT_ESTABLISHED"
        elif len(matches) > 1:
            identity_status = STATUS_AMBIGUOUS
            identity_reason = "MULTIPLE_RULE_CANDIDATES"
        else:
            identity_status = STATUS_ESTABLISHED
            identity_reason = None
        bearer_identity = _relationship(
            start_index + len(relationships),
            "PCC_RULE_TO_EPS_BEARER_IDENTITY",
            RELATIONSHIP_SCOPE_IDENTITY,
            target,
            item_reference,
            capture_sha256,
            identity_status,
            {
                "bearer_context_ebi": ebi,
                "bearer_context_ebi_valid": ebi_valid,
                "ebi_value_domain": ebi_domain,
                "extended_range_capability": capability,
                "extended_range_capability_source": "UPSTREAM_ARTIFACT"
                if capability
                in (
                    EBI_CAPABILITY_SUPPORTED,
                    EBI_CAPABILITY_UNSUPPORTED,
                    EBI_CAPABILITY_CONFLICTING,
                )
                else "NOT_OBSERVED",
                "identity_range_qualified": identity_range_qualified,
                "linked_ebi_substituted": False,
                "identity_scope": "CAPTURE_LOCAL_TRANSACTION_AND_F_TEID",
            },
            proof_requirements=[
                "PROCEDURE_ITEM_ESTABLISHED",
                "VALID_BEARER_CONTEXT_EBI",
                "UNIQUE_RULE_OWNERSHIP",
            ],
            candidates=candidate_references,
            source_evidence_references=source_references,
            target_evidence_references=target_references,
            source_frames=install_frames,
            target_frames=[item_frame] if item_frame else [],
            rejection_reason=identity_reason,
            lifecycle_scope="RULE_INSTRUCTION_EPOCH_TO_ASSIGNED_BEARER_IDENTITY",
            unsupported_conclusions=[
                "BEARER_GENERATION",
                "BEARER_ACCEPTANCE",
                "GLOBALLY_UNIQUE_EBI",
            ],
        )
        relationships.append(bearer_identity)
        counters["PCC_RULE_TO_EPS_BEARER_IDENTITY"]["produced"] += 1
        _count_status(counters["PCC_RULE_TO_EPS_BEARER_IDENTITY"], bearer_identity["status"])

        # 4. Accepted bearer generation: accepted response + receiving F-TEID + generation.
        response_frame = _int(_dict(transaction.get("response")).get("frame_number"))
        response_items = response_items_by_transaction.get(transaction_reference, [])
        receiving_teids = {
            _int(teid.get("teid"))
            for response_item in response_items
            for teid in _list(response_item.get("f_teids"))
            if isinstance(teid, dict) and _int(teid.get("interface_type")) == 1
        }
        receiving_teids.discard(None)
        generation_matches = _generation_matches_response(
            lifecycle, response_frame, receiving_teids
        )
        if not identity_compatible:
            generation_status = STATUS_INVALID_SOURCE
            generation_reason = "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
        elif not _transaction_is_accepted(transaction):
            generation_status = STATUS_NOT_OBSERVED
            generation_reason = "BEARER_PROCEDURE_NOT_ACCEPTED"
        elif bearer_identity["status"] != STATUS_ESTABLISHED:
            generation_status = STATUS_NOT_OBSERVED
            generation_reason = "ASSIGNED_BEARER_IDENTITY_NOT_ESTABLISHED"
        elif not receiving_teids:
            generation_status = STATUS_NOT_OBSERVED
            generation_reason = "ACCEPTED_RESPONSE_S1U_F_TEID_NOT_OBSERVED"
        elif not generation_matches:
            generation_status = STATUS_NOT_OBSERVED
            generation_reason = "BEARER_GENERATION_NOT_ESTABLISHED"
        elif len(generation_matches) > 1:
            generation_status = STATUS_AMBIGUOUS
            generation_reason = "MULTIPLE_BEARER_GENERATIONS"
        else:
            generation_status = STATUS_ESTABLISHED
            generation_reason = None
        generation_references = sorted(
            {
                value
                for value in (
                    _text(subject.get("generation_reference"))
                    for subject in generation_matches
                )
                if value
            }
        )
        generation = _relationship(
            start_index + len(relationships),
            "PCC_RULE_TO_EPS_BEARER_GENERATION",
            RELATIONSHIP_SCOPE_GENERATION,
            target,
            generation_references[0] if generation_references else item_reference,
            capture_sha256,
            generation_status,
            {
                "procedure_accepted": _transaction_is_accepted(transaction),
                "assigned_bearer_identity": bearer_identity["status"] == STATUS_ESTABLISHED,
                "accepted_s1u_teid_observed": bool(receiving_teids),
                "accepted_generation_observed": bool(generation_matches),
            },
            proof_requirements=[
                "ACCEPTED_BEARER_RESPONSE",
                "VALID_ASSIGNED_BEARER_IDENTITY",
                "ACCEPTED_RECEIVING_F_TEID",
                "AUTHORITATIVE_BEARER_GENERATION",
            ],
            candidates=generation_references,
            source_evidence_references=source_references,
            target_evidence_references=[
                value
                for value in (
                    _text(transaction.get("transaction_reference")),
                    *generation_references,
                )
                if value
            ],
            source_frames=install_frames,
            target_frames=[
                frame
                for frame in (
                    response_frame,
                    *[
                        _int(_dict(reference).get("frame_number"))
                        for subject in generation_matches
                        for reference in _list(subject.get("evidence_refs"))
                    ],
                )
                if frame is not None
            ],
            rejection_reason=generation_reason,
            lifecycle_scope="RULE_INSTRUCTION_EPOCH_TO_BEARER_GENERATION",
            observed_outcome=_text(transaction.get("transaction_outcome")),
            unsupported_conclusions=[
                "PCC_RULE_ENFORCEMENT",
                "USER_PLANE_DELIVERY_PROVEN",
                "ONE_RULE_REQUIRES_ONE_BEARER",
            ],
        )
        relationships.append(generation)
        counters["PCC_RULE_TO_EPS_BEARER_GENERATION"]["produced"] += 1
        _count_status(counters["PCC_RULE_TO_EPS_BEARER_GENERATION"], generation["status"])
    return relationships, {"_families": counters}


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
        target_frames = [
            frame
            for frame in (
                _int(item.get("frame_number"))
                for item in candidates
                if isinstance(item, dict)
            )
            if frame is not None
        ]
        relationship = _relationship(
            start_index + len(relationships),
            "RX_MEDIA_FLOW_TO_SDP_MEDIA",
            RELATIONSHIP_SCOPE_MEDIA,
            reference,
            candidate_references[0] if candidate_references else "",
            capture_sha256,
            status,
            {
                "capture_scoped_endpoint_match": status == STATUS_ESTABLISHED,
                "direction_status": _text(flow.get("direction_status")),
                "media_ownership": "NOT_ESTABLISHED",
            },
            proof_requirements=[
                "CAPTURE_SCOPED_ENDPOINT_REFERENCE_MATCH",
                "COMMON_CAPTURE_IDENTITY",
            ],
            candidates=candidate_references,
            source_evidence_references=[
                value
                for value in (_text(flow.get("source_event_reference")),)
                if value
            ],
            target_evidence_references=[
                value
                for value in (
                    _text(item.get("message_reference"))
                    for item in candidates
                    if isinstance(item, dict)
                )
                if value
            ],
            source_frames=[
                frame
                for frame in (_int(flow.get("source_frame")),)
                if frame is not None
            ],
            target_frames=target_frames,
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
        request_frame = _int(entry.get("request_frame"))
        response_frame = _int(entry.get("response_frame"))
        relationship = _relationship(
            start_index + len(relationships),
            "EPS_BEARER_TO_CONTROL_SESSION_CONTEXT",
            RELATIONSHIP_SCOPE_ACCESS,
            transaction_reference,
            transaction_reference,
            capture_sha256,
            session_status,
            {
                "control_session_status": _text(control_session.get("status")),
                "control_to_session_link": "CONTROL_TO_SESSION" in links,
                "access_ownership": "NOT_ESTABLISHED",
            },
            proof_requirements=[
                "ACCEPTED_EPC_ATTRIBUTION_LINK",
                "BILATERAL_CONTROL_PROCEDURE_FRAMES",
            ],
            source_evidence_references=[transaction_reference],
            target_evidence_references=[
                value
                for value in (_text(control_session.get("session_context_reference")),)
                if value
            ],
            source_frames=[request_frame] if request_frame else [],
            target_frames=[response_frame] if response_frame else [],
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
                RELATIONSHIP_SCOPE_ACCESS,
                transaction_reference,
                transaction_reference,
                capture_sha256,
                erab_status,
                {
                    "control_to_erab_link": "CONTROL_TO_ERAB" in links,
                    "s1ap_access_status": _text(_dict(entry.get("s1ap_access")).get("status")),
                },
                proof_requirements=[
                    "ACCEPTED_EPC_ATTRIBUTION_LINK",
                    "BILATERAL_CONTROL_PROCEDURE_FRAMES",
                ],
                source_evidence_references=[transaction_reference],
                target_evidence_references=[transaction_reference],
                source_frames=[request_frame] if request_frame else [],
                target_frames=[response_frame] if response_frame else [],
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
                RELATIONSHIP_SCOPE_ACCESS,
                transaction_reference,
                transaction_reference,
                capture_sha256,
                nas_status,
                {
                    "nas_to_s1ap_link": "NAS_TO_S1AP" in links,
                    "nas_access_status": _text(_dict(entry.get("nas_access")).get("status")),
                },
                proof_requirements=[
                    "ACCEPTED_EPC_ATTRIBUTION_LINK",
                    "BILATERAL_CONTROL_PROCEDURE_FRAMES",
                ],
                source_evidence_references=[transaction_reference],
                target_evidence_references=[transaction_reference],
                source_frames=[request_frame] if request_frame else [],
                target_frames=[response_frame] if response_frame else [],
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
    counters = _empty_counter()
    if not epc or not lifecycle:
        return relationships, counters
    subjects = [
        item
        for item in _list(lifecycle.get("lifecycle_subjects"))
        if isinstance(item, dict)
    ]
    if not subjects:
        return relationships, counters
    response_items: dict[str, list[dict[str, Any]]] = {}
    for item in _list(epc.get("bearer_item_observations")):
        if isinstance(item, dict) and _text(item.get("side")) == "RESPONSE":
            reference = _text(item.get("transaction_reference"))
            if reference:
                response_items.setdefault(reference, []).append(item)
    for transaction in _list(epc.get("control_transactions"))[:MAX_ITEMS]:
        if not isinstance(transaction, dict):
            continue
        reference = _text(transaction.get("transaction_reference"))
        if not reference:
            continue
        counters["produced"] += 1
        request_frame = _int(_dict(transaction.get("request")).get("frame_number"))
        response_frame = _int(_dict(transaction.get("response")).get("frame_number"))
        accepted = _transaction_is_accepted(transaction)
        receiving_teids = {
            _int(teid.get("teid"))
            for response_item in response_items.get(reference, [])
            for teid in _list(response_item.get("f_teids"))
            if isinstance(teid, dict) and _int(teid.get("interface_type")) == 1
        }
        receiving_teids.discard(None)
        matches = _generation_matches_response(
            lifecycle, response_frame, receiving_teids
        )
        candidate_references = sorted(
            {
                value
                for value in (
                    _text(subject.get("generation_reference"))
                    for subject in matches
                )
                if value
            }
        )
        if not identity_compatible:
            status = STATUS_INVALID_SOURCE
            reason = "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
        elif not accepted:
            status = STATUS_NOT_OBSERVED
            reason = "BEARER_PROCEDURE_NOT_ACCEPTED"
        elif not receiving_teids:
            status = STATUS_NOT_OBSERVED
            reason = "ACCEPTED_RESPONSE_S1U_F_TEID_NOT_OBSERVED"
        elif len(candidate_references) == 1:
            status = STATUS_ESTABLISHED
            reason = None
        elif len(candidate_references) > 1:
            status = STATUS_AMBIGUOUS
            reason = "MULTIPLE_GENERATIONS_SHARE_THE_ACCEPTED_RESPONSE"
        else:
            status = STATUS_NOT_OBSERVED
            reason = "BEARER_GENERATION_NOT_ESTABLISHED"
        target_frames = [
            frame
            for frame in (
                response_frame,
                *[
                    _int(_dict(evidence).get("frame_number"))
                    for subject in matches
                    for evidence in _list(subject.get("evidence_refs"))
                ],
            )
            if frame is not None
        ]
        relationships.append(
            _relationship(
                start_index + len(relationships),
                "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION",
                RELATIONSHIP_SCOPE_TUNNEL,
                reference,
                candidate_references[0] if candidate_references else "",
                capture_sha256,
                status,
                {
                    "procedure_accepted": accepted,
                    "accepted_s1u_teid_observed": bool(receiving_teids),
                    "generation_observed": bool(candidate_references),
                    "generation_identity_basis": "ACCEPTED_RESPONSE_F_TEID_GENERATION",
                    "user_plane_delivery": "NOT_ESTABLISHED",
                },
                proof_requirements=[
                    "ACCEPTED_BEARER_RESPONSE",
                    "ACCEPTED_S1U_F_TEID",
                    "AUTHORITATIVE_GENERATION",
                ],
                candidates=candidate_references,
                source_evidence_references=[reference],
                target_evidence_references=candidate_references,
                source_frames=[request_frame] if request_frame else [],
                target_frames=target_frames,
                rejection_reason=reason,
                lifecycle_scope="BEARER_PROCEDURE_TO_TUNNEL_GENERATION",
                observed_outcome=_text(transaction.get("transaction_outcome")),
                unsupported_conclusions=[
                    "TUNNEL_ESTABLISHED",
                    "TUNNEL_RELEASED",
                    "USER_PLANE_DELIVERY_PROVEN",
                ],
            )
        )
        _count_status(counters, relationships[-1]["status"])
    return relationships, counters


def _build_generation_rtp_relationships(
    lifecycle: dict[str, Any] | None,
    s1u: dict[str, Any] | None,
    gtpu_streams: dict[str, Any] | None,
    rtp: dict[str, Any] | None,
    capture_sha256: str,
    identity_compatible: bool,
    start_index: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Generation-scoped tunnel to accepted RTP source-stream ownership.

    A positive relationship requires a decoder-proven inner UDP flow and a unique
    accepted RTP source stream in the same capture/key domain. An S1-U stream
    name, UDP presence or a shared port alone is never sufficient.
    """
    relationships: list[dict[str, Any]] = []
    counters = _empty_counter()
    if not lifecycle:
        return relationships, counters
    scoped_observations = [
        item
        for item in _list(lifecycle.get("generation_scoped_s1u_observations"))
        if isinstance(item, dict)
    ]
    if not scoped_observations:
        return relationships, counters
    s1u_by_reference = {
        _text(stream.get("stream_reference")): stream
        for stream in _list(_dict(s1u).get("stream_observations"))
        if isinstance(stream, dict) and _text(stream.get("stream_reference"))
    }
    gtpu_by_tuple: dict[tuple[Any, Any, Any], dict[str, Any]] = {}
    for stream in _list(_dict(gtpu_streams).get("streams")):
        if not isinstance(stream, dict):
            continue
        key = (
            stream.get("outer_source"),
            stream.get("outer_destination"),
            _int(stream.get("teid")),
        )
        gtpu_by_tuple[key] = stream
    rtp_streams = [
        stream
        for stream in _list(_dict(rtp).get("source_streams"))
        if isinstance(stream, dict) and _text(stream.get("source_stream_reference"))
    ]
    if not rtp_streams:
        return relationships, counters

    for observation in scoped_observations[:MAX_ITEMS]:
        stream_reference = _text(observation.get("source_stream_reference"))
        generation_reference = _text(observation.get("generation_reference"))
        if not stream_reference or not generation_reference:
            continue
        counters["produced"] += 1
        s1u_stream = s1u_by_reference.get(stream_reference)
        gtpu_stream = None
        if s1u_stream:
            gtpu_stream = gtpu_by_tuple.get(
                (
                    s1u_stream.get("outer_source"),
                    s1u_stream.get("outer_destination"),
                    _int(s1u_stream.get("teid")),
                )
            )
        inner_flows = [
            flow
            for flow in _list(_dict(gtpu_stream).get("inner_flow_observations"))
            if isinstance(flow, dict)
            and _int(flow.get("protocol")) == 17
            and _endpoint(flow.get("source_endpoint_reference"))
            and _endpoint(flow.get("destination_endpoint_reference"))
        ]
        candidates: list[dict[str, Any]] = []
        for flow in inner_flows:
            flow_pair = frozenset(
                (
                    _endpoint(flow.get("source_endpoint_reference")),
                    _endpoint(flow.get("destination_endpoint_reference")),
                )
            )
            for stream in rtp_streams:
                stream_endpoints = frozenset(
                    value
                    for value in (
                        *[
                            _endpoint(item)
                            for item in _list(stream.get("source_endpoint_references"))
                        ],
                        *[
                            _endpoint(item)
                            for item in _list(stream.get("destination_endpoint_references"))
                        ],
                    )
                    if value
                )
                if len(stream_endpoints) == 2 and stream_endpoints == flow_pair:
                    candidates.append(stream)
        unique_candidates = {
            _text(stream.get("source_stream_reference")): stream
            for stream in candidates
            if _text(stream.get("source_stream_reference"))
        }
        obs_first = _int(observation.get("first_observed_frame"))
        obs_last = _int(observation.get("last_observed_frame"))
        source_frames = [
            frame for frame in (obs_first, obs_last) if frame is not None
        ]
        target_frames: list[int] = []
        for stream in unique_candidates.values():
            for key in ("first_frame_number", "last_frame_number"):
                frame = _int(stream.get(key))
                if frame is not None:
                    target_frames.append(frame)
        for flow in inner_flows:
            for key in ("first_frame", "last_frame"):
                frame = _int(flow.get(key))
                if frame is not None:
                    target_frames.append(frame)
        target_frames = sorted(set(target_frames))
        temporal_compatible = False
        if obs_first is not None and obs_last is not None and target_frames:
            rtp_first = min(target_frames)
            rtp_last = max(target_frames)
            temporal_compatible = rtp_first <= obs_last and rtp_last >= obs_first
        if not identity_compatible:
            status = STATUS_INVALID_SOURCE
            reason = "CAPTURE_OR_KEY_DOMAIN_INCOMPATIBLE"
        elif not inner_flows:
            status = STATUS_NOT_OBSERVED
            reason = "DECODER_PROVEN_INNER_FLOW_NOT_OBSERVED"
        elif not unique_candidates:
            status = STATUS_NOT_OBSERVED
            reason = "RTP_OUTSIDE_PROVEN_TUNNEL"
        elif len(unique_candidates) > 1:
            status = STATUS_AMBIGUOUS
            reason = "MULTIPLE_ACCEPTED_RTP_STREAMS"
        elif not temporal_compatible:
            status = STATUS_CANDIDATE
            reason = "TUNNEL_AND_RTP_OBSERVATION_WINDOWS_NOT_COMPATIBLE"
        else:
            status = STATUS_ESTABLISHED
            reason = None
        candidate_references = sorted(unique_candidates)
        relationships.append(
            _relationship(
                start_index + len(relationships),
                "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM",
                RELATIONSHIP_SCOPE_MEDIA,
                generation_reference,
                candidate_references[0] if candidate_references else "",
                capture_sha256,
                status,
                {
                    "generation_scoped_user_plane_observed": True,
                    "decoder_proven_inner_flow": bool(inner_flows),
                    "inner_flow_protocol": 17 if inner_flows else None,
                    "rtp_stream_identity_match": len(unique_candidates) == 1,
                    "temporal_compatibility": temporal_compatible,
                    "tunnel_path_reference": _text(
                        _dict(gtpu_stream).get("tunnel_path_reference")
                    ),
                },
                proof_requirements=[
                    "CAPTURE_AND_KEY_DOMAIN_COMPATIBILITY",
                    "GENERATION_SCOPED_S1U_OBSERVATION",
                    "DECODER_PROVEN_INNER_UDP_FLOW",
                    "UNIQUE_ACCEPTED_RTP_SOURCE_STREAM",
                    "COMPATIBLE_OBSERVATION_WINDOW",
                ],
                candidates=candidate_references,
                source_evidence_references=[stream_reference, generation_reference],
                target_evidence_references=candidate_references,
                source_frames=source_frames,
                target_frames=target_frames,
                rejection_reason=reason,
                lifecycle_scope="TUNNEL_GENERATION_TO_MEDIA_OBSERVATION",
                unsupported_conclusions=[
                    "RTP_DELIVERY",
                    "TWO_WAY_AUDIO",
                    "IMS_CALL_SUCCESS",
                    "MOS",
                ],
            )
        )
        _count_status(counters, relationships[-1]["status"])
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
            source_frames = [
                parsed
                for parsed in (
                    _reference_frame(item)
                    for item in (
                        _list(call.get("member_ims_attempt_references"))
                        + _list(call.get("dialog_branch_references"))
                    )
                )
                if parsed is not None
            ]
            relationships.append(
                _relationship(
                    start_index + len(relationships),
                    "IMS_LOGICAL_CALL_TO_SDP_MEDIA",
                    RELATIONSHIP_SCOPE_CALL,
                    call_reference,
                    f"sdp-media:{capture}:{frame}.{media_index}",
                    capture_sha256,
                    relationship_status,
                    {
                        "accepted_media_section": True,
                        "logical_call_ownership_status": ownership,
                        "dialog_ownership": bool(_list(call.get("dialog_branch_references"))),
                    },
                    proof_requirements=[
                        "ACCEPTED_LOGICAL_CALL_MEDIA_OWNERSHIP",
                        "BILATERAL_CALL_AND_SDP_FRAMES",
                    ],
                    source_evidence_references=[
                        value
                        for value in (
                            *[
                                _text(item)
                                for item in _list(call.get("member_ims_attempt_references"))
                            ],
                            *[
                                _text(item)
                                for item in _list(call.get("dialog_branch_references"))
                            ],
                        )
                        if value
                    ],
                    target_evidence_references=[message_reference],
                    source_frames=source_frames,
                    target_frames=[frame],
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


def classify_observed_outcome(
    outcome: str | None, result: dict[str, Any] | None = None
) -> str:
    """Classify a producer result without turning absence into a negative outcome."""
    result = _dict(result)
    status = _text(result.get("status"))
    codes = [
        value
        for value in (
            *[ _int(code) for code in _list(result.get("base_result_codes")) ],
            *[ _int(code) for code in _list(result.get("experimental_result_codes")) ],
        )
        if value is not None
    ]
    value = outcome or ""
    if status == "MISSING" or value in (
        "ABORT_RESULT_NOT_OBSERVED",
        "REQUEST_WITHOUT_OBSERVED_ANSWER",
        "ANSWER_NOT_OBSERVED",
    ):
        return "MISSING_OBSERVATION"
    if codes and any(code == 3006 for code in codes):
        # DIAMETER_REDIRECT_INDICATION is not a rejection; the answer asks the
        # peer to retry at another agent.
        return "OBSERVED_REDIRECT_INDICATION"
    if codes and any(1000 <= code < 2000 for code in codes):
        return "OBSERVED_CHALLENGE_OUTCOME"
    if codes and any(3000 <= code < 6000 and code != 3006 for code in codes):
        return "OBSERVED_NEGATIVE_OUTCOME"
    if any(token in value for token in ("REJECTED", "ERROR", "FAILURE")):
        return "OBSERVED_NEGATIVE_OUTCOME"
    if codes and all(2000 <= code < 3000 for code in codes):
        return "OBSERVED_SUCCESS"
    if "SUCCESS" in value:
        return "OBSERVED_SUCCESS"
    if codes and all(not (0 <= code < 6000) for code in codes):
        return "OBSERVED_UNKNOWN_RESULT_CODE"
    return "OBSERVED_UNRESOLVED_OUTCOME"


def _boundary(
    name: str,
    stage_status: str | None,
    observed: list[str],
    negative: list[str],
    missing: list[str],
    next_checks: list[str],
    *,
    unresolved: list[str] | None = None,
    redirect: list[str] | None = None,
    challenge: list[str] | None = None,
    unknown_result: list[str] | None = None,
    source_frames: list[int] | None = None,
    relationship_references: list[str] | None = None,
    competing: list[str] | None = None,
    unsupported: list[str] | None = None,
) -> dict[str, Any]:
    unresolved = unresolved or []
    redirect = redirect or []
    challenge = challenge or []
    unknown_result = unknown_result or []
    if negative:
        classification = "OBSERVED_NEGATIVE_OUTCOME"
    elif redirect:
        classification = "OBSERVED_REDIRECT_INDICATION"
    elif challenge:
        classification = "OBSERVED_CHALLENGE_OUTCOME"
    elif unknown_result:
        classification = "OBSERVED_UNKNOWN_RESULT_CODE"
    elif unresolved:
        classification = "OBSERVED_UNRESOLVED_OUTCOME"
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
        "redirect_evidence": redirect[:MAX_CANDIDATES],
        "challenge_evidence": challenge[:MAX_CANDIDATES],
        "unknown_result_evidence": unknown_result[:MAX_CANDIDATES],
        "unresolved_outcome": unresolved[:MAX_CANDIDATES],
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
        if item["relationship_type"] == "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY"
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
    missing_rx: list[str] = []
    unresolved_rx: list[str] = []
    redirect_rx: list[str] = []
    challenge_rx: list[str] = []
    unknown_rx: list[str] = []
    if rx:
        for observation in _list(rx.get("observations")):
            if not isinstance(observation, dict):
                continue
            outcome = _text(observation.get("procedure_outcome"))
            classification = classify_observed_outcome(
                outcome, _dict(observation.get("result"))
            )
            label = outcome or "UNKNOWN_OUTCOME"
            if classification == "OBSERVED_SUCCESS":
                observed_rx.append(label)
            elif classification == "OBSERVED_NEGATIVE_OUTCOME":
                negative_rx.append(label)
            elif classification == "OBSERVED_REDIRECT_INDICATION":
                redirect_rx.append(label)
            elif classification == "OBSERVED_CHALLENGE_OUTCOME":
                challenge_rx.append(label)
            elif classification == "OBSERVED_UNKNOWN_RESULT_CODE":
                unknown_rx.append(label)
            elif classification == "MISSING_OBSERVATION":
                missing_rx.append(label)
            else:
                unresolved_rx.append(label)
    boundaries.append(
        _boundary(
            "RX_AUTHORIZATION",
            "COMPLETED" if rx else "NOT_OBSERVED",
            sorted(set(observed_rx)),
            sorted(set(negative_rx)),
            sorted(set(missing_rx)) if rx else ["RX_EVIDENCE_NOT_OBSERVED"],
            ["Provide a capture that exposes the Rx AAR/AAA exchange."],
            unresolved=sorted(set(unresolved_rx)),
            redirect=sorted(set(redirect_rx)),
            challenge=sorted(set(challenge_rx)),
            unknown_result=sorted(set(unknown_rx)),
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
            relationship_references=refs_of("RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY")
            + refs_of("RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT")
            + refs_of("RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP")
            + refs_of("PCC_RULE_TO_BEARER_PROCEDURE_ITEM"),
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
    bearer_unresolved: list[str] = []
    bearer_frames: list[int] = []
    if dedicated:
        for transaction in _list(dedicated.get("control_transactions")):
            if not isinstance(transaction, dict):
                continue
            outcome = _text(transaction.get("transaction_outcome"))
            cause = _dict(_dict(transaction.get("message_outcome")).get("cause"))
            label = outcome or "UNKNOWN_OUTCOME"
            if cause.get("cause_code") is not None:
                label = (
                    f"{label}:{cause.get('cause_code')}:"
                    f"{_text(cause.get('cause_name')) or 'UNNAMED_CAUSE'}"
                )
            # An explicitly observed non-zero GTPv2-C cause is a protocol-level
            # failure outcome even when downstream ownership remains unresolved.
            if cause.get("cause_code") not in (None, 0):
                bearer_negative.append(label)
            elif outcome == "CONTROL_REJECTED_OBSERVED":
                bearer_negative.append(label)
            elif outcome == "CONTROL_OUTCOME_UNRESOLVED":
                bearer_unresolved.append(label)
            elif outcome and outcome != "CONTROL_ACCEPTED_OBSERVED":
                bearer_unresolved.append(label)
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
            unresolved=sorted(set(bearer_unresolved)),
            relationship_references=refs_of("PCC_RULE_TO_BEARER_PROCEDURE_ITEM")
            + refs_of("PCC_RULE_TO_PDN_CONTEXT")
            + refs_of("PCC_RULE_TO_EPS_BEARER_IDENTITY")
            + refs_of("PCC_RULE_TO_EPS_BEARER_GENERATION")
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


END_TO_END_REQUIRED_FAMILIES = (
    "IMS_LOGICAL_CALL_TO_SDP_MEDIA",
    "RX_MEDIA_FLOW_TO_SDP_MEDIA",
    "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY",
    "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT",
    "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP",
    "PCC_RULE_TO_BEARER_PROCEDURE_ITEM",
    "PCC_RULE_TO_PDN_CONTEXT",
    "PCC_RULE_TO_EPS_BEARER_IDENTITY",
    "PCC_RULE_TO_EPS_BEARER_GENERATION",
    "EPS_BEARER_TO_ERAB",
    "ERAB_TO_NAS_EPS_BEARER",
    "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION",
    "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM",
)

POLICY_CLAIM_FAMILIES = ("PCC_RULE_TO_BEARER_PROCEDURE_ITEM",)

FRAME_VALUE_KEYS = (
    "frame_number",
    "frame",
    "request_frame",
    "response_frame",
    "first_frame",
    "last_frame",
    "first_frame_number",
    "last_frame_number",
    "first_observed_frame",
    "last_observed_frame",
    "start_frame",
    "end_frame",
)

FRAME_LIST_KEYS = (
    "install_frames",
    "remove_frames",
    "evidence_frames",
    "frames",
    "g_pdu_frames",
    "end_marker_frames",
    "error_indication_refs",
)


def _provenance_index(
    documents: dict[str, Any], entities: list[dict[str, Any]]
) -> tuple[set[int], set[str]]:
    """Collect resolvable frame numbers and reference strings from accepted input."""
    frames: set[int] = set()
    references: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key in FRAME_VALUE_KEYS:
                    number = _int(item)
                    if number is not None:
                        frames.add(number)
                elif key in FRAME_LIST_KEYS:
                    for entry in _list(item):
                        number = _int(entry)
                        if number is not None:
                            frames.add(number)
                elif key == "evidence_refs":
                    for reference in _list(item):
                        if isinstance(reference, dict):
                            number = _int(reference.get("frame_number"))
                            if number is not None:
                                frames.add(number)
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str):
            # Accepted reference tokens are single tokens; free-text prose is not
            # promoted to a resolvable evidence reference.
            if 1 <= len(value) <= 512 and " " not in value:
                references.add(value)

    for document in documents.values():
        walk(document)
    for entity in entities:
        reference = _text(entity.get("entity_reference"))
        if reference:
            references.add(reference)
    return frames, references


def _apply_provenance_resolution(
    relationships: list[dict[str, Any]],
    frames: set[int],
    references: set[str],
) -> None:
    """Require every established evidence reference to resolve to accepted input."""
    for relationship in relationships:
        evidence_references = [
            value
            for value in (
                *(_list(relationship.get("source_evidence_references"))),
                *(_list(relationship.get("target_evidence_references"))),
            )
            if isinstance(value, str) and value
        ]
        frame_values = [
            value
            for value in (
                *(_list(relationship.get("source_frames"))),
                *(_list(relationship.get("target_frames"))),
            )
            if _int(value) is not None
        ]
        unresolved_references = sorted(
            {
                reference
                for reference in evidence_references
                if reference not in references
                and _reference_frame(reference) not in frames
            }
        )
        resolvable_frames = {
            _reference_frame(reference)
            for reference in evidence_references
            if reference in references
        }
        unresolved_frames = sorted(
            {
                int(frame)
                for frame in frame_values
                if int(frame) not in frames and int(frame) not in resolvable_frames
            }
        )
        if unresolved_references or unresolved_frames:
            resolution = "UNRESOLVED"
        elif evidence_references or frame_values:
            resolution = "RESOLVED"
        else:
            resolution = "NOT_APPLICABLE"
        relationship["provenance_resolution"] = {
            "status": resolution,
            "resolved_frame_count": len(
                [frame for frame in frame_values if int(frame) in frames]
            ),
            "unresolved_frames": unresolved_frames[:MAX_CANDIDATES],
            "unresolved_references": unresolved_references[:MAX_CANDIDATES],
            "resolution_source": "ACCEPTED_UPSTREAM_ARTIFACTS",
        }
        if relationship["status"] == STATUS_ESTABLISHED and resolution == "UNRESOLVED":
            relationship["status"] = STATUS_INSUFFICIENT
            relationship["rejection_reason"] = "PROVENANCE_REFERENCE_UNRESOLVED"


AGGREGATE_FAMILIES = {
    "BEARER_ACCESS_ATTRIBUTION": {
        "EPS_BEARER_TO_CONTROL_SESSION_CONTEXT",
        "EPS_BEARER_TO_ERAB",
        "ERAB_TO_NAS_EPS_BEARER",
    }
}


def _recompute_family_counts(
    relationships: list[dict[str, Any]], family_counters: dict[str, dict[str, int]]
) -> None:
    for counters in family_counters.values():
        for key in ("established", "candidate", "ambiguous", "rejected"):
            counters[key] = 0
    for relationship in relationships:
        counters = family_counters.get(relationship["relationship_type"])
        if counters is not None:
            _count_status(counters, relationship["status"])
        for family, members in AGGREGATE_FAMILIES.items():
            if relationship["relationship_type"] in members:
                aggregate = family_counters.get(family)
                if aggregate is not None:
                    _count_status(aggregate, relationship["status"])


def _entity_components(
    relationships: list[dict[str, Any]],
    entities: list[dict[str, Any]],
) -> tuple[list[set[str]], dict[str, set[str]], list[str]]:
    """Build connected entity components over established edges and safe bridges."""
    links: dict[str, set[str]] = {}
    nodes: set[str] = set()
    for relationship in relationships:
        if relationship["status"] != STATUS_ESTABLISHED:
            continue
        source = relationship["source_entity_reference"]
        target = relationship["target_entity_reference"]
        if not source or not target:
            continue
        links.setdefault(source, set()).add(target)
        links.setdefault(target, set()).add(source)
        nodes.update((source, target))
    bridges: list[str] = []
    for entity in entities:
        if entity.get("entity_type") != "EPS_BEARER_ITEM":
            continue
        item = entity.get("entity_reference")
        transaction = _text(entity.get("transaction_reference"))
        if item and transaction:
            links.setdefault(item, set()).add(transaction)
            links.setdefault(transaction, set()).add(item)
            nodes.update((item, transaction))
            bridges.append("EPS_BEARER_ITEM->EPC_BEARER_PROCEDURE")
    seen: set[str] = set()
    components: list[set[str]] = []
    for node in sorted(nodes):
        if node in seen:
            continue
        stack = [node]
        component: set[str] = set()
        while stack:
            current = stack.pop()
            if current in component:
                continue
            component.add(current)
            seen.add(current)
            stack.extend(links.get(current, ()))
        components.append(component)
    return components, links, sorted(set(bridges))


def _connected_witness(
    relationships: list[dict[str, Any]],
    entities: list[dict[str, Any]],
    required_families: tuple[str, ...],
    entity_references: set[str],
    anchor: str | None = None,
) -> dict[str, Any]:
    components, _links, bridges = _entity_components(relationships, entities)
    established = [
        item for item in relationships if item["status"] == STATUS_ESTABLISHED
    ]
    if entity_references:
        components = [
            component
            for component in components
            if component & entity_references
        ]
    if anchor:
        anchored = [component for component in components if anchor in component]
        if anchored:
            components = anchored
    best_component: set[str] = set()
    best_satisfied: set[str] = set()
    for component in components:
        satisfied = {
            item["relationship_type"]
            for item in established
            if item["relationship_type"] in required_families
            and item["source_entity_reference"] in component
            and item["target_entity_reference"] in component
        }
        if len(satisfied) > len(best_satisfied):
            best_satisfied = satisfied
            best_component = component
    missing = [family for family in required_families if family not in best_satisfied]
    if best_component and not missing:
        status = "CONNECTED_COMPLETE"
    elif best_component:
        status = "DISCONNECTED_PARTIAL"
    else:
        status = "NO_ESTABLISHED_WITNESS"
    witness_edges = [
        item["relationship_reference"]
        for item in established
        if item["source_entity_reference"] in best_component
        and item["target_entity_reference"] in best_component
    ]
    return {
        "witness_status": status,
        "witness_component_entities": sorted(best_component)[:MAX_ENTITIES],
        "witness_relationship_references": witness_edges[:MAX_CANDIDATES],
        "witness_satisfied_families": sorted(best_satisfied),
        "witness_missing_families": missing,
        "component_count": len(components),
        "implicit_entity_bridges": bridges,
    }


SEMANTIC_FAMILY_ENDPOINTS = {
    "IMS_LOGICAL_CALL_TO_SDP_MEDIA": ("IMS_LOGICAL_CALL", "SDP_MEDIA_SECTION"),
    "RX_MEDIA_FLOW_TO_SDP_MEDIA": ("RX_MEDIA_FLOW", "SDP_MEDIA_SECTION"),
    "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY": ("RX_MEDIA_FLOW", "GX_RULE_FLOW"),
    "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT": ("RX_MEDIA_FLOW", "GX_RULE_FLOW"),
    "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP": ("RX_MEDIA_FLOW", "GX_PCC_RULE"),
    "PCC_RULE_TO_BEARER_PROCEDURE_ITEM": ("GX_PCC_RULE", "EPS_BEARER_ITEM"),
    "PCC_RULE_TO_PDN_CONTEXT": ("GX_PCC_RULE", "EPS_BEARER_ITEM"),
    "PCC_RULE_TO_EPS_BEARER_IDENTITY": ("GX_PCC_RULE", "EPS_BEARER_ITEM"),
    "PCC_RULE_TO_EPS_BEARER_GENERATION": ("GX_PCC_RULE", "GTP_U_TUNNEL_GENERATION"),
    "EPS_BEARER_TO_CONTROL_SESSION_CONTEXT": (
        "EPC_BEARER_PROCEDURE",
        "EPC_BEARER_PROCEDURE",
    ),
    "EPS_BEARER_TO_ERAB": ("EPC_BEARER_PROCEDURE", "EPC_BEARER_PROCEDURE"),
    "ERAB_TO_NAS_EPS_BEARER": ("EPC_BEARER_PROCEDURE", "EPC_BEARER_PROCEDURE"),
    "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION": (
        "EPC_BEARER_PROCEDURE",
        "GTP_U_TUNNEL_GENERATION",
    ),
    "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM": (
        "GTP_U_TUNNEL_GENERATION",
        "RTP_SOURCE_STREAM",
    ),
}

END_TO_END_SINGLETON_TYPES = (
    "IMS_LOGICAL_CALL",
    "SDP_MEDIA_SECTION",
    "RX_MEDIA_FLOW",
    "GX_RULE_FLOW",
    "GX_PCC_RULE",
    "EPS_BEARER_ITEM",
    "GTP_U_TUNNEL_GENERATION",
    "RTP_SOURCE_STREAM",
    "EPC_BEARER_PROCEDURE",
)


def _semantic_witness(
    relationships: list[dict[str, Any]],
    entities: list[dict[str, Any]],
    required_families: tuple[str, ...],
    anchor: str,
    claim_kind: str,
) -> dict[str, Any]:
    """Validate a claim-specific witness, not merely an undirected component."""
    entity_types = {
        _text(entity.get("entity_reference")): _text(entity.get("entity_type"))
        for entity in entities
        if _text(entity.get("entity_reference"))
    }
    component_witness = _connected_witness(
        relationships, entities, required_families, set(), anchor
    )
    component = set(component_witness["witness_component_entities"])
    established = [
        item
        for item in relationships
        if item.get("status") == STATUS_ESTABLISHED
        and item.get("source_entity_reference") in component
        and item.get("target_entity_reference") in component
    ]
    checks: list[dict[str, Any]] = []

    def check(check_id: str, ok: bool, detail: str) -> None:
        checks.append({"id": check_id, "status": "PASS" if ok else "FAIL", "detail": detail})

    root_type = entity_types.get(anchor)
    expected_root = "IMS_LOGICAL_CALL" if claim_kind == "END_TO_END" else "GX_PCC_RULE"
    check(
        "BUSINESS_ROOT",
        root_type == expected_root,
        f"root={anchor} type={root_type} expected={expected_root}",
    )

    missing_families: list[str] = []
    for family in required_families:
        expected = SEMANTIC_FAMILY_ENDPOINTS.get(family)
        candidates = [
            item
            for item in established
            if item.get("relationship_type") == family
            and (
                expected is None
                or (
                    entity_types.get(item.get("source_entity_reference")) == expected[0]
                    and entity_types.get(item.get("target_entity_reference")) == expected[1]
                )
            )
        ]
        if not candidates:
            missing_families.append(family)
    check(
        "FAMILY_TYPE_DIRECTION",
        not missing_families,
        "missing or wrong-type: " + ", ".join(missing_families) if missing_families else "all required families match type and direction",
    )

    singleton_types = (
        END_TO_END_SINGLETON_TYPES if claim_kind == "END_TO_END" else ("GX_PCC_RULE",)
    )
    duplicate_types = []
    for entity_type in singleton_types:
        count = sum(1 for item in component if entity_types.get(item) == entity_type)
        if count > 1:
            duplicate_types.append(f"{entity_type}={count}")
    check(
        "SHARED_ENTITY_UNIQUENESS",
        not duplicate_types,
        "duplicates: " + ", ".join(duplicate_types) if duplicate_types else "single owner per critical type",
    )

    component_relationships = [
        item
        for item in relationships
        if item.get("source_entity_reference") in component
        and item.get("target_entity_reference") in component
    ]
    unresolved = [
        item.get("relationship_reference")
        for item in established
        if _dict(item.get("provenance_resolution")).get("status") != "RESOLVED"
    ]
    check(
        "BILATERAL_PROVENANCE",
        not unresolved,
        "unresolved provenance: " + ", ".join(str(item) for item in unresolved)
        if unresolved
        else "all witness edges resolved",
    )
    contradictory = [
        item
        for item in component_relationships
        if item.get("status") == STATUS_CONTRADICTORY
    ]
    check(
        "NO_CONTRADICTION",
        not contradictory,
        "contradictory witness evidence present" if contradictory else "no contradiction",
    )
    identity_domains = {
        item.get("capture_sha256")
        for item in established
        if item.get("capture_sha256")
    }
    check(
        "IDENTITY_DOMAIN",
        len(identity_domains) <= 1,
        "multiple capture identity domains: " + ", ".join(sorted(identity_domains))
        if len(identity_domains) > 1
        else "one capture identity domain",
    )

    if claim_kind == "END_TO_END":
        sdp_edges = [
            item
            for item in established
            if item.get("relationship_type") == "IMS_LOGICAL_CALL_TO_SDP_MEDIA"
        ]
        media_targets: dict[str, set[str]] = {}
        for item in sdp_edges:
            media_targets.setdefault(item.get("target_entity_reference"), set()).add(
                item.get("source_entity_reference")
            )
        shared_media = [key for key, owners in media_targets.items() if len(owners) > 1]
        check(
            "UNIQUE_MEDIA_OWNER",
            not shared_media,
            "shared SDP media: " + ", ".join(shared_media) if shared_media else "one logical call owns the media section",
        )
        generation_edges = [
            item
            for item in established
            if item.get("relationship_type") == "PCC_RULE_TO_EPS_BEARER_GENERATION"
        ]
        accepted = bool(generation_edges) and all(
            _dict(item.get("proof_dimensions")).get("procedure_accepted") is True
            for item in generation_edges
        )
        check(
            "ACCEPTED_BEARER_GENERATION",
            accepted,
            "accepted response F-TEID and generation required",
        )
        identity_edges = [
            item
            for item in established
            if item.get("relationship_type") == "PCC_RULE_TO_EPS_BEARER_IDENTITY"
        ]
        qualified = bool(identity_edges) and all(
            _dict(item.get("proof_dimensions")).get("identity_range_qualified") is True
            for item in identity_edges
        )
        check(
            "QUALIFIED_BEARER_IDENTITY",
            qualified,
            "conventional or capability-qualified extended identity required",
        )
        generation_entities = [
            entity
            for entity in entities
            if _text(entity.get("entity_reference")) in component
            and _text(entity.get("entity_type")) == "GTP_U_TUNNEL_GENERATION"
        ]
        rtp_entities = [
            entity
            for entity in entities
            if _text(entity.get("entity_reference")) in component
            and _text(entity.get("entity_type")) == "RTP_SOURCE_STREAM"
        ]
        lifecycle_ok = True
        lifecycle_detail = "lifecycle windows not published"
        if generation_entities and rtp_entities:
            window = _dict(generation_entities[0].get("observation_window"))
            start = _int(window.get("start_frame")) or _int(
                generation_entities[0].get("first_frame")
            )
            end = _int(window.get("end_frame")) or _int(
                generation_entities[0].get("last_frame")
            )
            rtp_first = _int(rtp_entities[0].get("first_frame_number"))
            rtp_last = _int(rtp_entities[0].get("last_frame_number"))
            if start is not None and end is not None and rtp_first is not None and rtp_last is not None:
                lifecycle_ok = rtp_first <= end and rtp_last >= start
                lifecycle_detail = f"generation={start}-{end} rtp={rtp_first}-{rtp_last}"
        check("LIFECYCLE_COMPATIBILITY", lifecycle_ok, lifecycle_detail)
    elif claim_kind == "POLICY_PROCEDURE":
        rule_entity = next(
            (
                entity
                for entity in entities
                if _text(entity.get("entity_reference")) == anchor
            ),
            {},
        )
        install_frames = [
            frame
            for frame in _list(rule_entity.get("install_frames"))
            if _int(frame) is not None
        ]
        remove_frames = [
            frame
            for frame in _list(rule_entity.get("remove_frames"))
            if _int(frame) is not None
        ]
        start = min(install_frames) if install_frames else None
        end = min(remove_frames) if remove_frames else None
        lifecycle_ok = bool(established) and start is not None
        detail_items = []
        for item in established:
            target = next(
                (
                    entity
                    for entity in entities
                    if _text(entity.get("entity_reference"))
                    == item.get("target_entity_reference")
                ),
                {},
            )
            frame = _int(target.get("frame_number"))
            if frame is None:
                target_frames = [
                    value
                    for value in _list(item.get("target_frames"))
                    if _int(value) is not None
                ]
                if target_frames:
                    frame = target_frames[0]
                else:
                    supporting = [
                        value
                        for value in _list(item.get("supporting_frames"))
                        if _int(value) is not None
                    ]
                    frame = supporting[0] if supporting else None
            if start is not None and frame is not None:
                inside = frame >= start and (end is None or frame <= end)
                lifecycle_ok = lifecycle_ok and inside
                detail_items.append(f"frame={frame} epoch={start}-{end}")
            else:
                lifecycle_ok = False
                detail_items.append("frame or epoch unavailable")
        check(
            "LIFECYCLE_COMPATIBILITY",
            lifecycle_ok,
            "; ".join(detail_items) if detail_items else "no bearer epoch evidence",
        )

    failed = [item["id"] for item in checks if item["status"] == "FAIL"]
    status = "VALID" if not failed else "INVALID"
    return {
        "status": status,
        "claim_kind": claim_kind,
        "root_entity_reference": anchor,
        "root_entity_type": root_type,
        "checks": checks,
        "failed_checks": failed,
        "missing_families": missing_families,
        "witness_component_entities": sorted(component)[:MAX_ENTITIES],
        "witness_relationship_references": [
            item.get("relationship_reference") for item in established
        ][:MAX_CANDIDATES],
    }


def _chain_claim(
    chain_reference: str,
    chain_scope: str,
    claim: str,
    anchor: str,
    required_families: tuple[str, ...],
    relationships: list[dict[str, Any]],
    entities: list[dict[str, Any]],
    entity_references: set[str],
) -> dict[str, Any]:
    relevant = [
        item for item in relationships if item["relationship_type"] in required_families
    ]
    if entity_references:
        relevant = [
            item
            for item in relevant
            if item["source_entity_reference"] in entity_references
            or item["target_entity_reference"] in entity_references
        ]
    proven = [item for item in relevant if item["status"] == STATUS_ESTABLISHED]
    candidate = [item for item in relevant if item["status"] == STATUS_CANDIDATE]
    ambiguous = [item for item in relevant if item["status"] == STATUS_AMBIGUOUS]
    missing = [
        item
        for item in relevant
        if item["status"] in (STATUS_NOT_OBSERVED, STATUS_INSUFFICIENT, STATUS_INVALID_SOURCE)
    ]
    contradictions = [item for item in relevant if item["status"] == STATUS_CONTRADICTORY]
    witness = _connected_witness(
        relationships, entities, required_families, entity_references, anchor
    )
    claim_kind = "END_TO_END" if chain_scope == "CAPTURE_END_TO_END" else "POLICY_PROCEDURE"
    semantic = _semantic_witness(
        relationships, entities, required_families, anchor, claim_kind
    )
    satisfied = witness["witness_satisfied_families"]
    missing_families = witness["witness_missing_families"]
    if contradictions:
        claim_status = "CONTRADICTED"
    elif (
        witness["witness_status"] == "CONNECTED_COMPLETE"
        and semantic["status"] == "VALID"
    ):
        claim_status = "PROVEN"
    elif proven or candidate or ambiguous:
        claim_status = "PARTIAL"
    else:
        claim_status = "INSUFFICIENT"
    first_missing = (
        missing[0]["relationship_reference"]
        if missing
        else (missing_families[0] if missing_families else None)
    )
    return {
        "chain_reference": chain_reference,
        "chain_scope": chain_scope,
        "claim": claim,
        "anchor_entity_reference": anchor,
        "required_relationship_families": list(required_families),
        "satisfied_relationship_families": satisfied,
        "missing_required_families": missing_families,
        "claim_status": claim_status,
        "entities": sorted(entity_references)[:MAX_ENTITIES],
        **witness,
        "semantic_witness": semantic,
        "proven_edges": [item["relationship_reference"] for item in proven][:MAX_CANDIDATES],
        "candidate_edges": [item["relationship_reference"] for item in candidate][:MAX_CANDIDATES],
        "ambiguous_edges": [item["relationship_reference"] for item in ambiguous][:MAX_CANDIDATES],
        "missing_relationships": [item["relationship_reference"] for item in missing][:MAX_CANDIDATES],
        "contradictory_evidence": [item["relationship_reference"] for item in contradictions][:MAX_CANDIDATES],
        "first_missing_proof_boundary": first_missing,
        "evidence_completeness": (
            "COMPLETE_FOR_CLAIM"
            if claim_status == "PROVEN"
            else "PARTIAL"
            if claim_status in ("PARTIAL", "CONTRADICTED")
            else "INSUFFICIENT"
        ),
        "unsupported_conclusions": [
            "END_TO_END_CALL_SUCCESS",
            "ROOT_CAUSE",
            "POLICY_OWNERSHIP_WITHOUT_CONTEXT",
        ],
    }


def _build_chains(
    entities: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
    capture: str,
) -> list[dict[str, Any]]:
    chains: list[dict[str, Any]] = []
    rule_entities = [entity for entity in entities if entity["entity_type"] == "GX_PCC_RULE"]
    for rule in rule_entities[:MAX_CHAINS]:
        rule_reference = rule["entity_reference"]
        entity_references = {
            rule_reference,
            *[
                item["target_entity_reference"]
                for item in relationships
                if item["source_entity_reference"] == rule_reference
            ],
            *[
                item["source_entity_reference"]
                for item in relationships
                if item["target_entity_reference"] == rule_reference
            ],
        } - {""}
        chains.append(
            _chain_claim(
                f"ims-epc-chain:{capture}:rule:{len(chains)}",
                "GX_RULE_EPOCH",
                "POLICY_TO_BEARER_PROCEDURE_EVIDENCE",
                rule_reference,
                POLICY_CLAIM_FAMILIES,
                relationships,
                entities,
                entity_references,
            )
        )
    chains.append(
        _chain_claim(
            f"ims-epc-chain:{capture}:end-to-end",
            "CAPTURE_END_TO_END",
            "IMS_MEDIA_OWNS_ESTABLISHED_DEDICATED_BEARER_AND_RTP",
            f"capture:{capture}",
            END_TO_END_REQUIRED_FAMILIES,
            relationships,
            entities,
            set(),
        )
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
        if isinstance(counters, dict) and "_families" in counters:
            for name, family_counter in counters["_families"].items():
                family_counters[name] = family_counter
        else:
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
        "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY",
    )
    append(
        _build_gx_bearer_relationships(
            documents.get("gx"),
            documents.get("epc_dedicated_bearer"),
            documents.get("epc_lifecycle"),
            capture_sha256,
            identity_compatible,
            len(relationships),
        ),
        "PCC_RULE_TO_BEARER_PROCEDURE_ITEM",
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
            documents.get("epc_s1u"),
            documents.get("gtpu_streams"),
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
    reference_frames, reference_values = _provenance_index(documents, entities)
    _apply_provenance_resolution(relationships, reference_frames, reference_values)
    _recompute_family_counts(relationships, family_counters)

    provenance_resolution = {
        "status": (
            "ALL_ESTABLISHED_REFERENCES_RESOLVED"
            if all(
                item.get("provenance_resolution", {}).get("status") != "UNRESOLVED"
                for item in relationships
            )
            else "UNRESOLVED_REFERENCES_PRESENT"
        ),
        "resolved_relationship_count": sum(
            1
            for item in relationships
            if item.get("provenance_resolution", {}).get("status") == "RESOLVED"
        ),
        "unresolved_relationship_count": sum(
            1
            for item in relationships
            if item.get("provenance_resolution", {}).get("status") == "UNRESOLVED"
        ),
        "not_applicable_relationship_count": sum(
            1
            for item in relationships
            if item.get("provenance_resolution", {}).get("status") == "NOT_APPLICABLE"
        ),
        "resolution_source": "ACCEPTED_UPSTREAM_ARTIFACTS",
    }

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
        "schema_compatibility": {
            "previous_versions": ["1.0.0", "2.0.0", "2.1.0"],
            "migration": {
                "claim_status": (
                    "2.0.0 proved a claim from family presence anywhere in the "
                    "capture. 2.1.0 requires one connected witness component that "
                    "covers every required family. Re-evaluate a stored 2.0.0 "
                    "PROVEN value as PARTIAL or INSUFFICIENT unless its witness is "
                    "present and connected."
                ),
                "provenance_resolution": (
                    "2.1.0 requires source and target evidence references to "
                    "resolve to accepted upstream artifacts. A nonempty frame list "
                    "alone is insufficient."
                ),
                "ebi_value_domain": (
                    "2.2.0 corrects the EBI domain. Values 1-4 are the extended "
                    "assignable range and require capability evidence; 5-15 is the "
                    "conventional range; values above 15 are invalid and are never "
                    "treated as extended identities. A 2.1.0 CONVENTIONAL_4BIT "
                    "classification for 1-4 must be re-evaluated, and "
                    "EXTENDED_DECLARED above 15 must be discarded."
                ),
                "EPS_BEARER_TO_GX_PCC_RULE": (
                    "Map to PCC_RULE_TO_BEARER_PROCEDURE_ITEM only. Do not "
                    "reinterpret a v1 established value as bearer identity or generation."
                ),
                "RX_MEDIA_FLOW_TO_GX_PCC_FLOW": (
                    "Map to RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY only. Do not "
                    "reinterpret it as shared policy context or policy ownership."
                ),
                "source_frames": (
                    "Split into source_frames and target_frames; supporting_frames "
                    "is the union. An established relationship must have both sides."
                ),
            },
        },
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
        "provenance_resolution": provenance_resolution,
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
