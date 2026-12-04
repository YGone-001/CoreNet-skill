"""Bounded EPC idle-mode, service-recovery and mobility evidence.

This Domain capability consumes already-published protocol and Domain artifacts:

* detailed S1AP events (Paging, Initial Context Setup, UE Context Release);
* detailed NAS-EPS events (service request/reject, tracking area update, detach);
* optionally detailed GTPv2-C events and the accepted transaction correlation;
* optionally the accepted EPC session-identity and bearer-lifecycle documents.

It never decodes a capture, never re-derives a protocol transaction, never
rebuilds session identity or bearer lifecycle, and never publishes a subscriber
identity. Every procedure record keeps observed protocol outcomes, established
relationships, candidate relationships, contradictions, missing evidence and
unsupported conclusions separate.

A paging observation, a DDN acknowledgement and an access-context release never
independently prove UE response, service recovery, bearer deletion or user-plane
delivery. Cross-procedure association is published as a candidate only when no
reviewed identity bridge exists.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from epc_bearer_lifecycle_model import (
    MAX_EVIDENCE_REFERENCES,
    MAX_LIST_ITEMS,
    MAX_SUBJECTS,
    InputError,
    _int,
    read_json,
    read_jsonl,
)

DOMAIN_NAME = "epc-procedures"
ANALYSIS_NAME = "epc-idle-mobility"
ANALYSIS_VERSION = "1.0.0"

EXIT_MALFORMED_INPUT = 5
EXIT_NO_SUBJECTS = 6
EXIT_OUTPUT_FAILURE = 7

# Evidence-availability vocabulary, shared with the other Domain capabilities.
AVAILABILITY_AVAILABLE = "AVAILABLE"
AVAILABILITY_NOT_SUPPLIED = "NOT_SUPPLIED"
AVAILABILITY_NOT_OBSERVED = "NOT_OBSERVED"
AVAILABILITY_ARTIFACT_MISSING = "ARTIFACT_MISSING"
AVAILABILITY_PRODUCER_NOT_EXECUTED = "PRODUCER_NOT_EXECUTED"
AVAILABILITY_INVALID_SOURCE = "INVALID_SOURCE"
AVAILABILITY_NOT_REQUIRED = "NOT_REQUIRED"
AVAILABILITY_INSUFFICIENT = "INSUFFICIENT_EVIDENCE"

# Procedure families.
FAMILY_PAGING = "PAGING_OBSERVATION"
FAMILY_DDN = "DDN_TRANSACTION"
FAMILY_DDN_FAILURE = "DDN_FAILURE_INDICATION"
FAMILY_SERVICE_REQUEST = "SERVICE_REQUEST_PROCEDURE"
FAMILY_TAU = "TRACKING_AREA_UPDATE"
FAMILY_DETACH = "DETACH_PROCEDURE"
FAMILY_ACCESS_RELEASE = "ACCESS_CONTEXT_RELEASE"

# Bounded procedure outcomes. These are reporting labels over accepted protocol
# observations, never network verdicts.
OUTCOME_PAGING_OBSERVED = "PAGING_OBSERVED"
OUTCOME_DDN_ACKNOWLEDGED = "DDN_ACKNOWLEDGED_OBSERVED"
OUTCOME_DDN_NEGATIVE_ACK = "DDN_NEGATIVE_ACKNOWLEDGEMENT_OBSERVED"
OUTCOME_DDN_NO_ACK = "DDN_WITHOUT_OBSERVED_ACKNOWLEDGEMENT"
OUTCOME_DDN_ACK_ONLY = "DDN_ACKNOWLEDGEMENT_WITHOUT_OBSERVED_REQUEST"
OUTCOME_DDN_AMBIGUOUS = "DDN_TRANSACTION_AMBIGUOUS"
OUTCOME_DDN_FAILURE = "DDN_FAILURE_INDICATION_OBSERVED"
OUTCOME_SR_OBSERVED = "SERVICE_REQUEST_OBSERVED"
OUTCOME_SR_REJECT = "SERVICE_REJECT_OBSERVED"
OUTCOME_SR_ACCEPT = "SERVICE_ACCEPT_OBSERVED"
OUTCOME_SR_UNRESOLVED = "SERVICE_REQUEST_OUTCOME_UNRESOLVED"
OUTCOME_SR_IDENTITY_ONLY = "UNSUPPORTED_SERVICE_REQUEST_VARIANT"
OUTCOME_TAU_ACCEPTED = "TAU_ACCEPTED_OBSERVED"
OUTCOME_TAU_COMPLETED = "TAU_COMPLETED_OBSERVED"
OUTCOME_TAU_REJECTED = "TAU_REJECTED_OBSERVED"
OUTCOME_TAU_MISSING_COMPLETE = "TAU_REQUIRED_COMPLETE_NOT_OBSERVED"
OUTCOME_TAU_UNRESOLVED = "TAU_OUTCOME_UNRESOLVED"
OUTCOME_DETACH_REQUEST = "DETACH_REQUEST_OBSERVED"
OUTCOME_DETACH_ACCEPT = "DETACH_ACCEPT_OBSERVED"
OUTCOME_RELEASE_OBSERVED = "ACCESS_CONTEXT_RELEASE_OBSERVED"
OUTCOME_RELEASE_REQUESTED = "ACCESS_CONTEXT_RELEASE_REQUESTED"

NEGATIVE_OUTCOMES = frozenset({
    OUTCOME_DDN_NEGATIVE_ACK,
    OUTCOME_SR_REJECT,
    OUTCOME_TAU_REJECTED,
    OUTCOME_TAU_MISSING_COMPLETE,
})

# Relationship status vocabulary.
REL_ESTABLISHED = "ESTABLISHED"
REL_CANDIDATE = "CANDIDATE"
REL_NOT_ESTABLISHED = "NOT_ESTABLISHED"
REL_AMBIGUOUS = "AMBIGUOUS"

# Lifecycle dimensions are independent by design.
DIMENSION_EMM = "EMM_REGISTRATION"
DIMENSION_ECM = "ECM_CONNECTIVITY"
DIMENSION_S1AP = "S1AP_CONTEXT"
DIMENSION_PDN = "PDN_CONNECTION"
DIMENSION_EPS_BEARER = "EPS_BEARER"
DIMENSION_ACCESS_BEARER = "ACCESS_BEARER"
DIMENSION_S1U = "S1U_TUNNEL"
DIMENSION_USER_PLANE = "USER_PLANE_TRAFFIC"

DIMENSIONS = (
    DIMENSION_EMM,
    DIMENSION_ECM,
    DIMENSION_S1AP,
    DIMENSION_PDN,
    DIMENSION_EPS_BEARER,
    DIMENSION_ACCESS_BEARER,
    DIMENSION_S1U,
    DIMENSION_USER_PLANE,
)

STATE_OBSERVED = "OBSERVED"
STATE_NOT_OBSERVED = "NOT_OBSERVED"
STATE_INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
STATE_NOT_ASSESSED = "NOT_ASSESSED"

SERVICE_REQUEST_NAMES = frozenset({
    "Service request",
    "Extended service request",
    "Control plane service request",
    "Service reject",
    "Service accept",
})
TAU_NAMES = frozenset({
    "Tracking area update request",
    "Tracking area update accept",
    "Tracking area update complete",
    "Tracking area update reject",
})
DETACH_NAMES = frozenset({"Detach request", "Detach accept"})


class MobilityInputError(InputError):
    """Raised when a supplied artifact cannot be consumed as published."""


# ---------------------------------------------------------------------------
# Deterministic helpers
# ---------------------------------------------------------------------------
def _reference(prefix: str, parts: list[Any]) -> str:
    material = "|".join(str(part) for part in parts)
    return prefix + hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]


def _bounded(values: Any, limit: int = MAX_LIST_ITEMS) -> list[Any]:
    if not isinstance(values, list):
        return []
    return values[:limit]


def _strings(values: Any, limit: int = MAX_LIST_ITEMS) -> list[str]:
    return [item for item in _bounded(values, limit) if isinstance(item, str)]


def _frame(value: Any) -> int | None:
    return _int(value)


def _observation(event: dict[str, Any]) -> dict[str, Any]:
    return {
        "frame_number": event.get("frame_number"),
        "message_type": event.get("message_type"),
        "result": event.get("result"),
        "capture_file": event.get("capture_file"),
        "evidence_level": (event.get("evidence") or {}).get("level", "OBSERVED"),
    }


def _observation_key(event: dict[str, Any]) -> tuple[str, int, str]:
    return (
        str(event.get("capture_file")),
        _int(event.get("frame_number")) or -1,
        str(event.get("message_type")),
    )


# ---------------------------------------------------------------------------
# Source indexes
# ---------------------------------------------------------------------------
def _source_entry(name: str, path: Path | None, events: list[dict] | None) -> dict[str, Any]:
    if path is None:
        return {"source": name, "path": None, "status": AVAILABILITY_NOT_SUPPLIED, "record_count": 0}
    if events is None:
        return {"source": name, "path": path.name, "status": AVAILABILITY_INVALID_SOURCE, "record_count": 0}
    status = AVAILABILITY_AVAILABLE if events else AVAILABILITY_NOT_OBSERVED
    return {"source": name, "path": path.name, "status": status, "record_count": len(events)}


def evidence_availability(
    s1ap_path: Path | None,
    s1ap: list[dict] | None,
    nas_path: Path | None,
    nas: list[dict] | None,
    gtpv2_path: Path | None,
    gtpv2: list[dict] | None,
    transactions_path: Path | None,
    transactions: dict | None,
    identity_path: Path | None,
    identity: dict | None,
    lifecycle_path: Path | None,
    lifecycle: dict | None,
) -> dict[str, Any]:
    entries = [
        _source_entry("s1ap-events", s1ap_path, s1ap),
        _source_entry("nas-eps-events", nas_path, nas),
        _source_entry("gtpv2-events", gtpv2_path, gtpv2),
        _source_entry(
            "gtpv2-transactions",
            transactions_path,
            [transactions] if transactions is not None else None,
        ),
        _source_entry(
            "epc-session-identity",
            identity_path,
            [identity] if identity is not None else None,
        ),
        _source_entry(
            "epc-bearer-lifecycle",
            lifecycle_path,
            [lifecycle] if lifecycle is not None else None,
        ),
    ]
    lookup = {entry["source"]: entry["status"] for entry in entries}
    return {
        "entries": entries,
        "s1ap": lookup["s1ap-events"],
        "nas": lookup["nas-eps-events"],
        "gtpv2_events": lookup["gtpv2-events"],
        "gtpv2_transactions": lookup["gtpv2-transactions"],
        "session_identity": lookup["epc-session-identity"],
        "bearer_lifecycle": lookup["epc-bearer-lifecycle"],
        # Evidence families that an EPC-only idle/mobility investigation never
        # requires. Their absence does not raise severity.
        "ims": AVAILABILITY_NOT_REQUIRED,
        "rtp": AVAILABILITY_NOT_REQUIRED,
        "cross_layer": AVAILABILITY_NOT_REQUIRED,
    }


def _frame_index(events: list[dict]) -> dict[tuple[str, int], list[dict]]:
    index: dict[tuple[str, int], list[dict]] = {}
    for event in events:
        frame = _int(event.get("frame_number"))
        capture = event.get("capture_file")
        if frame is None or not isinstance(capture, str):
            continue
        index.setdefault((capture, frame), []).append(event)
    return index


def _context_for_frame(
    s1ap_index: dict[tuple[str, int], list[dict]], capture: str, frame: int
) -> tuple[str | None, int]:
    candidates = [
        event
        for event in s1ap_index.get((capture, frame), [])
        if isinstance(event.get("context_key"), str)
    ]
    if len(candidates) == 1:
        return candidates[0]["context_key"], 1
    return None, len(candidates)


def _capture_sort_key(record: dict[str, Any]) -> tuple:
    window = record.get("observation_window") or {}
    return (
        str(record.get("capture_file")),
        _int(record.get("start_frame")) or _int(window.get("start_frame")) or 0,
        str(record.get("procedure_reference")),
    )


# ---------------------------------------------------------------------------
# Procedure grouping
# ---------------------------------------------------------------------------
def _new_record(
    family: str,
    capture: str,
    context_key: str | None,
    source: str,
) -> dict[str, Any]:
    return {
        "procedure_reference": None,
        "family": family,
        "capture_file": capture,
        "identity_scope": context_key,
        "identity_scope_basis": (
            "s1ap_ue_context_on_the_same_frame" if context_key else "capture_and_family_only"
        ),
        "start_frame": None,
        "end_frame": None,
        "observations": [],
        "outcome": None,
        "outcome_basis": None,
        "source_analysis": source,
        "established_relationships": [],
        "candidate_relationships": [],
        "contradictions": [],
        "missing_evidence": [],
        "unsupported_conclusions": [],
        "limitations": [],
    }


def _finalize(record: dict[str, Any]) -> dict[str, Any]:
    frames = [
        _int(item.get("frame_number"))
        for item in record.get("observations", [])
        if _int(item.get("frame_number")) is not None
    ]
    record["start_frame"] = min(frames) if frames else None
    record["end_frame"] = max(frames) if frames else None
    record["observation_window"] = {
        "start_frame": record["start_frame"],
        "end_frame": record["end_frame"],
    }
    record["procedure_reference"] = _reference(
        "epc-idle-mobility-",
        [record["family"], record["capture_file"], record.get("identity_scope"), record["start_frame"]],
    )
    record["source_frames"] = frames[:MAX_EVIDENCE_REFERENCES]
    return record


def _group_mobility(
    events: list[dict],
    s1ap_index: dict[tuple[str, int], list[dict]],
    names: frozenset[str],
    family: str,
    anchor_names: frozenset[str],
) -> list[dict[str, Any]]:
    """Group request/accept/reject/complete observations by capture and context.

    A later response is attached to the latest open anchor in the same capture
    and identity scope. Without a shared scope it stays its own observation.
    """
    ordered = sorted(
        [event for event in events if event.get("message_type") in names],
        key=lambda item: (
            str(item.get("capture_file")),
            _int(item.get("frame_number")) or 0,
        ),
    )
    open_records: dict[tuple[str, str], dict[str, Any]] = {}
    records: list[dict[str, Any]] = []
    for event in ordered:
        capture = str(event.get("capture_file"))
        frame = _int(event.get("frame_number")) or 0
        context, count = _context_for_frame(s1ap_index, capture, frame)
        scope = context or f"unbound:{capture}"
        message = event.get("message_type")
        if message in anchor_names:
            record = _new_record(family, capture, context, "nas-eps")
            record["observations"].append(_observation(event))
            record["variant"] = (event.get("mobility") or {}).get("variant")
            record["variant_support"] = (event.get("mobility") or {}).get("variant_support")
            records.append(record)
            open_records[(capture, scope)] = record
            if count > 1:
                record["limitations"].append(
                    "several S1AP messages share this frame; the procedure keeps a capture-scoped "
                    "identity scope and no UE context is selected"
                )
            continue
        record = open_records.get((capture, scope))
        if record is None:
            record = _new_record(family, capture, context, "nas-eps")
            record["observations"].append(_observation(event))
            record["limitations"].append(
                "this observation has no preceding request in the same capture and identity scope"
            )
            records.append(record)
        else:
            record["observations"].append(_observation(event))
    return records


def _service_request_outcome(record: dict[str, Any]) -> tuple[str, str]:
    messages = [item.get("message_type") for item in record["observations"]]
    variant_support = record.get("variant_support")
    if "Service reject" in messages:
        return OUTCOME_SR_REJECT, "observed_service_reject"
    if "Service accept" in messages:
        return OUTCOME_SR_ACCEPT, "observed_service_accept"
    if variant_support == "IDENTITY_ONLY":
        return OUTCOME_SR_IDENTITY_ONLY, "identity_only_variant_not_interpreted"
    if any(name in messages for name in SERVICE_REQUEST_NAMES):
        return OUTCOME_SR_UNRESOLVED, "request_observed_without_explicit_outcome"
    return OUTCOME_SR_UNRESOLVED, "outcome_unresolved"


def _tau_outcome(record: dict[str, Any], mobility_by_frame: dict[tuple[str, int], dict]) -> tuple[str, str]:
    messages = [item.get("message_type") for item in record["observations"]]
    if "Tracking area update reject" in messages:
        return OUTCOME_TAU_REJECTED, "observed_tau_reject"
    if "Tracking area update complete" in messages:
        return OUTCOME_TAU_COMPLETED, "observed_tau_complete"
    if "Tracking area update accept" in messages:
        accept = next(
            item for item in record["observations"]
            if item.get("message_type") == "Tracking area update accept"
        )
        event = mobility_by_frame.get(
            (record["capture_file"], _int(accept.get("frame_number")) or -1)
        )
        rule = ((event or {}).get("mobility") or {}).get("completion_rule")
        if rule == "TAU_COMPLETE_REQUIRED_AFTER_NEW_GUTI":
            return OUTCOME_TAU_MISSING_COMPLETE, "new_identity_allocated_without_complete"
        return OUTCOME_TAU_ACCEPTED, "tau_accept_observed_without_required_complete"
    return OUTCOME_TAU_UNRESOLVED, "request_observed_without_explicit_outcome"


def _detach_outcome(record: dict[str, Any]) -> tuple[str, str]:
    messages = [item.get("message_type") for item in record["observations"]]
    if "Detach accept" in messages:
        return OUTCOME_DETACH_ACCEPT, "observed_detach_accept"
    return OUTCOME_DETACH_REQUEST, "detach_request_observed_without_completion"


def build_procedure_records(
    s1ap: list[dict],
    nas: list[dict],
    gtpv2: list[dict],
    transactions: dict | None,
) -> list[dict[str, Any]]:
    s1ap_index = _frame_index(s1ap)
    records: list[dict[str, Any]] = []

    # Paging: one record per observation. Repeated Paging is never merged.
    for event in s1ap:
        if event.get("message_type") != "Paging":
            continue
        record = _new_record(FAMILY_PAGING, str(event.get("capture_file")), None, "s1ap")
        record["observations"].append(_observation(event))
        paging = event.get("paging") or {}
        record["paging_identity_present"] = bool(paging.get("paging_identity_present"))
        record["ue_identity_index_value"] = paging.get("ue_identity_index_value")
        record["ue_paging_id_type"] = paging.get("ue_paging_id_type")
        record["tac_values"] = _bounded(paging.get("tac_values") or [])
        record["outcome"] = OUTCOME_PAGING_OBSERVED
        record["outcome_basis"] = "observed_paging_message"
        record["missing_evidence"].append(
            "no UE response is proven by a Paging observation; a later Initial UE Message is not "
            "automatically its response"
        )
        record["unsupported_conclusions"].append(
            "Paging does not establish a UE-associated S1AP context or a paging response"
        )
        records.append(record)

    # Access-context release: one record per observed release message.
    for event in s1ap:
        if event.get("message_type") not in {
            "UEContextReleaseRequest",
            "UEContextReleaseCommand",
            "UEContextReleaseComplete",
        }:
            continue
        record = _new_record(
            FAMILY_ACCESS_RELEASE,
            str(event.get("capture_file")),
            event.get("context_key"),
            "s1ap",
        )
        record["observations"].append(_observation(event))
        record["outcome"] = (
            OUTCOME_RELEASE_REQUESTED
            if event.get("message_type") == "UEContextReleaseRequest"
            else OUTCOME_RELEASE_OBSERVED
        )
        record["outcome_basis"] = "observed_access_context_release_message"
        record["unsupported_conclusions"].extend([
            "an access-context release does not prove EMM deregistration",
            "an access-context release does not prove PDN connection deletion",
            "an access-context release does not prove EPS bearer deletion",
            "an access-context release does not prove S1-U tunnel retirement",
        ])
        records.append(record)

    # Service request, TAU and detach procedure grouping.
    service_records = _group_mobility(
        nas,
        s1ap_index,
        SERVICE_REQUEST_NAMES,
        FAMILY_SERVICE_REQUEST,
        frozenset({"Service request", "Extended service request", "Control plane service request"}),
    )
    mobility_by_frame: dict[tuple[str, int], dict] = {}
    for event in nas:
        frame = _int(event.get("frame_number"))
        capture = event.get("capture_file")
        if frame is not None and isinstance(capture, str):
            mobility_by_frame[(capture, frame)] = event
    for record in service_records:
        record["outcome"], record["outcome_basis"] = _service_request_outcome(record)
        if record.get("variant_support") == "IDENTITY_ONLY":
            record["unsupported_conclusions"].append(
                "the extended and control-plane service-request variants are identity-only in this "
                "bounded scope; their procedure semantics are not interpreted"
            )
        record["missing_evidence"].append(
            "a Service Request observation does not prove access-bearer or user-plane recovery"
        )
    records.extend(service_records)

    tau_records = _group_mobility(
        nas,
        s1ap_index,
        TAU_NAMES,
        FAMILY_TAU,
        frozenset({"Tracking area update request"}),
    )
    for record in tau_records:
        record["outcome"], record["outcome_basis"] = _tau_outcome(record, mobility_by_frame)
        record["unsupported_conclusions"].extend([
            "TAU is not modelled as occurring exclusively in ECM-IDLE",
            "the Active Flag is not proof that user-plane resources are already established",
            "a TAU request alone never establishes a successful update",
        ])
    records.extend(tau_records)

    detach_records = _group_mobility(
        nas,
        s1ap_index,
        DETACH_NAMES,
        FAMILY_DETACH,
        frozenset({"Detach request"}),
    )
    for record in detach_records:
        record["outcome"], record["outcome_basis"] = _detach_outcome(record)
        request = next(
            (item for item in record["observations"] if item.get("message_type") == "Detach request"),
            None,
        )
        if request:
            event = mobility_by_frame.get(
                (record["capture_file"], _int(request.get("frame_number")) or -1)
            )
            info = (event or {}).get("mobility") or {}
            record["detach_initiator"] = info.get("detach_initiator")
            record["switch_off"] = info.get("switch_off")
            record["detach_type"] = info.get("detach_type")
        record["unsupported_conclusions"].extend([
            "a Detach observation does not automatically establish deletion of every session and bearer",
            "a missing Detach Accept is not a failure in variants where it is not required",
        ])
    records.extend(detach_records)

    # DDN: reuse the accepted transaction artifact when supplied.
    if transactions is not None:
        for transaction in transactions.get("transactions") or []:
            if not isinstance(transaction, dict):
                continue
            family = transaction.get("procedure_family")
            if family != "downlink-data-notification":
                continue
            request = transaction.get("request")
            response = transaction.get("response")
            capture = str((request or response or {}).get("capture_file") or "")
            frame = _int((request or response or {}).get("frame_number"))
            record = _new_record(FAMILY_DDN, capture, None, "gtpv2-transactions")
            if request:
                record["observations"].append({
                    "frame_number": request.get("frame_number"),
                    "message_type": request.get("message_type"),
                    "result": "REQUEST",
                    "capture_file": capture,
                    "evidence_level": "OBSERVED",
                })
            if response:
                record["observations"].append({
                    "frame_number": response.get("frame_number"),
                    "message_type": response.get("message_type"),
                    "result": "RESPONSE",
                    "capture_file": capture,
                    "evidence_level": "OBSERVED",
                })
            status = transaction.get("correlation_status")
            if request is None:
                record["outcome"] = OUTCOME_DDN_ACK_ONLY
                record["outcome_basis"] = "response_without_observed_request"
            elif response is None:
                record["outcome"] = (
                    OUTCOME_DDN_AMBIGUOUS if status == "AMBIGUOUS" else OUTCOME_DDN_NO_ACK
                )
                record["outcome_basis"] = f"correlation_status:{status}"
            else:
                cause = _ddn_response_cause(gtpv2, capture, _int(response.get("frame_number")))
                if cause is not None and cause != 16:
                    record["outcome"] = OUTCOME_DDN_NEGATIVE_ACK
                    record["outcome_basis"] = f"observed_response_cause:{cause}"
                    record["ddn_response_cause"] = cause
                else:
                    record["outcome"] = OUTCOME_DDN_ACKNOWLEDGED
                    record["outcome_basis"] = "observed_acknowledgement"
            record["transaction_reference"] = transaction.get("transaction_reference")
            record["correlation_status"] = status
            record["unsupported_conclusions"].append(
                "a DDN acknowledgement does not prove Paging, UE response, Service Request success, "
                "access-bearer restoration or packet delivery"
            )
            records.append(record)

        for event in gtpv2:
            if event.get("message_type_code") != 70:
                continue
            record = _new_record(
                FAMILY_DDN_FAILURE,
                str(event.get("capture_file")),
                None,
                "gtpv2-events",
            )
            record["observations"].append(_observation(event))
            cause = (event.get("message_cause") or {}).get("cause_code")
            record["outcome"] = OUTCOME_DDN_FAILURE
            record["outcome_basis"] = "standalone_failure_indication"
            record["reported_cause"] = cause
            record["reported_cause_name"] = (event.get("message_cause") or {}).get("cause_name")
            record["unsupported_conclusions"].extend([
                "a DDN Failure Indication is not an acknowledgement and is never paired by assumption",
                "a reported network cause is preserved separately from independently verified UE behaviour",
                "a reported UE-not-responding cause does not prove a radio-layer defect",
            ])
            records.append(record)
    elif gtpv2:
        # No accepted transaction artifact: keep the observations visible and
        # state that transaction semantics were not produced.
        for event in gtpv2:
            if event.get("message_type_code") not in (70, 176, 177):
                continue
            family = FAMILY_DDN_FAILURE if event.get("message_type_code") == 70 else FAMILY_DDN
            record = _new_record(family, str(event.get("capture_file")), None, "gtpv2-events")
            record["observations"].append(_observation(event))
            record["outcome"] = (
                OUTCOME_DDN_FAILURE
                if event.get("message_type_code") == 70
                else OUTCOME_DDN_NO_ACK
            )
            record["outcome_basis"] = "transaction_artifact_not_supplied"
            record["transaction_semantics_status"] = AVAILABILITY_PRODUCER_NOT_EXECUTED
            record["missing_evidence"].append(
                "the accepted transaction correlation artifact was not supplied, so request/response "
                "pairing is not claimed"
            )
            records.append(record)

    for record in records:
        _finalize(record)
    records.sort(key=_capture_sort_key)
    return records[:MAX_SUBJECTS]


def _ddn_response_cause(
    gtpv2: list[dict], capture: str, frame: int | None
) -> int | None:
    if frame is None:
        return None
    for event in gtpv2:
        if event.get("capture_file") != capture:
            continue
        if _int(event.get("frame_number")) != frame:
            continue
        cause = event.get("message_cause")
        if isinstance(cause, dict):
            return _int(cause.get("cause_code"))
    return None


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------
def build_relationships(
    records: list[dict[str, Any]],
    identity: dict | None,
    lifecycle: dict | None,
) -> list[dict[str, Any]]:
    relationships: list[dict[str, Any]] = []
    by_family: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        by_family.setdefault(record["family"], []).append(record)

    pagings = by_family.get(FAMILY_PAGING, [])
    ddns = by_family.get(FAMILY_DDN, [])
    service_requests = by_family.get(FAMILY_SERVICE_REQUEST, [])
    releases = by_family.get(FAMILY_ACCESS_RELEASE, [])

    for paging in pagings:
        relationships.append({
            "relationship_reference": _reference(
                "epc-idle-rel-", ["paging_without_ue_response", paging["procedure_reference"]]
            ),
            "relationship_type": "PAGING_WITHOUT_PROVEN_UE_RESPONSE",
            "source_procedure_reference": paging["procedure_reference"],
            "target_procedure_reference": None,
            "capture_file": paging["capture_file"],
            "association_status": REL_NOT_ESTABLISHED,
            "association_basis": "no_shared_identity_bridge_to_a_ue_response",
            "source_frames": paging.get("source_frames"),
            "target_frames": [],
            "limitations": [
                "a Paging message followed by no captured Service Request is not proof that the UE "
                "failed to respond"
            ],
        })

    for ddn in ddns:
        for paging in pagings:
            if ddn["capture_file"] != paging["capture_file"]:
                continue
            relationships.append({
                "relationship_reference": _reference(
                    "epc-idle-rel-", ["ddn_to_paging", ddn["procedure_reference"], paging["procedure_reference"]]
                ),
                "relationship_type": "DDN_TO_PAGING_CANDIDATE",
                "source_procedure_reference": ddn["procedure_reference"],
                "target_procedure_reference": paging["procedure_reference"],
                "capture_file": ddn["capture_file"],
                "association_status": REL_CANDIDATE,
                "association_basis": "same_capture_chronology_only",
                "source_frames": ddn.get("source_frames"),
                "target_frames": paging.get("source_frames"),
                "limitations": [
                    "no reviewed identity or lifecycle evidence links this DDN to this Paging; EBI or "
                    "TAI alone is never a join key and causal attribution is not established"
                ],
            })

    for paging in pagings:
        for service in service_requests:
            if paging["capture_file"] != service["capture_file"]:
                continue
            if (paging.get("start_frame") or 0) > (service.get("start_frame") or 0):
                continue
            relationships.append({
                "relationship_reference": _reference(
                    "epc-idle-rel-", ["paging_to_service", paging["procedure_reference"], service["procedure_reference"]]
                ),
                "relationship_type": "PAGING_TO_SERVICE_REQUEST_CANDIDATE",
                "source_procedure_reference": paging["procedure_reference"],
                "target_procedure_reference": service["procedure_reference"],
                "capture_file": paging["capture_file"],
                "association_status": REL_CANDIDATE,
                "association_basis": "same_capture_and_capture_order_only",
                "source_frames": paging.get("source_frames"),
                "target_frames": service.get("source_frames"),
                "limitations": [
                    "Paging and a later Service Request are not joined by TAI, identity index or "
                    "timestamp proximity; UE response ownership is not established"
                ],
            })

    # Access recovery is only a candidate unless an accepted artifact proves it.
    service_requests_by_capture: dict[str, list[dict[str, Any]]] = {}
    for record in service_requests:
        service_requests_by_capture.setdefault(record["capture_file"], []).append(record)
    for release in releases:
        for service in service_requests_by_capture.get(release["capture_file"], []):
            if (service.get("start_frame") or 0) > (release.get("start_frame") or 0):
                continue
            relationships.append({
                "relationship_reference": _reference(
                    "epc-idle-rel-", ["release_after_service", release["procedure_reference"], service["procedure_reference"]]
                ),
                "relationship_type": "ACCESS_RELEASE_AFTER_SERVICE_REQUEST_CANDIDATE",
                "source_procedure_reference": service["procedure_reference"],
                "target_procedure_reference": release["procedure_reference"],
                "capture_file": release["capture_file"],
                "association_status": REL_CANDIDATE,
                "association_basis": "same_capture_and_capture_order_only",
                "source_frames": service.get("source_frames"),
                "target_frames": release.get("source_frames"),
                "limitations": [
                    "access-context release after a Service Request is not proof of recovery failure "
                    "and is not proof of bearer deletion"
                ],
            })

    # Logical bearer continuity requires accepted identity/lifecycle evidence.
    continuity_status = REL_NOT_ESTABLISHED
    continuity_basis = "no_accepted_session_identity_or_bearer_lifecycle_artifact"
    continuity_frames: list[int] = []
    if identity is not None and lifecycle is not None:
        subjects = [
            item for item in lifecycle.get("lifecycle_subjects") or []
            if isinstance(item, dict) and item.get("generation_state") == "CLOSED_BY_ACCEPTED_RELEASE"
        ]
        open_subjects = [
            item for item in lifecycle.get("lifecycle_subjects") or []
            if isinstance(item, dict) and item.get("generation_state") == "OPEN_AT_CAPTURE_END"
        ]
        if open_subjects and not subjects:
            # An open-at-capture-end generation is honest absence of a proved
            # closure, not a positive continuity claim across an access release.
            continuity_status = REL_NOT_ESTABLISHED
            continuity_basis = (
                "accepted_lifecycle_reports_open_generation_but_not_access_release_continuity"
            )
            continuity_frames = []
    relationships.append({
        "relationship_reference": _reference("epc-idle-rel-", ["bearer_continuity"]),
        "relationship_type": "LOGICAL_BEARER_CONTINUITY_ACROSS_ACCESS_RELEASE",
        "source_procedure_reference": None,
        "target_procedure_reference": None,
        "capture_file": None,
        "association_status": continuity_status,
        "association_basis": continuity_basis,
        "source_frames": continuity_frames,
        "target_frames": [],
        "limitations": [
            "logical bearer continuity and S1-U tunnel-generation continuity are different claims",
            "an access-context release never independently proves bearer deletion or retirement",
        ],
    })

    relationships.sort(key=lambda item: (str(item.get("capture_file")), item["relationship_reference"]))
    return relationships[:MAX_SUBJECTS]


# ---------------------------------------------------------------------------
# Lifecycle dimensions
# ---------------------------------------------------------------------------
def build_lifecycle_dimensions(
    records: list[dict[str, Any]],
    availability: dict[str, Any],
    identity: dict | None,
    lifecycle: dict | None,
) -> list[dict[str, Any]]:
    families = {record["family"] for record in records}
    outcomes = {record.get("outcome") for record in records}
    dimensions: list[dict[str, Any]] = []

    emm_frames = [
        frame
        for record in records
        if record["family"] in {FAMILY_TAU, FAMILY_DETACH, FAMILY_SERVICE_REQUEST}
        for frame in record.get("source_frames") or []
    ]
    emm_status = STATE_OBSERVED if emm_frames else (
        STATE_NOT_OBSERVED
        if availability.get("nas") in {AVAILABILITY_AVAILABLE, AVAILABILITY_NOT_OBSERVED}
        else STATE_NOT_ASSESSED
    )
    dimensions.append({
        "dimension": DIMENSION_EMM,
        "evidence_status": emm_status,
        "basis": "NAS service-request, TAU or detach observation" if emm_frames else "no reviewed NAS observation",
        "source_frames": emm_frames[:MAX_EVIDENCE_REFERENCES],
        "limitations": [
            "EMM registration evidence is a NAS observation, not a persistent subscriber registration state",
            "a detach observation is not proof that every session and bearer was deleted",
        ],
    })

    ecm_frames = [
        frame
        for record in records
        if record["family"] == FAMILY_ACCESS_RELEASE
        for frame in record.get("source_frames") or []
    ]
    dimensions.append({
        "dimension": DIMENSION_ECM,
        "evidence_status": STATE_OBSERVED if ecm_frames else (
            STATE_NOT_OBSERVED if availability.get("s1ap") == AVAILABILITY_AVAILABLE else STATE_NOT_ASSESSED
        ),
        "basis": "S1AP access-context release observation" if ecm_frames else "no access-context observation",
        "source_frames": ecm_frames[:MAX_EVIDENCE_REFERENCES],
        "limitations": [
            "access-context release is access-side evidence and is not EMM deregistration",
        ],
    })

    s1ap_frames = sorted({
        frame
        for record in records
        if record["family"] in {FAMILY_PAGING, FAMILY_ACCESS_RELEASE}
        for frame in record.get("source_frames") or []
    })
    dimensions.append({
        "dimension": DIMENSION_S1AP,
        "evidence_status": STATE_OBSERVED if s1ap_frames else (
            STATE_NOT_OBSERVED if availability.get("s1ap") == AVAILABILITY_AVAILABLE else STATE_NOT_ASSESSED
        ),
        "basis": "S1AP Paging or access-context release observation" if s1ap_frames else "no S1AP observation",
        "source_frames": s1ap_frames[:MAX_EVIDENCE_REFERENCES],
        "limitations": [
            "Paging creates no UE-associated S1AP context",
        ],
    })

    for dimension, source_artifact in (
        (DIMENSION_PDN, "session_identity"),
        (DIMENSION_EPS_BEARER, "bearer_lifecycle"),
        (DIMENSION_ACCESS_BEARER, "bearer_lifecycle"),
        (DIMENSION_S1U, "bearer_lifecycle"),
        (DIMENSION_USER_PLANE, "bearer_lifecycle"),
    ):
        status = availability.get(source_artifact)
        if status in {AVAILABILITY_NOT_SUPPLIED, AVAILABILITY_ARTIFACT_MISSING}:
            observed = STATE_NOT_ASSESSED
            basis = f"accepted artifact not supplied: {status}"
        elif status == AVAILABILITY_AVAILABLE and lifecycle is not None:
            # Supplying an artifact is not the same as observing this dimension;
            # the idle-mobility capability deliberately does not re-derive it.
            observed = STATE_INSUFFICIENT
            basis = (
                f"{source_artifact} artifact supplied but this capability does not "
                f"re-derive {dimension}"
            )
        else:
            observed = STATE_INSUFFICIENT
            basis = f"accepted artifact availability: {status}"
        dimensions.append({
            "dimension": dimension,
            "evidence_status": observed,
            "basis": basis,
            "source_frames": [],
            "limitations": [
                "this dimension is consumed from an accepted artifact and is never re-derived here",
                "publication of an artifact does not prove that user-plane delivery occurred",
            ],
        })
    return dimensions


# ---------------------------------------------------------------------------
# Scenario applicability
# ---------------------------------------------------------------------------
def scenario_applicability(records: list[dict[str, Any]]) -> dict[str, Any]:
    families = {record["family"] for record in records}
    outcomes = {record.get("outcome") for record in records}
    scenarios: list[dict[str, Any]] = []
    if FAMILY_DDN in families or FAMILY_DDN_FAILURE in families:
        scenarios.append({
            "scenario": "NETWORK_TRIGGERED_SERVICE_RECOVERY",
            "evidence_status": AVAILABILITY_AVAILABLE,
            "required_evidence": ["DDN transaction", "S1AP access evidence when available", "NAS service-request evidence when available"],
            "not_required": ["IMS registration", "SIP", "SDP", "RTP", "cross-layer VoLTE evidence"],
        })
    if FAMILY_SERVICE_REQUEST in families and FAMILY_DDN not in families and FAMILY_PAGING not in families:
        scenarios.append({
            "scenario": "UE_TRIGGERED_SERVICE_RECOVERY",
            "evidence_status": AVAILABILITY_AVAILABLE,
            "required_evidence": ["NAS service-request observation"],
            "not_required": ["DDN", "Paging", "IMS registration", "SIP", "SDP", "RTP"],
        })
    if FAMILY_PAGING in families:
        scenarios.append({
            "scenario": "PAGING_OBSERVATION",
            "evidence_status": AVAILABILITY_AVAILABLE,
            "required_evidence": ["S1AP Paging observation"],
            "not_required": ["IMS registration", "SIP", "SDP", "RTP"],
        })
    if FAMILY_TAU in families:
        scenarios.append({
            "scenario": "TRACKING_AREA_UPDATE",
            "evidence_status": AVAILABILITY_AVAILABLE,
            "required_evidence": ["NAS tracking-area-update observation"],
            "not_required": ["DDN", "Paging", "IMS registration", "SIP", "SDP", "RTP", "cross-layer evidence"],
        })
    if FAMILY_DETACH in families:
        scenarios.append({
            "scenario": "DETACH_PROCEDURE",
            "evidence_status": AVAILABILITY_AVAILABLE,
            "required_evidence": ["NAS detach observation"],
            "not_required": ["IMS registration", "SIP", "SDP", "RTP"],
        })
    if FAMILY_ACCESS_RELEASE in families:
        scenarios.append({
            "scenario": "ACCESS_CONTEXT_RELEASE",
            "evidence_status": AVAILABILITY_AVAILABLE,
            "required_evidence": ["S1AP access-context release observation"],
            "not_required": ["IMS registration", "SIP", "SDP", "RTP"],
        })
    return {
        "scenarios": scenarios,
        "negative_outcomes_observed": sorted(
            outcome for outcome in outcomes if outcome in NEGATIVE_OUTCOMES
        ),
        "absence_of_unrelated_evidence_raises_severity": False,
    }


# ---------------------------------------------------------------------------
# Top-level analysis
# ---------------------------------------------------------------------------
def analyze(
    s1ap_path: Path | None = None,
    nas_path: Path | None = None,
    gtpv2_path: Path | None = None,
    transactions_path: Path | None = None,
    identity_path: Path | None = None,
    lifecycle_path: Path | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if all(path is None for path in (s1ap_path, nas_path, gtpv2_path)):
        raise MobilityInputError(
            "at least one of --s1ap, --nas or --gtpv2 must be supplied"
        )
    s1ap = read_jsonl(s1ap_path) if s1ap_path is not None else None
    nas = read_jsonl(nas_path) if nas_path is not None else None
    gtpv2 = read_jsonl(gtpv2_path) if gtpv2_path is not None else None
    transactions = read_json(transactions_path) if transactions_path is not None else None
    identity = read_json(identity_path) if identity_path is not None else None
    lifecycle = read_json(lifecycle_path) if lifecycle_path is not None else None

    availability = evidence_availability(
        s1ap_path, s1ap, nas_path, nas, gtpv2_path, gtpv2,
        transactions_path, transactions, identity_path, identity, lifecycle_path, lifecycle,
    )
    records = build_procedure_records(s1ap or [], nas or [], gtpv2 or [], transactions)
    relationships = build_relationships(records, identity, lifecycle)
    dimensions = build_lifecycle_dimensions(records, availability, identity, lifecycle)
    scenarios = scenario_applicability(records)

    counts: dict[str, int] = {family: 0 for family in (
        FAMILY_PAGING, FAMILY_DDN, FAMILY_DDN_FAILURE, FAMILY_SERVICE_REQUEST,
        FAMILY_TAU, FAMILY_DETACH, FAMILY_ACCESS_RELEASE,
    )}
    for record in records:
        counts[record["family"]] = counts.get(record["family"], 0) + 1

    limitations = [
        "this capability consumes accepted artifacts and never decodes a capture",
        "a Paging observation, a DDN acknowledgement and an access-context release never "
        "independently prove UE response, service recovery, bearer deletion or user-plane delivery",
        "cross-procedure association stays a candidate unless a reviewed capture-scoped identity "
        "or lifecycle bridge exists",
        "temporary identities are not projected at the protocol layer; without a keyed projection "
        "no Paging-to-Service-Request ownership is established",
        "the capability selects no first abnormal boundary and no root cause",
    ]
    document: dict[str, Any] = {
        "analysis_type": ANALYSIS_NAME,
        "analysis_version": ANALYSIS_VERSION,
        "domain": DOMAIN_NAME,
        "capture_files": sorted({
            str(record.get("capture_file")) for record in records if record.get("capture_file")
        }),
        "evidence_availability": availability,
        "lifecycle_dimensions": dimensions,
        "procedure_records": records,
        "relationships": relationships,
        "scenario_applicability": scenarios,
        "counts": {
            "procedure_record_count": len(records),
            "relationship_count": len(relationships),
            "established_relationship_count": sum(
                1 for item in relationships if item["association_status"] == REL_ESTABLISHED
            ),
            "candidate_relationship_count": sum(
                1 for item in relationships if item["association_status"] == REL_CANDIDATE
            ),
            "family_counts": counts,
        },
        "constraints": [
            "EMM registration, ECM connectivity, S1AP context, PDN connection, EPS bearer, "
            "access bearer, S1-U tunnel and user-plane traffic are independent dimensions",
            "a UE Context Release Complete does not prove EMM deregistration, PDN deletion, "
            "EPS bearer deletion or S1-U tunnel retirement",
            "a new S1-U TEID does not imply a new PDN connection and a retained TEID does not "
            "prove a retained tunnel",
            "Paging, DDN and access release evidence never prove UE recovery on their own",
            "a network-reported UE-not-responding cause does not prove a radio-layer defect",
        ],
        "unsupported_variants": [
            "extended service request procedure semantics",
            "control-plane service request (CIoT) procedure semantics",
            "inter-MME context transfer",
            "SGW relocation",
            "inter-RAT mobility",
            "full S1/X2 handover and Path Switch lifecycle",
            "implicit detach inference from silence or capture end",
        ],
        "not_confirmed": [
            "UE response to Paging",
            "network-triggered causal attribution from DDN to Paging",
            "access-bearer or user-plane recovery from a Service Request",
            "successful TAU from a request alone",
            "session or bearer deletion from a Detach observation",
            "bearer or tunnel deletion from an access-context release",
        ],
        "boundary_selection_status": "NOT_EVALUATED",
        "first_abnormal_boundary": None,
        "limitations": limitations,
    }
    timeline: list[dict[str, Any]] = []
    for record in records:
        timeline.append({
            "procedure_reference": record["procedure_reference"],
            "family": record["family"],
            "capture_file": record["capture_file"],
            "identity_scope": record.get("identity_scope"),
            "start_frame": record.get("start_frame"),
            "end_frame": record.get("end_frame"),
            "outcome": record.get("outcome"),
            "outcome_basis": record.get("outcome_basis"),
            "observations": record.get("observations"),
        })
    return document, timeline
