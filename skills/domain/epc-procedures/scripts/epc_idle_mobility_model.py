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
import re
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
FAMILY_SERVICE_RECOVERY = "SERVICE_RECOVERY_PROCEDURE"
FAMILY_ACCESS_RECOVERY = "ACCESS_CONTEXT_RECOVERY"
FAMILY_TUNNEL_RECOVERY = "TUNNEL_GENERATION_RECOVERY"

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
OUTCOME_RECOVERY_ESTABLISHED = "SERVICE_RECOVERY_ESTABLISHED"
OUTCOME_RECOVERY_REJECTED = "SERVICE_RECOVERY_REJECTED"
OUTCOME_RECOVERY_UNRESOLVED = "SERVICE_RECOVERY_OUTCOME_UNRESOLVED"
OUTCOME_ACCESS_RECOVERED = "ACCESS_CONTEXT_RECOVERED"
OUTCOME_ACCESS_RECOVERY_REJECTED = "ACCESS_CONTEXT_RECOVERY_REJECTED"
OUTCOME_ACCESS_RECOVERY_UNRESOLVED = "ACCESS_CONTEXT_RECOVERY_OUTCOME_UNRESOLVED"
OUTCOME_TUNNEL_RECOVERED = "TUNNEL_GENERATION_RECOVERED"
OUTCOME_TUNNEL_UNRESOLVED = "TUNNEL_GENERATION_UNRESOLVED"

NEGATIVE_OUTCOMES = frozenset({
    OUTCOME_DDN_NEGATIVE_ACK,
    OUTCOME_SR_REJECT,
    OUTCOME_TAU_REJECTED,
    OUTCOME_TAU_MISSING_COMPLETE,
    OUTCOME_RECOVERY_REJECTED,
    OUTCOME_ACCESS_RECOVERY_REJECTED,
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


def _association_key(event: dict[str, Any]) -> str:
    """Capture-scoped SCTP association reference, never a subscriber identity."""
    sctp = event.get("sctp")
    if isinstance(sctp, dict) and sctp.get("association_id") is not None:
        return f"sctp-assoc-{sctp['association_id']}"
    context = event.get("context_key")
    if isinstance(context, str) and context.startswith("s1ap-context:"):
        parts = context.split(":")
        if len(parts) >= 3:
            return parts[2]
    return "association-unavailable"


def _event_index(events: list[dict]) -> dict[tuple[str, int], dict[str, Any]]:
    index: dict[tuple[str, int], dict[str, Any]] = {}
    for event in events:
        frame = _int(event.get("frame_number"))
        capture = event.get("capture_file")
        if frame is None or not isinstance(capture, str):
            continue
        index[(capture, frame)] = event
    return index


def _identity_reference(event: dict[str, Any]) -> str | None:
    """Projected temporary identity reference of an accepted protocol event."""
    candidates = []
    top = event.get("temporary_identity")
    if isinstance(top, dict):
        candidates.append(top)
    paging = event.get("paging")
    if isinstance(paging, dict) and isinstance(paging.get("temporary_identity"), dict):
        candidates.append(paging["temporary_identity"])
    mobility = event.get("mobility")
    if isinstance(mobility, dict) and isinstance(mobility.get("temporary_identity"), dict):
        candidates.append(mobility["temporary_identity"])
    for candidate in candidates:
        if candidate.get("status") == "PROJECTED" and isinstance(candidate.get("reference"), str):
            return candidate["reference"]
    return None


def _paging_scope(event: dict, reference: str) -> tuple[str, str, int, int | None] | None:
    """Validate the projection envelope; COMPLETE does not imply a known MME group."""
    identity = event.get("temporary_identity")
    paging = event.get("paging")
    if isinstance(paging, dict) and "temporary_identity" in paging:
        nested = paging["temporary_identity"]
        if identity is not None and identity != nested:
            return None
        identity = nested
    if not isinstance(identity, dict) or not (
        identity.get("identity_type") == "S-TMSI"
        and identity.get("status") == "PROJECTED"
        and identity.get("completeness") == "COMPLETE"
        and identity.get("reference") == reference
        and re.fullmatch(r"corenet-epc-tid:v1:[0-9a-f]{32}", reference)
        and identity.get("key_domain") == "capture_scoped_hmac_sha256"
        and identity.get("canonicalization") == "corenet-epc-temporary-identity:v1"
        and identity.get("raw_identity_published") is False
    ):
        return None
    digest = identity.get("capture_sha256")
    scope = identity.get("allocation_scope")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return None
    if not isinstance(scope, dict) or scope.get("invalid_components") != []:
        return None
    plmn = scope.get("plmn_identity")
    code = scope.get("mme_code")
    group = scope.get("mme_group_id")
    if not isinstance(plmn, str) or not re.fullmatch(r"[0-9a-f]{5,6}", plmn):
        return None
    if type(code) is not int or not 0 <= code <= 255:
        return None
    if group is not None and (type(group) is not int or not 0 <= group <= 65535):
        return None
    if scope.get("scope_status") != "PLMN_AND_MME_CODE_OBSERVED":
        return None
    if scope.get("missing_components") != (["mme_group_id"] if group is None else []):
        return None
    return digest, plmn, code, group


def _identity_status(event: dict[str, Any]) -> str | None:
    for source in (
        event.get("temporary_identity"),
        (event.get("paging") or {}).get("temporary_identity")
        if isinstance(event.get("paging"), dict)
        else None,
        (event.get("mobility") or {}).get("temporary_identity")
        if isinstance(event.get("mobility"), dict)
        else None,
    ):
        if isinstance(source, dict) and isinstance(source.get("status"), str):
            return source["status"]
    return None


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
    gtpu_path: Path | None = None,
    gtpu: list[dict] | None = None,
) -> dict[str, Any]:
    entries = [
        _source_entry("s1ap-events", s1ap_path, s1ap),
        _source_entry("nas-eps-events", nas_path, nas),
        _source_entry("gtpv2-events", gtpv2_path, gtpv2),
        _source_entry("gtpu-events", gtpu_path, gtpu),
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
        "gtpu_events": lookup["gtpu-events"],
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


def _erab_ids(event: dict[str, Any], role: str) -> list[int]:
    items = event.get("erab_items")
    if not isinstance(items, list):
        return []
    result: list[int] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("list_role") != role:
            continue
        value = _int(item.get("erab_id"))
        if value is not None:
            result.append(value)
    return sorted(set(result))


def _erab_success_items(event: dict[str, Any] | None) -> list[dict[str, Any]]:
    if not isinstance(event, dict):
        return []
    items = event.get("erab_items")
    if not isinstance(items, list):
        return []
    return [
        item
        for item in items
        if isinstance(item, dict) and item.get("list_role") == "SUCCESS"
    ]


def _erab_recovery(
    request: dict[str, Any], response: dict[str, Any] | None
) -> tuple[list[dict[str, Any]], str]:
    """Per-E-RAB access-bearer recovery status for one Initial Context Setup."""
    requested = _erab_ids(request, "REQUEST")
    success_items = _erab_success_items(response)
    success_by_id: dict[int, dict[str, Any]] = {}
    for item in success_items:
        value = _int(item.get("erab_id"))
        if value is not None:
            success_by_id[value] = item
    entries: list[dict[str, Any]] = []
    matched = 0
    for erab_id in requested:
        item = success_by_id.get(erab_id)
        if item is not None:
            matched += 1
        entries.append({
            "eps_bearer_identity": erab_id,
            "access_bearer_status": "SETUP_OBSERVED" if item is not None else "NOT_OBSERVED",
            "frame_number": item.get("frame_number") if item is not None else None,
        })
    if response is None:
        basis = "no_accepted_initial_context_setup_response"
    elif not requested:
        basis = "per_erab_request_evidence_unavailable"
    elif matched == len(requested):
        basis = "every_requested_access_bearer_observed_as_setup"
    else:
        basis = "one_or_more_requested_access_bearers_not_proven_setup"
    return entries, basis


def _recovery_outcome(
    request: dict[str, Any],
    response: dict[str, Any] | None,
    failure: dict[str, Any] | None,
) -> tuple[str, str]:
    if failure is not None:
        return OUTCOME_RECOVERY_REJECTED, "observed_initial_context_setup_failure"
    if response is None:
        return OUTCOME_RECOVERY_UNRESOLVED, "no_accepted_initial_context_setup_response"
    requested = _erab_ids(request, "REQUEST")
    success = set(_erab_ids(response, "SUCCESS"))
    if not requested:
        return OUTCOME_RECOVERY_UNRESOLVED, "per_erab_request_evidence_unavailable"
    if set(requested) <= success:
        return OUTCOME_RECOVERY_ESTABLISHED, "accepted_initial_context_setup_with_all_requested_bearers"
    return OUTCOME_RECOVERY_UNRESOLVED, "requested_access_bearer_setup_not_fully_observed"


def build_recovery_records(
    s1ap: list[dict], nas: list[dict]
) -> list[dict[str, Any]]:
    """Positive service-recovery and access-recovery procedure records.

    A Service Request only becomes a recovery record when the signaling path is
    bounded: the Initial UE Message, the S1AP context and the Initial Context
    Setup pair must share one capture, SCTP association and eNB UE S1AP ID.
    """
    nas_by_frame = _event_index(nas)
    groups: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for event in s1ap:
        capture = event.get("capture_file")
        enb = _int(event.get("enb_ue_s1ap_id"))
        if not isinstance(capture, str) or enb is None:
            continue
        if event.get("message_type") not in {
            "InitialUEMessage",
            "InitialContextSetupRequest",
            "InitialContextSetupResponse",
            "InitialContextSetupFailure",
        }:
            continue
        groups.setdefault((capture, _association_key(event), enb), []).append(event)

    records: list[dict[str, Any]] = []
    consumed_requests: set[tuple[str, int]] = set()
    for (capture, association, enb), events in groups.items():
        ordered = sorted(events, key=lambda item: _int(item.get("frame_number")) or 0)
        initial_ues = [item for item in ordered if item.get("message_type") == "InitialUEMessage"]
        requests = [
            item for item in ordered if item.get("message_type") == "InitialContextSetupRequest"
        ]
        responses = [
            item for item in ordered if item.get("message_type") == "InitialContextSetupResponse"
        ]
        failures = [
            item for item in ordered if item.get("message_type") == "InitialContextSetupFailure"
        ]

        def first_after(items: list[dict[str, Any]], frame: int) -> dict[str, Any] | None:
            candidates = [
                item for item in items if (_int(item.get("frame_number")) or 0) > frame
            ]
            return candidates[0] if candidates else None

        def context_scope() -> dict[str, Any]:
            first = ordered[0]
            return {
                "capture_file": capture,
                "association": association,
                "enb_ue_s1ap_id": enb,
                "mme_ue_s1ap_id": _int(first.get("mme_ue_s1ap_id")),
                "ue_context_associated": True,
                "basis": "capture_sctp_association_and_enb_ue_s1ap_id",
            }

        for initial_ue in initial_ues:
            frame = _int(initial_ue.get("frame_number")) or 0
            nas_event = nas_by_frame.get((capture, frame))
            service_message = (nas_event or {}).get("message_type")
            if service_message not in SERVICE_REQUEST_NAMES:
                continue
            request = first_after(requests, frame)
            request_frame = _int((request or {}).get("frame_number")) or frame
            response = first_after(responses, request_frame) if request else None
            failure = first_after(failures, request_frame) if request else None
            record = _new_record(FAMILY_SERVICE_RECOVERY, capture, None, "s1ap+nas-eps")
            record["observations"].extend([
                _observation(initial_ue),
                _observation(nas_event),
            ])
            if request is not None:
                record["observations"].append(_observation(request))
                consumed_requests.add((capture, request_frame))
            if response is not None:
                record["observations"].append(_observation(response))
            if failure is not None:
                record["observations"].append(_observation(failure))
            record["ue_context"] = context_scope()
            record["service_request_frame"] = frame
            identity = _identity_reference(initial_ue)
            if identity is not None:
                record["temporary_identity_reference"] = identity
            record["classic_service_request"] = (nas_event or {}).get("mobility", {}).get(
                "variant"
            ) == "CLASSIC"
            if request is None:
                record["outcome"] = OUTCOME_RECOVERY_UNRESOLVED
                record["outcome_basis"] = "no_accepted_initial_context_setup_request"
                record["missing_evidence"].append(
                    "a Service Request without an observed Initial Context Setup does not prove "
                    "access-bearer recovery"
                )
            else:
                record["outcome"], record["outcome_basis"] = _recovery_outcome(
                    request, response, failure
                )
                erab_entries, erab_basis = _erab_recovery(request, response)
                record["erab_recovery"] = erab_entries
                record["erab_recovery_basis"] = erab_basis
                if response is not None and record["outcome"] == OUTCOME_RECOVERY_ESTABLISHED:
                    record["unsupported_conclusions"].append(
                        "an accepted access-context recovery is not proof of end-to-end user-plane "
                        "delivery, two-way audio or service success"
                    )
            records.append(record)

        for request in requests:
            frame = _int(request.get("frame_number")) or 0
            if (capture, frame) in consumed_requests:
                continue
            response = first_after(responses, frame)
            failure = first_after(failures, frame)
            record = _new_record(FAMILY_ACCESS_RECOVERY, capture, None, "s1ap")
            record["observations"].append(_observation(request))
            if response is not None:
                record["observations"].append(_observation(response))
            if failure is not None:
                record["observations"].append(_observation(failure))
            record["ue_context"] = context_scope()
            outcome, basis = _recovery_outcome(request, response, failure)
            record["outcome"] = (
                OUTCOME_ACCESS_RECOVERED
                if outcome == OUTCOME_RECOVERY_ESTABLISHED
                else OUTCOME_ACCESS_RECOVERY_REJECTED
                if outcome == OUTCOME_RECOVERY_REJECTED
                else OUTCOME_ACCESS_RECOVERY_UNRESOLVED
            )
            record["outcome_basis"] = basis
            erab_entries, erab_basis = _erab_recovery(request, response)
            record["erab_recovery"] = erab_entries
            record["erab_recovery_basis"] = erab_basis
            record["unsupported_conclusions"].append(
                "an Initial Context Setup outcome is access-side evidence and never proves PDN "
                "connectivity, EPS bearer retention or user-plane delivery"
            )
            records.append(record)
    return records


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
        identity = _identity_reference(event)
        if identity is not None:
            record["temporary_identity_reference"] = identity
        record["temporary_identity_status"] = _identity_status(event)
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
            if not capture:
                capture = _transaction_capture(gtpv2, request) or _transaction_capture(
                    gtpv2, response
                ) or ""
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
            record["control_plane_context"] = {
                "request_frame": (request or {}).get("frame_number"),
                "response_frame": (response or {}).get("frame_number"),
                "request_header_teid": (request or {}).get("header_teid"),
                "response_header_teid": (response or {}).get("header_teid"),
            }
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

    records.extend(build_recovery_records(s1ap, nas))

    for record in records:
        _finalize(record)
    records.sort(key=_capture_sort_key)
    return records[:MAX_SUBJECTS]


def _transaction_capture(
    gtpv2: list[dict], reference: dict | None
) -> str | None:
    """Resolve a transaction reference to a unique capture from detailed events.

    Producer transaction references do not carry a capture basename, so the
    capture is resolved only when one detailed event matches the frame and
    message identity; otherwise the capture stays unresolved.
    """
    if not isinstance(reference, dict):
        return None
    frame = _int(reference.get("frame_number"))
    message = reference.get("message_type")
    if frame is None or not isinstance(message, str):
        return None
    captures = {
        str(event.get("capture_file"))
        for event in gtpv2
        if _int(event.get("frame_number")) == frame
        and event.get("message_type") == message
        and isinstance(event.get("capture_file"), str)
    }
    return next(iter(captures)) if len(captures) == 1 else None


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
def _release_frames(records: list[dict[str, Any]], transactions: dict | None) -> dict[str, list[int]]:
    """Access-release frames per capture from accepted S1AP and GTPv2 evidence."""
    frames: dict[str, list[int]] = {}
    for record in records:
        if record["family"] != FAMILY_ACCESS_RELEASE:
            continue
        frame = _int(record.get("start_frame"))
        if frame is not None:
            frames.setdefault(record["capture_file"], []).append(frame)
    for transaction in (transactions or {}).get("transactions") or []:
        if not isinstance(transaction, dict):
            continue
        if transaction.get("procedure_family") != "release-access-bearers":
            continue
        request = transaction.get("request") or {}
        frame = _int(request.get("frame_number"))
        capture = request.get("capture_file")
        if frame is not None and isinstance(capture, str):
            frames.setdefault(capture, []).append(frame)
    for values in frames.values():
        values.sort()
    return frames


def _identity_epochs(nas: list[dict]) -> dict[str, list[int]]:
    """Keep allocation boundaries local to the capture that observed them."""
    boundaries: dict[str, list[int]] = {}
    for event in nas:
        frame = _int(event.get("frame_number"))
        capture = event.get("capture_file")
        if frame is None or not isinstance(capture, str):
            continue
        message = event.get("message_type")
        mobility = event.get("mobility") or {}
        if (
            (message == "Tracking area update accept" and mobility.get("temporary_identity_present"))
            or message in {"GUTI reallocation command", "GUTI reallocation complete"}
        ):
            boundaries.setdefault(capture, []).append(frame)
    return boundaries


def _epoch(frame: int | None, boundaries: list[int]) -> int:
    if frame is None:
        return -1
    return sum(1 for boundary in boundaries if boundary < frame)


def _accepted_session_contexts(identity: dict | None) -> list[dict[str, Any]]:
    if not isinstance(identity, dict):
        return []
    contexts = identity.get("hop_local_contexts")
    if not isinstance(contexts, list):
        return []
    return [
        context
        for context in contexts
        if isinstance(context, dict) and context.get("association_status") == REL_ESTABLISHED
    ]


def _fteid_matches_context(
    context: dict[str, Any], teid: int | None, address: str | None
) -> bool:
    if teid is None or address is None:
        return False
    fteids = context.get("control_plane_fteids")
    if not isinstance(fteids, list):
        return False
    return any(
        isinstance(item, dict)
        and _int(item.get("teid")) == teid
        and item.get("address") == address
        for item in fteids
    )


def _qualified_bearer_identities(context: dict[str, Any]) -> list[int]:
    """EPS bearer identities that are conventional (5-15) per the EBI domain."""
    identities: set[int] = set()
    for item in context.get("bearer_user_plane_fteids") or []:
        if not isinstance(item, dict):
            continue
        value = _int(item.get("eps_bearer_identity"))
        if value is not None and 5 <= value <= 15:
            identities.add(value)
    return sorted(identities)


def _gtpv2_event(gtpv2_index: dict[tuple[str, int], dict], capture: str, frame: Any) -> dict | None:
    value = _int(frame)
    if value is None:
        return None
    return gtpv2_index.get((capture, value))


def _endpoint_address(event: dict | None, role: str) -> str | None:
    if not isinstance(event, dict):
        return None
    names = {"dst": ("dst", "destination"), "src": ("src", "source")}.get(role, (role,))
    for name in names:
        endpoint = event.get(name)
        if isinstance(endpoint, dict) and isinstance(endpoint.get("address"), str):
            return endpoint["address"]
    return None


def build_relationships(
    records: list[dict[str, Any]],
    s1ap: list[dict],
    nas: list[dict],
    gtpv2: list[dict],
    transactions: dict | None,
    gtpu: list[dict],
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
    recovery_records = by_family.get(FAMILY_SERVICE_RECOVERY, [])
    releases = by_family.get(FAMILY_ACCESS_RELEASE, [])
    nas_by_frame = _frame_index(nas)
    gtpv2_by_frame = _event_index(gtpv2)
    paging_sources = _frame_index([event for event in s1ap if event.get("message_type") == "Paging"])
    boundaries_by_capture = _identity_epochs(nas)
    recovery_by_frame = {
        (record["capture_file"], _int(record.get("service_request_frame"))): record
        for record in recovery_records
    }

    # Positive Paging-to-response association ---------------------------------
    initial_ues: dict[str, list[dict[str, Any]]] = {}
    for event in s1ap:
        if event.get("message_type") != "InitialUEMessage":
            continue
        reference = _identity_reference(event)
        capture = event.get("capture_file")
        if reference is not None and isinstance(capture, str):
            initial_ues.setdefault(reference, []).append(event)

    pagings_by_reference: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for paging in pagings:
        reference = paging.get("temporary_identity_reference")
        if isinstance(reference, str):
            pagings_by_reference.setdefault((paging["capture_file"], reference), []).append(paging)

    established_pagings: set[str] = set()
    assessed_responses: dict[str, int] = {}
    for paging in pagings:
        reference = paging.get("temporary_identity_reference")
        paging_frame = _int(paging.get("start_frame"))
        association_status = REL_NOT_ESTABLISHED
        association_basis = "no_projected_temporary_identity"
        target_reference: str | None = None
        target_frames: list[int] = []
        limitations = [
            "a Paging message is a notification only; it never proves that the UE received it"
        ]
        if isinstance(reference, str):
            capture = paging["capture_file"]
            episodes = pagings_by_reference.get((capture, reference), [])
            boundaries = boundaries_by_capture.get(capture, [])
            candidates = [
                event
                for event in initial_ues.get(reference, [])
                if event.get("capture_file") == paging["capture_file"]
                and (_int(event.get("frame_number")) or 0) > (paging_frame or 0)
                and _epoch(_int(event.get("frame_number")), boundaries)
                == _epoch(paging_frame, boundaries)
            ]
            response_events = []
            for event in candidates:
                frame = _int(event.get("frame_number"))
                services = nas_by_frame.get((capture, frame), [])
                if len(services) != 1:
                    continue
                service = services[0]
                mobility = service.get("mobility") or {}
                if service.get("message_type") != "Service request":
                    continue
                if mobility.get("variant") != "CLASSIC" or mobility.get("variant_support") != "SUPPORTED":
                    continue
                response_events.append(event)
            if len(episodes) == 1 and len(response_events) == 1:
                response_event = response_events[0]
                response_frame = _int(response_event.get("frame_number"))
                target_frames = [response_frame]
                assessed_responses[paging["procedure_reference"]] = response_frame
                sources = paging_sources.get((capture, paging_frame), [])
                left = _paging_scope(sources[0], reference) if len(sources) == 1 else None
                right = _paging_scope(response_event, reference)
                if left is None or right is None or left[:3] != right[:3]:
                    association_basis = "inconsistent_or_invalid_identity_projection_scope"
                    limitations.append("the capture and allocation evidence is inconsistent or invalid")
                elif left[3] is None or right[3] is None:
                    association_status = REL_CANDIDATE
                    association_basis = "projected_identity_match_without_bilateral_mme_group"
                    limitations.append(
                        "PLMN and MME code do not establish a unique allocator across MME pools; "
                        "the same S-TMSI projection is only a candidate"
                    )
                elif left[3] != right[3]:
                    association_basis = "conflicting_mme_group_id"
                    limitations.append("the two observations identify different allocating MMEs")
                else:
                    association_status = REL_ESTABLISHED
                    association_basis = "unique_classic_response_with_matching_projected_identity_and_gummei"
                    recovery = recovery_by_frame.get((capture, response_frame))
                    target_reference = recovery["procedure_reference"] if recovery else None
                    established_pagings.add(paging["procedure_reference"])
                    limitations.append(
                        "the bounded association does not prove why the network paged the UE"
                    )
            elif len(episodes) > 1 or len(response_events) > 1:
                association_status = REL_AMBIGUOUS
                association_basis = "several_paging_episodes_or_responses_share_the_projected_identity"
                limitations.append(
                    "several episodes or responses share the projected identity; no single response "
                    "is selected"
                )
            elif candidates:
                association_status = REL_CANDIDATE
                association_basis = "projected_identity_match_without_supported_classic_service_request"
                limitations.append(
                    "the projected identity matched an Initial UE Message, but no supported classic "
                    "Service Request is associated with it"
                )
            else:
                association_basis = "no_projected_identity_match_to_a_response"
        if association_status == REL_NOT_ESTABLISHED and not isinstance(reference, str):
            association_basis = "temporary_identity_not_projected"
        relationships.append({
            "relationship_reference": _reference(
                "epc-idle-rel-", ["paging_response", paging["procedure_reference"]]
            ),
            "relationship_type": "PAGING_TO_SERVICE_REQUEST",
            "source_procedure_reference": paging["procedure_reference"],
            "target_procedure_reference": target_reference,
            "capture_file": paging["capture_file"],
            "association_status": association_status,
            "association_basis": association_basis,
            "source_frames": paging.get("source_frames"),
            "target_frames": target_frames,
            "limitations": limitations,
        })

    # DDN shared session context ---------------------------------------------
    contexts = _accepted_session_contexts(identity)
    for ddn in ddns:
        control_plane = ddn.get("control_plane_context") or {}
        matched: list[str] = []
        matched_frames: list[int] = []
        for role in ("response", "request"):
            teid = _int(control_plane.get(f"{role}_header_teid"))
            frame = control_plane.get(f"{role}_frame")
            event = _gtpv2_event(gtpv2_by_frame, ddn["capture_file"], frame)
            address = _endpoint_address(event, "dst")
            for context in contexts:
                if not _fteid_matches_context(context, teid, address):
                    continue
                reference = context.get("session_context_reference")
                if isinstance(reference, str) and reference not in matched:
                    matched.append(reference)
                    if isinstance(frame, int):
                        matched_frames.append(frame)
        if len(matched) == 1:
            status = REL_ESTABLISHED
            basis = "ddn_control_plane_teid_and_endpoint_match_one_established_session_context"
        elif len(matched) > 1:
            status = REL_AMBIGUOUS
            basis = "ddn_control_plane_teid_and_endpoint_match_several_session_contexts"
        else:
            status = REL_NOT_ESTABLISHED
            basis = "no_accepted_session_context_matches_the_ddn_control_plane_evidence"
        relationships.append({
            "relationship_reference": _reference(
                "epc-idle-rel-", ["ddn_session_context", ddn["procedure_reference"]]
            ),
            "relationship_type": "DDN_SHARED_SESSION_CONTEXT",
            "source_procedure_reference": ddn["procedure_reference"],
            "target_procedure_reference": None,
            "capture_file": ddn["capture_file"],
            "association_status": status,
            "association_basis": basis,
            "source_frames": ddn.get("source_frames"),
            "target_frames": matched_frames,
            "session_context_references": matched,
            "limitations": [
                "sharing a control-plane context does not prove that the DDN caused a specific "
                "Paging, Service Request or access-bearer recovery",
                "the DDN transaction and the session context are matched by capture-scoped TEID and "
                "endpoint evidence only",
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
            relationships.append({
                "relationship_reference": _reference(
                    "epc-idle-rel-", ["ddn_to_paging_causation", ddn["procedure_reference"], paging["procedure_reference"]]
                ),
                "relationship_type": "DDN_TO_PAGING_CAUSATION",
                "source_procedure_reference": ddn["procedure_reference"],
                "target_procedure_reference": paging["procedure_reference"],
                "capture_file": ddn["capture_file"],
                "association_status": REL_NOT_ESTABLISHED,
                "association_basis": "causal_attribution_requires_evidence_not_available_in_passive_capture",
                "source_frames": ddn.get("source_frames"),
                "target_frames": paging.get("source_frames"),
                "limitations": [
                    "a passive capture cannot prove that this DDN caused this Paging; chronology is "
                    "never causal attribution"
                ],
            })

    for paging in pagings:
        if paging["procedure_reference"] in established_pagings:
            continue
        for service in service_requests:
            if paging["capture_file"] != service["capture_file"]:
                continue
            # Do not dilute an explicit scope decision with a second, order-only candidate.
            if assessed_responses.get(paging["procedure_reference"]) == service.get("start_frame"):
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

    # Logical bearer continuity and tunnel-generation recovery --------------
    release_index = _release_frames(records, transactions)
    generations = [
        item
        for item in (lifecycle or {}).get("lifecycle_subjects") or []
        if isinstance(item, dict)
    ]
    by_frame_message: dict[tuple[int, str], list[tuple[str, dict]]] = {}
    for event in gtpv2:
        frame = _int(event.get("frame_number"))
        capture = event.get("capture_file")
        message = event.get("message_type")
        if frame is None or not isinstance(capture, str) or not isinstance(message, str):
            continue
        by_frame_message.setdefault((frame, message), []).append((capture, event))

    def _unique_gtpv2(frame: Any, message: Any) -> tuple[str, dict] | None:
        value = _int(frame)
        if value is None or not isinstance(message, str):
            return None
        candidates = by_frame_message.get((value, message), [])
        return candidates[0] if len(candidates) == 1 else None

    def _generation_frames(generation: dict[str, Any]) -> set[int]:
        return {
            frame
            for frame in (
                _int((ref or {}).get("frame_number"))
                for ref in generation.get("evidence_refs") or []
                if isinstance(ref, dict)
            )
            if frame is not None
        }

    deletion_frames = sorted(
        frame
        for frame in (
            _int(((transaction.get("request") or {}).get("frame_number")))
            for transaction in (transactions or {}).get("transactions") or []
            if isinstance(transaction, dict)
            and transaction.get("procedure_family") in {"delete-session", "delete-bearer"}
        )
        if frame is not None
    )

    best: dict[str, dict[str, Any]] = {}
    if contexts:
        for transaction in (transactions or {}).get("transactions") or []:
            if not isinstance(transaction, dict):
                continue
            if transaction.get("procedure_family") != "modify-bearer":
                continue
            if transaction.get("correlation_status") != "MATCHED":
                continue
            if transaction.get("correlation_strength") not in {"STRONG", "SUPPORTED"}:
                continue
            request = transaction.get("request") or {}
            response = transaction.get("response") or {}
            located = _unique_gtpv2(request.get("frame_number"), request.get("message_type"))
            if located is None:
                continue
            capture, event = located
            frame = _int(request.get("frame_number"))
            response_frame = _int(response.get("frame_number"))
            teid = _int(request.get("header_teid"))
            address = _endpoint_address(event, "dst")
            candidates = [
                context for context in contexts if _fteid_matches_context(context, teid, address)
            ]
            entry: dict[str, Any] = {
                "capture_file": capture,
                "modify_request_frame": frame,
                "modify_response_frame": response_frame,
                "transaction_reference": transaction.get("transaction_reference"),
                "session_context_reference": (
                    candidates[0].get("session_context_reference") if len(candidates) == 1 else None
                ),
                "status": REL_NOT_ESTABLISHED,
                "basis": "no_unique_established_session_context_matches_the_bearer_update",
                "frames": [value for value in (frame, response_frame) if value is not None],
            }
            if len(candidates) > 1:
                entry["status"] = REL_AMBIGUOUS
                entry["basis"] = "several_established_session_contexts_match_the_bearer_update"
                best.setdefault(capture, entry)
                continue
            if len(candidates) != 1:
                best.setdefault(capture, entry)
                continue
            context = candidates[0]
            qualified = _qualified_bearer_identities(context)
            releases_before = [
                item for item in release_index.get(capture, []) if frame is not None and item < frame
            ]
            release = max(releases_before) if releases_before else None
            if release is None:
                entry["basis"] = "no_access_release_precedes_the_bearer_update"
                best.setdefault(capture, entry)
                continue
            if not qualified:
                entry["basis"] = "no_qualified_conventional_eps_bearer_identity_is_published"
                best.setdefault(capture, entry)
                continue
            if response_frame is None:
                entry["basis"] = "no_accepted_bearer_update_response"
                best.setdefault(capture, entry)
                continue
            deleted = [
                value
                for value in deletion_frames
                if release < value < response_frame
            ]
            if deleted:
                entry["basis"] = "a_session_or_bearer_deletion_is_observed_inside_the_recovery_window"
                entry["deletion_frames"] = deleted
                best.setdefault(capture, entry)
                continue
            post = [
                generation
                for generation in generations
                if generation.get("capture_file") == capture
                and generation.get("receiving_endpoint_role") == "enodeb_s1u"
                and (_int((generation.get("observation_window") or {}).get("start_frame")) or 0) > release
                and response_frame in _generation_frames(generation)
            ]
            pre = [
                generation
                for generation in generations
                if generation.get("capture_file") == capture
                and generation.get("receiving_endpoint_role") == "enodeb_s1u"
                and (_int((generation.get("observation_window") or {}).get("end_frame")) or 0) <= release
            ]
            if len(post) != 1 or len(pre) != 1:
                entry["basis"] = (
                    "a_unique_pre_release_and_post_recovery_s1u_generation_is_not_established"
                )
                entry["pre_generation_count"] = len(pre)
                entry["post_generation_count"] = len(post)
                best.setdefault(capture, entry)
                continue
            pre_generation, post_generation = pre[0], post[0]
            if (
                pre_generation.get("receiving_endpoint_address"),
                _int(pre_generation.get("receiving_endpoint_teid")),
            ) == (
                post_generation.get("receiving_endpoint_address"),
                _int(post_generation.get("receiving_endpoint_teid")),
            ):
                entry["basis"] = "the_post_recovery_generation_reuses_the_pre_release_endpoint"
                best.setdefault(capture, entry)
                continue
            entry.update({
                "status": REL_ESTABLISHED,
                "basis": (
                    "one_established_session_context_with_a_qualified_bearer_identity_and_an_"
                    "accepted_bearer_update_after_access_release"
                ),
                "access_release_frame": release,
                "qualified_bearer_identities": qualified,
                "pre_generation_reference": pre_generation.get("generation_reference"),
                "post_generation_reference": post_generation.get("generation_reference"),
                "post_generation_endpoint": {
                    "address": post_generation.get("receiving_endpoint_address"),
                    "teid": _int(post_generation.get("receiving_endpoint_teid")),
                    "role": post_generation.get("receiving_endpoint_role"),
                },
                "frames": entry["frames"] + [release],
            })
            best[capture] = entry

    if not best:
        relationships.append({
            "relationship_reference": _reference("epc-idle-rel-", ["bearer_continuity"]),
            "relationship_type": "LOGICAL_BEARER_CONTINUITY_ACROSS_ACCESS_RELEASE",
            "source_procedure_reference": None,
            "target_procedure_reference": None,
            "capture_file": None,
            "association_status": REL_NOT_ESTABLISHED,
            "association_basis": "no_accepted_session_identity_bearer_lifecycle_and_bearer_update",
            "source_frames": [],
            "target_frames": [],
            "limitations": [
                "logical bearer continuity requires an accepted session context, a qualified bearer "
                "identity and an accepted bearer update after an access release",
                "an access-context release never independently proves bearer deletion or retirement",
            ],
        })

    for capture, entry in sorted(best.items()):
        established = entry["status"] == REL_ESTABLISHED
        relationships.append({
            "relationship_reference": _reference(
                "epc-idle-rel-", ["bearer_continuity", capture, entry.get("transaction_reference")]
            ),
            "relationship_type": "LOGICAL_BEARER_CONTINUITY_ACROSS_ACCESS_RELEASE",
            "source_procedure_reference": None,
            "target_procedure_reference": None,
            "capture_file": capture,
            "association_status": entry["status"],
            "association_basis": entry["basis"],
            "source_frames": entry.get("frames"),
            "target_frames": [],
            "session_context_references": (
                [entry["session_context_reference"]] if entry.get("session_context_reference") else []
            ),
            "qualified_bearer_identities": entry.get("qualified_bearer_identities", []),
            "limitations": [
                "logical bearer continuity and S1-U tunnel-generation continuity are different claims",
                "an accepted bearer update proves a policy/control-plane modification, not user-plane "
                "delivery",
            ],
        })
        tunnel_status = REL_ESTABLISHED if established else REL_NOT_ESTABLISHED
        tunnel_basis = (
            "accepted_bearer_update_replaced_the_pre_release_s1u_generation"
            if established
            else entry["basis"]
        )
        relationships.append({
            "relationship_reference": _reference(
                "epc-idle-rel-", ["tunnel_recovery", capture, entry.get("transaction_reference")]
            ),
            "relationship_type": "RECOVERED_TUNNEL_GENERATION",
            "source_procedure_reference": None,
            "target_procedure_reference": None,
            "capture_file": capture,
            "association_status": tunnel_status,
            "association_basis": tunnel_basis,
            "source_frames": entry.get("frames"),
            "target_frames": [
                _int((generation.get("observation_window") or {}).get("start_frame"))
                for generation in generations
                if generation.get("generation_reference") == entry.get("post_generation_reference")
            ],
            "pre_generation_reference": entry.get("pre_generation_reference"),
            "post_generation_reference": entry.get("post_generation_reference"),
            "post_generation_endpoint": entry.get("post_generation_endpoint"),
            "limitations": [
                "a replaced S1-U TEID is a new tunnel generation, not proof that packets reached the UE",
                "a reused TEID value never merges generations without a proved release boundary",
            ],
        })
        if established and entry.get("post_generation_endpoint"):
            endpoint = entry["post_generation_endpoint"]
            post_generation = next(
                (
                    generation
                    for generation in generations
                    if generation.get("generation_reference") == entry.get("post_generation_reference")
                ),
                None,
            )
            start = _int((post_generation or {}).get("observation_window", {}).get("start_frame"))
            packets = [
                event
                for event in gtpu
                if isinstance(event.get("header"), dict)
                and _int(event["header"].get("teid")) == _int(endpoint.get("teid"))
                and isinstance(event.get("outer"), dict)
                and event["outer"].get("destination_address") == endpoint.get("address")
                and start is not None
                and (_int(event.get("frame_number")) or 0) > start
            ]
            packet_frames = sorted(
                frame for frame in (_int(item.get("frame_number")) for item in packets) if frame is not None
            )
            relationships.append({
                "relationship_reference": _reference(
                    "epc-idle-rel-", ["post_recovery_packet", capture, entry.get("post_generation_reference")]
                ),
                "relationship_type": "POST_RECOVERY_PACKET_OBSERVATION",
                "source_procedure_reference": None,
                "target_procedure_reference": None,
                "capture_file": capture,
                "association_status": REL_ESTABLISHED if packets else REL_NOT_ESTABLISHED,
                "association_basis": (
                    "gtp_u_packet_observed_on_the_recovered_tunnel_generation"
                    if packets
                    else "no_gtp_u_packet_observed_on_the_recovered_tunnel_generation"
                ),
                "source_frames": entry.get("frames"),
                "target_frames": packet_frames[:MAX_EVIDENCE_REFERENCES],
                "limitations": [
                    "an observed packet on the recovered generation is not end-to-end delivery, "
                    "two-way audio or service success",
                    "packet absence at the capture point is not a user-plane failure",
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
def scenario_applicability(
    records: list[dict[str, Any]],
    relationships: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    families = {record["family"] for record in records}
    outcomes = {record.get("outcome") for record in records}
    relation_types = {
        item.get("relationship_type")
        for item in relationships or []
        if item.get("association_status") == REL_ESTABLISHED
    }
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
    if FAMILY_SERVICE_RECOVERY in families:
        scenarios.append({
            "scenario": "SERVICE_RECOVERY_PROCEDURE",
            "evidence_status": AVAILABILITY_AVAILABLE,
            "required_evidence": [
                "NAS service-request observation",
                "S1AP Initial UE Message",
                "S1AP Initial Context Setup request and response",
            ],
            "not_required": ["IMS registration", "SIP", "SDP", "RTP", "cross-layer evidence"],
        })
    if FAMILY_ACCESS_RECOVERY in families:
        scenarios.append({
            "scenario": "ACCESS_CONTEXT_RECOVERY",
            "evidence_status": AVAILABILITY_AVAILABLE,
            "required_evidence": ["S1AP Initial Context Setup request and response"],
            "not_required": ["IMS registration", "SIP", "SDP", "RTP"],
        })
    if "RECOVERED_TUNNEL_GENERATION" in relation_types:
        scenarios.append({
            "scenario": "TUNNEL_GENERATION_RECOVERY",
            "evidence_status": AVAILABILITY_AVAILABLE,
            "required_evidence": [
                "accepted session identity",
                "accepted bearer lifecycle",
                "accepted bearer update",
            ],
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
    gtpu_path: Path | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    if all(path is None for path in (s1ap_path, nas_path, gtpv2_path)):
        raise MobilityInputError(
            "at least one of --s1ap, --nas or --gtpv2 must be supplied"
        )
    s1ap = read_jsonl(s1ap_path) if s1ap_path is not None else None
    nas = read_jsonl(nas_path) if nas_path is not None else None
    gtpv2 = read_jsonl(gtpv2_path) if gtpv2_path is not None else None
    gtpu = read_jsonl(gtpu_path) if gtpu_path is not None else None
    transactions = read_json(transactions_path) if transactions_path is not None else None
    identity = read_json(identity_path) if identity_path is not None else None
    lifecycle = read_json(lifecycle_path) if lifecycle_path is not None else None

    availability = evidence_availability(
        s1ap_path, s1ap, nas_path, nas, gtpv2_path, gtpv2,
        transactions_path, transactions, identity_path, identity, lifecycle_path, lifecycle,
        gtpu_path, gtpu,
    )
    records = build_procedure_records(s1ap or [], nas or [], gtpv2 or [], transactions)
    relationships = build_relationships(
        records, s1ap or [], nas or [], gtpv2 or [], transactions, gtpu or [], identity, lifecycle
    )
    dimensions = build_lifecycle_dimensions(records, availability, identity, lifecycle)
    scenarios = scenario_applicability(records, relationships)

    counts: dict[str, int] = {family: 0 for family in (
        FAMILY_PAGING, FAMILY_DDN, FAMILY_DDN_FAILURE, FAMILY_SERVICE_REQUEST,
        FAMILY_TAU, FAMILY_DETACH, FAMILY_ACCESS_RELEASE, FAMILY_SERVICE_RECOVERY,
        FAMILY_ACCESS_RECOVERY, FAMILY_TUNNEL_RECOVERY,
    )}
    for record in records:
        counts[record["family"]] = counts.get(record["family"], 0) + 1

    identity_events = [
        event
        for event in (s1ap or []) + (nas or [])
        if isinstance(event.get("temporary_identity"), dict)
    ]
    identity_statuses: dict[str, int] = {}
    for event in identity_events:
        status = event["temporary_identity"].get("status")
        if isinstance(status, str):
            identity_statuses[status] = identity_statuses.get(status, 0) + 1
    projected_references = sorted({
        event["temporary_identity"]["reference"]
        for event in identity_events
        if isinstance(event["temporary_identity"].get("reference"), str)
    })
    identity_projection = {
        "observations_with_identity_evidence": len(identity_events),
        "status_counts": identity_statuses,
        "projected_reference_count": len(projected_references),
        "key_domain_observed": any(
            event["temporary_identity"].get("key_domain") for event in identity_events
        ),
        "capture_identity_observed": any(
            event["temporary_identity"].get("capture_sha256") for event in identity_events
        ),
        "raw_identity_published": False,
        "note": (
            "temporary identities are projected only as keyed capture-scoped references; value "
            "equality establishes compatibility, never a persistent subscriber identity"
        ),
    }

    limitations = [
        "this capability consumes accepted artifacts and never decodes a capture",
        "a Paging observation, a DDN acknowledgement and an access-context release never "
        "independently prove UE response, service recovery, bearer deletion or user-plane delivery",
        "cross-procedure association stays a candidate unless a reviewed capture-scoped identity "
        "or lifecycle bridge exists",
        "temporary identity association is capture-scoped and never proves a persistent subscriber "
        "identity or an inter-capture relationship",
        "a positive recovery claim requires an accepted session context, a qualified bearer "
        "identity, an accepted bearer update and a replaced S1-U generation",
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
        "identity_projection": identity_projection,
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
            (
                "UE response to Paging"
                if not any(
                    item["relationship_type"] == "PAGING_TO_SERVICE_REQUEST"
                    and item["association_status"] == REL_ESTABLISHED
                    for item in relationships
                )
                else "causal attribution of the Paging episode"
            ),
            "network-triggered causal attribution from DDN to Paging",
            (
                "access-bearer or user-plane recovery from a Service Request"
                if not any(
                    record.get("outcome") == OUTCOME_RECOVERY_ESTABLISHED for record in records
                )
                else "end-to-end user-plane delivery from an accepted access-context recovery"
            ),
            "successful TAU from a request alone",
            "session or bearer deletion from a Detach observation",
            "bearer or tunnel deletion from an access-context release",
        ],
        "recovery_evidence": {
            "service_recovery_established": any(
                record.get("outcome") == OUTCOME_RECOVERY_ESTABLISHED for record in records
            ),
            "access_recovery_established": any(
                record.get("outcome") in {OUTCOME_ACCESS_RECOVERED, OUTCOME_RECOVERY_ESTABLISHED}
                for record in records
            ),
            "paging_response_established": any(
                item["relationship_type"] == "PAGING_TO_SERVICE_REQUEST"
                and item["association_status"] == REL_ESTABLISHED
                for item in relationships
            ),
            "logical_bearer_continuity_established": any(
                item["relationship_type"] == "LOGICAL_BEARER_CONTINUITY_ACROSS_ACCESS_RELEASE"
                and item["association_status"] == REL_ESTABLISHED
                for item in relationships
            ),
            "tunnel_generation_recovered": any(
                item["relationship_type"] == "RECOVERED_TUNNEL_GENERATION"
                and item["association_status"] == REL_ESTABLISHED
                for item in relationships
            ),
            "post_recovery_packet_observed": any(
                item["relationship_type"] == "POST_RECOVERY_PACKET_OBSERVATION"
                and item["association_status"] == REL_ESTABLISHED
                for item in relationships
            ),
            "delivery_or_service_outcome_established": False,
        },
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
