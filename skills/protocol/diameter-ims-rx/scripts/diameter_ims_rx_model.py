#!/usr/bin/env python3
"""Bounded Diameter IMS Rx (TS 29.214) application evidence model.

The model consumes accepted Diameter Core events and transactions. It never
parses packet bytes, never re-correlates Request/Answer pairs, and never emits
an IMS authorization, bearer, media-delivery or call verdict.

It separates five independent result dimensions (header error flag, base
Result-Code, 3GPP Experimental-Result, application result, transaction status)
and never treats an AAA 2xxx as proof of bearer establishment or RTP delivery.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ANALYSIS_NAME = "diameter-ims-rx"
ANALYSIS_VERSION = "1.0.0"
DOMAIN = "protocol"

RX_APPLICATION_ID = 16777236
THREEGPP_VENDOR_ID = 10415
RESERVATION_PRIORITY_VENDOR_ID = 13019

MAX_OBSERVATIONS = 256
MAX_REVIEWED_VALUES = 16
MAX_GROUP_CHILDREN = 32
MAX_FLOWS = 256
MAX_LIMITATIONS = 16

TRANSACTION_REFERENCE_PATTERN = re.compile(r"^diameter-tx:.+:[0-9]+:[0-9]+\.[0-9]+$")

COMMANDS = {
    265: ("AA", "AAR", "AAA"),
    258: ("Re-Auth", "RAR", "RAA"),
    274: ("Abort-Session", "ASR", "ASA"),
    275: ("Session-Termination", "STR", "STA"),
}
SUPPORTED_COMMAND_CODES = tuple(sorted(COMMANDS))

# Reviewed Rx AVP vocabulary: (code, name, vendor_id, grouped, data_type, sensitive).
# vendor_id None means the base Diameter namespace. Reservation-Priority (vendor
# 13019) is deliberately excluded from the 3GPP namespace table.
AVP_VOCABULARY = (
    (263, "Session-Id", None, False, "UTF8String", True),
    (268, "Result-Code", None, False, "Unsigned32", False),
    (297, "Experimental-Result", None, True, "Grouped", False),
    (298, "Experimental-Result-Code", None, False, "Unsigned32", False),
    (264, "Origin-Host", None, False, "DiameterIdentity", True),
    (296, "Origin-Realm", None, False, "DiameterIdentity", True),
    (283, "Destination-Realm", None, False, "DiameterIdentity", True),
    (293, "Destination-Host", None, False, "DiameterIdentity", True),
    (277, "Auth-Session-State", None, False, "Enumerated", False),
    (443, "Subscription-Id", None, True, "Grouped", True),
    (450, "Subscription-Id-Type", None, False, "Enumerated", True),
    (444, "Subscription-Id-Data", None, False, "UTF8String", True),
    (295, "Termination-Cause", None, False, "Enumerated", False),
    (285, "Re-Auth-Request-Type", None, False, "Enumerated", False),
    (279, "Failed-AVP", None, True, "Grouped", False),
    (281, "Error-Message", None, False, "UTF8String", False),
    (294, "Error-Reporting-Host", None, False, "DiameterIdentity", True),
    (500, "Abort-Cause", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (502, "Access-Network-Charging-Identifier", THREEGPP_VENDOR_ID, False, "OctetString", False),
    (504, "AF-Application-Identifier", THREEGPP_VENDOR_ID, False, "OctetString", False),
    (505, "AF-Charging-Identifier", THREEGPP_VENDOR_ID, False, "OctetString", False),
    (507, "Flow-Description", THREEGPP_VENDOR_ID, False, "IPFilterRule", True),
    (509, "Flow-Number", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (511, "Flow-Status", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (512, "Flow-Usage", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (513, "Specific-Action", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (515, "Max-Requested-Bandwidth-DL", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (516, "Max-Requested-Bandwidth-UL", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (517, "Media-Component-Description", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (518, "Media-Component-Number", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (519, "Media-Sub-Component", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (520, "Media-Type", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (521, "RR-Bandwidth", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (522, "RS-Bandwidth", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (524, "Codec-Data", THREEGPP_VENDOR_ID, False, "OctetString", True),
    (525, "Service-URN", THREEGPP_VENDOR_ID, False, "OctetString", False),
    (526, "Acceptable-Service-Info", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (527, "Service-Info-Status", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (528, "MPS-Identifier", THREEGPP_VENDOR_ID, False, "OctetString", False),
    (628, "Supported-Features", THREEGPP_VENDOR_ID, True, "Grouped", False),
)

AVP_NAMES = {code: name for code, name, _, _, _, _ in AVP_VOCABULARY}
GROUPED_CODES = {code for code, _, _, grouped, _, _ in AVP_VOCABULARY if grouped}
AVP_VENDORS = {code: vendor for code, _, vendor, _, _, _ in AVP_VOCABULARY}
AVP_TYPES = {code: avp_type for code, _, _, _, avp_type, _ in AVP_VOCABULARY}
PROTECTED_CODES = {code for code, _, _, _, _, sensitive in AVP_VOCABULARY if sensitive}

# Reviewed top-level AVP vocabulary per command and direction.
COMMAND_AVPS = {
    (265, "REQUEST"): (263, 504, 505, 517, 526, 527, 443, 277, 285, 264, 296, 283, 293),
    (265, "ANSWER"): (268, 297, 502, 504, 526, 279, 281, 294, 264, 296),
    (258, "REQUEST"): (263, 285, 517, 526, 277, 264, 296, 283, 293),
    (258, "ANSWER"): (268, 297, 279, 281, 294, 264, 296),
    (274, "REQUEST"): (263, 500, 277, 264, 296, 283, 293),
    (274, "ANSWER"): (268, 297, 279, 281, 294, 264, 296),
    (275, "REQUEST"): (263, 295, 277, 264, 296, 283, 293),
    (275, "ANSWER"): (268, 297, 279, 281, 294, 264, 296),
}

REVIEWED_ENUMS = {
    277: {0: "NO_STATE_MAINTAINED", 1: "STATE_MAINTAINED"},
    500: {
        0: "BEARER_RELEASED",
        1: "INSUFFICIENT_SERVER_RESOURCES",
        2: "INSUFFICIENT_BEARER_RESOURCES",
        3: "PS_TO_CS_HANDOVER",
        4: "SPONSORED_DATA_CONNECTIVITY_DISALLOWED",
    },
    511: {
        0: "ENABLED-UPLINK",
        1: "ENABLED-DOWNLINK",
        2: "ENABLED",
        3: "DISABLED",
        4: "REMOVED",
    },
    512: {0: "NO_INFORMATION", 1: "RTCP", 2: "AF_SIGNALLING"},
    513: {
        1: "CHARGING_CORRELATION_EXCHANGE",
        2: "INDICATION_OF_LOSS_OF_BEARER",
        3: "INDICATION_OF_RECOVERY_OF_BEARER",
        4: "INDICATION_OF_RELEASE_OF_BEARER",
        5: "INDICATION_OF_ESTABLISHMENT_OF_BEARER",
        6: "IP_CAN_CHANGE",
        12: "ACCESS_NETWORK_INFO_REPORT",
    },
    520: {0: "AUDIO", 1: "VIDEO", 2: "DATA", 3: "APPLICATION", 4: "CONTROL", 5: "TEXT", 6: "MESSAGE"},
    527: {0: "FINAL_SERVICE_INFORMATION", 1: "PRELIMINARY_SERVICE_INFORMATION"},
    285: {0: "AUTHORIZE_ONLY", 1: "AUTHORIZE_AUTHENTICATE"},
    295: {
        0: "DIAMETER_LOGOUT",
        1: "DIAMETER_SERVICE_NOT_PROVIDED",
        2: "DIAMETER_BAD_ANSWER",
        3: "DIAMETER_ADMINISTRATIVE",
        4: "DIAMETER_LINK_BROKEN",
        5: "DIAMETER_AUTH_EXPIRED",
        6: "DIAMETER_USER_MOVED",
        7: "DIAMETER_SESSION_TIMEOUT",
    },
}

# Reviewed base Result-Code names relevant to Rx authorization outcomes.
BASE_RESULT_NAMES = {
    2001: "DIAMETER_SUCCESS",
    2002: "DIAMETER_LIMITED_SUCCESS",
    5001: "DIAMETER_USER_UNKNOWN",
    5002: "DIAMETER_UNKNOWN_SESSION_ID",
    5003: "DIAMETER_AUTHORIZATION_REJECTED",
    5004: "DIAMETER_INVALID_AVP_VALUE",
    5005: "DIAMETER_MISSING_AVP",
    5006: "DIAMETER_RESOURCES_EXCEEDED",
    5007: "DIAMETER_CONTRADICTING_AVPS",
    5008: "DIAMETER_AVP_NOT_ALLOWED",
    5009: "DIAMETER_AVP_OCCURS_TOO_MANY_TIMES",
    5010: "DIAMETER_NO_COMMON_APPLICATION",
    5011: "DIAMETER_UNSUPPORTED_VERSION",
    5012: "DIAMETER_UNABLE_TO_COMPLY",
}

# Reviewed Rx 3GPP Experimental-Result codes (vendor 10415), all permanent failures.
THREEGPP_RX_EXPERIMENTAL_RESULTS = {
    5061: "DIAMETER_INVALID_SERVICE_INFORMATION",
    5062: "DIAMETER_FILTER_RESTRICTIONS",
    5063: "DIAMETER_REQUESTED_SERVICE_NOT_AUTHORIZED",
    5064: "DIAMETER_DUPLICATED_AF_SESSION",
    5065: "DIAMETER_IP_CAN_SESSION_NOT_AVAILABLE",
    5066: "DIAMETER_UNAUTHORIZED_NON_EMERGENCY_SESSION",
    5067: "DIAMETER_UNAUTHORIZED_SPONSORED_DATA_CONNECTIVITY",
    5068: "DIAMETER_TEMPORARY_NETWORK_FAILURE",
}

LIMITATIONS = [
    "the Rx Application-ID does not prove a specific PCRF, P-CSCF or AF implementation",
    "a Diameter Result-Code or 3GPP Experimental-Result is protocol evidence only; it is not proof that a bearer was established, media was authorized in the network, or audio works",
    "Session-Id, Subscription-Id, origin/destination realm, Flow-Description endpoint values and Codec-Data are never published",
    "the analysis consumes accepted Diameter Core correlation and never constructs a new Request/Answer pair",
]

NOT_CONFIRMED = [
    "media authorization installation in the PCRF is not proven",
    "dedicated bearer establishment is not proven",
    "RTP delivery or two-way audio is not proven",
    "bearer release after ASR/STR is not proven",
    "SIP Dialog release after STR is not proven",
    "a subscriber identity bridge between Diameter Session-Id and SIP Call-ID is not established",
]


class InputError(Exception):
    pass


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputError(f"{path.name} is not valid JSON: {exc}") from exc


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise InputError(f"{path.name} line {line_number} is not valid JSON: {exc}") from exc
            if not isinstance(row, dict):
                raise InputError(f"{path.name} line {line_number} is not an object")
            rows.append(row)
    return rows


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_event(event: dict[str, Any]) -> None:
    for field in (
        "capture_file",
        "frame_number",
        "message_occurrence",
        "command_code",
        "application_id",
        "direction",
        "transport",
        "avps",
        "result",
    ):
        if field not in event:
            raise InputError(f"missing required event field: {field}")
        if event[field] is None:
            raise InputError(f"event {field} must not be null")
    if not isinstance(event["frame_number"], int) or isinstance(event["frame_number"], bool) or event["frame_number"] < 1:
        raise InputError("event frame_number must be a positive integer")
    if not isinstance(event["message_occurrence"], int) or isinstance(event["message_occurrence"], bool) or event["message_occurrence"] < 1:
        raise InputError("event message_occurrence must be a positive integer")
    if event["direction"] not in ("REQUEST", "ANSWER"):
        raise InputError("event direction must be REQUEST or ANSWER")
    if not isinstance(event["avps"], list):
        raise InputError("event avps must be an array")
    if not isinstance(event["transport"], dict):
        raise InputError("event transport must be an object")
    if not isinstance(event["result"], dict):
        raise InputError("event result must be an object")


def _validate_transaction(transaction: dict[str, Any]) -> None:
    for field in (
        "transaction_reference",
        "command_code",
        "application_id",
        "correlation_status",
        "request",
        "answer",
    ):
        if field not in transaction:
            raise InputError(f"missing required transaction field: {field}")
    if transaction["transaction_reference"] is None or transaction["command_code"] is None or transaction["application_id"] is None:
        raise InputError("transaction identity fields must not be null")
    if not isinstance(transaction["transaction_reference"], str) or not TRANSACTION_REFERENCE_PATTERN.fullmatch(
        transaction["transaction_reference"]
    ):
        raise InputError("transaction_reference is not a valid Diameter Core transaction reference")
    if transaction["correlation_status"] not in ("MATCHED", "OPEN_REQUEST", "RESPONSE_ONLY", "AMBIGUOUS"):
        raise InputError("transaction has an unsupported correlation_status")
    if transaction["correlation_status"] == "MATCHED":
        if transaction["request"] is None or transaction["answer"] is None:
            raise InputError("MATCHED transaction must publish request and answer")
    if transaction["correlation_status"] == "OPEN_REQUEST":
        if transaction["request"] is None or transaction["answer"] is not None:
            raise InputError("OPEN_REQUEST transaction must publish only a request")
    if transaction["correlation_status"] == "RESPONSE_ONLY":
        if transaction["request"] is not None or transaction["answer"] is None:
            raise InputError("RESPONSE_ONLY transaction must publish only an answer")
    if transaction["correlation_status"] == "AMBIGUOUS":
        if transaction["request"] is not None or transaction["answer"] is None:
            raise InputError("AMBIGUOUS transaction must publish an answer and no selected request")
        if not transaction.get("response_candidates"):
            raise InputError("AMBIGUOUS transaction must retain candidate references")


def event_reference(event: dict[str, Any]) -> str:
    return f"diameter-event:{event['capture_file']}:{event['frame_number']}.{event['message_occurrence']}"


def _message_name(command_code: int, direction: str) -> str | None:
    command = COMMANDS.get(command_code)
    if command is None:
        return None
    return command[1] if direction == "REQUEST" else command[2]


def _resolve(index: dict[tuple[int, int], dict[str, Any]], reference: dict[str, Any], label: str) -> dict[str, Any]:
    key = (reference["frame_number"], reference["message_occurrence"])
    event = index.get(key)
    if event is None:
        raise InputError(f"{label} reference does not resolve to a Diameter Core event")
    for field in ("direction", "command_code", "application_id", "hop_by_hop_id", "end_to_end_id"):
        if reference.get(field) != event.get(field):
            raise InputError(f"{label} reference disagrees with the event on {field}")
    return event


def validate_core(
    events: list[dict[str, Any]], transaction_document: dict[str, Any]
) -> tuple[dict[tuple[int, int], dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(transaction_document, dict):
        raise InputError("transaction input must be a JSON object")
    if not events:
        raise InputError("event input contains no Diameter records")
    for event in events:
        _validate_event(event)
    captures = {event["capture_file"] for event in events}
    if len(captures) != 1:
        raise InputError("application analysis requires events from exactly one capture")
    capture = next(iter(captures))
    transactions = transaction_document.get("transactions")
    if not isinstance(transactions, list):
        raise InputError("transaction input must contain a transactions array")
    if transaction_document.get("capture_files") != [capture]:
        raise InputError("transaction capture_files do not match the event capture")
    index: dict[tuple[int, int], dict[str, Any]] = {}
    for event in events:
        key = (event["frame_number"], event["message_occurrence"])
        if key in index:
            raise InputError("duplicate event frame and message occurrence")
        index[key] = event
    seen: set[str] = set()
    referenced: set[tuple[int, int]] = set()
    for transaction in transactions:
        _validate_transaction(transaction)
        reference = transaction["transaction_reference"]
        if reference in seen:
            raise InputError(f"duplicate transaction reference: {reference}")
        seen.add(reference)
        request = transaction["request"]
        answer = transaction["answer"]
        if request is not None:
            request_event = _resolve(index, request, "request")
            if request_event["direction"] != "REQUEST":
                raise InputError("transaction request reference does not point to a REQUEST")
            referenced.add((request["frame_number"], request["message_occurrence"]))
        if answer is not None:
            answer_event = _resolve(index, answer, "answer")
            if answer_event["direction"] != "ANSWER":
                raise InputError("transaction answer reference does not point to an ANSWER")
            referenced.add((answer["frame_number"], answer["message_occurrence"]))
        if request is not None and answer is not None:
            request_event = _resolve(index, request, "request")
            answer_event = _resolve(index, answer, "answer")
            for field in ("command_code", "application_id", "hop_by_hop_id", "end_to_end_id"):
                if request_event.get(field) != answer_event.get(field):
                    raise InputError(f"MATCHED transaction disagrees on {field}")
        for candidate in transaction.get("response_candidates") or []:
            _resolve(index, candidate, "ambiguous candidate")
            referenced.add((candidate["frame_number"], candidate["message_occurrence"]))
    # Every Rx event must be covered by an accepted transaction.
    for event in events:
        if event["application_id"] != RX_APPLICATION_ID or event["command_code"] not in COMMANDS:
            continue
        key = (event["frame_number"], event["message_occurrence"])
        if key not in referenced:
            raise InputError(
                "supplied Core transactions do not cover every Rx event: "
                f"frame {event['frame_number']} occurrence {event['message_occurrence']}"
            )
    return index, transactions


def _avp_namespace(avp: dict[str, Any]) -> str:
    namespace = avp.get("namespace")
    if isinstance(namespace, str):
        return namespace
    vendor_id = avp.get("vendor_id")
    vendor_specific = bool(avp.get("vendor_specific"))
    if vendor_specific and vendor_id == THREEGPP_VENDOR_ID:
        return "3GPP"
    if not vendor_specific and vendor_id in (None, 0):
        return "BASE"
    return "UNKNOWN_VENDOR"


def _namespace_for_code(code: int) -> str:
    vendor = AVP_VENDORS.get(code)
    return "3GPP" if vendor == THREEGPP_VENDOR_ID else "BASE"


def _scalar(avp: dict[str, Any]) -> Any:
    if "reviewed_value" in avp:
        return avp.get("reviewed_value")
    return avp.get("value")


def _int_scalar(avp: dict[str, Any]) -> int | None:
    value = _scalar(avp)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _reviewed_values(avps: list[dict[str, Any]], code: int) -> list[str]:
    if code in PROTECTED_CODES:
        return []
    enum = REVIEWED_ENUMS.get(code)
    if enum is None:
        return []
    values: set[str] = set()
    for avp in avps:
        value = _int_scalar(avp)
        if value is not None and value in enum:
            values.add(enum[value])
    return sorted(values)[:MAX_REVIEWED_VALUES]


def _grouped_children(avp: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    groups: dict[tuple[int, str, int | None], dict[str, Any]] = {}
    for child in avp.get("children") or []:
        code = child.get("code")
        if not isinstance(code, int) or isinstance(code, bool):
            continue
        key = (code, _avp_namespace(child), child.get("vendor_id"))
        entry = groups.get(key)
        if entry is None:
            entry = {
                "code": code,
                "name": AVP_NAMES.get(code) or child.get("name"),
                "vendor_id": child.get("vendor_id"),
                "occurrence_count": 0,
                "sensitive": code in PROTECTED_CODES or bool(child.get("sensitive")),
            }
            groups[key] = entry
        entry["occurrence_count"] += 1
    published = list(groups.values())[:MAX_GROUP_CHILDREN]
    for entry in published:
        entry["reviewed_values"] = _reviewed_values(
            [child for child in avp.get("children") or [] if child.get("code") == entry["code"]],
            entry["code"],
        )
        entry["value_published"] = bool(entry["reviewed_values"])
    omitted = int(avp.get("children_omitted") or 0) + max(0, len(groups) - len(published))
    return published, omitted


def _presence(event: dict[str, Any] | None, code: int, omitted: int) -> dict[str, Any]:
    grouped = code in GROUPED_CODES
    matches: list[dict[str, Any]] = []
    if event is not None:
        matches = [
            avp
            for avp in event["avps"]
            if avp.get("code") == code
            and _avp_namespace(avp) == _namespace_for_code(code)
            and (_namespace_for_code(code) != "3GPP" or avp.get("vendor_id") == THREEGPP_VENDOR_ID)
        ]
    if matches:
        first = matches[0]
        sensitive = code in PROTECTED_CODES or any(bool(avp.get("sensitive")) for avp in matches)
        grouping_status = first.get("grouping_status")
        structure_proven = grouped and grouping_status == "DECODED"
        children: list[dict[str, Any]] = []
        children_omitted = 0
        if grouped and structure_proven:
            children, children_omitted = _grouped_children(first)
        if sensitive:
            status = "PRESENT_REDACTED"
        elif grouped:
            status = "PRESENT_STRUCTURE_ONLY"
        else:
            status = "PRESENT"
        reviewed_values = _reviewed_values(matches, code)
        return {
            "code": code,
            "name": AVP_NAMES[code],
            "vendor_id": AVP_VENDORS[code],
            "data_type": AVP_TYPES[code],
            "occurrence_count": len(matches),
            "status": status,
            "sensitive": sensitive,
            "grouped": grouped,
            "grouping_status": grouping_status,
            "structure_proven": structure_proven,
            "reviewed_values": reviewed_values,
            "value_published": bool(reviewed_values) and not sensitive,
            "children": children,
            "children_omitted": children_omitted,
        }
    return {
        "code": code,
        "name": AVP_NAMES[code],
        "vendor_id": AVP_VENDORS[code],
        "data_type": AVP_TYPES[code],
        "occurrence_count": 0,
        "status": "NOT_OBSERVED_IN_PUBLISHED_SUBSET" if omitted else "NOT_OBSERVED",
        "sensitive": code in PROTECTED_CODES,
        "grouped": grouped,
        "grouping_status": None,
        "structure_proven": False,
        "reviewed_values": [],
        "value_published": False,
        "children": [],
        "children_omitted": 0,
    }


def _presence_set(event: dict[str, Any] | None, command_code: int) -> list[dict[str, Any]]:
    if event is None:
        return []
    definitions = COMMAND_AVPS.get((command_code, event["direction"]), ())
    omitted = int(event.get("avps_omitted") or 0)
    return [_presence(event, code, omitted) for code in definitions]


def _avps(event: dict[str, Any] | None, code: int) -> list[dict[str, Any]]:
    if event is None:
        return []
    return [
        avp
        for avp in event["avps"]
        if avp.get("code") == code
        and _avp_namespace(avp) == _namespace_for_code(code)
        and (_namespace_for_code(code) != "3GPP" or avp.get("vendor_id") == THREEGPP_VENDOR_ID)
    ]


# ---------------------------------------------------------------------------
# Result semantics
# ---------------------------------------------------------------------------


def _base_result_projection(code: int) -> dict[str, Any]:
    name = BASE_RESULT_NAMES.get(code)
    if 2000 <= code < 3000:
        classification = "SUCCESS"
    elif 3000 <= code < 4000:
        classification = "PROTOCOL_ERROR"
    elif 4000 <= code < 5000:
        classification = "TRANSIENT_FAILURE"
    elif 5000 <= code < 6000:
        classification = "PERMANENT_FAILURE"
    else:
        classification = "UNKNOWN"
    return {
        "namespace": "BASE",
        "vendor_id": None,
        "code": code,
        "name": name,
        "reviewed": name is not None,
        "classification": classification,
    }


def _experimental_result_projection(vendor_id: Any, code: Any) -> dict[str, Any]:
    reviewed = vendor_id == THREEGPP_VENDOR_ID and code in THREEGPP_RX_EXPERIMENTAL_RESULTS
    name = THREEGPP_RX_EXPERIMENTAL_RESULTS.get(code) if vendor_id == THREEGPP_VENDOR_ID else None
    if reviewed:
        classification = "PERMANENT_FAILURE"
    elif isinstance(code, int) and 2000 <= code < 3000:
        classification = "SUCCESS"
    elif isinstance(code, int) and 5000 <= code < 6000:
        classification = "PERMANENT_FAILURE"
    else:
        classification = "UNKNOWN"
    return {
        "namespace": "3GPP" if vendor_id == THREEGPP_VENDOR_ID else f"VENDOR_{vendor_id}",
        "vendor_id": vendor_id,
        "code": code,
        "name": name,
        "reviewed": reviewed,
        "classification": classification,
    }


def _unreviewed_avps(*events: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Publish bounded presence of codes outside the reviewed Rx vocabulary.

    No value is published; the entry preserves the code and its vendor
    namespace so an operator can see that an unknown AVP was present.
    """
    groups: dict[tuple[int, str, Any], dict[str, Any]] = {}
    for event in events:
        if not event:
            continue
        for avp in event.get("avps") or []:
            code = avp.get("code")
            if not isinstance(code, int) or isinstance(code, bool):
                continue
            namespace = _avp_namespace(avp)
            reviewed_namespace = code in AVP_NAMES and namespace == _namespace_for_code(code)
            if reviewed_namespace:
                continue
            key = (code, namespace, avp.get("vendor_id"))
            entry = groups.get(key)
            if entry is None:
                entry = {
                    "code": code,
                    "namespace": namespace,
                    "vendor_id": avp.get("vendor_id"),
                    "occurrence_count": 0,
                }
                groups[key] = entry
            entry["occurrence_count"] += 1
    return list(groups.values())[:MAX_GROUP_CHILDREN]


def _result_evidence(result: dict[str, Any]) -> dict[str, Any]:
    base_raw = result.get("base_result_codes")
    experimental_raw = result.get("experimental_results")
    base_entries: list[dict[str, Any]] = []
    experimental_entries: list[dict[str, Any]] = []
    if isinstance(base_raw, list):
        for item in base_raw:
            code = item.get("code") if isinstance(item, dict) else item
            if isinstance(code, int):
                base_entries.append(_base_result_projection(code))
    elif isinstance(result.get("result_code"), int):
        base_entries.append(_base_result_projection(result["result_code"]))
    if isinstance(experimental_raw, list):
        for item in experimental_raw:
            if isinstance(item, dict):
                experimental_entries.append(
                    _experimental_result_projection(item.get("vendor_id"), item.get("code"))
                )
    elif result.get("experimental_result_present"):
        experimental_entries.append(
            _experimental_result_projection(
                result.get("experimental_vendor_id"), result.get("experimental_result_code")
            )
        )
    distinct_base = {(entry["code"]) for entry in base_entries}
    distinct_exp = {(entry["vendor_id"], entry["code"]) for entry in experimental_entries}
    if not base_entries and not experimental_entries:
        status = "MISSING"
    elif base_entries and experimental_entries:
        status = "DUAL_BASE_AND_EXPERIMENTAL"
    elif len(distinct_base) > 1 or len(distinct_exp) > 1:
        status = "DUPLICATE"
    elif base_entries:
        status = "SINGLE_BASE"
    else:
        status = "SINGLE_EXPERIMENTAL"
    return {
        "status": status,
        "header_error_flag": bool(result.get("error_flag")) if result.get("error_flag") is not None else None,
        "base_results": base_entries,
        "experimental_results": experimental_entries,
        "base_result_codes": [entry["code"] for entry in base_entries],
        "experimental_result_codes": [entry["code"] for entry in experimental_entries],
        "duplicate_evidence": status == "DUPLICATE",
    }


# ---------------------------------------------------------------------------
# Flow extraction
# ---------------------------------------------------------------------------

_FLOW_ACTIONS = {"permit", "deny"}
_FLOW_DIRECTIONS = {"in", "out"}
_PROTOCOL_NAMES = {
    "ip": 0,
    "ipv4": 0,
    "ipv6": 0,
    "tcp": 6,
    "udp": 17,
    "sctp": 132,
}


def _parse_flow_description(rule: Any) -> dict[str, Any]:
    if not isinstance(rule, str) or not rule.strip():
        return {"parse_status": "UNDECODED", "direction": None, "action": None, "protocol": None,
                "source": None, "destination": None}
    tokens = rule.split()
    if len(tokens) < 6 or tokens[0].lower() not in _FLOW_ACTIONS or tokens[1].lower() not in _FLOW_DIRECTIONS:
        return {"parse_status": "MALFORMED", "direction": None, "action": None, "protocol": None,
                "source": None, "destination": None}
    try:
        to_index = tokens.index("to")
        from_index = tokens.index("from")
    except ValueError:
        return {"parse_status": "MALFORMED", "direction": None, "action": None, "protocol": None,
                "source": None, "destination": None}
    protocol_token = tokens[2].lower()
    protocol = _PROTOCOL_NAMES.get(protocol_token)
    if protocol is None:
        try:
            protocol = int(protocol_token)
        except ValueError:
            protocol = None

    def endpoint(parts: list[str]) -> dict[str, Any] | None:
        if not parts or parts[0].lower() == "any":
            return None
        address = parts[0].split("/")[0]
        port = None
        if len(parts) > 1:
            port_token = parts[1]
            if port_token.isdigit():
                port = int(port_token)
        return {"address": address, "port": port}

    return {
        "parse_status": "DECODED",
        "direction": tokens[1].lower(),
        "action": tokens[0].lower(),
        "protocol": protocol,
        "source": endpoint(tokens[from_index + 1 : to_index]),
        "destination": endpoint(tokens[to_index + 1 :]),
    }


def _endpoint_ref_helper() -> Any:
    helper = Path(__file__).resolve().parents[2] / "sdp-rtp" / "scripts"
    if str(helper) not in sys.path:
        sys.path.insert(0, str(helper))
    try:
        import endpoint_reference  # noqa: F401
    except ImportError:  # pragma: no cover - defensive
        return None
    return endpoint_reference


def _flow_endpoint_reference(
    endpoint: dict[str, Any] | None, *, key: bytes | None, capture_sha256: str | None
) -> str | None:
    if endpoint is None or key is None or capture_sha256 is None:
        return None
    address = endpoint.get("address")
    port = endpoint.get("port")
    if not isinstance(address, str) or not isinstance(port, int):
        return None
    helper = _endpoint_ref_helper()
    if helper is None:
        return None
    try:
        return helper.endpoint_reference(key, capture_sha256, address, port, "UDP")
    except Exception:
        return None


def _media_components(
    event: dict[str, Any] | None,
    *,
    key: bytes | None,
    capture_sha256: str | None,
) -> dict[str, Any]:
    """Extract bounded media-component and flow evidence from an Rx request."""
    if event is None:
        return {"components": [], "component_count": 0, "sub_component_count": 0,
                "flow_description_count": 0, "codec_data_present": False,
                "specific_actions": [], "structure_proven": False, "flows": [],
                "flows_omitted": 0, "undecoded_component_count": 0}
    components_raw = _avps(event, 517)
    components: list[dict[str, Any]] = []
    flows: list[dict[str, Any]] = []
    sub_component_count = 0
    flow_description_count = 0
    codec_data_present = False
    specific_actions = _reviewed_values(_avps(event, 513), 513)
    undecoded = 0
    for index, component in enumerate(components_raw[:MAX_GROUP_CHILDREN], start=1):
        decoded = component.get("grouping_status") == "DECODED" and bool(component.get("children"))
        if not decoded:
            undecoded += 1
            components.append(
                {
                    "component_index": index,
                    "grouping_status": component.get("grouping_status"),
                    "structure_proven": False,
                    "media_component_number": None,
                    "media_type": None,
                    "sub_component_count": 0,
                    "flow_count": 0,
                    "codec_data_present": bool(_avps_in(component, 524)),
                }
            )
            continue
        children = component.get("children") or []
        number = _first_int(_children_by_code(children, 518))
        media_type = _first_int(_children_by_code(children, 520))
        component_codec = bool(_children_by_code(children, 524))
        codec_data_present = codec_data_present or component_codec
        sub_components = _children_by_code(children, 519)
        component_flows: list[dict[str, Any]] = []
        for sub_index, sub in enumerate(sub_components, start=1):
            sub_component_count += 1
            sub_decoded = sub.get("grouping_status") == "DECODED" and bool(sub.get("children"))
            if not sub_decoded:
                continue
            sub_children = sub.get("children") or []
            flow_numbers = _children_by_code(sub_children, 509)
            flow_descriptions = _children_by_code(sub_children, 507)
            flow_usage = _reviewed_values(_children_by_code(sub_children, 512), 512)
            flow_status = _reviewed_values(_children_by_code(sub_children, 511), 511)
            for flow_index, description in enumerate(flow_descriptions[:MAX_GROUP_CHILDREN], start=1):
                flow_description_count += 1
                raw_rule = _scalar(description)
                parsed = _parse_flow_description(raw_rule)
                flow_number = _first_int(flow_numbers[flow_index - 1 : flow_index]) if flow_numbers else None
                if flow_number is None and flow_numbers:
                    flow_number = _first_int(flow_numbers[:1])
                flow_reference = (
                    f"diameter-rx-flow:{event['capture_file']}:{event['frame_number']}."
                    f"{event['message_occurrence']}:{number if number is not None else index}."
                    f"{sub_index}.{flow_index}"
                )
                component_flows.append(
                    {
                        "flow_reference": flow_reference,
                        "media_component_number": number,
                        "flow_number": flow_number,
                        "direction": parsed["direction"],
                        "action": parsed["action"],
                        "protocol": parsed["protocol"],
                        "flow_usage": flow_usage[:1] or None,
                        "flow_status": flow_status[:1] or None,
                        "flow_description_status": parsed["parse_status"],
                        "source_endpoint_reference": _flow_endpoint_reference(
                            parsed["source"], key=key, capture_sha256=capture_sha256
                        ),
                        "destination_endpoint_reference": _flow_endpoint_reference(
                            parsed["destination"], key=key, capture_sha256=capture_sha256
                        ),
                        "endpoint_reference_status": (
                            "ESTABLISHED"
                            if parsed["source"] is not None
                            and parsed["destination"] is not None
                            and key is not None
                            and capture_sha256 is not None
                            else "UNAVAILABLE"
                        ),
                        "source_event_reference": event_reference(event),
                        "avp_reference": description.get("avp_reference"),
                    }
                )
        components.append(
            {
                "component_index": index,
                "grouping_status": component.get("grouping_status"),
                "structure_proven": True,
                "media_component_number": number,
                "media_type": media_type,
                "sub_component_count": len(sub_components),
                "flow_count": len(component_flows),
                "codec_data_present": component_codec,
            }
        )
        flows.extend(component_flows)
    flows_omitted = max(0, len(flows) - MAX_FLOWS)
    return {
        "components": components[:MAX_GROUP_CHILDREN],
        "component_count": len(components_raw),
        "sub_component_count": sub_component_count,
        "flow_description_count": flow_description_count,
        "codec_data_present": codec_data_present,
        "specific_actions": specific_actions,
        "structure_proven": undecoded == 0 and bool(components),
        "flows": flows[:MAX_FLOWS],
        "flows_omitted": flows_omitted,
        "undecoded_component_count": undecoded,
    }


def _children_by_code(children: list[Any], code: int) -> list[dict[str, Any]]:
    return [
        child
        for child in children
        if isinstance(child, dict)
        and child.get("code") == code
        and _avp_namespace(child) == _namespace_for_code(code)
    ]


def _avps_in(node: dict[str, Any], code: int) -> list[dict[str, Any]]:
    return [child for child in (node.get("children") or []) if isinstance(child, dict) and child.get("code") == code]


def _first_int(avps: list[dict[str, Any]]) -> int | None:
    for avp in avps:
        value = _int_scalar(avp)
        if value is not None:
            return value
    return None


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def _result_classification(result: dict[str, Any]) -> str:
    base = result["base_results"]
    experimental = result["experimental_results"]
    if any(entry["classification"] == "PERMANENT_FAILURE" for entry in experimental):
        return "REJECTED_BY_EXPERIMENTAL_RESULT"
    if any(entry["classification"] in ("PERMANENT_FAILURE", "TRANSIENT_FAILURE", "PROTOCOL_ERROR") for entry in base):
        return "REJECTED_BY_BASE_RESULT"
    if any(entry["classification"] == "SUCCESS" for entry in base):
        return "SUCCESS_RESPONSE_OBSERVED"
    if result["status"] == "MISSING":
        return "RESULT_NOT_OBSERVED"
    return "RESULT_UNREVIEWED"


def _procedure_outcome(command_code: int, result: dict[str, Any]) -> str:
    classification = _result_classification(result)
    prefix = {
        265: "AUTHORIZATION",
        258: "RE_AUTH",
        274: "ABORT",
        275: "TERMINATION",
    }[command_code]
    return f"{prefix}_{classification}"


def analyze(
    events: list[dict[str, Any]],
    transaction_document: dict[str, Any],
    *,
    input_provenance: dict[str, Any] | None = None,
    endpoint_key: bytes | None = None,
    capture_sha256: str | None = None,
) -> dict[str, Any]:
    index, transactions = validate_core(events, transaction_document)
    observations: list[dict[str, Any]] = []
    command_counts: dict[str, int] = {}
    flows_all: list[dict[str, Any]] = []
    for transaction in transactions:
        if transaction["application_id"] != RX_APPLICATION_ID:
            continue
        command_code = transaction["command_code"]
        if command_code not in COMMANDS:
            continue
        command_name, request_name, answer_name = COMMANDS[command_code]
        request_event = None
        answer_event = None
        if transaction["request"] is not None:
            request_event = _resolve(index, transaction["request"], "request")
        if transaction["answer"] is not None:
            answer_event = _resolve(index, transaction["answer"], "answer")
        result_source = (answer_event or {}).get("result") or {}
        result = _result_evidence(result_source)
        command_counts[command_name] = command_counts.get(command_name, 0) + 1
        media = _media_components(request_event, key=endpoint_key, capture_sha256=capture_sha256)
        flows_all.extend(media["flows"])
        avp_evidence = _presence_set(request_event, command_code) + _presence_set(answer_event, command_code)
        missing: list[str] = []
        omitted = 0
        for presence in avp_evidence:
            if presence["status"] == "NOT_OBSERVED_IN_PUBLISHED_SUBSET":
                omitted += 1
        if result["status"] == "MISSING" and answer_event is not None:
            missing.append("RESULT_EVIDENCE_NOT_OBSERVED")
        if request_event is None:
            missing.append("REQUEST_NOT_OBSERVED")
        if answer_event is None:
            missing.append("ANSWER_NOT_OBSERVED")
        request_event_reference = event_reference(request_event) if request_event else None
        answer_event_reference = event_reference(answer_event) if answer_event else None
        observations.append(
            {
                "observation_reference": (
                    f"diameter-ims-rx:{request_event['capture_file']}:{request_event['frame_number']}."
                    f"{request_event['message_occurrence']}"
                    if request_event
                    else f"diameter-ims-rx:{answer_event['capture_file']}:{answer_event['frame_number']}."
                    f"{answer_event['message_occurrence']}"
                ),
                "command_code": command_code,
                "command_name": command_name,
                "request_message_name": request_name,
                "answer_message_name": answer_name,
                "application_id": RX_APPLICATION_ID,
                "transaction_reference": transaction["transaction_reference"],
                "correlation_status": transaction["correlation_status"],
                "correlation_strength": transaction.get("correlation_strength"),
                "request_event_reference": request_event_reference,
                "answer_event_reference": answer_event_reference,
                "request_frame": request_event["frame_number"] if request_event else None,
                "answer_frame": answer_event["frame_number"] if answer_event else None,
                "result": result,
                "procedure_outcome": _procedure_outcome(command_code, result),
                "media_authorization": {
                    "media_component_count": media["component_count"],
                    "media_sub_component_count": media["sub_component_count"],
                    "flow_description_count": media["flow_description_count"],
                    "codec_data_present": media["codec_data_present"],
                    "specific_actions": media["specific_actions"],
                    "structure_proven": media["structure_proven"],
                    "undecoded_component_count": media["undecoded_component_count"],
                    "components": media["components"],
                },
                "flows": media["flows"],
                "flows_omitted": media["flows_omitted"],
                "avp_evidence": avp_evidence,
                "unreviewed_avps": _unreviewed_avps(request_event, answer_event),
                "missing_evidence": missing,
                "omitted_avp_count": omitted,
                "bearer_evidence_status": "BEARER_ESTABLISHMENT_NOT_PROVEN",
                "rtp_delivery_status": "RTP_DELIVERY_NOT_PROVEN",
                "evidence_class": "DERIVED",
            }
        )
    published = observations[:MAX_OBSERVATIONS]
    published_flows = flows_all[:MAX_FLOWS]
    commands_inventory = [
        {
            "command_code": code,
            "command_name": COMMANDS[code][0],
            "request_name": COMMANDS[code][1],
            "answer_name": COMMANDS[code][2],
            "observation_count": command_counts.get(COMMANDS[code][0], 0),
        }
        for code in SUPPORTED_COMMAND_CODES
    ]
    captures = sorted({event["capture_file"] for event in events if event.get("capture_file")})
    provenance = dict(input_provenance or {})
    provenance.setdefault("capture_files", captures)
    provenance.setdefault("event_count", len(events))
    provenance.setdefault("transaction_count", len(transaction_document.get("transactions") or []))
    limitations = list(LIMITATIONS)
    if not observations:
        limitations.append("no Rx AAR/AAA, RAR/RAA, ASR/ASA or STR/STA transaction was observed")
    if any(obs["media_authorization"]["undecoded_component_count"] for obs in published):
        limitations.append(
            "some Media-Component-Description grouped evidence was not decoder-proven; child structure is not published for those components"
        )
    return {
        "analysis_name": ANALYSIS_NAME,
        "analysis_version": ANALYSIS_VERSION,
        "domain": DOMAIN,
        "capability": {
            "application_id": RX_APPLICATION_ID,
            "application_name": "Rx",
            "supported_commands": [f"{COMMANDS[code][1]}/{COMMANDS[code][2]}" for code in SUPPORTED_COMMAND_CODES],
            "supported_command_codes": list(SUPPORTED_COMMAND_CODES),
            "unknown_command_policy": "PRESERVED_WITHOUT_RX_SEMANTICS",
            "non_rx_application_policy": "IGNORED_NOT_RX",
            "vendor_namespace_policy": "CODE_VENDOR_AND_VENDOR_SPECIFIC_FLAG",
            "reservation_priority_vendor_id": RESERVATION_PRIORITY_VENDOR_ID,
            "result_dimensions": [
                "HEADER_ERROR_FLAG",
                "BASE_RESULT_CODE",
                "3GPP_EXPERIMENTAL_RESULT",
                "APPLICATION_RESULT",
                "TRANSACTION_STATUS",
            ],
        },
        "input_provenance": provenance,
        "command_inventory": commands_inventory,
        "observations": published,
        "flow_inventory": {
            "flow_count": len(published_flows),
            "flows_omitted": max(0, len(flows_all) - len(published_flows)),
            "endpoint_key_status": "PROVIDED" if endpoint_key is not None else "ABSENT",
            "flows": published_flows,
        },
        "completeness": {
            "observation_count": len(observations),
            "observations_omitted": max(0, len(observations) - len(published)),
            "rx_transaction_count": len(observations),
            "flow_count": len(flows_all),
            "flows_omitted": max(0, len(flows_all) - len(published_flows)),
            "fully_supported_observation_count": sum(
                1 for obs in published if obs["correlation_status"] == "MATCHED"
            ),
        },
        "not_confirmed": list(NOT_CONFIRMED),
        "limitations": limitations[:MAX_LIMITATIONS],
    }


def render_timeline(document: dict[str, Any]) -> str:
    lines = [
        "Diameter IMS Rx application timeline",
        "capture(s): " + ", ".join(document["input_provenance"].get("capture_files") or []),
        "",
    ]
    rows = []
    for observation in document["observations"]:
        frame = observation.get("request_frame") or observation.get("answer_frame") or 0
        rows.append((frame, observation))
    for _frame, observation in sorted(rows, key=lambda item: item[0]):
        result = observation["result"]
        codes = result["base_result_codes"] or result["experimental_result_codes"]
        lines.append(
            f"frame {observation.get('request_frame') or observation.get('answer_frame')}: "
            f"{observation['request_message_name']}/{observation['answer_message_name']} "
            f"{observation['command_name']} "
            f"status={observation['correlation_status']} "
            f"result={codes or 'MISSING'} "
            f"outcome={observation['procedure_outcome']} "
            f"media_components={observation['media_authorization']['media_component_count']} "
            f"flows={observation['media_authorization']['flow_description_count']}"
        )
    if not document["observations"]:
        lines.append("no Rx observations")
    lines.append("")
    lines.append("Bearer establishment, RTP delivery and audio success are never inferred from Rx.")
    return "\n".join(lines) + "\n"


def validate_analysis(document: dict[str, Any]) -> None:
    if document.get("analysis_name") != ANALYSIS_NAME:
        raise InputError("analysis name mismatch")
    if document.get("application_id") is not None:
        raise InputError("application_id must live under capability")
    capability = document.get("capability") or {}
    if capability.get("application_id") != RX_APPLICATION_ID:
        raise InputError("capability application_id must be the Rx Application-ID")
    if document.get("analysis_version") != ANALYSIS_VERSION:
        raise InputError("analysis version mismatch")
    seen: set[str] = set()
    for observation in document.get("observations") or []:
        reference = observation.get("observation_reference")
        if reference in seen:
            raise InputError("duplicate Rx observation reference")
        seen.add(reference)
        if observation.get("application_id") != RX_APPLICATION_ID:
            raise InputError("Rx observation application_id mismatch")
        if observation.get("command_code") not in COMMANDS:
            raise InputError("Rx observation has an unsupported command code")
        prefix = {265: "AUTHORIZATION_", 258: "RE_AUTH_", 274: "ABORT_", 275: "TERMINATION_"}[
            observation["command_code"]
        ]
        if not str(observation.get("procedure_outcome", "")).startswith(prefix):
            raise InputError("Rx observation procedure outcome does not match its command")
        for key in ("request_event_reference", "answer_event_reference"):
            value = observation.get(key)
            if value is not None:
                if not re.fullmatch(r"diameter-event:.+:[0-9]+\.[0-9]+", value):
                    raise InputError(f"invalid event reference in {key}")
        result = observation.get("result") or {}
        if result.get("status") not in (
            "MISSING",
            "SINGLE_BASE",
            "SINGLE_EXPERIMENTAL",
            "DUAL_BASE_AND_EXPERIMENTAL",
            "DUPLICATE",
        ):
            raise InputError("invalid result status")
        if observation.get("bearer_evidence_status") != "BEARER_ESTABLISHMENT_NOT_PROVEN":
            raise InputError("Rx observation must not assert bearer establishment")
        for presence in observation.get("avp_evidence") or []:
            if presence.get("code") in PROTECTED_CODES and presence.get("value_published"):
                raise InputError("a protected Rx AVP published a value")
    for flow in (document.get("flow_inventory") or {}).get("flows") or []:
        reference = flow.get("flow_reference")
        if not isinstance(reference, str) or not reference.startswith("diameter-rx-flow:"):
            raise InputError("invalid Rx flow reference")
        if flow.get("source_endpoint_reference") and "endpoint-hmac-sha256:v1:" not in flow["source_endpoint_reference"]:
            raise InputError("flow endpoint reference is not a capture-scoped HMAC reference")