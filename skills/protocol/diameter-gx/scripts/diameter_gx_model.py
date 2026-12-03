#!/usr/bin/env python3
"""Bounded Diameter Gx (3GPP TS 29.212) policy-control evidence model.

The model consumes accepted Diameter Core events and transactions. It never
parses packet bytes, never re-correlates Request/Answer pairs, and never emits a
PCC enforcement, bearer, media-delivery or call verdict.

Three evidence categories stay separate:

* rule instructions (Charging-Rule-Install / Charging-Rule-Remove);
* rule-level reports (Charging-Rule-Report / PCC-Rule-Status / Rule-Failure-Code);
* instance rule history derived only from capture-local identity.

The vocabulary follows 3GPP TS 29.212 V19.1.0 (2026-02), Release 19 and RFC 6733.
Every mapped code retains its numeric identity; an unreviewed value is never
given an invented name.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sys
from pathlib import Path
from typing import Any

ANALYSIS_NAME = "diameter-gx"
ANALYSIS_VERSION = "1.0.0"
DOMAIN = "protocol"

GX_APPLICATION_ID = 16777238
THREEGPP_VENDOR_ID = 10415

MAX_OBSERVATIONS = 256
MAX_SESSIONS = 128
MAX_RULES = 256
MAX_RULE_ENTRIES_PER_OBSERVATION = 64
MAX_QOS_OBSERVATIONS = 256
MAX_FLOWS = 512
MAX_REVIEWED_VALUES = 16
MAX_GROUP_CHILDREN = 64
MAX_LIMITATIONS = 24

TRANSACTION_REFERENCE_PATTERN = re.compile(r"^diameter-tx:.+:[0-9]+:[0-9]+\.[0-9]+$")
EVENT_REFERENCE_PATTERN = re.compile(r"^diameter-event:.+:[0-9]+\.[0-9]+$")
RULE_REFERENCE_PATTERN = re.compile(r"^rule-hmac-sha256:v1:[0-9a-f]{64}$")
ENDPOINT_REFERENCE_PATTERN = re.compile(r"^endpoint-hmac-sha256:v1:[0-9a-f]{64}$")

COMMANDS = {
    272: ("Credit-Control", "CCR", "CCA"),
    258: ("Re-Auth", "RAR", "RAA"),
}
SUPPORTED_COMMAND_CODES = tuple(sorted(COMMANDS))

CC_REQUEST_TYPES = {
    1: "INITIAL_REQUEST",
    2: "UPDATE_REQUEST",
    3: "TERMINATION_REQUEST",
    4: "EVENT_REQUEST",
}
GX_LIFECYCLE_REQUEST_TYPES = {1: "INITIAL", 2: "UPDATE", 3: "TERMINATION"}

FLOW_DIRECTIONS = {
    0: "UNSPECIFIED",
    1: "DOWNLINK",
    2: "UPLINK",
    3: "BIDIRECTIONAL",
}

# Reviewed Gx AVP vocabulary: (code, name, vendor_id, grouped, data_type, sensitive).
# ``vendor_id`` None is the base Diameter / Credit-Control namespace.
AVP_VOCABULARY = (
    (263, "Session-Id", None, False, "UTF8String", True),
    (258, "Auth-Application-Id", None, False, "Unsigned32", False),
    (268, "Result-Code", None, False, "Unsigned32", False),
    (297, "Experimental-Result", None, True, "Grouped", False),
    (298, "Experimental-Result-Code", None, False, "Unsigned32", False),
    (264, "Origin-Host", None, False, "DiameterIdentity", True),
    (296, "Origin-Realm", None, False, "DiameterIdentity", True),
    (283, "Destination-Realm", None, False, "DiameterIdentity", True),
    (293, "Destination-Host", None, False, "DiameterIdentity", True),
    (277, "Auth-Session-State", None, False, "Enumerated", False),
    (279, "Failed-AVP", None, True, "Grouped", False),
    (281, "Error-Message", None, False, "UTF8String", False),
    (294, "Error-Reporting-Host", None, False, "DiameterIdentity", True),
    (285, "Re-Auth-Request-Type", None, False, "Enumerated", False),
    (295, "Termination-Cause", None, False, "Enumerated", False),
    (415, "CC-Request-Number", None, False, "Unsigned32", False),
    (416, "CC-Request-Type", None, False, "Enumerated", False),
    (432, "Rating-Group", None, False, "Unsigned32", False),
    (439, "Service-Identifier", None, False, "Unsigned32", False),
    (443, "Subscription-Id", None, True, "Grouped", True),
    (444, "Subscription-Id-Data", None, False, "UTF8String", True),
    (450, "Subscription-Id-Type", None, False, "Enumerated", True),
    (501, "Access-Network-Charging-Address", THREEGPP_VENDOR_ID, False, "Address", True),
    (507, "Flow-Description", THREEGPP_VENDOR_ID, False, "IPFilterRule", True),
    (509, "Flow-Number", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (511, "Flow-Status", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (515, "Max-Requested-Bandwidth-DL", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (516, "Max-Requested-Bandwidth-UL", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (1000, "Bearer-Usage", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1001, "Charging-Rule-Install", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (1002, "Charging-Rule-Remove", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (1003, "Charging-Rule-Definition", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (1004, "Charging-Rule-Base-Name", THREEGPP_VENDOR_ID, False, "UTF8String", True),
    (1005, "Charging-Rule-Name", THREEGPP_VENDOR_ID, False, "OctetString", True),
    (1006, "Event-Trigger", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1008, "Offline", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1009, "Online", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1010, "Precedence", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (1016, "QoS-Information", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (1018, "Charging-Rule-Report", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (1019, "PCC-Rule-Status", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1020, "Bearer-Identifier", THREEGPP_VENDOR_ID, False, "OctetString", True),
    (1023, "Bearer-Control-Mode", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1025, "Guaranteed-Bitrate-DL", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (1026, "Guaranteed-Bitrate-UL", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (1027, "IP-CAN-Type", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1028, "QoS-Class-Identifier", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1031, "Rule-Failure-Code", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1032, "RAT-Type", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1034, "Allocation-Retention-Priority", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (1040, "APN-Aggregate-Max-Bitrate-DL", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (1041, "APN-Aggregate-Max-Bitrate-UL", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (1046, "Priority-Level", THREEGPP_VENDOR_ID, False, "Unsigned32", False),
    (1047, "Pre-emption-Capability", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1048, "Pre-emption-Vulnerability", THREEGPP_VENDOR_ID, False, "Enumerated", False),
    (1058, "Flow-Information", THREEGPP_VENDOR_ID, True, "Grouped", False),
    (1080, "Flow-Direction", THREEGPP_VENDOR_ID, False, "Enumerated", False),
)

AVP_NAMES = {code: name for code, name, _, _, _, _ in AVP_VOCABULARY}
GROUPED_CODES = {code for code, _, _, grouped, _, _ in AVP_VOCABULARY if grouped}
AVP_VENDORS = {code: vendor for code, _, vendor, _, _, _ in AVP_VOCABULARY}
AVP_TYPES = {code: avp_type for code, _, _, _, avp_type, _ in AVP_VOCABULARY}
PROTECTED_CODES = {code for code, _, _, _, _, sensitive in AVP_VOCABULARY if sensitive}

COMMAND_AVPS = {
    (272, "REQUEST"): (263, 258, 264, 296, 283, 416, 415, 443, 1027, 1032, 295, 1016,
                       1006, 1018, 1009, 1008, 1000, 1020, 501),
    (272, "ANSWER"): (263, 258, 268, 297, 279, 281, 294, 264, 296, 1016, 1006, 1018),
    (258, "REQUEST"): (263, 258, 285, 264, 296, 283, 293, 1001, 1002, 1016, 1018,
                       1006, 1009, 1008, 1023, 1027),
    (258, "ANSWER"): (263, 258, 268, 279, 281, 294, 264, 296),
}

REVIEWED_ENUMS = {
    277: {0: "NO_STATE_MAINTAINED", 1: "STATE_MAINTAINED"},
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
    416: dict(CC_REQUEST_TYPES),
    511: {
        0: "ENABLED-UPLINK",
        1: "ENABLED-DOWNLINK",
        2: "ENABLED",
        3: "DISABLED",
        4: "REMOVED",
    },
    1000: {0: "GENERAL", 1: "IMS_SIGNALLING", 2: "DEDICATED"},
    1008: {0: "DISABLE_OFFLINE", 1: "ENABLE_OFFLINE"},
    1009: {0: "DISABLE_ONLINE", 1: "ENABLE_ONLINE"},
    1019: {0: "ACTIVE", 1: "INACTIVE", 2: "TEMPORARILY_INACTIVE"},
    1023: {0: "UE_ONLY", 1: "RESERVED", 2: "UE_NW"},
    1027: {
        0: "3GPP-GPRS",
        1: "DOCSIS",
        2: "xDSL",
        3: "WiMAX",
        4: "3GPP2",
        5: "3GPP-EPS",
        6: "Non-3GPP-EPS",
        7: "FBA",
        8: "3GPP-5GS",
        9: "Non-3GPP-5GS",
    },
    1028: {
        1: "QCI_1", 2: "QCI_2", 3: "QCI_3", 4: "QCI_4", 5: "QCI_5",
        6: "QCI_6", 7: "QCI_7", 8: "QCI_8", 9: "QCI_9",
        65: "QCI_65", 66: "QCI_66", 69: "QCI_69", 70: "QCI_70",
    },
    1031: {
        1: "UNKNOWN_RULE_NAME",
        2: "RATING_GROUP_ERROR",
        3: "SERVICE_IDENTIFIER_ERROR",
        4: "GW_PCEF_MALFUNCTION",
        5: "RESOURCES_LIMITATION",
        6: "MAX_NR_BEARERS_REACHED",
        7: "UNKNOWN_BEARER_ID",
        8: "MISSING_BEARER_ID",
        9: "MISSING_FLOW_DESCRIPTION",
        10: "RESOURCE_ALLOCATION_FAILURE",
        11: "UNSUCCESSFUL_QOS_VALIDATION",
        12: "INCORRECT_FLOW_INFORMATION",
        13: "PS_TO_CS_HANDOVER",
        14: "TDF_APPLICATION_IDENTIFIER_ERROR",
        15: "NO_BEARER_BOUND",
        16: "FILTER_RESTRICTIONS",
        17: "AN_GW_FAILED",
        18: "MISSING_REDIRECT_SERVER_ADDRESS",
        19: "CM_END_USER_SERVICE_DENIED",
        20: "CM_CREDIT_CONTROL_NOT_APPLICABLE",
        21: "CM_AUTHORIZATION_REJECTED",
        22: "CM_USER_UNKNOWN",
        23: "CM_RATING_FAILED",
        24: "ROUTING_RULE_REJECTION",
    },
    1032: {
        0: "WLAN", 1: "VIRTUAL", 2: "TRUSTED-N3GA", 3: "WIRELINE",
        4: "WIRELINE-CABLE", 5: "WIRELINE-BBF",
        1000: "UTRAN", 1001: "GERAN", 1002: "GAN", 1003: "HSPA_EVOLUTION",
        1004: "EUTRAN", 1005: "EUTRAN-NB-IoT", 1006: "NG-RAN", 1007: "LTE-M",
        1008: "NR-U",
    },
    1047: {0: "PRE-EMPTION_CAPABILITY_ENABLED", 1: "PRE-EMPTION_CAPABILITY_DISABLED"},
    1048: {0: "PRE-EMPTION_VULNERABILITY_ENABLED", 1: "PRE-EMPTION_VULNERABILITY_DISABLED"},
    1080: dict(FLOW_DIRECTIONS),
}

# Reviewed base Result-Code names (RFC 6733).
BASE_RESULT_NAMES = {
    1001: "DIAMETER_MULTI_ROUND_AUTH",
    2001: "DIAMETER_SUCCESS",
    2002: "DIAMETER_LIMITED_SUCCESS",
    3001: "DIAMETER_COMMAND_UNSUPPORTED",
    3002: "DIAMETER_UNABLE_TO_DELIVER",
    3003: "DIAMETER_REALM_NOT_SERVED",
    3004: "DIAMETER_TOO_BUSY",
    3005: "DIAMETER_LOOP_DETECTED",
    3006: "DIAMETER_REDIRECT_INDICATION",
    3007: "DIAMETER_APPLICATION_UNSUPPORTED",
    3008: "DIAMETER_INVALID_HDR_BITS",
    3009: "DIAMETER_INVALID_AVP_BITS",
    3010: "DIAMETER_UNKNOWN_PEER",
    3011: "DIAMETER_REALM_REDIRECT_INDICATION",
    4001: "DIAMETER_AUTHENTICATION_REJECTED",
    4002: "DIAMETER_OUT_OF_SPACE",
    4010: "DIAMETER_END_USER_SERVICE_DENIED",
    4011: "DIAMETER_CREDIT_CONTROL_NOT_APPLICABLE",
    4012: "DIAMETER_CREDIT_LIMIT_REACHED",
    5001: "DIAMETER_AVP_UNSUPPORTED",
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

LIMITATIONS = [
    "the Gx Application-ID does not prove a specific PCRF, PCEF or P-GW implementation",
    "an observed rule instruction is not proof of PCC rule enforcement, bearer binding or user-plane delivery",
    "a Charging-Rule-Report is an observed PCEF report; it is not independently verified enforcement evidence",
    "a Diameter Result-Code is protocol evidence only; it is not proof of bearer establishment, media delivery or call success",
    "Session-Id, Subscription-Id, origin/destination identity, raw rule names and Flow-Description values are never published",
    "the analysis consumes accepted Diameter Core correlation and never constructs a new Request/Answer pair",
    "capture-local session boundaries are observations inside one capture; cross-capture continuity is never assumed",
]

NOT_CONFIRMED = [
    "PCC rule enforcement is not proven",
    "dedicated bearer establishment is not proven",
    "E-RAB setup or NAS bearer activation is not proven",
    "user-plane traffic delivery, two-way audio or IMS call success is not proven",
    "Rx-to-Gx, Gx-to-GTPv2-C, Gx-to-S1AP/NAS or Gx-to-RTP ownership correlation is not established",
    "a predefined rule definition that is absent from the capture is never reconstructed",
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


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------


def _validate_event(event: dict[str, Any]) -> None:
    for field in ("capture_file", "frame_number", "message_occurrence", "command_code",
                  "application_id", "direction", "transport", "avps", "result"):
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
    for field in ("transaction_reference", "command_code", "application_id",
                  "correlation_status", "request", "answer"):
        if field not in transaction:
            raise InputError(f"missing required transaction field: {field}")
    if transaction["transaction_reference"] is None or transaction["command_code"] is None or transaction["application_id"] is None:
        raise InputError("transaction identity fields must not be null")
    if not isinstance(transaction["transaction_reference"], str) or not TRANSACTION_REFERENCE_PATTERN.fullmatch(transaction["transaction_reference"]):
        raise InputError("transaction_reference is not a valid Diameter Core transaction reference")
    status = transaction["correlation_status"]
    if status not in ("MATCHED", "OPEN_REQUEST", "RESPONSE_ONLY", "AMBIGUOUS"):
        raise InputError("transaction has an unsupported correlation_status")
    if status == "MATCHED" and (transaction["request"] is None or transaction["answer"] is None):
        raise InputError("MATCHED transaction must publish request and answer")
    if status == "OPEN_REQUEST" and (transaction["request"] is None or transaction["answer"] is not None):
        raise InputError("OPEN_REQUEST transaction must publish only a request")
    if status == "RESPONSE_ONLY" and (transaction["request"] is not None or transaction["answer"] is None):
        raise InputError("RESPONSE_ONLY transaction must publish only an answer")
    if status == "AMBIGUOUS":
        if transaction["request"] is not None or transaction["answer"] is None:
            raise InputError("AMBIGUOUS transaction must publish an answer and no selected request")
        if not transaction.get("response_candidates"):
            raise InputError("AMBIGUOUS transaction must retain candidate references")


def event_reference(event: dict[str, Any]) -> str:
    return f"diameter-event:{event['capture_file']}:{event['frame_number']}.{event['message_occurrence']}"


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
    # Every supported Gx event must be covered by an accepted transaction.
    for event in events:
        if event["application_id"] != GX_APPLICATION_ID or event["command_code"] not in COMMANDS:
            continue
        key = (event["frame_number"], event["message_occurrence"])
        if key not in referenced:
            raise InputError(
                "supplied Core transactions do not cover every Gx event: "
                f"frame {event['frame_number']} occurrence {event['message_occurrence']}"
            )
    return index, transactions


# ---------------------------------------------------------------------------
# AVP helpers
# ---------------------------------------------------------------------------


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
    return "3GPP" if AVP_VENDORS.get(code) == THREEGPP_VENDOR_ID else "BASE"


def _scalar(avp: dict[str, Any]) -> Any:
    if "reviewed_value" in avp:
        return avp.get("reviewed_value")
    return avp.get("value")


def _int_scalar(avp: dict[str, Any]) -> int | None:
    value = _scalar(avp)
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if re.fullmatch(r"-?[0-9]+", text):
            return int(text)
    return None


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


def _children(node: dict[str, Any], code: int) -> list[dict[str, Any]]:
    return [
        child
        for child in node.get("children") or []
        if isinstance(child, dict)
        and child.get("code") == code
        and _avp_namespace(child) == _namespace_for_code(code)
    ]


def _first_int(nodes: list[dict[str, Any]]) -> int | None:
    for node in nodes:
        value = _int_scalar(node)
        if value is not None:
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
        code = child.get("code") if isinstance(child, dict) else None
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
        entry["value_published"] = bool(entry["reviewed_values"]) and not entry["sensitive"]
    omitted = int(avp.get("children_omitted") or 0) + max(0, len(groups) - len(published))
    return published, omitted


def _presence(event: dict[str, Any] | None, code: int, omitted: int) -> dict[str, Any]:
    grouped = code in GROUPED_CODES
    matches = _avps(event, code)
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


def _unreviewed_avps(*events: dict[str, Any] | None) -> list[dict[str, Any]]:
    groups: dict[tuple[int, str, Any], dict[str, Any]] = {}
    for event in events:
        if not event:
            continue
        for avp in event.get("avps") or []:
            code = avp.get("code")
            if not isinstance(code, int) or isinstance(code, bool):
                continue
            namespace = _avp_namespace(avp)
            if code in AVP_NAMES and namespace == _namespace_for_code(code):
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
    if isinstance(code, int) and 2000 <= code < 3000:
        classification = "SUCCESS"
    elif isinstance(code, int) and 5000 <= code < 6000:
        classification = "PERMANENT_FAILURE"
    else:
        classification = "UNKNOWN"
    return {
        "namespace": "3GPP" if vendor_id == THREEGPP_VENDOR_ID else f"VENDOR_{vendor_id}",
        "vendor_id": vendor_id,
        "code": code,
        "name": None,
        "reviewed": False,
        "classification": classification,
    }


def _result_evidence(result: dict[str, Any]) -> dict[str, Any]:
    base_raw = result.get("base_result_codes")
    experimental_raw = result.get("experimental_results")
    base_entries: list[dict[str, Any]] = []
    experimental_entries: list[dict[str, Any]] = []
    if isinstance(base_raw, list):
        for item in base_raw:
            code = item.get("code") if isinstance(item, dict) else item
            if isinstance(code, int) and not isinstance(code, bool):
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
    distinct_base = {entry["code"] for entry in base_entries}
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


# ---------------------------------------------------------------------------
# Privacy-safe identities
# ---------------------------------------------------------------------------


def _decode_rule_identity(value: Any) -> bytes | None:
    """Return the rule-name bytes without publishing the human-readable name.

    TShark renders an OctetString AVP as colon-separated hexadecimal; a
    UTF8String AVP arrives as plain text. Both are normalised to bytes so the
    same logical rule name maps to one capture-scoped reference.
    """
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value).encode("utf-8")
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}:)+[0-9a-fA-F]{2}", text):
        try:
            return bytes.fromhex(text.replace(":", ""))
        except ValueError:
            return None
    return text.encode("utf-8")


def _rule_reference(kind: str, value: Any, key: bytes | None, capture_sha256: str | None) -> str | None:
    identity = _decode_rule_identity(value)
    if identity is None or key is None or capture_sha256 is None:
        return None
    digest = hmac.new(
        key,
        f"diameter-gx-rule:v1\x00{capture_sha256}\x00{kind}\x00".encode("utf-8") + identity,
        hashlib.sha256,
    ).hexdigest()
    return "rule-hmac-sha256:v1:" + digest


def _endpoint_ref_helper() -> Any:
    helper = Path(__file__).resolve().parents[2] / "sdp-rtp" / "scripts"
    if str(helper) not in sys.path:
        sys.path.insert(0, str(helper))
    try:
        import endpoint_reference  # noqa: F401
    except ImportError:  # pragma: no cover - defensive
        return None
    return endpoint_reference


_FLOW_ACTIONS = {"permit", "deny"}
_FLOW_DIRECTIONS = {"in", "out"}
_PROTOCOL_NAMES = {"ip": 0, "ipv4": 0, "ipv6": 0, "tcp": 6, "udp": 17, "sctp": 132}


def _parse_flow_description(rule: Any) -> dict[str, Any]:
    if not isinstance(rule, str) or not rule.strip():
        return {"parse_status": "UNDECODED", "direction": None, "action": None,
                "protocol": None, "source": None, "destination": None}
    tokens = rule.split()
    if len(tokens) < 6 or tokens[0].lower() not in _FLOW_ACTIONS or tokens[1].lower() not in _FLOW_DIRECTIONS:
        return {"parse_status": "MALFORMED", "direction": None, "action": None,
                "protocol": None, "source": None, "destination": None}
    try:
        to_index = tokens.index("to")
        from_index = tokens.index("from")
    except ValueError:
        return {"parse_status": "MALFORMED", "direction": None, "action": None,
                "protocol": None, "source": None, "destination": None}
    protocol_token = tokens[2].lower()
    protocol = _PROTOCOL_NAMES.get(protocol_token)
    if protocol is None:
        try:
            protocol = int(protocol_token)
        except ValueError:
            protocol = None

    def endpoint(parts: list[str]) -> dict[str, Any] | None:
        if not parts or parts[0].lower() in ("any", "assigned"):
            return None
        address = parts[0].split("/")[0]
        port = None
        if len(parts) > 1 and parts[1].isdigit():
            port = int(parts[1])
        return {"address": address, "port": port}

    return {
        "parse_status": "DECODED",
        "direction": tokens[1].lower(),
        "action": tokens[0].lower(),
        "protocol": protocol,
        "source": endpoint(tokens[from_index + 1 : to_index]),
        "destination": endpoint(tokens[to_index + 1 :]),
    }


def _endpoint_reference(
    endpoint: dict[str, Any] | None,
    *,
    protocol: int | None,
    key: bytes | None,
    capture_sha256: str | None,
) -> str | None:
    # Only a decoded UDP endpoint has a comparable capture-scoped projection.
    if endpoint is None or key is None or capture_sha256 is None or protocol != 17:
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


# ---------------------------------------------------------------------------
# QoS and flow evidence
# ---------------------------------------------------------------------------


def _qos_projection(
    node: dict[str, Any],
    *,
    reference: str,
    scope: str,
    rule_reference: str | None,
    source_event_reference: str,
) -> dict[str, Any]:
    children = node.get("children") or []
    structure_proven = node.get("grouping_status") == "DECODED" and bool(children)
    qci_avps = _children(node, 1028)
    arp_nodes = _children(node, 1034)
    arp = arp_nodes[0] if arp_nodes else None
    arp_structure = bool(arp and arp.get("grouping_status") == "DECODED" and arp.get("children"))
    qci_code = _first_int(qci_avps)
    priority_level = _first_int(_children(arp, 1046)) if arp and arp_structure else None
    pre_emption_capability = _first_int(_children(arp, 1047)) if arp and arp_structure else None
    pre_emption_vulnerability = _first_int(_children(arp, 1048)) if arp and arp_structure else None
    missing: list[str] = []
    if not structure_proven:
        missing.append("QOS_STRUCTURE_NOT_PROVEN")
    if qci_code is None:
        missing.append("QOS_CLASS_IDENTIFIER_NOT_OBSERVED")
    if arp is None:
        missing.append("ALLOCATION_RETENTION_PRIORITY_NOT_OBSERVED")
    elif arp_structure and priority_level is None:
        missing.append("PRIORITY_LEVEL_NOT_OBSERVED")
    return {
        "qos_reference": reference,
        "scope": scope,
        "rule_reference": rule_reference,
        "structure_proven": structure_proven,
        "qos_class_identifier": {
            "code": qci_code,
            "name": REVIEWED_ENUMS[1028].get(qci_code) if qci_code is not None else None,
        },
        "allocation_retention_priority": {
            "structure_proven": arp_structure,
            "priority_level": priority_level,
            "pre_emption_capability": {
                "code": pre_emption_capability,
                "name": REVIEWED_ENUMS[1047].get(pre_emption_capability) if pre_emption_capability is not None else None,
            },
            "pre_emption_vulnerability": {
                "code": pre_emption_vulnerability,
                "name": REVIEWED_ENUMS[1048].get(pre_emption_vulnerability) if pre_emption_vulnerability is not None else None,
            },
        },
        "guaranteed_bitrate_ul": _first_int(_children(node, 1026)),
        "guaranteed_bitrate_dl": _first_int(_children(node, 1025)),
        "max_requested_bandwidth_ul": _first_int(_children(node, 516)),
        "max_requested_bandwidth_dl": _first_int(_children(node, 515)),
        "apn_aggregate_max_bitrate_ul": _first_int(_children(node, 1041)),
        "apn_aggregate_max_bitrate_dl": _first_int(_children(node, 1040)),
        "bandwidth_unit": "bits_per_second",
        "missing_evidence": missing,
        "source_event_reference": source_event_reference,
    }


def _flows_from_definition(
    definition: dict[str, Any],
    *,
    event: dict[str, Any],
    context: str,
    key: bytes | None,
    capture_sha256: str | None,
) -> list[dict[str, Any]]:
    flows: list[dict[str, Any]] = []
    for flow_index, flow_node in enumerate(_children(definition, 1058), start=1):
        decoded = flow_node.get("grouping_status") == "DECODED" and bool(flow_node.get("children"))
        description_avps = _children(flow_node, 507)
        raw_rule = _scalar(description_avps[0]) if description_avps else None
        parsed = _parse_flow_description(raw_rule) if decoded else {
            "parse_status": "UNDECODED", "direction": None, "action": None,
            "protocol": None, "source": None, "destination": None,
        }
        direction_code = _first_int(_children(flow_node, 1080)) if decoded else None
        direction_name = FLOW_DIRECTIONS.get(direction_code) if direction_code is not None else None
        flow_reference = (
            f"gx-rule-flow:{event['capture_file']}:{event['frame_number']}."
            f"{event['message_occurrence']}:{context}.{flow_index}"
        )
        source_ref = _endpoint_reference(
            parsed["source"], protocol=parsed["protocol"], key=key, capture_sha256=capture_sha256
        )
        destination_ref = _endpoint_reference(
            parsed["destination"], protocol=parsed["protocol"], key=key, capture_sha256=capture_sha256
        )
        flows.append({
            "flow_reference": flow_reference,
            "direction": direction_name,
            "direction_code": direction_code,
            "flow_description_direction": parsed["direction"],
            "action": parsed["action"],
            "protocol": parsed["protocol"],
            "flow_description_status": parsed["parse_status"],
            "source_endpoint_reference": source_ref,
            "destination_endpoint_reference": destination_ref,
            "endpoint_reference_status": (
                "ESTABLISHED"
                if source_ref is not None and destination_ref is not None
                else "UNAVAILABLE"
            ),
            "structure_proven": decoded,
            "source_event_reference": event_reference(event),
        })
    return flows


def _definition_signature(definition: dict[str, Any]) -> str:
    """Internal definition signature for conflict detection; never published."""
    flow_tokens = []
    for flow in _children(definition, 1058):
        description = _children(flow, 507)
        flow_tokens.append(
            (
                str(_scalar(description[0])) if description else None,
                _first_int(_children(flow, 1080)),
            )
        )
    qos_nodes = _children(definition, 1016)
    qos_tokens = None
    if qos_nodes:
        qos = qos_nodes[0]
        arp_nodes = _children(qos, 1034)
        arp = arp_nodes[0] if arp_nodes else None
        qos_tokens = (
            _first_int(_children(qos, 1028)),
            _first_int(_children(arp, 1046)) if arp else None,
            _first_int(_children(arp, 1047)) if arp else None,
            _first_int(_children(arp, 1048)) if arp else None,
            _first_int(_children(qos, 1026)),
            _first_int(_children(qos, 1025)),
            _first_int(_children(qos, 516)),
            _first_int(_children(qos, 515)),
        )
    return json.dumps(
        {
            "precedence": _first_int(_children(definition, 1010)),
            "rating_group": _first_int(_children(definition, 432)),
            "service_identifier": _first_int(_children(definition, 439)),
            "flow_status": _first_int(_children(definition, 511)),
            "qos": qos_tokens,
            "flows": sorted(flow_tokens, key=lambda item: (str(item[0]), item[1] if item[1] is not None else -1)),
        },
        sort_keys=True,
    )


# ---------------------------------------------------------------------------
# Rule instruction and report extraction
# ---------------------------------------------------------------------------


def _rule_instructions(
    event: dict[str, Any] | None,
    *,
    observation_reference: str,
    session_reference: str | None,
    key: bytes | None,
    capture_sha256: str | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    instructions: list[dict[str, Any]] = []
    qos_observations: list[dict[str, Any]] = []
    if event is None:
        return instructions, qos_observations
    for action_code, action in ((1001, "INSTALL"), (1002, "REMOVE")):
        groups = _avps(event, action_code)
        for group_index, group in enumerate(groups[:MAX_RULE_ENTRIES_PER_OBSERVATION], start=1):
            structure_proven = group.get("grouping_status") == "DECODED" and bool(group.get("children"))
            base_context = f"{action.lower()}.{group_index}"
            if not structure_proven:
                instructions.append({
                    "instruction_reference": (
                        f"gx-rule-instruction:{event['capture_file']}:{event['frame_number']}."
                        f"{event['message_occurrence']}:{base_context}"
                    ),
                    "instruction_kind": "UNPROVEN_STRUCTURE",
                    "action": action,
                    "rule_reference": None,
                    "rule_reference_status": "UNAVAILABLE",
                    "rule_identity_kind": None,
                    "rule_origin": None,
                    "session_reference": session_reference,
                    "observation_reference": observation_reference,
                    "source_frame": event["frame_number"],
                    "source_event_reference": event_reference(event),
                    "avp_reference": group.get("avp_reference"),
                    "structure_proven": False,
                    "bearer_identifier_present": bool(_children(group, 1020)),
                    "definition": None,
                    "predefined_reference": None,
                })
                continue
            definitions = _children(group, 1003)
            for definition_index, definition in enumerate(
                definitions[:MAX_RULE_ENTRIES_PER_OBSERVATION], start=1
            ):
                definition_structure = (
                    definition.get("grouping_status") == "DECODED" and bool(definition.get("children"))
                )
                name_avps = _children(definition, 1005)
                name_value = _scalar(name_avps[0]) if name_avps else None
                rule_ref = _rule_reference("rule", name_value, key, capture_sha256)
                qos_nodes = _children(definition, 1016)
                qos_projection = None
                if qos_nodes:
                    qos_reference = (
                        f"gx-qos:{event['capture_file']}:{event['frame_number']}."
                        f"{event['message_occurrence']}:{base_context}.{definition_index}"
                    )
                    qos_projection = _qos_projection(
                        qos_nodes[0],
                        reference=qos_reference,
                        scope="RULE_DEFINITION",
                        rule_reference=rule_ref,
                        source_event_reference=event_reference(event),
                    )
                    qos_observations.append(qos_projection)
                flows = _flows_from_definition(
                    definition,
                    event=event,
                    context=f"{base_context}.{definition_index}",
                    key=key,
                    capture_sha256=capture_sha256,
                )
                instructions.append({
                    "instruction_reference": (
                        f"gx-rule-instruction:{event['capture_file']}:{event['frame_number']}."
                        f"{event['message_occurrence']}:{base_context}.{definition_index}"
                    ),
                    "instruction_kind": "DYNAMIC_DEFINITION",
                    "action": action,
                    "rule_reference": rule_ref,
                    "rule_reference_status": "ESTABLISHED" if rule_ref else "UNAVAILABLE",
                    "rule_identity_kind": "RULE_NAME",
                    "rule_origin": "DYNAMIC",
                    "session_reference": session_reference,
                    "observation_reference": observation_reference,
                    "source_frame": event["frame_number"],
                    "source_event_reference": event_reference(event),
                    "avp_reference": definition.get("avp_reference"),
                    "structure_proven": definition_structure,
                    "bearer_identifier_present": bool(_children(group, 1020)),
                    "definition": {
                        "precedence": _first_int(_children(definition, 1010)),
                        "service_identifier": _first_int(_children(definition, 439)),
                        "rating_group": _first_int(_children(definition, 432)),
                        "flow_status": {
                            "code": _first_int(_children(definition, 511)),
                            "name": (
                                REVIEWED_ENUMS[511].get(_first_int(_children(definition, 511)))
                                if _first_int(_children(definition, 511)) is not None
                                else None
                            ),
                        },
                        "qos": qos_projection,
                        "flows": flows,
                    },
                    "predefined_reference": None,
                    "_definition_signature": _definition_signature(definition),
                })
            for index, name_avp in enumerate(_children(group, 1005), start=1):
                value = _scalar(name_avp)
                rule_ref = _rule_reference("rule", value, key, capture_sha256)
                instructions.append({
                    "instruction_reference": (
                        f"gx-rule-instruction:{event['capture_file']}:{event['frame_number']}."
                        f"{event['message_occurrence']}:{base_context}.name.{index}"
                    ),
                    "instruction_kind": "RULE_NAME_REFERENCE",
                    "action": action,
                    "rule_reference": rule_ref,
                    "rule_reference_status": "ESTABLISHED" if rule_ref else "UNAVAILABLE",
                    "rule_identity_kind": "RULE_NAME",
                    "rule_origin": "PREDEFINED_OR_DYNAMIC_REFERENCE",
                    "session_reference": session_reference,
                    "observation_reference": observation_reference,
                    "source_frame": event["frame_number"],
                    "source_event_reference": event_reference(event),
                    "avp_reference": name_avp.get("avp_reference"),
                    "structure_proven": True,
                    "bearer_identifier_present": bool(_children(group, 1020)),
                    "definition": None,
                    "predefined_reference": None,
                })
            for index, base_avp in enumerate(_children(group, 1004), start=1):
                value = _scalar(base_avp)
                rule_ref = _rule_reference("rule-base", value, key, capture_sha256)
                instructions.append({
                    "instruction_reference": (
                        f"gx-rule-instruction:{event['capture_file']}:{event['frame_number']}."
                        f"{event['message_occurrence']}:{base_context}.base.{index}"
                    ),
                    "instruction_kind": "RULE_BASE_NAME_REFERENCE",
                    "action": action,
                    "rule_reference": rule_ref,
                    "rule_reference_status": "ESTABLISHED" if rule_ref else "UNAVAILABLE",
                    "rule_identity_kind": "RULE_BASE_NAME",
                    "rule_origin": "PREDEFINED_OR_DYNAMIC_REFERENCE",
                    "session_reference": session_reference,
                    "observation_reference": observation_reference,
                    "source_frame": event["frame_number"],
                    "source_event_reference": event_reference(event),
                    "avp_reference": base_avp.get("avp_reference"),
                    "structure_proven": True,
                    "bearer_identifier_present": bool(_children(group, 1020)),
                    "definition": None,
                    "predefined_reference": {
                        "kind": "RULE_BASE_NAME",
                        "rule_origin_status": "PREDEFINED_DEFINITION_NOT_OBSERVED",
                    },
                })
    return instructions, qos_observations


def _rule_reports(
    event: dict[str, Any] | None,
    *,
    observation_reference: str,
    session_reference: str | None,
    key: bytes | None,
    capture_sha256: str | None,
) -> list[dict[str, Any]]:
    reports: list[dict[str, Any]] = []
    if event is None:
        return reports
    for report_index, report in enumerate(_avps(event, 1018)[:MAX_RULE_ENTRIES_PER_OBSERVATION], start=1):
        structure_proven = report.get("grouping_status") == "DECODED" and bool(report.get("children"))
        status_code = _first_int(_children(report, 1019)) if structure_proven else None
        failure_code = _first_int(_children(report, 1031)) if structure_proven else None
        name_nodes = _children(report, 1005) if structure_proven else []
        base_nodes = _children(report, 1004) if structure_proven else []
        references: list[tuple[str | None, str, str]] = []
        for name_avp in name_nodes:
            references.append(
                (_rule_reference("rule", _scalar(name_avp), key, capture_sha256), "RULE_NAME", "RULE_NAME")
            )
        for base_avp in base_nodes:
            references.append(
                (_rule_reference("rule-base", _scalar(base_avp), key, capture_sha256), "RULE_BASE_NAME", "RULE_BASE_NAME")
            )
        if not references:
            references.append((None, "UNRESOLVED", "UNRESOLVED"))
        for rule_index, (rule_ref, identity_kind, reference_kind) in enumerate(references, start=1):
            reports.append({
                "report_reference": (
                    f"gx-rule-report:{event['capture_file']}:{event['frame_number']}."
                    f"{event['message_occurrence']}:{report_index}.{rule_index}"
                ),
                "rule_reference": rule_ref,
                "rule_reference_status": "ESTABLISHED" if rule_ref else "UNAVAILABLE",
                "rule_identity_kind": identity_kind,
                "reference_kind": reference_kind,
                "session_reference": session_reference,
                "observation_reference": observation_reference,
                "source_frame": event["frame_number"],
                "source_event_reference": event_reference(event),
                "avp_reference": report.get("avp_reference"),
                "structure_proven": structure_proven,
                "bearer_identifier_present": bool(_children(report, 1020)),
                "pcc_rule_status": {
                    "code": status_code,
                    "name": REVIEWED_ENUMS[1019].get(status_code) if status_code is not None else None,
                },
                "failure_code": {
                    "code": failure_code,
                    "name": REVIEWED_ENUMS[1031].get(failure_code) if failure_code is not None else None,
                },
                "rule_ownership_status": "RESOLVED" if rule_ref else "UNRESOLVED",
            })
    return reports


# ---------------------------------------------------------------------------
# Session model
# ---------------------------------------------------------------------------


def _session_identity(event: dict[str, Any] | None) -> str | None:
    if event is None:
        return None
    session_avps = _avps(event, 263)
    if not session_avps:
        return None
    value = _scalar(session_avps[0])
    return value if isinstance(value, str) and value else None


def _cc_request(event: dict[str, Any] | None) -> dict[str, Any]:
    if event is None:
        return {
            "cc_request_type": None,
            "cc_request_type_name": None,
            "applicable_to_gx_lifecycle": None,
            "cc_request_number": None,
            "cc_request_number_status": "NOT_OBSERVED",
        }
    type_code = _first_int(_avps(event, 416))
    number = _first_int(_avps(event, 415))
    if type_code is None:
        type_name = None
        applicable = None
    else:
        type_name = CC_REQUEST_TYPES.get(type_code)
        applicable = type_code in GX_LIFECYCLE_REQUEST_TYPES
    return {
        "cc_request_type": type_code,
        "cc_request_type_name": type_name,
        "applicable_to_gx_lifecycle": applicable,
        "cc_request_number": number,
        "cc_request_number_status": "OBSERVED" if number is not None else "NOT_OBSERVED",
    }


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------


def _procedure_outcome(command_code: int, cc_request: dict[str, Any], result: dict[str, Any], answer_observed: bool) -> str:
    if command_code == 258:
        prefix = "RAR_RE_AUTH"
    else:
        type_code = cc_request.get("cc_request_type")
        prefix = f"CCR_{GX_LIFECYCLE_REQUEST_TYPES.get(type_code, 'REQUEST')}" if type_code in GX_LIFECYCLE_REQUEST_TYPES else "CCR_REQUEST"
    if not answer_observed:
        return f"{prefix}_ANSWER_NOT_OBSERVED"
    return f"{prefix}_{_result_classification(result)}"


def _finding(
    command_code: int,
    cc_request: dict[str, Any],
    result: dict[str, Any],
    reports: list[dict[str, Any]],
    answer_observed: bool,
) -> str:
    if not answer_observed:
        return "ANSWER_NOT_OBSERVED"
    classification = _result_classification(result)
    failure_reports = [report for report in reports if report["failure_code"]["code"] is not None]
    inactive_reports = [
        report for report in reports
        if (report["pcc_rule_status"]["code"] in (1, 2))
    ]
    if classification.startswith("SUCCESS") and failure_reports:
        return "TRANSACTION_SUCCESS_WITH_RULE_FAILURE_REPORTED"
    if classification.startswith("SUCCESS") and inactive_reports:
        return "TRANSACTION_SUCCESS_WITH_INACTIVE_RULE_REPORT"
    if classification.startswith("REJECTED"):
        return "TRANSACTION_REJECTED_BY_RESULT"
    return classification


def _session_model(
    session_groups: dict[str, list[dict[str, Any]]],
    capture: str,
) -> tuple[list[dict[str, Any]], dict[int, str], dict[tuple[int, int], str]]:
    """Build published session references and lifecycle observations.

    Grouping uses the raw Session-Id internally; only ordinal, capture-scoped
    references are published.
    """
    ordered = sorted(
        session_groups.items(),
        key=lambda item: (
            min((obs["sort_frame"] for obs in item[1]), default=0),
            item[0] if not item[0].startswith("__UNRESOLVED__") else "",
        ),
    )
    sessions: list[dict[str, Any]] = []
    session_ref_by_key: dict[str, str] = {}
    session_ref_by_observation: dict[tuple[int, int], str] = {}
    for index, (group_key, observations) in enumerate(ordered, start=1):
        if group_key.startswith("__UNRESOLVED__"):
            reference = f"gx-session-unresolved:{capture}:{index}"
            identity_status = "UNRESOLVED"
        else:
            reference = f"gx-session:{capture}:{index}"
            identity_status = "ESTABLISHED"
        session_ref_by_key[group_key] = reference
        ordered_observations = sorted(observations, key=lambda obs: obs["sort_frame"])
        request_types: list[int] = []
        request_numbers: list[int] = []
        result_history: list[dict[str, Any]] = []
        observation_references: list[str] = []
        transaction_references: list[str] = []
        ccr_request_observed = False
        re_auth_request_observed = False
        for obs in ordered_observations:
            session_ref_by_observation[(obs["frame"], obs["occurrence"])] = reference
            observation_references.append(obs["observation_reference"])
            transaction_references.append(obs["transaction_reference"])
            if obs["request_event"] is not None:
                if obs["command_code"] == 272:
                    ccr_request_observed = True
                elif obs["command_code"] == 258:
                    re_auth_request_observed = True
            type_code = obs["cc_request"]["cc_request_type"]
            number = obs["cc_request"]["cc_request_number"]
            if type_code in GX_LIFECYCLE_REQUEST_TYPES:
                request_types.append(type_code)
            if number is not None:
                request_numbers.append(number)
            result_history.append({
                "frame": obs["frame"],
                "observation_reference": obs["observation_reference"],
                "base_result_codes": obs["result"]["base_result_codes"],
                "experimental_result_codes": obs["result"]["experimental_result_codes"],
            })
        initial_observed = 1 in request_types
        update_observed = 2 in request_types
        termination_observed = 3 in request_types
        event_observed = 4 in request_types
        duplicate_pairs: set[tuple[int, int]] = set()
        seen_pairs: set[tuple[int, int]] = set()
        type_by_number: dict[int, set[int]] = {}
        for obs in ordered_observations:
            type_code = obs["cc_request"]["cc_request_type"]
            number = obs["cc_request"]["cc_request_number"]
            if type_code is None or number is None:
                continue
            pair = (type_code, number)
            if pair in seen_pairs:
                duplicate_pairs.add(pair)
            seen_pairs.add(pair)
            type_by_number.setdefault(number, set()).add(type_code)
        conflicting_numbers = sorted(number for number, types in type_by_number.items() if len(types) > 1)
        lifecycle_sequence = [
            obs["cc_request"]["cc_request_number"]
            for obs in ordered_observations
            if obs["cc_request"]["cc_request_type"] in GX_LIFECYCLE_REQUEST_TYPES
            and obs["cc_request"]["cc_request_number"] is not None
        ]
        unique_sequence = list(dict.fromkeys(lifecycle_sequence))
        if len(unique_sequence) < 2:
            number_sequence_status = "INSUFFICIENT_EVIDENCE" if unique_sequence else "NOT_OBSERVED"
        elif unique_sequence == sorted(unique_sequence):
            number_sequence_status = "OBSERVED_NON_DECREASING"
        else:
            number_sequence_status = "OBSERVED_NON_MONOTONIC"
        if identity_status == "UNRESOLVED":
            lifecycle_status = "SESSION_IDENTITY_UNRESOLVED"
        elif not request_types and ccr_request_observed:
            lifecycle_status = "CCR_REQUEST_WITHOUT_LIFECYCLE_TYPE"
        elif not request_types and re_auth_request_observed:
            lifecycle_status = "RE_AUTH_ONLY_OBSERVED"
        elif not request_types:
            lifecycle_status = "RESPONSE_ONLY_OBSERVED"
        elif initial_observed and termination_observed:
            lifecycle_status = "INITIAL_AND_TERMINATION_OBSERVED"
        elif initial_observed:
            lifecycle_status = "INITIAL_WITHOUT_TERMINATION"
        else:
            lifecycle_status = "CAPTURE_BEGINS_MID_SESSION"
        sessions.append({
            "session_reference": reference,
            "identity_status": identity_status,
            "session_scope": "CAPTURE_LOCAL",
            "transaction_references": transaction_references[:MAX_RULE_ENTRIES_PER_OBSERVATION],
            "transaction_references_omitted": max(0, len(transaction_references) - MAX_RULE_ENTRIES_PER_OBSERVATION),
            "observation_references": observation_references[:MAX_RULE_ENTRIES_PER_OBSERVATION],
            "observation_references_omitted": max(0, len(observation_references) - MAX_RULE_ENTRIES_PER_OBSERVATION),
            "first_frame": ordered_observations[0]["frame"],
            "last_frame": ordered_observations[-1]["frame"],
            "initial_request_observed": initial_observed,
            "update_request_observed": update_observed,
            "termination_request_observed": termination_observed,
            "event_request_observed": event_observed,
            "ccr_request_observed": ccr_request_observed,
            "re_auth_request_observed": re_auth_request_observed,
            "request_numbers": request_numbers[:MAX_RULE_ENTRIES_PER_OBSERVATION],
            "request_numbers_omitted": max(0, len(request_numbers) - MAX_RULE_ENTRIES_PER_OBSERVATION),
            "number_sequence_status": number_sequence_status,
            "duplicate_request_number_count": len(duplicate_pairs),
            "conflicting_request_numbers": conflicting_numbers[:MAX_REVIEWED_VALUES],
            "lifecycle_status": lifecycle_status,
            "capture_starts_mid_session": bool(request_types) and not initial_observed,
            "termination_observed": termination_observed,
            "termination_answer_observed": any(
                obs["answer_observed"] for obs in ordered_observations
                if obs["cc_request"]["cc_request_type"] == 3
            ),
            "result_history": result_history[:MAX_RULE_ENTRIES_PER_OBSERVATION],
            "enforcement_status": "RULE_ENFORCEMENT_NOT_PROVEN",
            "service_success_status": "IP_CAN_SERVICE_SUCCESS_NOT_PROVEN",
        })
    return sessions, session_ref_by_key, session_ref_by_observation


def _rule_history(
    observations: list[dict[str, Any]],
    *,
    published_limit: int,
) -> tuple[list[dict[str, Any]], int, dict[str, int]]:
    """Build capture-local rule histories for established rule identities."""
    histories: dict[str, dict[str, Any]] = {}
    summary = {
        "install_instruction_count": 0,
        "remove_instruction_count": 0,
        "dynamic_definition_count": 0,
        "rule_name_reference_count": 0,
        "rule_base_name_reference_count": 0,
        "report_count": 0,
        "failure_report_count": 0,
        "conflicting_definition_count": 0,
        "report_without_observed_instruction_count": 0,
        "removal_without_observed_instruction_count": 0,
        "predefined_definition_not_observed_count": 0,
    }
    for observation in observations:
        for instruction in observation["rule_instructions"]:
            if instruction["action"] == "INSTALL":
                summary["install_instruction_count"] += 1
            elif instruction["action"] == "REMOVE":
                summary["remove_instruction_count"] += 1
            if instruction["instruction_kind"] == "DYNAMIC_DEFINITION":
                summary["dynamic_definition_count"] += 1
            elif instruction["instruction_kind"] == "RULE_NAME_REFERENCE":
                summary["rule_name_reference_count"] += 1
            elif instruction["instruction_kind"] == "RULE_BASE_NAME_REFERENCE":
                summary["rule_base_name_reference_count"] += 1
            reference = instruction["rule_reference"]
            if reference is None:
                continue
            entry = histories.setdefault(
                reference,
                {
                    "rule_reference": reference,
                    "rule_identity_kind": instruction["rule_identity_kind"],
                    "rule_origin": "DYNAMIC" if instruction["instruction_kind"] == "DYNAMIC_DEFINITION" else "PREDEFINED_OR_UNKNOWN",
                    "session_references": [],
                    "install_frames": [],
                    "remove_frames": [],
                    "definition_frames": [],
                    "report_frames": [],
                    "definition_signatures": set(),
                    "definition_conflict": False,
                    "status_history": [],
                    "failure_codes": [],
                    "enforcement_status": "RULE_ENFORCEMENT_NOT_PROVEN",
                    "resource_release_status": "RESOURCE_RELEASE_NOT_PROVEN",
                },
            )
            if instruction["session_reference"] and instruction["session_reference"] not in entry["session_references"]:
                entry["session_references"].append(instruction["session_reference"])
            if instruction["action"] == "INSTALL":
                entry["install_frames"].append(instruction["source_frame"])
            else:
                entry["remove_frames"].append(instruction["source_frame"])
            if instruction["instruction_kind"] == "DYNAMIC_DEFINITION":
                entry["rule_origin"] = "DYNAMIC"
                entry["definition_frames"].append(instruction["source_frame"])
                signature = instruction.get("_definition_signature")
                if signature is not None:
                    entry["definition_signatures"].add(signature)
        for report in observation["rule_reports"]:
            summary["report_count"] += 1
            failure_code = report["failure_code"]["code"]
            if failure_code is not None:
                summary["failure_report_count"] += 1
            reference = report["rule_reference"]
            if reference is None:
                continue
            entry = histories.setdefault(
                reference,
                {
                    "rule_reference": reference,
                    "rule_identity_kind": report["rule_identity_kind"],
                    "rule_origin": "PREDEFINED_OR_UNKNOWN",
                    "session_references": [],
                    "install_frames": [],
                    "remove_frames": [],
                    "definition_frames": [],
                    "report_frames": [],
                    "definition_signatures": set(),
                    "definition_conflict": False,
                    "status_history": [],
                    "failure_codes": [],
                    "enforcement_status": "RULE_ENFORCEMENT_NOT_PROVEN",
                    "resource_release_status": "RESOURCE_RELEASE_NOT_PROVEN",
                },
            )
            if report["session_reference"] and report["session_reference"] not in entry["session_references"]:
                entry["session_references"].append(report["session_reference"])
            entry["report_frames"].append(report["source_frame"])
            entry["status_history"].append({
                "frame": report["source_frame"],
                "pcc_rule_status": report["pcc_rule_status"],
                "failure_code": report["failure_code"],
            })
            if failure_code is not None:
                entry["failure_codes"].append(failure_code)
    published: list[dict[str, Any]] = []
    for reference in sorted(histories):
        entry = histories[reference]
        definition_conflict = len(entry["definition_signatures"]) > 1
        if definition_conflict:
            summary["conflicting_definition_count"] += 1
        report_without_instruction = bool(entry["report_frames"]) and not entry["install_frames"] and not entry["remove_frames"]
        if report_without_instruction:
            summary["report_without_observed_instruction_count"] += 1
        removal_without_instruction = bool(entry["remove_frames"]) and not entry["install_frames"]
        if removal_without_instruction:
            summary["removal_without_observed_instruction_count"] += 1
        predefined_not_observed = entry["rule_identity_kind"] == "RULE_BASE_NAME" or (
            entry["rule_origin"] == "PREDEFINED_OR_UNKNOWN" and not entry["definition_frames"]
        )
        if predefined_not_observed:
            summary["predefined_definition_not_observed_count"] += 1
        published.append({
            "rule_reference": entry["rule_reference"],
            "rule_identity_kind": entry["rule_identity_kind"],
            "rule_origin": entry["rule_origin"],
            "session_references": entry["session_references"][:MAX_REVIEWED_VALUES],
            "session_references_omitted": max(0, len(entry["session_references"]) - MAX_REVIEWED_VALUES),
            "install_instruction_count": len(entry["install_frames"]),
            "remove_instruction_count": len(entry["remove_frames"]),
            "definition_count": len(entry["definition_frames"]),
            "report_count": len(entry["report_frames"]),
            "install_frames": entry["install_frames"][:MAX_REVIEWED_VALUES],
            "remove_frames": entry["remove_frames"][:MAX_REVIEWED_VALUES],
            "definition_frames": entry["definition_frames"][:MAX_REVIEWED_VALUES],
            "report_frames": entry["report_frames"][:MAX_REVIEWED_VALUES],
            "definition_conflict": definition_conflict,
            "report_without_observed_instruction": report_without_instruction,
            "removal_without_observed_instruction": removal_without_instruction,
            "predefined_definition_not_observed": predefined_not_observed,
            "status_history": entry["status_history"][:MAX_REVIEWED_VALUES],
            "failure_codes": sorted(set(entry["failure_codes"]))[:MAX_REVIEWED_VALUES],
            "enforcement_status": "RULE_ENFORCEMENT_NOT_PROVEN",
            "resource_release_status": "RESOURCE_RELEASE_NOT_PROVEN",
        })
    omitted = max(0, len(published) - published_limit)
    return published[:published_limit], omitted, summary


def _public_instruction(instruction: dict[str, Any]) -> dict[str, Any]:
    public = dict(instruction)
    public.pop("_definition_signature", None)
    return public


def analyze(
    events: list[dict[str, Any]],
    transaction_document: dict[str, Any],
    *,
    input_provenance: dict[str, Any] | None = None,
    endpoint_key: bytes | None = None,
    capture_sha256: str | None = None,
) -> dict[str, Any]:
    index, transactions = validate_core(events, transaction_document)
    capture = next(iter({event["capture_file"] for event in events}))
    raw_observations: list[dict[str, Any]] = []
    unsupported_commands: dict[int, int] = {}
    command_counts: dict[str, int] = {}
    for transaction in transactions:
        if transaction["application_id"] != GX_APPLICATION_ID:
            continue
        command_code = transaction["command_code"]
        if command_code not in COMMANDS:
            unsupported_commands[command_code] = unsupported_commands.get(command_code, 0) + 1
            continue
        command_name, request_name, answer_name = COMMANDS[command_code]
        request_event = None
        answer_event = None
        if transaction["request"] is not None:
            request_event = _resolve(index, transaction["request"], "request")
        if transaction["answer"] is not None:
            answer_event = _resolve(index, transaction["answer"], "answer")
        command_counts[command_name] = command_counts.get(command_name, 0) + 1
        cc_request = _cc_request(request_event)
        result = _result_evidence((answer_event or {}).get("result") or {})
        report_events = [event for event in (request_event, answer_event) if event is not None]
        rule_reports: list[dict[str, Any]] = []
        for event in report_events:
            rule_reports.extend(
                _rule_reports(
                    event,
                    observation_reference="",
                    session_reference=None,
                    key=endpoint_key,
                    capture_sha256=capture_sha256,
                )
            )
        observation_reference = (
            f"diameter-gx:{capture}:{request_event['frame_number']}.{request_event['message_occurrence']}"
            if request_event
            else f"diameter-gx:{capture}:{answer_event['frame_number']}.{answer_event['message_occurrence']}"
        )
        for report in rule_reports:
            report["observation_reference"] = observation_reference
        instructions, rule_qos = _rule_instructions(
            request_event,
            observation_reference=observation_reference,
            session_reference=None,
            key=endpoint_key,
            capture_sha256=capture_sha256,
        )
        message_qos: list[dict[str, Any]] = []
        if request_event is not None:
            for qos_index, qos_node in enumerate(_avps(request_event, 1016)[:MAX_QOS_OBSERVATIONS], start=1):
                message_qos.append(
                    _qos_projection(
                        qos_node,
                        reference=(
                            f"gx-qos:{capture}:{request_event['frame_number']}."
                            f"{request_event['message_occurrence']}:message.{qos_index}"
                        ),
                        scope="MESSAGE",
                        rule_reference=None,
                        source_event_reference=event_reference(request_event),
                    )
                )
        missing: list[str] = []
        if request_event is None:
            missing.append("REQUEST_NOT_OBSERVED")
        if answer_event is None:
            missing.append("ANSWER_NOT_OBSERVED")
        if result["status"] == "MISSING" and answer_event is not None:
            missing.append("RESULT_EVIDENCE_NOT_OBSERVED")
        if command_code == 272 and request_event is not None:
            if cc_request["cc_request_type"] is None:
                missing.append("CC_REQUEST_TYPE_NOT_OBSERVED")
            if cc_request["cc_request_number"] is None:
                missing.append("CC_REQUEST_NUMBER_NOT_OBSERVED")
        if _session_identity(request_event or answer_event) is None:
            missing.append("SESSION_ID_NOT_OBSERVED")
        raw_observations.append({
            "sort_frame": request_event["frame_number"] if request_event else answer_event["frame_number"],
            "frame": request_event["frame_number"] if request_event else answer_event["frame_number"],
            "occurrence": (
                request_event["message_occurrence"] if request_event else answer_event["message_occurrence"]
            ),
            "observation_reference": observation_reference,
            "transaction_reference": transaction["transaction_reference"],
            "command_code": command_code,
            "command_name": command_name,
            "request_message_name": request_name,
            "answer_message_name": answer_name,
            "transaction": transaction,
            "request_event": request_event,
            "answer_event": answer_event,
            "answer_observed": answer_event is not None,
            "cc_request": cc_request,
            "result": result,
            "rule_instructions": instructions,
            "rule_reports": rule_reports,
            "message_qos": message_qos,
            "rule_qos": rule_qos,
            "missing_evidence": missing,
            "session_key": _session_identity(request_event or answer_event) or f"__UNRESOLVED__:{observation_reference}",
        })
    raw_observations.sort(key=lambda item: (item["sort_frame"], item["occurrence"], item["observation_reference"]))
    session_groups: dict[str, list[dict[str, Any]]] = {}
    for observation in raw_observations:
        session_groups.setdefault(observation["session_key"], []).append(observation)
    sessions, session_ref_by_key, session_ref_by_observation = _session_model(session_groups, capture)
    observations: list[dict[str, Any]] = []
    all_instructions: list[dict[str, Any]] = []
    all_reports: list[dict[str, Any]] = []
    all_qos: list[dict[str, Any]] = []
    all_flows: list[dict[str, Any]] = []
    for observation in raw_observations:
        session_reference = session_ref_by_key.get(observation["session_key"])
        for report in observation["rule_reports"]:
            report["session_reference"] = session_reference
        for instruction in observation["rule_instructions"]:
            instruction["session_reference"] = session_reference
        for qos in observation["rule_qos"]:
            qos["scope"] = "RULE_DEFINITION"
        all_instructions.extend(observation["rule_instructions"])
        all_reports.extend(observation["rule_reports"])
        all_qos.extend(observation["message_qos"] + observation["rule_qos"])
        for instruction in observation["rule_instructions"]:
            definition = instruction.get("definition") or {}
            all_flows.extend(definition.get("flows") or [])
        transaction = observation["transaction"]
        avp_evidence = _presence_set(observation["request_event"], observation["command_code"]) + _presence_set(
            observation["answer_event"], observation["command_code"]
        )
        omitted = sum(1 for presence in avp_evidence if presence["status"] == "NOT_OBSERVED_IN_PUBLISHED_SUBSET")
        observations.append({
            "observation_reference": observation["observation_reference"],
            "command_code": observation["command_code"],
            "command_name": observation["command_name"],
            "request_message_name": observation["request_message_name"],
            "answer_message_name": observation["answer_message_name"],
            "application_id": GX_APPLICATION_ID,
            "transaction_reference": transaction["transaction_reference"],
            "correlation_status": transaction["correlation_status"],
            "correlation_strength": transaction.get("correlation_strength"),
            "request_event_reference": (
                event_reference(observation["request_event"]) if observation["request_event"] else None
            ),
            "answer_event_reference": (
                event_reference(observation["answer_event"]) if observation["answer_event"] else None
            ),
            "request_frame": observation["request_event"]["frame_number"] if observation["request_event"] else None,
            "answer_frame": observation["answer_event"]["frame_number"] if observation["answer_event"] else None,
            "session_reference": session_reference,
            "session_identity_status": (
                "ESTABLISHED" if session_reference and session_reference.startswith("gx-session:") else "UNRESOLVED"
            ),
            "cc_request": observation["cc_request"],
            "result": observation["result"],
            "procedure_outcome": _procedure_outcome(
                observation["command_code"], observation["cc_request"], observation["result"],
                observation["answer_observed"],
            ),
            "finding": _finding(
                observation["command_code"], observation["cc_request"], observation["result"],
                observation["rule_reports"], observation["answer_observed"],
            ),
            "rule_instructions": [
                _public_instruction(instruction)
                for instruction in observation["rule_instructions"][:MAX_RULE_ENTRIES_PER_OBSERVATION]
            ],
            "rule_instructions_omitted": max(0, len(observation["rule_instructions"]) - MAX_RULE_ENTRIES_PER_OBSERVATION),
            "rule_reports": observation["rule_reports"][:MAX_RULE_ENTRIES_PER_OBSERVATION],
            "rule_reports_omitted": max(0, len(observation["rule_reports"]) - MAX_RULE_ENTRIES_PER_OBSERVATION),
            "qos_observations": (observation["message_qos"] + observation["rule_qos"])[:MAX_QOS_OBSERVATIONS],
            "qos_observations_omitted": max(
                0, len(observation["message_qos"]) + len(observation["rule_qos"]) - MAX_QOS_OBSERVATIONS
            ),
            "avp_evidence": avp_evidence,
            "unreviewed_avps": _unreviewed_avps(observation["request_event"], observation["answer_event"]),
            "missing_evidence": observation["missing_evidence"],
            "omitted_avp_count": omitted,
            "rule_enforcement_status": "RULE_ENFORCEMENT_NOT_PROVEN",
            "bearer_status": "BEARER_ESTABLISHMENT_NOT_PROVEN",
            "media_status": "MEDIA_DELIVERY_NOT_PROVEN",
            "evidence_class": "DERIVED",
        })
    published_observations = observations[:MAX_OBSERVATIONS]
    published_sessions = sessions[:MAX_SESSIONS]
    rules, rules_omitted, rule_summary = _rule_history(raw_observations, published_limit=MAX_RULES)
    published_qos = all_qos[:MAX_QOS_OBSERVATIONS]
    published_flows = all_flows[:MAX_FLOWS]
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
        limitations.append("no Gx CCR/CCA or RAR/RAA transaction was observed")
    if any(observation["missing_evidence"] for observation in published_observations):
        limitations.append("some Gx observations carry missing request, answer, session or request-type evidence")
    if rules_omitted:
        limitations.append("the published rule history is a bounded subset of the observed rule identities")
    return {
        "analysis_name": ANALYSIS_NAME,
        "analysis_version": ANALYSIS_VERSION,
        "domain": DOMAIN,
        "capability": {
            "application_id": GX_APPLICATION_ID,
            "application_name": "Gx",
            "supported_commands": [f"{COMMANDS[code][1]}/{COMMANDS[code][2]}" for code in SUPPORTED_COMMAND_CODES],
            "supported_command_codes": list(SUPPORTED_COMMAND_CODES),
            "cc_request_types": [
                {
                    "code": code,
                    "name": name,
                    "applicable_to_gx_lifecycle": code in GX_LIFECYCLE_REQUEST_TYPES,
                }
                for code, name in sorted(CC_REQUEST_TYPES.items())
            ],
            "unknown_command_policy": "PRESERVED_WITHOUT_GX_SEMANTICS",
            "non_gx_application_policy": "IGNORED_NOT_GX",
            "vendor_namespace_policy": "CODE_VENDOR_AND_VENDOR_SPECIFIC_FLAG",
            "result_dimensions": [
                "HEADER_ERROR_FLAG",
                "BASE_RESULT_CODE",
                "3GPP_EXPERIMENTAL_RESULT",
                "APPLICATION_RESULT",
                "TRANSACTION_STATUS",
                "PER_RULE_REPORT_STATUS",
            ],
        },
        "input_provenance": provenance,
        "command_inventory": commands_inventory,
        "unsupported_command_inventory": [
            {"command_code": code, "transaction_count": count}
            for code, count in sorted(unsupported_commands.items())
        ],
        "sessions": published_sessions,
        "sessions_omitted": max(0, len(sessions) - len(published_sessions)),
        "observations": published_observations,
        "rule_inventory": {
            "rule_count": len(rules),
            "rules_omitted": rules_omitted,
            "rule_identity_status": "PROVIDED" if endpoint_key is not None else "ABSENT",
            "summary": rule_summary,
            "rules": rules,
        },
        "qos_inventory": {
            "qos_observation_count": len(all_qos),
            "qos_observations_omitted": max(0, len(all_qos) - len(published_qos)),
            "qos_observations": published_qos,
        },
        "flow_inventory": {
            "flow_count": len(all_flows),
            "flows_omitted": max(0, len(all_flows) - len(published_flows)),
            "flows": published_flows,
        },
        "completeness": {
            "observation_count": len(observations),
            "observations_omitted": max(0, len(observations) - len(published_observations)),
            "gx_transaction_count": len(observations),
            "session_count": len(sessions),
            "sessions_omitted": max(0, len(sessions) - len(published_sessions)),
            "rule_count": len(rules),
            "rules_omitted": rules_omitted,
            "qos_observation_count": len(all_qos),
            "flow_count": len(all_flows),
            "fully_supported_observation_count": sum(
                1 for observation in published_observations
                if observation["correlation_status"] == "MATCHED" and not observation["missing_evidence"]
            ),
        },
        "not_confirmed": list(NOT_CONFIRMED),
        "limitations": limitations[:MAX_LIMITATIONS],
    }


def render_timeline(document: dict[str, Any]) -> str:
    lines = [
        "Diameter Gx policy-control timeline",
        "capture(s): " + ", ".join(document["input_provenance"].get("capture_files") or []),
        "",
    ]
    sessions = {session["session_reference"]: session for session in document.get("sessions") or []}
    rows = []
    for observation in document["observations"]:
        frame = observation.get("request_frame") or observation.get("answer_frame") or 0
        rows.append((frame, observation))
    for _frame, observation in sorted(rows, key=lambda item: item[0]):
        cc = observation.get("cc_request") or {}
        result = observation.get("result") or {}
        codes = result.get("base_result_codes") or result.get("experimental_result_codes")
        rule_count = len(observation.get("rule_instructions") or [])
        report_count = len(observation.get("rule_reports") or [])
        session = sessions.get(observation.get("session_reference")) or {}
        lines.append(
            f"frame {observation.get('request_frame') or observation.get('answer_frame')}: "
            f"{observation['request_message_name']}/{observation['answer_message_name']} "
            f"{cc.get('cc_request_type_name') or observation['command_name']} "
            f"session={observation.get('session_reference') or 'UNRESOLVED'} "
            f"lifecycle={session.get('lifecycle_status') or 'UNKNOWN'} "
            f"status={observation['correlation_status']} "
            f"result={codes or 'MISSING'} "
            f"finding={observation['finding']} "
            f"rules={rule_count} reports={report_count}"
        )
    if not document["observations"]:
        lines.append("no Gx observations")
    lines.append("")
    lines.append(
        "A Gx rule instruction or 2xxx result never proves PCC rule enforcement, "
        "dedicated bearer establishment, user-plane delivery or call success."
    )
    return "\n".join(lines) + "\n"


def validate_analysis(document: dict[str, Any]) -> None:
    if document.get("analysis_name") != ANALYSIS_NAME:
        raise InputError("analysis name mismatch")
    if document.get("analysis_version") != ANALYSIS_VERSION:
        raise InputError("analysis version mismatch")
    capability = document.get("capability") or {}
    if capability.get("application_id") != GX_APPLICATION_ID:
        raise InputError("capability application_id must be the Gx Application-ID")
    seen: set[str] = set()
    for observation in document.get("observations") or []:
        reference = observation.get("observation_reference")
        if not isinstance(reference, str) or not reference.startswith("diameter-gx:"):
            raise InputError("invalid Gx observation reference")
        if reference in seen:
            raise InputError("duplicate Gx observation reference")
        seen.add(reference)
        if observation.get("application_id") != GX_APPLICATION_ID:
            raise InputError("Gx observation application_id mismatch")
        if observation.get("command_code") not in COMMANDS:
            raise InputError("Gx observation has an unsupported command code")
        if observation.get("rule_enforcement_status") != "RULE_ENFORCEMENT_NOT_PROVEN":
            raise InputError("Gx observation must not assert rule enforcement")
        if observation.get("bearer_status") != "BEARER_ESTABLISHMENT_NOT_PROVEN":
            raise InputError("Gx observation must not assert bearer establishment")
        if observation.get("media_status") != "MEDIA_DELIVERY_NOT_PROVEN":
            raise InputError("Gx observation must not assert media delivery")
        for key in ("request_event_reference", "answer_event_reference"):
            value = observation.get(key)
            if value is not None and not EVENT_REFERENCE_PATTERN.fullmatch(value):
                raise InputError(f"invalid event reference in {key}")
        for instruction in observation.get("rule_instructions") or []:
            rule_ref = instruction.get("rule_reference")
            if rule_ref is not None and not RULE_REFERENCE_PATTERN.fullmatch(rule_ref):
                raise InputError("rule reference is not a capture-scoped HMAC reference")
        for report in observation.get("rule_reports") or []:
            rule_ref = report.get("rule_reference")
            if rule_ref is not None and not RULE_REFERENCE_PATTERN.fullmatch(rule_ref):
                raise InputError("rule report reference is not a capture-scoped HMAC reference")
    for flow in (document.get("flow_inventory") or {}).get("flows") or []:
        reference = flow.get("flow_reference")
        if not isinstance(reference, str) or not reference.startswith("gx-rule-flow:"):
            raise InputError("invalid Gx flow reference")
        for key in ("source_endpoint_reference", "destination_endpoint_reference"):
            value = flow.get(key)
            if value is not None and not ENDPOINT_REFERENCE_PATTERN.fullmatch(value):
                raise InputError("flow endpoint reference is not a capture-scoped HMAC reference")
    for rule in (document.get("rule_inventory") or {}).get("rules") or []:
        if not RULE_REFERENCE_PATTERN.fullmatch(rule.get("rule_reference") or ""):
            raise InputError("rule history entry is not identified by a capture-scoped HMAC reference")
        if rule.get("enforcement_status") != "RULE_ENFORCEMENT_NOT_PROVEN":
            raise InputError("rule history must not assert rule enforcement")
