#!/usr/bin/env python3
"""Tests for the bounded Diameter Gx (TS 29.212) Protocol Skill."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
SCRIPTS = SKILL / "scripts"
sys.path.insert(0, str(SCRIPTS))
import diameter_gx_model as model  # noqa: E402

CAP = "gx-test.pcapng"
KEY = b"k" * 32
SHA = "a" * 64


def avp(code, *, name=None, value=None, vendor=None, children=None, grouping="NOT_GROUPED",
        sensitive=False, reviewed=None, reviewed_kind=None):
    entry = {
        "avp_reference": f"diameter-avp:{CAP}:1.1:{code}",
        "children": children or [],
        "children_omitted": 0,
        "code": code,
        "data_present": True,
        "depth": 1,
        "grouping_status": grouping,
        "length": 12,
        "mandatory": True,
        "name": name,
        "name_reviewed": False,
        "namespace": "BASE" if vendor is None else ("3GPP" if vendor == 10415 else "UNKNOWN_VENDOR"),
        "occurrence_index": 1,
        "protected": False,
        "sensitive": sensitive,
        "value": value,
        "value_kind": "INTEGER" if isinstance(value, int) else "OPAQUE",
        "vendor_id": vendor,
        "vendor_specific": vendor is not None,
    }
    if reviewed_kind is not None:
        entry["reviewed_value"] = reviewed
        entry["reviewed_value_kind"] = reviewed_kind
    return entry


def i(code, value, *, vendor=None, name=None):
    return avp(code, name=name, vendor=vendor, reviewed=value, reviewed_kind="INTEGER")


def s(code, value, *, vendor=None, name=None, sensitive=False):
    return avp(code, name=name, vendor=vendor, sensitive=sensitive, reviewed=value, reviewed_kind="STRING")


def session(value="session-one"):
    return s(263, value, name="Session-Id", sensitive=True)


def result(*, base=None, experimental=None, error_flag=False):
    base = list(base or [])
    experimental = list(experimental or [])
    return {
        "base_result_codes": [{"code": code} for code in base],
        "experimental_results": [{"vendor_id": 10415, "code": code} for code in experimental],
        "experimental_result_present": bool(experimental),
        "experimental_vendor_id": 10415 if experimental else None,
        "experimental_result_code": experimental[0] if experimental else None,
        "result_status": (
            "SINGLE_BASE" if base and not experimental
            else "DUAL_BASE_AND_EXPERIMENTAL" if base and experimental
            else "SINGLE_EXPERIMENTAL" if experimental else "MISSING"
        ),
        "error_flag": error_flag,
    }


def event(frame, command, direction, avps, res=None, *, app=model.GX_APPLICATION_ID, hop=10, e2e=100, occurrence=1):
    return {
        "application_id": app,
        "avp_count": len(avps),
        "avps": avps,
        "avps_omitted": 0,
        "capture_file": CAP,
        "command_code": command,
        "direction": direction,
        "end_to_end_id": e2e,
        "frame_number": frame,
        "frame_time_epoch": f"{17000000 + frame}.0",
        "hop_by_hop_id": hop,
        "message_occurrence": occurrence,
        "result": res or result(),
        "transport": {"protocol": "SCTP", "source_address": "10.2.0.1", "source_port": 40000,
                      "destination_address": "10.2.0.2", "destination_port": 3868},
    }


def ref(ev):
    return {
        "application_id": ev["application_id"],
        "command_code": ev["command_code"],
        "direction": ev["direction"],
        "end_to_end_id": ev["end_to_end_id"],
        "frame_number": ev["frame_number"],
        "frame_time_epoch": ev["frame_time_epoch"],
        "hop_by_hop_id": ev["hop_by_hop_id"],
        "message_occurrence": ev["message_occurrence"],
        "source_endpoint": "10.2.0.1:40000",
        "destination_endpoint": "10.2.0.2:3868",
    }


def txn(command, req, ans, *, app=model.GX_APPLICATION_ID, status=None, candidates=None):
    status = status or ("MATCHED" if (req and ans) else "OPEN_REQUEST" if req else "RESPONSE_ONLY")
    return {
        "transaction_reference": f"diameter-tx:{CAP}:{command}:{(req or ans)['frame_number']}.1",
        "command_code": command,
        "application_id": app,
        "correlation_status": status,
        "correlation_strength": "STRONG" if status == "MATCHED" else "WEAK",
        "request": ref(req) if req else None,
        "answer": ref(ans) if ans else None,
        "response_candidates": [ref(item) for item in (candidates or [])],
        "latency_seconds": "0.01" if req and ans else None,
    }


def presence(observation, code):
    entries = [item for item in observation["avp_evidence"] if item["code"] == code]
    return max(entries, key=lambda item: item["occurrence_count"])


def document(*, events, transactions, key=None, capture_sha=None):
    return model.analyze(
        events,
        {"capture_files": [CAP], "transactions": transactions, "transaction_count": len(transactions)},
        endpoint_key=key,
        capture_sha256=capture_sha,
    )


def ccr(frame, *, session_id="session-one", request_type=1, number=0, avps=None, app=model.GX_APPLICATION_ID):
    body = [session(session_id), i(416, request_type, name="CC-Request-Type"), i(415, number, name="CC-Request-Number")]
    body.extend(avps or [])
    return event(frame, 272, "REQUEST", body, app=app)


def cca(frame, code=2001, *, hop=10):
    return event(frame, 272, "ANSWER", [i(268, code, name="Result-Code")], result(base=[code]), hop=hop)


def definition(name_hex, *, precedence=1, qci=1, flows=None):
    return avp(1003, name="Charging-Rule-Definition", vendor=10415, grouping="DECODED", children=[
        s(1005, name_hex, name="Charging-Rule-Name", vendor=10415, sensitive=True),
        i(1010, precedence, vendor=10415, name="Precedence"),
        i(439, 5, vendor=10415, name="Service-Identifier"),
        i(432, 100, vendor=10415, name="Rating-Group"),
        avp(1016, name="QoS-Information", vendor=10415, grouping="DECODED", children=[
            i(1028, qci, vendor=10415, name="QoS-Class-Identifier"),
            avp(1034, name="Allocation-Retention-Priority", vendor=10415, grouping="DECODED", children=[
                i(1046, 5, vendor=10415, name="Priority-Level"),
                i(1047, 1, vendor=10415, name="Pre-emption-Capability"),
                i(1048, 1, vendor=10415, name="Pre-emption-Vulnerability"),
            ]),
            i(1026, 64000, vendor=10415, name="Guaranteed-Bitrate-UL"),
            i(1025, 64000, vendor=10415, name="Guaranteed-Bitrate-DL"),
            i(516, 96000, vendor=10415, name="Max-Requested-Bandwidth-UL"),
            i(515, 96000, vendor=10415, name="Max-Requested-Bandwidth-DL"),
        ]),
        *(flows or [flow("permit out 17 from 10.0.0.10 40000 to 10.0.0.20 50000", 1)]),
        i(511, 2, vendor=10415, name="Flow-Status"),
    ])


def flow(description, direction):
    return avp(1058, name="Flow-Information", vendor=10415, grouping="DECODED", children=[
        s(507, description, vendor=10415, name="Flow-Description", sensitive=True),
        i(1080, direction, vendor=10415, name="Flow-Direction"),
    ])


def install(*children):
    return avp(1001, name="Charging-Rule-Install", vendor=10415, grouping="DECODED", children=list(children))


def remove(name_hex):
    return avp(1002, name="Charging-Rule-Remove", vendor=10415, grouping="DECODED", children=[
        s(1005, name_hex, name="Charging-Rule-Name", vendor=10415, sensitive=True)
    ])


def report(name_hex, status, failure=None):
    children = [s(1005, name_hex, name="Charging-Rule-Name", vendor=10415, sensitive=True),
                i(1019, status, vendor=10415, name="PCC-Rule-Status")]
    if failure is not None:
        children.append(i(1031, failure, vendor=10415, name="Rule-Failure-Code"))
    return avp(1018, name="Charging-Rule-Report", vendor=10415, grouping="DECODED", children=children)


AUDIO = "69:6d:73:2d:61:75:64:69:6f"          # ims-audio
VIDEO = "69:6d:73:2d:76:69:64:65:6f"          # ims-video
MISSING = "6d:69:73:73:69:6e:67:2d:72:75:6c:65"


class ApplicationIdentity(unittest.TestCase):
    def test_gx_application_id_constant(self):
        self.assertEqual(model.GX_APPLICATION_ID, 16777238)

    def test_same_command_under_gy_ignored(self):
        req = ccr(1, app=4)
        ans = cca(2)
        ans["application_id"] = 4
        doc = document(events=[req, ans], transactions=[txn(272, req, ans, app=4)])
        self.assertEqual(doc["observations"], [])
        self.assertEqual(doc["unsupported_command_inventory"], [])

    def test_unknown_gx_command_preserved_without_semantics(self):
        req = event(1, 300, "REQUEST", [session()])
        ans = event(2, 300, "ANSWER", [i(268, 2001, name="Result-Code")], result(base=[2001]))
        doc = document(events=[req, ans], transactions=[txn(300, req, ans)])
        self.assertEqual(doc["observations"], [])
        self.assertEqual(doc["unsupported_command_inventory"], [{"command_code": 300, "transaction_count": 1}])
        self.assertEqual(len(doc["capability"]["supported_command_codes"]), 2)


class TransactionEvidence(unittest.TestCase):
    def test_matched_ccr_cca(self):
        req, ans = ccr(1), cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, req, ans)])["observations"][0]
        self.assertEqual(obs["correlation_status"], "MATCHED")
        self.assertEqual(obs["procedure_outcome"], "CCR_INITIAL_SUCCESS_RESPONSE_OBSERVED")

    def test_open_request(self):
        req = ccr(1)
        obs = document(events=[req], transactions=[txn(272, req, None)])["observations"][0]
        self.assertEqual(obs["correlation_status"], "OPEN_REQUEST")
        self.assertIn("ANSWER_NOT_OBSERVED", obs["missing_evidence"])

    def test_response_only(self):
        ans = cca(2)
        obs = document(events=[ans], transactions=[txn(272, None, ans)])["observations"][0]
        self.assertEqual(obs["correlation_status"], "RESPONSE_ONLY")
        self.assertIsNone(obs["request_event_reference"])

    def test_ambiguous_answer(self):
        req, ans = ccr(1), cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, None, ans, status="AMBIGUOUS", candidates=[req])])["observations"][0]
        self.assertEqual(obs["correlation_status"], "AMBIGUOUS")

    def test_retransmission_duplicate_events(self):
        first = ccr(1)
        duplicate = ccr(2, avps=[i(258, 16777238, name="Auth-Application-Id")])
        doc = document(events=[first, duplicate], transactions=[txn(272, first, None), txn(272, duplicate, None)])
        self.assertEqual(len(doc["observations"]), 2)
        self.assertEqual(doc["sessions"][0]["duplicate_request_number_count"], 1)

    def test_command_identity_mismatch_rejected(self):
        req = ccr(1)
        ans = event(2, 258, "ANSWER", [i(268, 2001, name="Result-Code")], result(base=[2001]))
        with self.assertRaises(model.InputError):
            document(events=[req, ans], transactions=[txn(272, req, ans)])

    def test_cross_capture_reference_rejected(self):
        req = ccr(1)
        foreign = cca(2)
        foreign["capture_file"] = "other.pcapng"
        with self.assertRaises(model.InputError):
            document(events=[req, foreign], transactions=[txn(272, req, foreign)])

    def test_uncovered_gx_event_rejected(self):
        req, ans = ccr(1), cca(2)
        with self.assertRaises(model.InputError):
            document(events=[req, ans, ccr(3)], transactions=[txn(272, req, ans)])


class SessionEvidence(unittest.TestCase):
    def test_initial_update_termination_lifecycle(self):
        events, transactions = [], []
        for frame, request_type, number in ((1, 1, 0), (3, 2, 1), (5, 3, 2)):
            req = ccr(frame, request_type=request_type, number=number)
            ans = cca(frame + 1)
            events += [req, ans]
            transactions.append(txn(272, req, ans))
        doc = document(events=events, transactions=transactions)
        session = doc["sessions"][0]
        self.assertEqual(session["lifecycle_status"], "INITIAL_AND_TERMINATION_OBSERVED")
        self.assertTrue(session["initial_request_observed"])
        self.assertTrue(session["termination_answer_observed"])

    def test_update_without_initial(self):
        req, ans = ccr(1, request_type=2, number=7), cca(2)
        doc = document(events=[req, ans], transactions=[txn(272, req, ans)])
        self.assertEqual(doc["sessions"][0]["lifecycle_status"], "CAPTURE_BEGINS_MID_SESSION")

    def test_termination_without_answer(self):
        req = ccr(1, request_type=3, number=0)
        doc = document(events=[req], transactions=[txn(272, req, None)])
        session = doc["sessions"][0]
        self.assertTrue(session["termination_observed"])
        self.assertFalse(session["termination_answer_observed"])

    def test_conflicting_request_numbers(self):
        first = ccr(1, request_type=1, number=0)
        second = ccr(2, request_type=2, number=0)
        doc = document(events=[first, second], transactions=[txn(272, first, None), txn(272, second, None)])
        self.assertEqual(doc["sessions"][0]["conflicting_request_numbers"], [0])

    def test_multiple_sessions(self):
        one = ccr(1, session_id="session-one")
        two = ccr(2, session_id="session-two")
        doc = document(events=[one, two], transactions=[txn(272, one, None), txn(272, two, None)])
        self.assertEqual(len(doc["sessions"]), 2)

    def test_event_request_type_not_lifecycle(self):
        req, ans = ccr(1, request_type=4, number=0), cca(2)
        doc = document(events=[req, ans], transactions=[txn(272, req, ans)])
        observation = doc["observations"][0]
        self.assertFalse(observation["cc_request"]["applicable_to_gx_lifecycle"])
        self.assertEqual(doc["sessions"][0]["lifecycle_status"], "CCR_REQUEST_WITHOUT_LIFECYCLE_TYPE")


class PccRuleEvidence(unittest.TestCase):
    def test_dynamic_rule_install_definition(self):
        req = ccr(1, request_type=1, number=0, avps=[install(definition(AUDIO))])
        ans = cca(2)
        doc = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)
        instruction = doc["observations"][0]["rule_instructions"][0]
        self.assertEqual(instruction["instruction_kind"], "DYNAMIC_DEFINITION")
        self.assertTrue(instruction["definition"]["precedence"] == 1)
        self.assertEqual(instruction["rule_reference_status"], "ESTABLISHED")
        self.assertTrue(instruction["rule_reference"].startswith("rule-hmac-sha256:v1:"))

    def test_predefined_rule_name_and_base_reference(self):
        predefined = s(1005, "70:72:65:64:65:66", name="Charging-Rule-Name", vendor=10415, sensitive=True)
        base = s(1004, "base-policy", name="Charging-Rule-Base-Name", vendor=10415, sensitive=True)
        req = ccr(1, avps=[install(predefined, base)])
        ans = cca(2)
        doc = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)
        kinds = {item["instruction_kind"] for item in doc["observations"][0]["rule_instructions"]}
        self.assertEqual(kinds, {"RULE_NAME_REFERENCE", "RULE_BASE_NAME_REFERENCE"})
        self.assertTrue(all(item["definition"] is None for item in doc["observations"][0]["rule_instructions"]))

    def test_rule_removal_instruction(self):
        req = ccr(1, avps=[install(definition(AUDIO)), remove(AUDIO)])
        ans = cca(2)
        doc = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)
        actions = [item["action"] for item in doc["observations"][0]["rule_instructions"]]
        self.assertEqual(actions, ["INSTALL", "REMOVE"])
        history = doc["rule_inventory"]["rules"][0]
        self.assertEqual(history["install_instruction_count"], 1)
        self.assertEqual(history["remove_instruction_count"], 1)

    def test_rule_report_status_and_failure(self):
        req = ccr(1, avps=[report(MISSING, 1, failure=1)])
        ans = cca(2)
        doc = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)
        report_entry = doc["observations"][0]["rule_reports"][0]
        self.assertEqual(report_entry["pcc_rule_status"]["name"], "INACTIVE")
        self.assertEqual(report_entry["failure_code"]["name"], "UNKNOWN_RULE_NAME")

    def test_transaction_success_with_rule_failure(self):
        req = ccr(1, avps=[report(MISSING, 1, failure=1)])
        ans = cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)["observations"][0]
        self.assertEqual(obs["finding"], "TRANSACTION_SUCCESS_WITH_RULE_FAILURE_REPORTED")

    def test_report_without_observed_installation_history(self):
        req = ccr(1, avps=[report(MISSING, 1, failure=1)])
        ans = cca(2)
        doc = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)
        history = doc["rule_inventory"]["rules"][0]
        self.assertTrue(history["report_without_observed_instruction"])
        self.assertEqual(doc["rule_inventory"]["summary"]["failure_report_count"], 1)

    def test_definition_conflict(self):
        first = ccr(1, request_type=1, number=0, avps=[install(definition(AUDIO, precedence=1))])
        second = ccr(2, request_type=2, number=1, avps=[install(definition(AUDIO, precedence=9))])
        doc = document(events=[first, second],
                       transactions=[txn(272, first, None), txn(272, second, None)],
                       key=KEY, capture_sha=SHA)
        self.assertTrue(doc["rule_inventory"]["rules"][0]["definition_conflict"])

    def test_ambiguous_rule_ownership(self):
        anonymous = avp(1018, name="Charging-Rule-Report", vendor=10415, grouping="DECODED", children=[
            i(1019, 1, vendor=10415, name="PCC-Rule-Status")
        ])
        req = ccr(1, avps=[anonymous])
        ans = cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)["observations"][0]
        self.assertEqual(obs["rule_reports"][0]["rule_ownership_status"], "UNRESOLVED")


class AvpAndQosEvidence(unittest.TestCase):
    def test_grouped_avp_structure_proven(self):
        req = ccr(1, avps=[report(MISSING, 0)])
        ans = cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, req, ans)])["observations"][0]
        entry = presence(obs, 1018)
        self.assertTrue(entry["structure_proven"])
        self.assertEqual(entry["status"], "PRESENT_STRUCTURE_ONLY")

    def test_undecoded_grouped_avp_not_proven(self):
        undecoded = avp(1001, name="Charging-Rule-Install", vendor=10415, grouping="NOT_DECODED", children=[])
        req = ccr(1, avps=[undecoded])
        ans = cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, req, ans)])["observations"][0]
        instruction = obs["rule_instructions"][0]
        self.assertFalse(instruction["structure_proven"])
        self.assertEqual(instruction["instruction_kind"], "UNPROVEN_STRUCTURE")

    def test_wrong_vendor_rejected(self):
        wrong = avp(1001, name="Charging-Rule-Install", vendor=13019, grouping="DECODED", children=[])
        req = ccr(1, avps=[wrong])
        ans = cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, req, ans)])["observations"][0]
        self.assertEqual(obs["rule_instructions"], [])
        self.assertTrue(any(item["code"] == 1001 and item["vendor_id"] == 13019 for item in obs["unreviewed_avps"]))

    def test_repeated_scalar_avps(self):
        req = ccr(1, avps=[i(1016, 1, vendor=10415, name="QoS-Information")])
        ans = cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, req, ans)])["observations"][0]
        self.assertGreaterEqual(presence(obs, 1016)["occurrence_count"], 1)

    def test_qos_arp_gbr_mbr_evidence(self):
        req = ccr(1, avps=[install(definition(AUDIO, qci=1))])
        ans = cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, req, ans)])["observations"][0]
        qos = obs["rule_instructions"][0]["definition"]["qos"]
        self.assertEqual(qos["qos_class_identifier"]["code"], 1)
        self.assertEqual(qos["allocation_retention_priority"]["priority_level"], 5)
        self.assertEqual(qos["guaranteed_bitrate_ul"], 64000)
        self.assertEqual(qos["max_requested_bandwidth_dl"], 96000)
        self.assertEqual(qos["bandwidth_unit"], "bits_per_second")

    def test_invalid_flow_description(self):
        req = ccr(1, avps=[install(definition(AUDIO, flows=[flow("garbage flow", 1)]))])
        ans = cca(2)
        obs = document(events=[req, ans], transactions=[txn(272, req, ans)])["observations"][0]
        self.assertEqual(obs["rule_instructions"][0]["definition"]["flows"][0]["flow_description_status"], "MALFORMED")

    def test_sensitive_values_not_published(self):
        req = ccr(1, session_id="RAW-SESSION-ID", avps=[install(definition(AUDIO))])
        ans = cca(2)
        doc = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)
        text = json.dumps(doc)
        for token in ("RAW-SESSION-ID", "10.0.0.10", "10.0.0.20", "permit out 17", "ims-audio"):
            self.assertNotIn(token, text)


class ResultSemantics(unittest.TestCase):
    def _observe(self, res):
        req = ccr(1)
        ans = event(2, 272, "ANSWER", [i(268, 2001, name="Result-Code")], res)
        return document(events=[req, ans], transactions=[txn(272, req, ans)])["observations"][0]

    def test_base_success(self):
        obs = self._observe(result(base=[2001]))
        self.assertEqual(obs["result"]["base_results"][0]["name"], "DIAMETER_SUCCESS")
        self.assertEqual(obs["result"]["base_results"][0]["classification"], "SUCCESS")

    def test_reviewed_base_failure(self):
        obs = self._observe(result(base=[5003]))
        self.assertEqual(obs["result"]["status"], "SINGLE_BASE")
        self.assertEqual(obs["result"]["base_results"][0]["classification"], "PERMANENT_FAILURE")

    def test_unknown_result_code(self):
        obs = self._observe(result(base=[5999]))
        self.assertIsNone(obs["result"]["base_results"][0]["name"])
        self.assertFalse(obs["result"]["base_results"][0]["reviewed"])

    def test_dual_result_not_conflicting(self):
        obs = self._observe(result(base=[2001], experimental=[5001]))
        self.assertEqual(obs["result"]["status"], "DUAL_BASE_AND_EXPERIMENTAL")
        self.assertFalse(obs["result"]["duplicate_evidence"])

    def test_header_error_flag_independent(self):
        obs = self._observe(result(base=[2001], error_flag=True))
        self.assertTrue(obs["result"]["header_error_flag"])
        self.assertEqual(obs["result"]["base_results"][0]["classification"], "SUCCESS")


class PrivacyAndDeterminism(unittest.TestCase):
    def test_flow_endpoint_references_with_key(self):
        req = ccr(1, avps=[install(definition(AUDIO))])
        ans = cca(2)
        doc = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)
        flow_entry = doc["flow_inventory"]["flows"][0]
        self.assertEqual(flow_entry["endpoint_reference_status"], "ESTABLISHED")
        self.assertTrue(flow_entry["source_endpoint_reference"].startswith("endpoint-hmac-sha256:v1:"))

    def test_deterministic_replay(self):
        req = ccr(1, avps=[install(definition(AUDIO))])
        ans = cca(2)
        first = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)
        second = document(events=[req, ans], transactions=[txn(272, req, ans)], key=KEY, capture_sha=SHA)
        self.assertEqual(json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True))

    def test_no_gx_observations_empty(self):
        req = event(1, 272, "REQUEST", [session()], app=4)
        doc = document(events=[req], transactions=[])
        self.assertEqual(doc["completeness"]["observation_count"], 0)


if __name__ == "__main__":
    unittest.main()
