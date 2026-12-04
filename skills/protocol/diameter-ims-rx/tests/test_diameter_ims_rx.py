#!/usr/bin/env python3
"""Tests for the bounded Diameter IMS Rx (TS 29.214) Protocol Skill."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
SCRIPTS = SKILL / "scripts"
sys.path.insert(0, str(SCRIPTS))
import diameter_ims_rx_model as model  # noqa: E402

CAP = "rx-test.pcapng"


def avp(code, *, name=None, value=None, vendor=None, children=None, grouping="NOT_GROUPED",
        sensitive=False, reviewed_value=None, reviewed_kind=None, omitted_children=0):
    entry = {
        "avp_reference": f"diameter-avp:{CAP}:1.1:{code}",
        "children": children or [],
        "children_omitted": omitted_children,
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
        entry["reviewed_value"] = reviewed_value
        entry["reviewed_value_kind"] = reviewed_kind
    return entry


def msc(flow_no, rule, status=2):
    return avp(519, name="Media-Sub-Component", vendor=10415, grouping="DECODED", children=[
        avp(509, name="Flow-Number", vendor=10415, reviewed_value=flow_no, reviewed_kind="INTEGER"),
        avp(507, name="Flow-Description", vendor=10415, sensitive=True,
            reviewed_value=rule, reviewed_kind="STRING", value=None),
        avp(511, name="Flow-Status", vendor=10415, reviewed_value=status, reviewed_kind="INTEGER"),
    ])


def mcd(number, media_type=0, flows=None, decoded=True):
    children = [
        avp(518, name="Media-Component-Number", vendor=10415, reviewed_value=number, reviewed_kind="INTEGER"),
        avp(520, name="Media-Type", vendor=10415, reviewed_value=media_type, reviewed_kind="INTEGER"),
        avp(524, name="Codec-Data", vendor=10415, sensitive=True, value=None),
    ]
    if decoded:
        children.extend(flows or [msc(1, "permit out 17 from 10.0.0.1 40000 to 10.0.0.2 50000")])
    return avp(517, name="Media-Component-Description", vendor=10415,
               grouping="DECODED" if decoded else "NOT_DECODED", children=children if decoded else [])


def result(*, base=None, experimental=None, error_flag=False, legacy=False):
    base = list(base or [])
    experimental = list(experimental or [])
    if legacy:
        return {
            "result_code": base[0] if base else None,
            "result_code_name": None,
            "result_namespace": "BASE" if base else None,
            "experimental_result_present": bool(experimental),
            "experimental_vendor_id": 10415 if experimental else None,
            "experimental_result_code": experimental[0] if experimental else None,
            "error_flag": error_flag,
        }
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


def event(frame, command, direction, avps, res=None, *, app=model.RX_APPLICATION_ID, hop=10, e2e=100,
          occurrence=1, avps_omitted=0):
    return {
        "application_id": app,
        "avp_count": len(avps),
        "avps": avps,
        "avps_omitted": avps_omitted,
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


def txn(tref, command, req, ans, *, app=model.RX_APPLICATION_ID, status=None, candidates=None):
    status = status or ("MATCHED" if (req and ans) else "OPEN_REQUEST" if req else "RESPONSE_ONLY")
    tr = {
        "transaction_reference": tref,
        "command_code": command,
        "application_id": app,
        "correlation_status": status,
        "correlation_strength": "STRONG" if status == "MATCHED" else "WEAK",
        "request": ref(req) if req else None,
        "answer": ref(ans) if ans else None,
        "response_candidates": [ref(item) for item in (candidates or [])],
        "latency_seconds": "0.01" if req and ans else None,
    }
    return tr


def document(*, events, transactions):
    return model.analyze(events, {"capture_files": [CAP], "transactions": transactions,
                                  "transaction_count": len(transactions)})


def aar_aaa(base=(2001,), experimental=(), *, avps=None):
    aar = event(1, 265, "REQUEST", avps if avps is not None else [mcd(1)])
    aaa = event(2, 265, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=list(base), experimental=list(experimental)))
    return aar, aaa


class ApplicationIdentity(unittest.TestCase):
    def test_rx_application_id_constant(self):
        self.assertEqual(model.RX_APPLICATION_ID, 16777236)

    def test_same_command_under_other_application_is_ignored(self):
        req = event(1, 265, "REQUEST", [mcd(1)], app=16777216)
        ans = event(2, 265, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=[2001]), app=16777216)
        doc = document(events=[req, ans], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, req, ans, app=16777216)])
        self.assertEqual(doc["observations"], [])
        self.assertTrue(all(item["observation_count"] == 0 for item in doc["command_inventory"]))

    def test_unsupported_rx_command_preserved_without_semantics(self):
        req = event(1, 316, "REQUEST", [])
        ans = event(2, 316, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=[2001]))
        doc = document(events=[req, ans], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 316, req, ans)])
        self.assertEqual(doc["observations"], [])
        self.assertEqual(len(doc["capability"]["supported_command_codes"]), 4)

    def test_unknown_application_id_ignored(self):
        req = event(1, 265, "REQUEST", [mcd(1)], app=999999)
        ans = event(2, 265, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=[2001]), app=999999)
        doc = document(events=[req, ans], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, req, ans, app=999999)])
        self.assertEqual(doc["observations"], [])


class TransactionBehaviour(unittest.TestCase):
    def test_matched_aar_aaa(self):
        aar, aaa = aar_aaa()
        doc = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])
        obs = doc["observations"][0]
        self.assertEqual(obs["correlation_status"], "MATCHED")
        self.assertEqual(obs["request_frame"], 1)
        self.assertEqual(obs["answer_frame"], 2)
        self.assertEqual(obs["procedure_outcome"], "AUTHORIZATION_SUCCESS_RESPONSE_OBSERVED")

    def test_open_aar(self):
        aar = event(1, 265, "REQUEST", [mcd(1)])
        doc = document(events=[aar], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, None)])
        obs = doc["observations"][0]
        self.assertEqual(obs["correlation_status"], "OPEN_REQUEST")
        self.assertIn("ANSWER_NOT_OBSERVED", obs["missing_evidence"])

    def test_response_only_aaa(self):
        aaa = event(2, 265, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=[2001]))
        doc = document(events=[aaa], transactions=[txn("diameter-tx:%s:2:1.1" % CAP, 265, None, aaa, status="RESPONSE_ONLY")])
        obs = doc["observations"][0]
        self.assertEqual(obs["correlation_status"], "RESPONSE_ONLY")
        self.assertIsNone(obs["request_event_reference"])

    def test_ambiguous_answer(self):
        req = event(1, 265, "REQUEST", [mcd(1)])
        aaa = event(2, 265, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=[2001]))
        doc = document(events=[req, aaa], transactions=[txn("diameter-tx:%s:2:1.1" % CAP, 265, None, aaa, status="AMBIGUOUS", candidates=[req])])
        self.assertEqual(doc["observations"][0]["correlation_status"], "AMBIGUOUS")

    def test_rar_raa_asr_asa_str_sta(self):
        for command, outcome_prefix in ((258, "RE_AUTH_"), (274, "ABORT_"), (275, "TERMINATION_")):
            req = event(1, command, "REQUEST", [])
            ans = event(2, command, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=[2001]))
            doc = document(events=[req, ans], transactions=[txn(f"diameter-tx:{CAP}:1:1.1", command, req, ans)])
            self.assertTrue(doc["observations"][0]["procedure_outcome"].startswith(outcome_prefix))

    def test_command_identity_mismatch_rejected(self):
        aar = event(1, 265, "REQUEST", [])
        aaa = event(2, 258, "ANSWER", [])
        with self.assertRaises(model.InputError):
            document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])

    def test_cross_transport_contamination_rejected(self):
        aar = event(1, 265, "REQUEST", [], hop=10, e2e=100)
        aaa = event(2, 265, "ANSWER", [], hop=11, e2e=100)
        with self.assertRaises(model.InputError):
            document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])

    def test_uncovered_rx_event_rejected(self):
        aar, aaa = aar_aaa()
        with self.assertRaises(model.InputError):
            document(events=[aar, aaa, event(3, 265, "REQUEST", [])],
                     transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])


class AvpStructure(unittest.TestCase):
    def test_code_and_vendor_matching(self):
        aar, aaa = aar_aaa(avps=[mcd(1)])
        obs = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])["observations"][0]
        presence = {item["code"]: item for item in obs["avp_evidence"]}
        self.assertEqual(presence[517]["status"], "PRESENT_STRUCTURE_ONLY")
        self.assertTrue(presence[517]["structure_proven"])

    def test_wrong_vendor_rejected_for_grouped_code(self):
        wrong = avp(517, name="Media-Component-Description", vendor=13019, grouping="DECODED", children=[])
        aar, aaa = aar_aaa(avps=[wrong])
        obs = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])["observations"][0]
        self.assertEqual(obs["media_authorization"]["media_component_count"], 0)
        self.assertTrue(any(item["code"] == 517 and item["vendor_id"] == 13019 for item in obs["unreviewed_avps"]))

    def test_vendor_13019_isolation(self):
        rp = avp(458, name="Reservation-Priority", vendor=13019, reviewed_value=1, reviewed_kind="INTEGER")
        aar, aaa = aar_aaa(avps=[mcd(1), rp])
        obs = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])["observations"][0]
        self.assertTrue(any(item["code"] == 458 and item["namespace"] == "UNKNOWN_VENDOR" for item in obs["unreviewed_avps"]))

    def test_media_component_and_sub_component_structure(self):
        aar, aaa = aar_aaa(avps=[mcd(3, flows=[msc(5, "permit out 17 from 10.0.0.1 40000 to 10.0.0.2 50000")])])
        obs = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])["observations"][0]
        media = obs["media_authorization"]
        self.assertEqual(media["media_component_count"], 1)
        self.assertEqual(media["media_sub_component_count"], 1)
        self.assertEqual(media["flow_description_count"], 1)
        self.assertTrue(media["codec_data_present"])
        self.assertEqual(media["components"][0]["media_component_number"], 3)
        self.assertEqual(obs["flows"][0]["flow_number"], 5)

    def test_undecoded_grouped_avp_not_proven(self):
        aar, aaa = aar_aaa(avps=[mcd(1, decoded=False)])
        obs = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])["observations"][0]
        media = obs["media_authorization"]
        self.assertFalse(media["structure_proven"])
        self.assertEqual(media["undecoded_component_count"], 1)
        self.assertEqual(obs["flows"], [])

    def test_avp_truncation_marks_published_subset(self):
        aar = event(1, 265, "REQUEST", [mcd(1)], avps_omitted=5)
        aaa = event(2, 265, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=[2001]))
        obs = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])["observations"][0]
        statuses = {item["status"] for item in obs["avp_evidence"]}
        self.assertIn("NOT_OBSERVED_IN_PUBLISHED_SUBSET", statuses)

    def test_repeated_avps(self):
        aar = event(1, 265, "REQUEST", [mcd(1), mcd(2)])
        aaa = event(2, 265, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=[2001]))
        obs = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])["observations"][0]
        presence = {item["code"]: item for item in obs["avp_evidence"]}
        self.assertEqual(presence[517]["occurrence_count"], 2)

    def test_unknown_mandatory_avp_preserved(self):
        aar, aaa = aar_aaa(avps=[mcd(1), avp(9999, vendor=10415, value=None)])
        obs = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])["observations"][0]
        self.assertTrue(any(item["code"] == 9999 for item in obs["unreviewed_avps"]))

    def test_sensitive_values_not_published(self):
        aar = event(1, 265, "REQUEST", [
            avp(263, name="Session-Id", sensitive=True, value="RAW-SESSION-ID"),
            mcd(1),
        ])
        aaa = event(2, 265, "ANSWER", [avp(268, name="Result-Code", value=2001)], result(base=[2001]))
        doc = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])
        text = json.dumps(doc)
        for token in ("RAW-SESSION-ID", "permit out 17", "10.0.0.1", "10.0.0.2"):
            self.assertNotIn(token, text)
        presence = {item["code"]: item for item in doc["observations"][0]["avp_evidence"]}
        self.assertEqual(presence[263]["status"], "PRESENT_REDACTED")
        self.assertFalse(presence[263]["value_published"])


class ResultSemantics(unittest.TestCase):
    def _observe(self, res):
        aar = event(1, 265, "REQUEST", [mcd(1)])
        aaa = event(2, 265, "ANSWER", [avp(268, name="Result-Code", value=2001)], res)
        return document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])["observations"][0]

    def test_base_result_2001(self):
        obs = self._observe(result(base=[2001]))
        self.assertEqual(obs["result"]["status"], "SINGLE_BASE")
        self.assertEqual(obs["result"]["base_results"][0]["name"], "DIAMETER_SUCCESS")
        self.assertEqual(obs["result"]["base_results"][0]["classification"], "SUCCESS")

    def test_reviewed_experimental_result(self):
        obs = self._observe(result(experimental=[5061]))
        entry = obs["result"]["experimental_results"][0]
        self.assertTrue(entry["reviewed"])
        self.assertEqual(entry["name"], "DIAMETER_INVALID_SERVICE_INFORMATION")
        self.assertEqual(entry["classification"], "PERMANENT_FAILURE")

    def test_dual_result_not_conflicting(self):
        obs = self._observe(result(base=[2001], experimental=[5061]))
        self.assertEqual(obs["result"]["status"], "DUAL_BASE_AND_EXPERIMENTAL")
        self.assertFalse(obs["result"]["duplicate_evidence"])

    def test_invalid_experimental_vendor(self):
        res = result()
        res["experimental_results"] = [{"vendor_id": 9999, "code": 1234}]
        res["result_status"] = "SINGLE_EXPERIMENTAL"
        obs = self._observe(res)
        entry = obs["result"]["experimental_results"][0]
        self.assertEqual(entry["namespace"], "VENDOR_9999")
        self.assertFalse(entry["reviewed"])

    def test_unknown_result_code(self):
        obs = self._observe(result(base=[5999]))
        entry = obs["result"]["base_results"][0]
        self.assertIsNone(entry["name"])
        self.assertFalse(entry["reviewed"])

    def test_base_5065_keeps_base_namespace_and_no_reviewed_name(self):
        obs = self._observe(result(base=[5065]))
        entry = obs["result"]["base_results"][0]
        self.assertEqual(entry["namespace"], "BASE")
        self.assertEqual(entry["code"], 5065)
        self.assertIsNone(entry["name"])
        self.assertFalse(entry["reviewed"])
        self.assertEqual(entry["classification"], "PERMANENT_FAILURE")
        self.assertEqual(obs["result"]["experimental_results"], [])
        self.assertEqual(obs["procedure_outcome"], "AUTHORIZATION_REJECTED_BY_BASE_RESULT")

    def test_experimental_5065_is_reviewed_three_gpp_code(self):
        obs = self._observe(result(experimental=[5065]))
        entry = obs["result"]["experimental_results"][0]
        self.assertEqual(entry["namespace"], "3GPP")
        self.assertEqual(entry["vendor_id"], 10415)
        self.assertTrue(entry["reviewed"])
        self.assertEqual(entry["name"], "DIAMETER_IP_CAN_SESSION_NOT_AVAILABLE")
        self.assertEqual(entry["classification"], "PERMANENT_FAILURE")
        self.assertEqual(obs["result"]["base_results"], [])

    def test_experimental_5065_under_other_vendor_is_not_three_gpp(self):
        res = result()
        res["experimental_results"] = [{"vendor_id": 9999, "code": 5065}]
        res["result_status"] = "SINGLE_EXPERIMENTAL"
        obs = self._observe(res)
        entry = obs["result"]["experimental_results"][0]
        self.assertEqual(entry["namespace"], "VENDOR_9999")
        self.assertFalse(entry["reviewed"])
        self.assertIsNone(entry["name"])

    def test_dual_base_success_and_experimental_5065_stay_independent(self):
        obs = self._observe(result(base=[2001], experimental=[5065]))
        self.assertEqual(obs["result"]["status"], "DUAL_BASE_AND_EXPERIMENTAL")
        self.assertEqual(obs["result"]["base_results"][0]["classification"], "SUCCESS")
        self.assertEqual(
            obs["result"]["experimental_results"][0]["name"],
            "DIAMETER_IP_CAN_SESSION_NOT_AVAILABLE",
        )
        self.assertEqual(obs["procedure_outcome"], "AUTHORIZATION_REJECTED_BY_EXPERIMENTAL_RESULT")

    def test_missing_result(self):
        obs = self._observe(result())
        self.assertEqual(obs["result"]["status"], "MISSING")

    def test_duplicate_result(self):
        obs = self._observe(result(base=[2001, 2002]))
        self.assertEqual(obs["result"]["status"], "DUPLICATE")
        self.assertTrue(obs["result"]["duplicate_evidence"])

    def test_header_error_flag_independent_of_result(self):
        obs = self._observe(result(base=[2001], error_flag=True))
        self.assertTrue(obs["result"]["header_error_flag"])
        self.assertEqual(obs["result"]["base_results"][0]["classification"], "SUCCESS")

    def test_legacy_result_projection(self):
        obs = self._observe(result(base=[2001], legacy=True))
        self.assertEqual(obs["result"]["status"], "SINGLE_BASE")


class FlowEvidence(unittest.TestCase):
    def test_flow_direction_and_endpoint_unavailable_without_key(self):
        aar, aaa = aar_aaa(avps=[mcd(1, flows=[msc(1, "permit in 17 from 10.0.0.2 50000 to 10.0.0.1 40000")])])
        doc = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])
        flow = doc["flow_inventory"]["flows"][0]
        self.assertEqual(flow["direction"], "in")
        self.assertEqual(flow["protocol"], 17)
        self.assertEqual(flow["endpoint_reference_status"], "UNAVAILABLE")
        self.assertIsNone(flow["source_endpoint_reference"])

    def test_flow_endpoint_references_with_key(self):
        aar, aaa = aar_aaa(avps=[mcd(1, flows=[msc(1, "permit out 17 from 10.0.0.1 40000 to 10.0.0.2 50000")])])
        key = b"k" * 32
        sha = "a" * 64
        doc = model.analyze(
            [aar, aaa],
            {"capture_files": [CAP], "transactions": [txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)]},
            endpoint_key=key,
            capture_sha256=sha,
        )
        flow = doc["flow_inventory"]["flows"][0]
        self.assertEqual(flow["endpoint_reference_status"], "ESTABLISHED")
        self.assertTrue(flow["source_endpoint_reference"].startswith("endpoint-hmac-sha256:v1:"))
        self.assertNotIn("10.0.0.1", json.dumps(doc))

    def test_malformed_flow_description(self):
        aar, aaa = aar_aaa(avps=[mcd(1, flows=[msc(1, "garbage flow rule")])])
        doc = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])
        self.assertEqual(doc["flow_inventory"]["flows"][0]["flow_description_status"], "MALFORMED")


class Validation(unittest.TestCase):
    def test_bearer_status_never_asserted(self):
        aar, aaa = aar_aaa()
        doc = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])
        self.assertEqual(doc["observations"][0]["bearer_evidence_status"], "BEARER_ESTABLISHMENT_NOT_PROVEN")
        self.assertEqual(doc["observations"][0]["rtp_delivery_status"], "RTP_DELIVERY_NOT_PROVEN")
        model.validate_analysis(doc)

    def test_validate_analysis_rejects_duplicate_reference(self):
        aar, aaa = aar_aaa()
        doc = document(events=[aar, aaa], transactions=[txn("diameter-tx:%s:1:1.1" % CAP, 265, aar, aaa)])
        doc["observations"].append(dict(doc["observations"][0]))
        with self.assertRaises(model.InputError):
            model.validate_analysis(doc)

    def test_no_observations_is_empty_not_error(self):
        req = event(1, 300, "REQUEST", [], app=16777216)
        doc = document(events=[req], transactions=[])
        self.assertEqual(doc["completeness"]["observation_count"], 0)


if __name__ == "__main__":
    unittest.main()