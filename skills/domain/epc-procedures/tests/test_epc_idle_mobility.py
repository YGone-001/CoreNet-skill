#!/usr/bin/env python3
"""Tests for bounded EPC idle-mode, service-recovery and mobility evidence."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
SCRIPTS = PACKAGE / "scripts"
SCRIPT = SCRIPTS / "analyze_epc_idle_mobility.py"

sys.path.insert(0, str(SCRIPTS))
import epc_idle_mobility_model as model  # noqa: E402


def nas_event(frame, message, result, mobility=None, capture="capture.pcap"):
    return {
        "capture_file": capture,
        "frame_number": frame,
        "timestamp": f"2026-01-01T00:00:{frame:02d}Z",
        "message_type": message,
        "result": result,
        "mobility": mobility or {},
        "evidence": {"level": "OBSERVED", "source": f"nas#{frame}"},
    }


def s1ap_event(frame, message, context="ctx-1", paging=None, capture="capture.pcap"):
    event = {
        "capture_file": capture,
        "frame_number": frame,
        "timestamp": f"2026-01-01T00:00:{frame:02d}Z",
        "message_type": message,
        "result": "INDICATION",
        "context_key": context,
        "evidence": {"level": "OBSERVED", "source": f"s1ap#{frame}"},
    }
    if paging is not None:
        event["paging"] = paging
    return event


def gtpv2_event(frame, code, message, cause=None, capture="capture.pcap"):
    event = {
        "capture_file": capture,
        "frame_number": frame,
        "message_type_code": code,
        "message_type": message,
        "message_cause": (
            {"cause_code": cause, "cause_name": "x", "scope": "message"} if cause is not None else None
        ),
        "evidence": {"level": "OBSERVED", "source": f"gtpv2#{frame}"},
    }
    return event


class ProcedureEvidenceTests(unittest.TestCase):
    def analyze(self, s1ap=None, nas=None, gtpv2=None, transactions=None, identity=None, lifecycle=None):
        directory = tempfile.mkdtemp()
        base = Path(directory)
        paths = {}

        def dump(name, rows):
            path = base / f"{name}.jsonl"
            path.write_text(
                "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
            )
            return path

        if s1ap is not None:
            paths["s1ap_path"] = dump("s1ap", s1ap)
        if nas is not None:
            paths["nas_path"] = dump("nas", nas)
        if gtpv2 is not None:
            paths["gtpv2_path"] = dump("gtpv2", gtpv2)
        if transactions is not None:
            path = base / "transactions.json"
            path.write_text(json.dumps(transactions), encoding="utf-8")
            paths["transactions_path"] = path
        if identity is not None:
            path = base / "identity.json"
            path.write_text(json.dumps(identity), encoding="utf-8")
            paths["identity_path"] = path
        if lifecycle is not None:
            path = base / "lifecycle.json"
            path.write_text(json.dumps(lifecycle), encoding="utf-8")
            paths["lifecycle_path"] = path
        return model.analyze(**paths)

    # Paging ---------------------------------------------------------------
    def test_paging_observation_does_not_prove_ue_response(self) -> None:
        document, _ = self.analyze(s1ap=[s1ap_event(1, "Paging", paging={
            "paging_identity_present": True,
            "ue_identity_index_value": 12,
            "ue_paging_id_type": 0,
            "tac_values": [1],
        })])
        record = document["procedure_records"][0]
        self.assertEqual(record["family"], "PAGING_OBSERVATION")
        self.assertEqual(record["outcome"], "PAGING_OBSERVED")
        self.assertTrue(record["missing_evidence"])
        self.assertIn("UE response to Paging", document["not_confirmed"])
        statuses = {item["association_status"] for item in document["relationships"]}
        self.assertNotIn("ESTABLISHED", statuses)

    def test_repeated_paging_stays_separate(self) -> None:
        document, _ = self.analyze(s1ap=[
            s1ap_event(1, "Paging", context="ctx-a", paging={"paging_identity_present": True, "tac_values": [1]}),
            s1ap_event(2, "Paging", context="ctx-b", paging={"paging_identity_present": True, "tac_values": [1]}),
        ])
        pagings = [
            item for item in document["procedure_records"]
            if item["family"] == "PAGING_OBSERVATION"
        ]
        self.assertEqual(len(pagings), 2)

    # DDN ------------------------------------------------------------------
    def _ddn_transactions(self, cause=16):
        return {
            "transactions": [{
                "transaction_reference": "gtpv2-downlink-data-notification-1-10",
                "procedure_family": "downlink-data-notification",
                "request": {"frame_number": 1, "message_type": "Downlink Data Notification", "message_type_code": 176, "capture_file": "capture.pcap"},
                "response": {"frame_number": 2, "message_type": "Downlink Data Notification Acknowledgement", "message_type_code": 177, "capture_file": "capture.pcap"},
                "correlation_status": "MATCHED",
            }]
        }

    def test_ddn_acknowledgement_does_not_prove_recovery(self) -> None:
        document, _ = self.analyze(
            gtpv2=[
                gtpv2_event(1, 176, "Downlink Data Notification"),
                gtpv2_event(2, 177, "Downlink Data Notification Acknowledgement", cause=16),
            ],
            transactions=self._ddn_transactions(),
        )
        record = document["procedure_records"][0]
        self.assertEqual(record["family"], "DDN_TRANSACTION")
        self.assertEqual(record["outcome"], "DDN_ACKNOWLEDGED_OBSERVED")
        self.assertTrue(any("does not prove" in item for item in record["unsupported_conclusions"]))
        self.assertFalse(any(
            item["association_status"] == "ESTABLISHED" and "RECOVERY" in item["relationship_type"]
            for item in document["relationships"]
        ))

    def test_negative_ddn_acknowledgement_is_explicit(self) -> None:
        document, _ = self.analyze(
            gtpv2=[
                gtpv2_event(1, 176, "Downlink Data Notification"),
                gtpv2_event(2, 177, "Downlink Data Notification Acknowledgement", cause=89),
            ],
            transactions=self._ddn_transactions(cause=89),
        )
        record = document["procedure_records"][0]
        self.assertEqual(record["outcome"], "DDN_NEGATIVE_ACKNOWLEDGEMENT_OBSERVED")
        self.assertIn("DDN_NEGATIVE_ACKNOWLEDGEMENT_OBSERVED", document["scenario_applicability"]["negative_outcomes_observed"])

    def test_ddn_failure_indication_is_standalone(self) -> None:
        document, _ = self.analyze(
            gtpv2=[gtpv2_event(9, 70, "Downlink Data Notification Failure Indication", cause=87)],
            transactions={"transactions": []},
        )
        record = document["procedure_records"][0]
        self.assertEqual(record["family"], "DDN_FAILURE_INDICATION")
        self.assertEqual(record["outcome"], "DDN_FAILURE_INDICATION_OBSERVED")
        self.assertEqual(record["reported_cause"], 87)
        self.assertNotIn("transaction_reference", record)

    def test_ddn_without_transaction_artifact_does_not_pair(self) -> None:
        document, _ = self.analyze(gtpv2=[
            gtpv2_event(1, 176, "Downlink Data Notification"),
            gtpv2_event(2, 177, "Downlink Data Notification Acknowledgement", cause=16),
        ])
        for record in document["procedure_records"]:
            self.assertEqual(record["transaction_semantics_status"], "PRODUCER_NOT_EXECUTED")
            self.assertTrue(record["missing_evidence"])

    # Service request ------------------------------------------------------
    def test_service_reject_is_negative(self) -> None:
        document, _ = self.analyze(nas=[
            nas_event(10, "Service request", "REQUEST", {"variant": "CLASSIC", "variant_support": "SUPPORTED"}),
            nas_event(11, "Service reject", "REJECT", {"variant": "REJECT", "variant_support": "SUPPORTED"}),
        ])
        record = document["procedure_records"][0]
        self.assertEqual(record["family"], "SERVICE_REQUEST_PROCEDURE")
        self.assertEqual(record["outcome"], "SERVICE_REJECT_OBSERVED")
        self.assertIn("SERVICE_REJECT_OBSERVED", document["scenario_applicability"]["negative_outcomes_observed"])

    def test_extended_service_request_is_identity_only(self) -> None:
        document, _ = self.analyze(nas=[
            nas_event(10, "Extended service request", "REQUEST", {"variant": "EXTENDED", "variant_support": "IDENTITY_ONLY"}),
        ])
        record = document["procedure_records"][0]
        self.assertEqual(record["outcome"], "UNSUPPORTED_SERVICE_REQUEST_VARIANT")
        self.assertTrue(any("identity-only" in item for item in record["unsupported_conclusions"]))

    def test_ue_triggered_scenario_does_not_require_paging_or_ddn(self) -> None:
        document, _ = self.analyze(nas=[
            nas_event(10, "Service request", "REQUEST", {"variant": "CLASSIC", "variant_support": "SUPPORTED"}),
        ])
        scenario = document["scenario_applicability"]["scenarios"][0]
        self.assertEqual(scenario["scenario"], "UE_TRIGGERED_SERVICE_RECOVERY")
        self.assertIn("DDN", scenario["not_required"])
        self.assertIn("Paging", scenario["not_required"])

    # TAU ------------------------------------------------------------------
    def test_tau_accept_without_complete_is_not_automatically_success(self) -> None:
        document, _ = self.analyze(nas=[
            nas_event(10, "Tracking area update request", "REQUEST", {"update_type": {"value": 3, "name": "Periodic updating"}}),
            nas_event(11, "Tracking area update accept", "ACCEPT", {"completion_rule": "TAU_COMPLETE_REQUIRED_AFTER_NEW_GUTI"}),
        ])
        record = document["procedure_records"][0]
        self.assertEqual(record["family"], "TRACKING_AREA_UPDATE")
        self.assertEqual(record["outcome"], "TAU_REQUIRED_COMPLETE_NOT_OBSERVED")
        self.assertIn("successful TAU from a request alone", document["not_confirmed"])

    def test_tau_accept_without_required_complete_is_supported(self) -> None:
        document, _ = self.analyze(nas=[
            nas_event(10, "Tracking area update request", "REQUEST", {}),
            nas_event(11, "Tracking area update accept", "ACCEPT", {"completion_rule": "TAU_COMPLETE_NOT_REQUIRED_WITHOUT_NEW_GUTI"}),
        ])
        record = document["procedure_records"][0]
        self.assertEqual(record["outcome"], "TAU_ACCEPTED_OBSERVED")

    def test_tau_reject_is_negative(self) -> None:
        document, _ = self.analyze(nas=[
            nas_event(10, "Tracking area update request", "REQUEST", {}),
            nas_event(11, "Tracking area update reject", "REJECT", {}),
        ])
        self.assertEqual(document["procedure_records"][0]["outcome"], "TAU_REJECTED_OBSERVED")

    def test_tau_scenario_does_not_require_ims_or_rtp(self) -> None:
        document, _ = self.analyze(nas=[
            nas_event(10, "Tracking area update request", "REQUEST", {}),
            nas_event(11, "Tracking area update accept", "ACCEPT", {"completion_rule": "TAU_COMPLETE_NOT_REQUIRED_WITHOUT_NEW_GUTI"}),
        ])
        scenario = document["scenario_applicability"]["scenarios"][0]
        self.assertEqual(scenario["scenario"], "TRACKING_AREA_UPDATE")
        for family in ("IMS registration", "SIP", "SDP", "RTP"):
            self.assertIn(family, scenario["not_required"])

    # Detach ---------------------------------------------------------------
    def test_detach_initiator_is_preserved(self) -> None:
        document, _ = self.analyze(nas=[
            nas_event(10, "Detach request", "REQUEST", {"detach_initiator": "UE_INITIATED", "switch_off": True}),
            nas_event(11, "Detach accept", "ACCEPT", {}),
        ])
        record = document["procedure_records"][0]
        self.assertEqual(record["family"], "DETACH_PROCEDURE")
        self.assertEqual(record["outcome"], "DETACH_ACCEPT_OBSERVED")
        self.assertEqual(record["detach_initiator"], "UE_INITIATED")
        self.assertTrue(record["switch_off"])

    def test_network_initiated_detach(self) -> None:
        document, _ = self.analyze(nas=[
            nas_event(10, "Detach request", "REQUEST", {"detach_initiator": "NETWORK_INITIATED"}),
        ])
        self.assertEqual(document["procedure_records"][0]["detach_initiator"], "NETWORK_INITIATED")

    # Lifecycle separation -------------------------------------------------
    def test_lifecycle_dimensions_stay_independent(self) -> None:
        document, _ = self.analyze(s1ap=[s1ap_event(5, "UEContextReleaseCommand")])
        dimensions = {item["dimension"]: item for item in document["lifecycle_dimensions"]}
        self.assertEqual(dimensions["ECM_CONNECTIVITY"]["evidence_status"], "OBSERVED")
        self.assertEqual(dimensions["EPS_BEARER"]["evidence_status"], "NOT_ASSESSED")
        self.assertEqual(dimensions["S1U_TUNNEL"]["evidence_status"], "NOT_ASSESSED")
        self.assertIn(
            "a UE Context Release Complete does not prove EMM deregistration, PDN deletion, "
            "EPS bearer deletion or S1-U tunnel retirement",
            document["constraints"],
        )

    # Adversarial ----------------------------------------------------------
    def test_two_ues_sharing_a_tai_are_not_merged(self) -> None:
        document, _ = self.analyze(s1ap=[
            s1ap_event(1, "Paging", context="ctx-a", paging={"paging_identity_present": True, "tac_values": [1]}),
            s1ap_event(2, "Paging", context="ctx-b", paging={"paging_identity_present": True, "tac_values": [1]}),
        ])
        pagings = [
            item for item in document["procedure_records"]
            if item["family"] == "PAGING_OBSERVATION"
        ]
        self.assertEqual(len({item["procedure_reference"] for item in pagings}), 2)
        for item in pagings:
            self.assertIsNone(item["identity_scope"])

    def test_unrelated_paging_and_service_request_are_only_candidates(self) -> None:
        document, _ = self.analyze(
            s1ap=[s1ap_event(1, "Paging", context="ctx-a", paging={"paging_identity_present": True, "tac_values": [1]})],
            nas=[nas_event(5, "Service request", "REQUEST", {"variant": "CLASSIC", "variant_support": "SUPPORTED"})],
        )
        relationship = next(
            item for item in document["relationships"]
            if item["relationship_type"] == "PAGING_TO_SERVICE_REQUEST_CANDIDATE"
        )
        self.assertEqual(relationship["association_status"], "CANDIDATE")
        self.assertNotEqual(relationship["association_status"], "ESTABLISHED")

    def test_cross_capture_never_forms_a_relationship(self) -> None:
        document, _ = self.analyze(
            s1ap=[s1ap_event(1, "Paging", context="ctx-a", paging={"paging_identity_present": True}, capture="a.pcap")],
            nas=[nas_event(5, "Service request", "REQUEST", {}, capture="b.pcap")],
        )
        self.assertFalse(any(
            item["relationship_type"] == "PAGING_TO_SERVICE_REQUEST_CANDIDATE"
            for item in document["relationships"]
        ))

    def test_access_release_after_service_request_is_not_a_failure(self) -> None:
        document, _ = self.analyze(
            s1ap=[s1ap_event(20, "UEContextReleaseCommand", context="ctx-a")],
            nas=[nas_event(5, "Service request", "REQUEST", {"variant": "CLASSIC", "variant_support": "SUPPORTED"})],
        )
        relationship = next(
            item for item in document["relationships"]
            if item["relationship_type"] == "ACCESS_RELEASE_AFTER_SERVICE_REQUEST_CANDIDATE"
        )
        self.assertEqual(relationship["association_status"], "CANDIDATE")
        self.assertTrue(any("not proof of recovery failure" in item for item in relationship["limitations"]))

    def test_missing_inputs_fail_closed(self) -> None:
        with self.assertRaises(model.MobilityInputError):
            model.analyze()

    # CLI ------------------------------------------------------------------
    def test_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            nas = base / "nas.jsonl"
            nas.write_text(
                json.dumps(nas_event(10, "Tracking area update request", "REQUEST", {})) + "\n",
                encoding="utf-8",
            )
            output = base / "analysis.json"
            timeline = base / "timeline.jsonl"
            completed = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--nas", str(nas),
                    "--output", str(output),
                    "--timeline-output", str(timeline),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["analysis_type"], "epc-idle-mobility")
            self.assertEqual(payload["counts"]["procedure_record_count"], 1)
            self.assertEqual(payload["boundary_selection_status"], "NOT_EVALUATED")
            self.assertIsNone(payload["first_abnormal_boundary"])
            self.assertTrue(timeline.read_text(encoding="utf-8").strip())


if __name__ == "__main__":
    unittest.main()
