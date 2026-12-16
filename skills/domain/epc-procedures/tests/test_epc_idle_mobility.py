#!/usr/bin/env python3
"""Tests for bounded EPC idle-mode, service-recovery and mobility evidence."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
SCRIPTS = PACKAGE / "scripts"
SCRIPT = SCRIPTS / "analyze_epc_idle_mobility.py"
FIXTURES = PACKAGE / "tests" / "fixtures"
SKILLS = PACKAGE.parents[1]
S1AP_EXTRACT = SKILLS / "protocol" / "s1ap" / "scripts" / "extract-s1ap.py"
NAS_EXTRACT = SKILLS / "protocol" / "nas-eps" / "scripts" / "extract-nas-eps.py"
CAPTURE_SHA = "a" * 64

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

    def test_ddn_capture_is_resolved_from_detailed_events(self) -> None:
        transactions = self._ddn_transactions()
        for reference in (
            transactions["transactions"][0]["request"],
            transactions["transactions"][0]["response"],
        ):
            reference.pop("capture_file", None)
        document, _ = self.analyze(
            gtpv2=[
                gtpv2_event(1, 176, "Downlink Data Notification"),
                gtpv2_event(2, 177, "Downlink Data Notification Acknowledgement", cause=16),
            ],
            transactions=transactions,
        )
        record = document["procedure_records"][0]
        self.assertEqual(record["capture_file"], "capture.pcap")
        self.assertEqual(record["outcome"], "DDN_ACKNOWLEDGED_OBSERVED")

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


class PositiveRecoveryTests(unittest.TestCase):
    """Production-path Protocol to Domain tests for positive recovery evidence."""

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.base = Path(self._temporary.name)
        self.key = self.base / "identity.key"
        self.key.write_bytes(b"k" * 32)
        os.chmod(self.key, 0o600)
        self.capture_file = "recovery-s1ap.jsonl"

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def _extract(self, script: Path, fixture: str, output: str) -> Path:
        destination = self.base / output
        completed = subprocess.run(
            [
                sys.executable,
                str(script),
                str(FIXTURES / fixture),
                "--output", str(destination),
                "--identity-key-file", str(self.key),
                "--capture-sha256", CAPTURE_SHA,
                "--force",  # Only replace extraction outputs inside the test temporary directory.
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return destination

    def _json(self, name: str, payload: object) -> Path:
        path = self.base / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def _jsonl(self, name: str, rows: list[dict]) -> Path:
        path = self.base / name
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return path

    def _transactions(self, delete_frame: int | None = None) -> dict:
        transactions = [{
            "transaction_reference": "gtpv2-modify-bearer-30-1",
            "procedure_family": "modify-bearer",
            "request": {
                "frame_number": 30,
                "message_type": "Modify Bearer Request",
                "message_type_code": 34,
                "header_teid": 1,
                "header_teid_state": "PRESENT",
            },
            "response": {
                "frame_number": 31,
                "message_type": "Modify Bearer Response",
                "message_type_code": 35,
                "header_teid": 1,
                "header_teid_state": "PRESENT",
            },
            "correlation_status": "MATCHED",
            "correlation_strength": "STRONG",
        }]
        if delete_frame is not None:
            transactions.append({
                "transaction_reference": f"gtpv2-delete-session-{delete_frame}-1",
                "procedure_family": "delete-session",
                "request": {
                    "frame_number": delete_frame,
                    "message_type": "Delete Session Request",
                    "message_type_code": 36,
                    "header_teid": 1,
                    "header_teid_state": "PRESENT",
                },
                "response": None,
                "correlation_status": "OPEN_REQUEST",
                "correlation_strength": "NONE",
            })
        return {"transactions": transactions}

    def _gtpv2_events(self) -> list[dict]:
        return [
            {
                "capture_file": "recovery-s1ap.jsonl",
                "frame_number": 30,
                "message_type": "Modify Bearer Request",
                "message_type_code": 34,
                "source": {"address": "10.0.0.1"},
                "destination": {"address": "10.0.0.9"},
                "evidence": {"level": "OBSERVED", "source": "gtpv2#30"},
            },
            {
                "capture_file": "recovery-s1ap.jsonl",
                "frame_number": 31,
                "message_type": "Modify Bearer Response",
                "message_type_code": 35,
                "source": {"address": "10.0.0.9"},
                "destination": {"address": "10.0.0.1"},
                "evidence": {"level": "OBSERVED", "source": "gtpv2#31"},
            },
        ]

    def _identity(self, ebi: int = 5) -> dict:
        return {
            "hop_local_contexts": [{
                "session_context_reference": "epc-session-context-positive",
                "capture_file": "recovery-s1ap.jsonl",
                "association_status": "ESTABLISHED",
                "control_plane_fteids": [
                    {"address": "10.0.0.9", "teid": 1, "scope": "message"}
                ],
                "bearer_user_plane_fteids": [
                    {"eps_bearer_identity": ebi, "address": "10.0.0.9", "teid": 77}
                ],
            }]
        }

    def _lifecycle(self, post_teid: int = 77) -> dict:
        return {
            "lifecycle_subjects": [
                {
                    "generation_reference": "generation-pre-release",
                    "capture_file": "recovery-s1ap.jsonl",
                    "receiving_endpoint_address": "10.0.0.9",
                    "receiving_endpoint_teid": 55,
                    "receiving_endpoint_role": "enodeb_s1u",
                    "generation_state": "OPEN_AT_CAPTURE_END",
                    "observation_window": {"start_frame": 5, "end_frame": 6},
                    "evidence_refs": [{"frame_number": 5, "message_type": "Modify Bearer Request"}],
                },
                {
                    "generation_reference": "generation-post-recovery",
                    "capture_file": "recovery-s1ap.jsonl",
                    "receiving_endpoint_address": "10.0.0.9",
                    "receiving_endpoint_teid": post_teid,
                    "receiving_endpoint_role": "enodeb_s1u",
                    "generation_state": "OPEN_AT_CAPTURE_END",
                    "observation_window": {"start_frame": 31, "end_frame": 31},
                    "evidence_refs": [{"frame_number": 31, "message_type": "Modify Bearer Response"}],
                },
            ]
        }

    def _packets(self, teid: int = 77) -> list[dict]:
        return [{
            "capture_file": "recovery-s1ap.jsonl",
            "frame_number": 40,
            "header": {"teid": teid, "message_type": "G-PDU"},
            "outer": {"destination_address": "10.0.0.9", "source_address": "10.0.0.1"},
            "evidence": {"level": "OBSERVED", "source": "gtpu#40"},
        }]

    def analyze(
        self,
        *,
        s1ap_events: list[dict] | None = None,
        nas_events: list[dict] | None = None,
        delete_frame: int | None = None,
        ebi: int = 5,
        post_teid: int = 77,
        packets: list[dict] | None = None,
    ):
        s1ap_path = self._extract(S1AP_EXTRACT, "recovery-s1ap.jsonl", "s1ap-events.jsonl")
        nas_path = self._extract(NAS_EXTRACT, "recovery-nas.jsonl", "nas-events.jsonl")
        self.capture_file = json.loads(
            s1ap_path.read_text(encoding="utf-8").splitlines()[0]
        )["capture_file"]
        if s1ap_events is None:
            s1ap_events = [
                json.loads(line)
                for line in s1ap_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        if nas_events is None:
            nas_events = [
                json.loads(line)
                for line in nas_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
        self._retarget(s1ap_events)
        self._retarget(nas_events)
        document, _timeline = model.analyze(
            s1ap_path=self._jsonl("s1ap-mutated.jsonl", s1ap_events),
            nas_path=self._jsonl("nas-mutated.jsonl", nas_events),
            gtpv2_path=self._jsonl("gtpv2-events.jsonl", self._gtpv2_events()),
            transactions_path=self._transactions_path(delete_frame),
            identity_path=self._json("identity.json", self._identity(ebi)),
            lifecycle_path=self._json("lifecycle.json", self._lifecycle(post_teid)),
            gtpu_path=self._jsonl("gtpu-events.jsonl", self._packets() if packets is None else packets),
        )
        return document

    def _retarget(self, events: list[dict]) -> None:
        """Bind fixture evidence to the extraction capture basename."""
        for event in events:
            if isinstance(event.get("capture_file"), str):
                event["capture_file"] = self.capture_file

    def _transactions_path(self, delete_frame: int | None) -> Path:
        return self._json("transactions.json", self._transactions(delete_frame))

    def _status(self, document: dict, relationship_type: str) -> str:
        statuses = [
            item["association_status"]
            for item in document["relationships"]
            if item["relationship_type"] == relationship_type
        ]
        self.assertTrue(statuses, f"no {relationship_type} relationship was published")
        return statuses[0]

    def _qualified_events(self, group: int = 17) -> list[dict]:
        """Supply synthetic, fully scoped Protocol projections, not pre-built relationships."""
        path = S1AP_EXTRACT.with_name("epc_temporary_identity.py")
        spec = importlib.util.spec_from_file_location("synthetic_projection", path)
        helper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(helper)
        rows = self._extract(S1AP_EXTRACT, "recovery-s1ap.jsonl", "qualified.jsonl")
        events = [json.loads(line) for line in rows.read_text().splitlines()]
        for event in events:
            if event["message_type"] not in {"Paging", "InitialUEMessage"}:
                continue
            projected = helper.project_temporary_identity(
                identity_type="S-TMSI", identifier=bytes.fromhex("0111223344"),
                capture_sha256_value=CAPTURE_SHA, key=self.key.read_bytes(),
                allocation_scope=helper.normalize_allocation_scope(
                    plmn_identity="00f110", mme_group_id=group, mme_code=1,
                ),
            )
            event["temporary_identity"] = projected
            if event["message_type"] == "Paging":
                event["paging"]["temporary_identity"] = copy.deepcopy(projected)
        return events

    def test_short_identity_does_not_prove_paging_response(self) -> None:
        document = self.analyze()
        relationship = next(item for item in document["relationships"]
                            if item["relationship_type"] == "PAGING_TO_SERVICE_REQUEST")
        self.assertEqual(relationship["association_status"], "CANDIDATE")
        self.assertEqual(relationship["association_basis"],
                         "projected_identity_match_without_bilateral_mme_group")
        self.assertEqual(relationship["source_frames"], [10])
        self.assertEqual(relationship["target_frames"], [20])
        self.assertIsNone(relationship["target_procedure_reference"])
        self.assertFalse(document["recovery_evidence"]["paging_response_established"])
        self.assertIn("UE response to Paging", document["not_confirmed"])
        self.assertTrue(document["recovery_evidence"]["service_recovery_established"])
        self.assertNotIn("11223344", json.dumps(document))

    def test_identical_short_values_project_separately_across_mme_groups(self) -> None:
        events = self._qualified_events(group=17)
        other = self._qualified_events(group=18)
        response = next(e for e in events if e["message_type"] == "InitialUEMessage")
        foreign = next(e for e in other if e["message_type"] == "InitialUEMessage")
        self.assertNotEqual(response["temporary_identity"]["reference"],
                            foreign["temporary_identity"]["reference"])
        response["temporary_identity"] = foreign["temporary_identity"]
        document = self.analyze(s1ap_events=events)
        self.assertEqual(self._status(document, "PAGING_TO_SERVICE_REQUEST"), "NOT_ESTABLISHED")

    def test_foreign_capture_does_not_supply_an_episode_or_epoch_boundary(self) -> None:
        events = self._qualified_events()
        paging = next(e for e in events if e["message_type"] == "Paging")
        foreign = dict(paging, capture_file="other.pcap")
        service = nas_event(20, "Service request", "REQUEST",
                            {"variant": "CLASSIC", "variant_support": "SUPPORTED"},
                            capture=paging["capture_file"])
        boundary = nas_event(15, "Tracking area update accept", "ACCEPT",
                             {"temporary_identity_present": True}, capture="other.pcap")
        document, _ = model.analyze(
            s1ap_path=self._jsonl("captures.jsonl", [*events, foreign]),
            nas_path=self._jsonl("captures-nas.jsonl", [service, boundary]),
        )
        statuses = {edge["capture_file"]: edge["association_status"]
                    for edge in document["relationships"]
                    if edge["relationship_type"] == "PAGING_TO_SERVICE_REQUEST"}
        self.assertEqual(statuses, {paging["capture_file"]: "ESTABLISHED",
                                    "other.pcap": "NOT_ESTABLISHED"})

    def test_invalid_or_conflicting_scope_cannot_establish_a_response(self) -> None:
        baseline = self._qualified_events()
        for field, value in [
            ("mme_group_id", 18), ("mme_group_id", -1), ("mme_group_id", True),
            ("mme_group_id", 65536), ("mme_code", 2), ("plmn_identity", "00f120"),
            ("invalid_components", ["mme_code"]), ("missing_components", ["mme_group_id"]),
            ("scope_status", "INVALID_COMPONENT"),
        ]:
            with self.subTest(field=field, value=value):
                events = copy.deepcopy(baseline)
                response = next(e for e in events if e["message_type"] == "InitialUEMessage")
                response["temporary_identity"]["allocation_scope"][field] = value
                document = self.analyze(s1ap_events=events)
                self.assertEqual(self._status(document, "PAGING_TO_SERVICE_REQUEST"), "NOT_ESTABLISHED")
                self.assertFalse(document["recovery_evidence"]["paging_response_established"])

    def test_missing_one_group_or_conflicting_nested_projection(self) -> None:
        events = self._qualified_events()
        paging = next(e for e in events if e["message_type"] == "Paging")
        scope = paging["temporary_identity"]["allocation_scope"]
        scope.update(mme_group_id=None, missing_components=["mme_group_id"])
        document = self.analyze(s1ap_events=events)
        self.assertEqual(self._status(document, "PAGING_TO_SERVICE_REQUEST"), "NOT_ESTABLISHED")
        paging["paging"]["temporary_identity"] = copy.deepcopy(paging["temporary_identity"])
        document = self.analyze(s1ap_events=events)
        self.assertEqual(self._status(document, "PAGING_TO_SERVICE_REQUEST"), "CANDIDATE")

    def test_projection_envelope_conflict_cannot_establish_a_response(self) -> None:
        baseline = self._qualified_events()
        for field, value in [
            ("identity_type", "GUTI"), ("capture_sha256", "b" * 64),
            ("capture_sha256", None), ("key_domain", "unknown"),
            ("canonicalization", "unknown"), ("raw_identity_published", True),
            ("completeness", "PARTIAL"),
        ]:
            with self.subTest(field=field):
                events = copy.deepcopy(baseline)
                response = next(e for e in events if e["message_type"] == "InitialUEMessage")
                response["temporary_identity"][field] = value
                document = self.analyze(s1ap_events=events)
                self.assertEqual(self._status(document, "PAGING_TO_SERVICE_REQUEST"), "NOT_ESTABLISHED")

    def test_complete_positive_recovery_witness(self) -> None:
        document = self.analyze(s1ap_events=self._qualified_events(group=0))
        self.assertEqual(
            self._status(document, "PAGING_TO_SERVICE_REQUEST"), "ESTABLISHED"
        )
        self.assertTrue(document["recovery_evidence"]["paging_response_established"])
        self.assertEqual(
            self._status(document, "LOGICAL_BEARER_CONTINUITY_ACROSS_ACCESS_RELEASE"),
            "ESTABLISHED",
        )
        self.assertEqual(
            self._status(document, "RECOVERED_TUNNEL_GENERATION"), "ESTABLISHED"
        )
        self.assertEqual(
            self._status(document, "POST_RECOVERY_PACKET_OBSERVATION"), "ESTABLISHED"
        )
        recovery = next(
            record
            for record in document["procedure_records"]
            if record["family"] == "SERVICE_RECOVERY_PROCEDURE"
        )
        self.assertEqual(recovery["outcome"], "SERVICE_RECOVERY_ESTABLISHED")
        self.assertEqual(recovery["erab_recovery"][0]["eps_bearer_identity"], 5)
        self.assertFalse(document["recovery_evidence"]["delivery_or_service_outcome_established"])
        self.assertTrue(document["identity_projection"]["projected_reference_count"] >= 1)
        self.assertNotIn("11223344", json.dumps(document))

    def test_identity_mismatch_breaks_the_paging_response_association(self) -> None:
        s1ap_events = self._qualified_events()
        for event in s1ap_events:
            if event.get("message_type") == "InitialUEMessage":
                event["temporary_identity"]["reference"] = "corenet-epc-tid:v1:" + "f" * 32
        document = self.analyze(s1ap_events=s1ap_events)
        self.assertNotEqual(
            self._status(document, "PAGING_TO_SERVICE_REQUEST"), "ESTABLISHED"
        )

    def test_same_frame_nas_ambiguity_does_not_select_the_last_record(self) -> None:
        rows = self._extract(NAS_EXTRACT, "recovery-nas.jsonl", "duplicate-nas.jsonl")
        nas = [json.loads(line) for line in rows.read_text().splitlines()]
        service = next(event for event in nas if event["message_type"] == "Service request")
        document = self.analyze(s1ap_events=self._qualified_events(), nas_events=[*nas, copy.deepcopy(service)])
        self.assertFalse(document["recovery_evidence"]["paging_response_established"])

    def test_identity_reallocation_breaks_the_epoch(self) -> None:
        nas_events = [
            json.loads(line)
            for line in self._extract(NAS_EXTRACT, "recovery-nas.jsonl", "raw-nas.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        nas_events.append({
            "capture_file": self.capture_file,
            "frame_number": 15,
            "message_type": "Tracking area update accept",
            "result": "ACCEPT",
            "mobility": {"temporary_identity_present": True},
            "evidence": {"level": "OBSERVED", "source": "nas#15"},
        })
        document = self.analyze(s1ap_events=self._qualified_events(), nas_events=nas_events)
        self.assertNotEqual(
            self._status(document, "PAGING_TO_SERVICE_REQUEST"), "ESTABLISHED"
        )

    def test_duplicate_paging_episode_is_ambiguous(self) -> None:
        s1ap_events = self._qualified_events()
        paging = next(event for event in s1ap_events if event["message_type"] == "Paging")
        duplicate = json.loads(json.dumps(paging))
        duplicate["frame_number"] = 11
        s1ap_events.append(duplicate)
        document = self.analyze(s1ap_events=s1ap_events)
        self.assertEqual(
            self._status(document, "PAGING_TO_SERVICE_REQUEST"), "AMBIGUOUS"
        )

    def test_rejected_access_recovery_is_a_negative_outcome(self) -> None:
        s1ap_events = [
            json.loads(line)
            for line in self._extract(S1AP_EXTRACT, "recovery-s1ap.jsonl", "raw.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
        for event in s1ap_events:
            if event["message_type"] == "InitialContextSetupResponse":
                event["message_type"] = "InitialContextSetupFailure"
                event["result"] = "FAILURE"
        document = self.analyze(s1ap_events=s1ap_events)
        recovery = next(
            record
            for record in document["procedure_records"]
            if record["family"] == "SERVICE_RECOVERY_PROCEDURE"
        )
        self.assertEqual(recovery["outcome"], "SERVICE_RECOVERY_REJECTED")

    def test_unqualified_extended_bearer_identity_breaks_continuity(self) -> None:
        document = self.analyze(ebi=4)
        self.assertEqual(
            self._status(document, "LOGICAL_BEARER_CONTINUITY_ACROSS_ACCESS_RELEASE"),
            "NOT_ESTABLISHED",
        )

    def test_deletion_inside_the_recovery_window_breaks_continuity(self) -> None:
        document = self.analyze(delete_frame=25)
        self.assertEqual(
            self._status(document, "LOGICAL_BEARER_CONTINUITY_ACROSS_ACCESS_RELEASE"),
            "NOT_ESTABLISHED",
        )

    def test_reused_tunnel_endpoint_is_not_a_new_generation(self) -> None:
        document = self.analyze(post_teid=55)
        self.assertEqual(
            self._status(document, "RECOVERED_TUNNEL_GENERATION"), "NOT_ESTABLISHED"
        )

    def test_missing_post_recovery_packet_is_not_delivery(self) -> None:
        document = self.analyze(packets=[])
        self.assertEqual(
            self._status(document, "POST_RECOVERY_PACKET_OBSERVATION"), "NOT_ESTABLISHED"
        )
        self.assertFalse(document["recovery_evidence"]["delivery_or_service_outcome_established"])


if __name__ == "__main__":
    unittest.main()
