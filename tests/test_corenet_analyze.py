#!/usr/bin/env python3
"""User-facing tests for the unified core-network PCAP analysis workflow.

These tests exercise the executable entry point, execution-completeness
classification, multi-subject reporting, report publication safety and privacy.
The two external boundaries (capture inventory and the accepted 5GC pipeline) are
replaced by deterministic fakes, so the workflow is testable without tshark or a
capture corpus. One opt-in smoke test runs the real boundaries against a local
capture when CORENET_SMOKE_CAPTURE is set.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "corenet-analyze.py"
FROZEN_BENCHMARK_DIR = ROOT / "benchmarks" / "golden-captures"
SMOKE_CAPTURE = os.environ.get("CORENET_SMOKE_CAPTURE")


def load_module():
    spec = importlib.util.spec_from_file_location("corenet_analyze_under_test", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


MODULE = load_module()

REPORT_KEYS = {
    "report_schema_version",
    "capture",
    "toolchain",
    "requested_domains",
    "observed_protocols",
    "domain_results",
    "overall_execution_status",
    "limitations",
}

DOMAIN_RESULT_KEYS = {
    "domain",
    "implementation_status",
    "execution_status",
    "protocol_evidence",
    "procedure_summaries",
    "diagnostic_groups",
    "first_abnormal_boundary",
    "evidence_limitations",
    "additional_evidence_needed",
}

SUBJECT_KEYS = {
    "diagnostic_group_reference",
    "boundary_selection_status",
    "first_abnormal_boundary",
    "candidate_boundary_count",
    "source_domain_instances",
    "evidence_limitations",
    "additional_evidence_needed",
}

TEXT_SECTIONS = (
    "Capture and Toolchain",
    "Observed Protocols",
    "Domain Detection and Execution",
    "Protocol Extraction Coverage",
    "Procedure Instances",
    "Diagnostic Subjects",
    "First Abnormal Boundary per Subject",
    "Evidence Limitations",
    "Additional Evidence Needed",
    "Execution Failures",
    "Interpretation Boundaries",
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def inventory(names: list[str], frames: int = 16) -> dict:
    return {
        "capture_file": "fixture.pcap",
        "frame_count": frames,
        "first_timestamp": "2026-07-29T05:34:37.808757Z",
        "last_timestamp": "2026-07-29T05:34:37.842784Z",
        "duration_seconds": "0.034027",
        "address_families": ["IPv4"],
        "endpoints": [{"address": "127.0.0.1", "port": 38412}],
        "transport_protocols": ["SCTP"],
        "dissector_protocol_names": names,
        "dissector_protocols": [],
        "truncation_indicators": [],
        "tshark_version": "TShark (Wireshark) 4.7.1 (v4.7.1-0-g667ab240e6de).",
        "warnings": [],
    }


def inventory_5gc() -> dict:
    return inventory(["eth", "ip", "sctp", "ngap", "nas-5gs"])


def instance(
    domain: str = "5gc-registration-mobility",
    identity: str = "5gc-reg:fault.pcap:sctp-assoc-65535:r1",
    capture: str = "fixture.pcap",
    **extra,
) -> dict:
    payload = {
        "source_domain": domain,
        "capture_file": capture,
        "source_instance_id": identity,
    }
    payload.update(extra)
    return payload


def subject_link(*identities: str) -> dict:
    return {
        "basis": "capture_sctp_association_and_ngap_ue_context_exact_match",
        "source_contexts": [
            {
                "source_domain": "5gc-registration-mobility",
                "source_instance_id": identity,
                "capture_file": "fixture.pcap",
                "sctp_association": 65535,
                "ran_ue_ngap_id": 1,
                "amf_ue_ngap_id": 2,
            }
            for identity in identities
        ],
    }


def boundary(
    candidate: str = "1-cand-2",
    frame: int = 11,
    protocol: str = "NAS-5GS",
    message: str = "Authentication failure",
    family: str = "5gc-registration-mobility",
    stage: str = "authentication",
) -> dict:
    return {
        "candidate_id": candidate,
        "boundary_ref": {
            "candidate_id": candidate,
            "source_domain": "5gc-registration-mobility",
            "procedure_family": family,
            "procedure_stage": stage,
            "deviation_type": "UNSUCCESSFUL_OUTCOME_OBSERVED",
            "evidence_level": "OBSERVED",
            "description": f"{protocol} {message} observed at frame {frame}",
            "boundary_anchor": {
                "capture_file": "fixture.pcap",
                "frame_number": frame,
                "message_type": message,
                "protocol": protocol,
                "timestamp": "2026-07-29T05:34:47.514322Z",
            },
            "ordering_basis": {
                "frame_number": frame,
                "observation_window": {"start_frame": 9, "end_frame": 15},
                "stage_position": 1,
            },
            "supporting_evidence": {
                "evidence_refs": [
                    {
                        "capture_file": "fixture.pcap",
                        "evidence_level": "OBSERVED",
                        "frame_number": frame,
                        "kind": "EVENT",
                        "message_type": message,
                        "protocol": protocol,
                        "stage_id": stage,
                        "window_first_frame": None,
                        "window_last_frame": None,
                    }
                ]
            },
        },
    }


def group(
    reference: str = "diag-1",
    selection_status: str = "SELECTED",
    selected: dict | None = None,
    instances: list | None = None,
    link: dict | None = None,
    confidence: str = "HIGH",
    limitations: list | None = None,
    additional: list | None = None,
) -> dict:
    payload = {
        "diagnostic_id": reference,
        "selection_status": selection_status,
        "boundary_confidence": confidence if selection_status == "SELECTED" else None,
        "selected_boundary": selected,
        "candidate_boundaries": [] if selected is None else [{"candidate_id": selected["candidate_id"]}],
        "source_domain_instances": instances or [],
        "subject_link": link,
        "evidence_limitations": limitations or [],
        "additional_evidence_needed": additional or [],
    }
    return payload


def orchestration(*groups: dict) -> dict:
    return {"analysis_name": "5gc-failure-boundary", "diagnostic_groups": list(groups)}


def summary_selected() -> dict:
    """Shaped like the accepted pipeline summary for a frame-11 authentication failure."""
    return {
        "case_id": "capture-fixture",
        "selection_status": "SELECTED",
        "selected_boundary": {
            "selected_source_domain": "5gc-registration-mobility",
            "selected_procedure_family": "5gc-registration-mobility",
            "selected_procedure_stage": "authentication",
            "deviation_type": "UNSUCCESSFUL_OUTCOME_OBSERVED",
            "boundary_protocol": "NAS-5GS",
            "boundary_message": "Authentication failure",
            "boundary_frame": 11,
            "boundary_timestamp": "2026-07-29T05:34:47.514322Z",
            "evidence_level": "OBSERVED",
        },
        "boundary_confidence": "HIGH",
        "evidence_limitations": [],
        "additional_evidence_needed": [],
        "candidate_boundaries_count": 2,
        "domain_status": {
            "handover_mobility": {
                "execution_status": "EXECUTED",
                "output_present": True,
                "deviation_count": 0,
                "first_stop_reason": None,
                "handover_attempt_count": 0,
                "path_switch_attempt_count": 0,
            },
            "pdu_session": {
                "execution_status": "EXECUTED",
                "output_present": True,
                "deviation_count": 0,
                "first_stop_reason": None,
                "instance_count": 0,
            },
            "registration": {
                "execution_status": "EXECUTED",
                "output_present": True,
                "deviation_count": 2,
                "first_stop_reason": None,
                "instance_count": 1,
            },
        },
        "orchestration_status": {
            "execution_status": "EXECUTED",
            "output_present": True,
            "diagnostic_group_count": 1,
            "source_domain_instances_count": 1,
            "candidate_boundary_count": 2,
            "consumed_domain_instance_counts": {
                "handover_mobility": 0,
                "pdu_session": 0,
                "registration": 1,
            },
            "consumed_unmapped_source_domain_instance_count": 0,
            "first_stop_reason": None,
        },
        "domain_instances_count": 1,
        "protocol_status": {
            "gtpu": "NOT_OBSERVED_IN_CAPTURE",
            "nas-5gs": "SUCCESS",
            "ngap": "SUCCESS_WITH_UNSUPPORTED_SEMANTICS",
            "pfcp": "NOT_OBSERVED_IN_CAPTURE",
            "sbi-http2": "NOT_OBSERVED_IN_CAPTURE",
        },
    }


def orchestration_selected() -> dict:
    return orchestration(
        group(
            instances=[instance()],
            selected=boundary(),
            link=subject_link("5gc-reg:fault.pcap:sctp-assoc-65535:r1"),
        )
    )


def zero_instances(summary: dict) -> dict:
    """Represent a Domain run that produced no procedure instance."""
    for record in summary["domain_status"].values():
        if "instance_count" in record:
            record["instance_count"] = 0
        if "handover_attempt_count" in record:
            record["handover_attempt_count"] = 0
            record["path_switch_attempt_count"] = 0
    return summary


def ims_payload(
    execution_status: str = "COMPLETED",
    *,
    sip_status: str = "SUCCESS",
    sip_events: int = 8,
    sip_transactions: int = 4,
    sip_dialogs: int = 2,
    registration_status: str = "COMPLETED",
    registration_attempts: int = 1,
    registration_types: list | None = None,
    session_status: str = "COMPLETED",
    session_attempts: int = 1,
    early_dialogs: int = 1,
    confirmed_dialogs: int = 1,
    cancel_observations: int = 0,
    bye_observations: int = 0,
    diameter_status: str = "NOT_OBSERVED_IN_CAPTURE",
    diameter_events: int = 0,
    diameter_transactions: int = 0,
    cxdx_status: str = "NOT_OBSERVED_IN_CAPTURE",
    cxdx_observations: int = 0,
    degradation: list | None = None,
    limitations: list | None = None,
) -> dict:
    """Shaped like the bounded IMS adapter output."""
    return {
        "execution_status": execution_status,
        "protocol_evidence": [
            {
                "protocol": "SIP",
                "extraction_status": sip_status,
                "event_count": sip_events,
                "transaction_count": sip_transactions,
                "dialog_count": sip_dialogs,
            },
            {
                "protocol": "Diameter",
                "extraction_status": diameter_status,
                "event_count": diameter_events,
                "transaction_count": diameter_transactions,
                "observation_count": cxdx_observations,
            },
        ],
        "procedure_summaries": [
            {
                "procedure_domain": "ims-registration",
                "execution_status": registration_status,
                "instance_count": registration_attempts,
            },
            {
                "procedure_domain": "ims-session",
                "execution_status": session_status,
                "instance_count": session_attempts,
            },
        ],
        "ims_evidence": {
            "sip_protocol": {
                "extraction_status": sip_status,
                "event_count": sip_events,
                "transaction_count": sip_transactions,
                "dialog_count": sip_dialogs,
                "extraction_executions": 1 if sip_status != "NOT_OBSERVED_IN_CAPTURE" else 0,
            },
            "diameter_protocol": {
                "extraction_status": diameter_status,
                "event_count": diameter_events,
                "transaction_count": diameter_transactions,
                "observation_count": cxdx_observations,
            },
            "registration": {
                "analysis_status": registration_status,
                "attempt_count": registration_attempts,
                "attempt_references": [
                    f"sip-registration:fixture.pcap:{index + 1}.1"
                    for index in range(min(registration_attempts, 10))
                ],
                "registration_types": registration_types or ["INITIAL_REGISTRATION_CANDIDATE"],
                "cross_protocol_association": "NOT_ESTABLISHED",
            },
            "session": {
                "analysis_status": session_status,
                "attempt_count": session_attempts,
                "early_dialog_count": early_dialogs,
                "confirmed_dialog_count": confirmed_dialogs,
                "cancel_observation_count": cancel_observations,
                "bye_release_observation_count": bye_observations,
                "attempt_references": [
                    f"ims-session:fixture.pcap:{index + 10}.1"
                    for index in range(min(session_attempts, 10))
                ],
                "limitations": [],
            },
            "diameter_ims": {
                "analysis_status": cxdx_status,
                "observation_count": cxdx_observations,
            },
            "cross_protocol_association": "NOT_ESTABLISHED",
            "analysis_status": execution_status,
            "limitations": limitations or [],
        },
        "evidence_limitations": limitations or [],
        "degradation": degradation or [],
    }


def epc_payload(instances: int = 1) -> dict:
    """Shaped like the EPC Attach Domain analysis for one rejected attempt."""
    procedure_instances = []
    for index in range(instances):
        procedure_instances.append({
            "procedure_reference": f"epc-attach-{index:010x}",
            "procedure": "eps-attach",
            "attempt_index": 1,
            "association": {
                "basis": "pre_assignment_extension_unique_mme_identifier",
                "strength": "STRONG",
                "capture_file": "fixture.pcap",
                "sctp_association": "sctp-assoc-0",
                "enb_ue_s1ap_id": 24 + index,
                "mme_ue_s1ap_id": 24 + index,
            },
            "first_frame": 33,
            "last_frame": 53,
            "stages": [
                {"stage_id": "attach-initiation", "stage_name": "Attach initiation", "conditional": False,
                 "status": "OBSERVED", "messages": ["Attach request"], "first_frame": 33, "last_frame": 33,
                 "evidence_refs": []},
                {"stage_id": "attach-decision", "stage_name": "Attach decision", "conditional": False,
                 "status": "OBSERVED", "messages": ["Attach reject"], "first_frame": 47, "last_frame": 47,
                 "evidence_refs": []},
            ],
            "observations": [
                {"observation_type": "ATTACH_REQUEST_OBSERVED", "procedure_stage": "attach-initiation",
                 "protocol": "NAS-EPS", "message_type": "Attach request", "frame_number": 33,
                 "evidence_level": "OBSERVED"},
            ],
            "deviations": [
                {"deviation_type": "ATTACH_REJECT_OBSERVED", "procedure_stage": "attach-decision",
                 "protocol": "NAS-EPS", "message_type": "Attach reject", "frame_number": 47,
                 "evidence_level": "OBSERVED",
                 "evidence_refs": [
                     {"protocol": "NAS-EPS", "frame_number": 47, "message_type": "Attach reject",
                      "evidence_level": "OBSERVED"},
                 ],
                 "observation_window": {"start_frame": 33, "end_frame": 47},
                 "explanation": "explicit Attach rejection observed with EMM cause 19 (ESM failure)",
                 "limitations": ["underlying ESM evidence unavailable"]},
            ],
            "evidence_limitations": ["underlying ESM evidence unavailable"],
            "additional_evidence_needed": ["capture the NAS Attach complete for this UE context"],
        })
    return {
        "analysis": {
            "domain": "epc-procedures",
            "domain_version": "0.1.0",
            "procedure_instances": procedure_instances,
            "instance_count": instances,
            "limitations": [
                "No EPC Analysis Orchestration exists, so no global first-abnormal boundary is selected."
            ],
            "additional_evidence_needed": [],
        },
        "s1ap_event_count": 40 * instances,
        "nas_eps_event_count": 32 * instances,
    }


def epc_session_analysis() -> dict:
    """The accepted EPC session-control analysis artifact used as a shaped input."""
    path = ROOT / "skills" / "domain" / "epc-procedures" / "examples" / "gtpv2" / "expected-session-analysis.json"
    return json.loads(path.read_text(encoding="utf-8"))


def epc_payload_with_session(instances: int = 1, gtpv2_events: int = 12) -> dict:
    payload = epc_payload(instances=instances)
    payload["session_analysis"] = epc_session_analysis() if gtpv2_events else None
    payload["gtpv2_event_count"] = gtpv2_events
    payload["gtpv2_transaction_count"] = 6 if gtpv2_events else 0
    return payload


def boundary_group(reference: str, subject_type: str, frame: int, deviation_type: str,
                   protocol: str, message_type: str, *, interface=None) -> dict:
    return {
        "diagnostic_group_reference": reference,
        "subject_type": subject_type,
        "source_domain_instances": [
            {
                "source_domain": "epc-procedures",
                "source_file": "analysis.json",
                "source_instance_id": reference,
                "capture_file": "fixture.pcap",
                "subject_type": subject_type,
                "interface": interface,
                "transaction_references": [],
                "attempt_index": 1,
            }
        ],
        "subject_link": {"strength": "STRONG", "basis": "test", "cross_subject_link": "NOT_ESTABLISHED"},
        "observation_window": {"start_frame": 1, "end_frame": 200},
        "boundary_candidates": [],
        "boundary_candidate_count": 1,
        "boundary_candidates_omitted": 0,
        "boundary_selection_status": "SELECTED",
        "first_abnormal_boundary": {
            "boundary_reference": f"epc-boundary-{abs(hash(reference)) % (10 ** 10):010d}",
            "deviation_type": deviation_type,
            "protocol": protocol,
            "message_type": message_type,
            "frame_number": frame,
            "evidence_level": "OBSERVED",
            "ordering_basis": "exact_frame_number",
            "evidence_refs": [
                {"frame_number": frame, "protocol": protocol, "message_type": message_type,
                 "evidence_level": "OBSERVED"}
            ],
            "observation_window": {"start_frame": 1, "end_frame": 200},
        },
        "boundary_confidence": "HIGH",
        "downstream_observations": [],
        "evidence_limitations": [],
        "additional_evidence_needed": [],
        "not_confirmed": ["the selected boundary is a first observed abnormality, not a root cause"],
        "group_index": 1,
    }


def epc_boundary_payload(attach_count: int = 1, session: bool = True) -> dict:
    payload = epc_payload_with_session(
        instances=attach_count, gtpv2_events=12 if session else 0
    )
    groups = [
        boundary_group(
            f"epc-attach-{index:010x}", "EPS_ATTACH", 47 + index * 28,
            "ATTACH_REJECT_OBSERVED", "NAS-EPS", "Attach reject",
        )
        for index in range(attach_count)
    ]
    if session:
        for subject in epc_session_analysis()["control_plane_subjects"]:
            groups.append(
                boundary_group(
                    subject["subject_reference"], "EPC_SESSION_CONTROL", 106,
                    "CREATE_SESSION_REJECTED_OBSERVED", "GTPv2-C", "Create Session Response",
                    interface=subject["interface"],
                )
            )
    payload["boundary_analysis"] = {
        "analysis_name": "epc-failure-boundary",
        "analysis_version": "0.1.0",
        "diagnostic_groups": groups,
        "unbound_domain_analyses": [],
        "ambiguities": [],
        "limitations": [],
        "additional_evidence_needed": [],
        "not_confirmed": ["the selected boundary is a first observed abnormality, not a root cause"],
    }
    payload["boundary_error"] = None
    return payload


class WorkflowTestCase(unittest.TestCase):
    """Base class wiring deterministic fakes into the two external boundaries."""

    summary_factory = staticmethod(summary_selected)
    orchestration_factory = staticmethod(orchestration_selected)
    inventory_factory = staticmethod(inventory_5gc)
    ims_payload_factory = staticmethod(ims_payload)

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.base = Path(self._temporary.name)
        self.capture = self.base / "fixture.pcap"
        self.capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 60)
        self.work = self.base / "work"
        self.output = self.base / "out"
        self.pipeline_calls: list[tuple[str, str]] = []
        self.epc_pipeline_calls: list[tuple[str, str]] = []
        self.ims_pipeline_calls: list[tuple[str, str]] = []
        self._original_inventory = MODULE.inventory_capture
        self._original_pipeline = MODULE.execute_5gc_pipeline
        self._original_epc_pipeline = MODULE.execute_epc_pipeline
        self._original_ims_pipeline = MODULE.execute_ims_pipeline
        self._original_revision = MODULE.repository_revision
        MODULE.inventory_capture = self.fake_inventory
        MODULE.execute_5gc_pipeline = self.fake_pipeline
        MODULE.execute_epc_pipeline = self.fake_epc_pipeline
        MODULE.execute_ims_pipeline = self.fake_ims_pipeline
        MODULE.repository_revision = lambda root=MODULE.ROOT: "0" * 40

    def tearDown(self) -> None:
        MODULE.inventory_capture = self._original_inventory
        MODULE.execute_5gc_pipeline = self._original_pipeline
        MODULE.execute_epc_pipeline = self._original_epc_pipeline
        MODULE.execute_ims_pipeline = self._original_ims_pipeline
        MODULE.repository_revision = self._original_revision
        self._temporary.cleanup()

    def fake_inventory(self, path: Path) -> dict:
        return self.inventory_factory()

    def fake_pipeline(self, capture: Path, work_dir: Path, case_id: str):
        self.pipeline_calls.append((str(capture), case_id))
        artifacts = work_dir / "5gc" / "fake-run" / "raw_skill_artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        (artifacts / "nas-5gs-events.jsonl").write_text('{"a":1}\n{"b":2}\n', encoding="utf-8")
        (artifacts / "ngap-events.jsonl").write_text('{"c":3}\n', encoding="utf-8")
        return self.summary_factory(), self.orchestration_factory(), artifacts

    def fake_epc_pipeline(self, capture: Path, work_dir: Path, case_id: str) -> dict:
        self.epc_pipeline_calls.append((str(capture), case_id))
        return epc_payload()

    def fake_ims_pipeline(
        self, capture: Path, work_dir: Path, case_id: str, observed: set[str]
    ) -> dict:
        self.ims_pipeline_calls.append((str(capture), case_id))
        return self.ims_payload_factory()

    def run_cli(self, *extra: str, domains: str = "auto") -> int:
        argv = [
            "--capture",
            str(self.capture),
            "--domains",
            domains,
            "--work-dir",
            str(self.work),
            "--output-dir",
            str(self.output),
            *extra,
        ]
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return MODULE.main(argv)

    def read_report(self) -> dict:
        return json.loads((self.output / "analysis.json").read_text(encoding="utf-8"))

    def read_text(self) -> str:
        return (self.output / "report.txt").read_text(encoding="utf-8")

    def domain_result(self) -> dict:
        return self.read_report()["domain_results"][0]


# ---------------------------------------------------------------------------
# Contract
# ---------------------------------------------------------------------------


class CapabilityContractTests(unittest.TestCase):
    def test_domain_identities_are_fixed(self) -> None:
        self.assertEqual(set(MODULE.DOMAIN_CAPABILITIES), {"5gc", "epc", "ims"})

    def test_implemented_domains_are_declared(self) -> None:
        for domain in ("5gc", "epc", "ims"):
            capability = MODULE.DOMAIN_CAPABILITIES[domain]
            self.assertEqual(capability["implementation_status"], "IMPLEMENTED", domain)
            self.assertTrue(capability["entry_point_available"], domain)
            self.assertIsNotNone(capability["entry_point"], domain)
            self.assertTrue(capability["analysis_capabilities"], domain)
        capability = MODULE.DOMAIN_CAPABILITIES["ims"]
        self.assertIsNone(capability["unsupported_reason"])
        self.assertIn("ims-session-establishment-and-release-evidence", capability["analysis_capabilities"])
        self.assertIn("diameter-ims-rx-evidence", capability["analysis_capabilities"])
        self.assertNotIn("Diameter Rx", capability["planned_protocol_families"])
        for absent in ("SDP", "RTP", "Diameter Charging"):
            self.assertIn(absent, capability["planned_protocol_families"])

    def test_epc_capability_stays_bounded(self) -> None:
        capability = MODULE.DOMAIN_CAPABILITIES["epc"]
        self.assertIn("eps-attach-procedure-evidence", capability["analysis_capabilities"])
        self.assertIn(
            "gtpv2-session-control-transaction-evidence", capability["analysis_capabilities"]
        )
        for absent in (
            "end-to-end EPC failure-boundary orchestration",
            "full EPS bearer lifecycle",
            "cross-interface S11 to S5/S8 session association",
        ):
            self.assertIn(absent, capability["not_implemented_capabilities"])
        self.assertIn("GTPv2-C", capability["supported_protocol_families"])
        self.assertNotIn("GTPv2-C", capability["planned_protocol_families"])
        self.assertEqual(
            capability["session_entry_point"],
            "skills/domain/epc-procedures/scripts/analyze_epc_session.py",
        )

    def test_5gc_entry_point_is_the_accepted_pipeline(self) -> None:
        capability = MODULE.DOMAIN_CAPABILITIES["5gc"]
        self.assertTrue(capability["entry_point_available"])
        self.assertTrue((ROOT / capability["entry_point"]).is_file())

    def test_ims_protocol_and_domain_packages_exist(self) -> None:
        for path in (
            ROOT / "skills" / "protocol" / "sip",
            ROOT / "skills" / "protocol" / "diameter-ims",
            ROOT / "skills" / "domain" / "ims-registration",
            ROOT / "skills" / "domain" / "ims-session",
        ):
            self.assertTrue(path.is_dir(), path)

    def test_envelope_stays_domain_neutral(self) -> None:
        # No 5gc-specific field may be required at the top level.
        self.assertIn("domain_results", REPORT_KEYS)
        self.assertNotIn("ngap", REPORT_KEYS)
        self.assertNotIn("nas_5gs", REPORT_KEYS)


class CliSurfaceTests(unittest.TestCase):
    def test_help_exits_zero(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                MODULE.main(["--help"])
        self.assertEqual(caught.exception.code, 0)

    def test_invalid_domain_request_fails(self) -> None:
        with self.assertRaises(MODULE.AnalysisError) as caught:
            MODULE.resolve_selection(
                "gprs", MODULE.detect_domains({"protocols": [], "transports": []})
            )
        self.assertEqual(caught.exception.code, "INVALID_DOMAIN")


# ---------------------------------------------------------------------------
# Execution-completeness classification
# ---------------------------------------------------------------------------


class ExecutionClassificationTests(WorkflowTestCase):
    def test_all_components_normal_is_completed(self) -> None:
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        report = self.read_report()
        self.assertEqual(report["overall_execution_status"], "COMPLETED")
        self.assertEqual(self.domain_result()["execution_status"], "COMPLETED")
        self.assertEqual(self.domain_result()["degradation"], [])

    def test_nas_extraction_failure_is_never_completed(self) -> None:
        summary = summary_selected()
        summary["protocol_status"]["nas-5gs"] = "ERROR_127"
        self.summary_factory = lambda: summary
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        result = self.domain_result()
        self.assertEqual(self.read_report()["overall_execution_status"], "PARTIAL")
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "EXTRACTION_PARTIAL")
        self.assertTrue(any("NAS-5GS extraction failed" in item for item in result["degradation"]))

    def test_ngap_extraction_failure_is_never_completed(self) -> None:
        summary = summary_selected()
        summary["protocol_status"]["ngap"] = "ERROR_2"
        self.summary_factory = lambda: summary
        self.run_cli(domains="5gc")
        result = self.domain_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertTrue(any("NGAP extraction failed" in item for item in result["degradation"]))

    def test_absent_protocol_is_not_a_failure(self) -> None:
        self.run_cli(domains="5gc")
        statuses = {
            item["protocol"]: item["extraction_status"]
            for item in self.domain_result()["protocol_evidence"]
        }
        self.assertEqual(statuses["pfcp"], "NOT_OBSERVED_IN_CAPTURE")
        self.assertEqual(self.domain_result()["execution_status"], "COMPLETED")

    def test_unsupported_semantics_is_not_a_failure(self) -> None:
        self.run_cli(domains="5gc")
        statuses = {
            item["protocol"]: item["extraction_status"]
            for item in self.domain_result()["protocol_evidence"]
        }
        self.assertEqual(statuses["ngap"], "SUCCESS_WITH_UNSUPPORTED_SEMANTICS")
        self.assertEqual(self.domain_result()["execution_status"], "COMPLETED")

    def test_orchestration_failure_is_not_boundary_localization(self) -> None:
        summary = summary_selected()
        summary["selection_status"] = "ORCHESTRATION_ERROR_2"
        summary["selected_boundary"] = None
        summary["boundary_confidence"] = None
        summary["evidence_limitations"] = ["Orchestrator failed with exit code 2"]
        summary["orchestration_status"]["execution_status"] = "ERROR_2"
        summary["orchestration_status"]["first_stop_reason"] = "orchestrator exited with 2"
        self.summary_factory = lambda: summary
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        report = self.read_report()
        result = self.domain_result()
        self.assertEqual(report["overall_execution_status"], "PARTIAL")
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "ORCHESTRATION_FAILED")
        self.assertIsNone(result["first_abnormal_boundary"])
        self.assertTrue(
            any("orchestration failed" in item for item in result["degradation"])
        )

    def test_skipped_domains_without_input_are_insufficient(self) -> None:
        summary = zero_instances(summary_selected())
        for record in summary["domain_status"].values():
            record["execution_status"] = "SKIPPED_NO_INPUTS"
            record["first_stop_reason"] = "no inputs"
        summary["selection_status"] = "NO_ABNORMAL_BOUNDARY_OBSERVED"
        summary["selected_boundary"] = None
        summary["orchestration_status"]["execution_status"] = "SKIPPED_NO_DOMAIN_OUTPUTS"
        self.summary_factory = lambda: summary
        self.orchestration_factory = lambda: {"diagnostic_groups": []}
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_INSUFFICIENT_EVIDENCE)
        self.assertEqual(self.read_report()["overall_execution_status"], "INSUFFICIENT_EVIDENCE")

    def test_executed_domains_without_procedure_instance_are_insufficient(self) -> None:
        summary = summary_selected()
        for record in summary["domain_status"].values():
            if "instance_count" in record:
                record["instance_count"] = 0
            if "handover_attempt_count" in record:
                record["handover_attempt_count"] = 0
                record["path_switch_attempt_count"] = 0
        summary["selection_status"] = "NO_DOMAIN_INPUTS"
        summary["selected_boundary"] = None
        summary["boundary_confidence"] = None
        self.summary_factory = lambda: summary
        self.orchestration_factory = lambda: {"diagnostic_groups": []}
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_INSUFFICIENT_EVIDENCE)
        report = self.read_report()
        self.assertEqual(report["overall_execution_status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(report["domain_results"][0]["diagnostic_subject_count"], 0)
        self.assertIsNone(report["domain_results"][0]["first_abnormal_boundary"])

    def test_instances_without_diagnostic_group_are_reported(self) -> None:
        summary = summary_selected()
        summary["selection_status"] = "NO_DOMAIN_INPUTS"
        summary["selected_boundary"] = None
        summary["boundary_confidence"] = None
        self.summary_factory = lambda: summary
        self.orchestration_factory = lambda: {"diagnostic_groups": []}
        self.run_cli(domains="5gc")
        report = self.read_report()
        self.assertEqual(report["overall_execution_status"], "COMPLETED")
        self.assertTrue(
            any("established no diagnostic subject" in item for item in report["limitations"])
        )

    def test_required_failure_without_domain_result_is_failed(self) -> None:
        summary = zero_instances(summary_selected())
        summary["protocol_status"] = {"nas-5gs": "ERROR_127", "ngap": "ERROR_127"}
        for record in summary["domain_status"].values():
            record["execution_status"] = "SKIPPED_NO_INPUTS"
        self.summary_factory = lambda: summary
        self.orchestration_factory = lambda: {"diagnostic_groups": []}
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        result = self.domain_result()
        self.assertEqual(result["execution_status"], "FAILED")
        self.assertEqual(result["failure_code"], "EXTRACTION_FAILED")

    def test_failure_of_unobserved_protocol_does_not_invalidate(self) -> None:
        summary = summary_selected()
        summary["protocol_status"]["pfcp"] = "ERROR_127"
        self.summary_factory = lambda: summary
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        result = self.domain_result()
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertTrue(
            any("not observed in this capture" in item for item in result["degradation"])
        )

    def test_protected_payload_bounds_interpretation(self) -> None:
        summary = summary_selected()
        summary["protocol_status"]["nas-5gs"] = "SUCCESS_WITH_PROTECTED_PAYLOAD"
        self.summary_factory = lambda: summary
        self.run_cli(domains="5gc")
        result = self.domain_result()
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertTrue(any("security-protected payload" in item for item in result["degradation"]))

    def test_domain_failure_beside_executed_domain_is_partial(self) -> None:
        summary = summary_selected()
        summary["domain_status"]["pdu_session"]["execution_status"] = "FAILED_INPUT_CONTRACT"
        summary["domain_status"]["pdu_session"]["first_stop_reason"] = "input contract rejected"
        self.summary_factory = lambda: summary
        self.run_cli(domains="5gc")
        result = self.domain_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "DOMAIN_PARTIAL")
        self.assertTrue(any("did not produce analysis" in item for item in result["degradation"]))

    def test_overall_status_aggregation(self) -> None:
        def result(domain: str, status: str) -> dict:
            return {"domain": domain, "execution_status": status}

        aggregate = MODULE.overall_status
        self.assertEqual(aggregate([result("5gc", "COMPLETED")], "explicit", ["5gc"]), "COMPLETED")
        self.assertEqual(
            aggregate([result("5gc", "COMPLETED"), result("ims", "UNSUPPORTED")], "explicit", ["5gc", "ims"]),
            "PARTIAL",
        )
        self.assertEqual(
            aggregate([result("5gc", "FAILED"), result("ims", "UNSUPPORTED")], "explicit", ["5gc", "ims"]),
            "FAILED",
        )
        self.assertEqual(
            aggregate([result("5gc", "FAILED"), result("epc", "COMPLETED")], "explicit", ["5gc", "epc"]),
            "PARTIAL",
        )
        self.assertEqual(aggregate([result("5gc", "PARTIAL")], "explicit", ["5gc"]), "PARTIAL")
        self.assertEqual(aggregate([], "auto", []), "INSUFFICIENT_EVIDENCE")


# ---------------------------------------------------------------------------
# Multi-subject reporting
# ---------------------------------------------------------------------------


class MultiSubjectTests(WorkflowTestCase):
    def test_two_independent_ues_are_both_reported(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group("diag-1", selected=boundary(frame=11), instances=[instance("5gc-registration-mobility", "reg-ue1")],
                  link=subject_link("reg-ue1")),
            group("diag-2", selected=boundary(candidate="2-cand-1", frame=42, message="Registration reject"),
                  instances=[instance("5gc-registration-mobility", "reg-ue2")],
                  link=subject_link("reg-ue2")),
        )
        self.run_cli(domains="5gc")
        result = self.domain_result()
        self.assertEqual(result["diagnostic_subject_count"], 2)
        references = [subject["diagnostic_group_reference"] for subject in result["diagnostic_subjects"]]
        self.assertEqual(references, ["diag-1", "diag-2"])
        frames = [
            subject["first_abnormal_boundary"]["frame_number"]
            for subject in result["diagnostic_subjects"]
        ]
        self.assertEqual(frames, [11, 42])
        self.assertTrue(SUBJECT_KEYS.issubset(result["diagnostic_subjects"][0]))

    def test_failed_subject_and_no_boundary_subject_keep_own_status(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group("diag-1", selected=boundary(frame=11), instances=[instance("5gc-registration-mobility", "reg-ue1")]),
            group(
                "diag-2",
                selection_status="NO_ABNORMAL_BOUNDARY_OBSERVED",
                selected=None,
                instances=[instance("5gc-registration-mobility", "reg-ue2")],
            ),
        )
        self.run_cli(domains="5gc")
        subjects = {subject["diagnostic_group_reference"]: subject for subject in self.domain_result()["diagnostic_subjects"]}
        self.assertEqual(subjects["diag-1"]["boundary_selection_status"], "SELECTED")
        self.assertEqual(subjects["diag-2"]["boundary_selection_status"], "NO_ABNORMAL_BOUNDARY_OBSERVED")
        self.assertIsNone(subjects["diag-2"]["first_abnormal_boundary"])
        self.assertIsNotNone(subjects["diag-1"]["first_abnormal_boundary"])

    def test_two_pdu_sessions_are_distinct_subjects(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group("diag-1", selected=boundary(), instances=[instance("5gc-pdu-session", "psi1")]),
            group("diag-2", selected=boundary(frame=30), instances=[instance("5gc-pdu-session", "psi5")]),
        )
        self.run_cli(domains="5gc")
        result = self.domain_result()
        self.assertEqual(result["diagnostic_subject_count"], 2)
        references = {
            subject["source_domain_instances"][0]["instance_reference"]
            for subject in result["diagnostic_subjects"]
        }
        self.assertEqual(len(references), 2)

    def test_reused_pdu_session_identity_stays_distinct(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group(
                "diag-1",
                selected=boundary(),
                instances=[
                    instance("5gc-pdu-session", "psi1:generation-1"),
                    instance("5gc-pdu-session", "psi1:generation-2"),
                ],
            )
        )
        self.run_cli(domains="5gc")
        instances = self.domain_result()["diagnostic_subjects"][0]["source_domain_instances"]
        self.assertEqual(len(instances), 2)
        self.assertNotEqual(
            instances[0]["instance_reference"], instances[1]["instance_reference"]
        )

    def test_ambiguous_association_stays_ambiguous(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group(
                "diag-1",
                selection_status="AMBIGUOUS_FIRST_BOUNDARY",
                selected=None,
                instances=[instance("5gc-registration-mobility", "reg-ambiguous")],
                confidence="LOW",
            )
        )
        self.run_cli(domains="5gc")
        subject = self.domain_result()["diagnostic_subjects"][0]
        self.assertEqual(subject["boundary_selection_status"], "AMBIGUOUS_FIRST_BOUNDARY")
        self.assertIsNone(subject["first_abnormal_boundary"])

    def test_handover_context_bridge_is_preserved(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group(
                "diag-1",
                selected=boundary(),
                instances=[
                    instance("5gc-handover-mobility", "ho-1"),
                    instance("5gc-pdu-session", "psi1"),
                ],
                link={
                    "basis": "handover_source_target_context_bridge_SUPPORTED",
                    "source_contexts": [
                        {"source_domain": "5gc-handover-mobility", "source_instance_id": "ho-1"},
                        {"source_domain": "5gc-pdu-session", "source_instance_id": "psi1"},
                    ],
                },
            )
        )
        self.run_cli(domains="5gc")
        link = self.domain_result()["diagnostic_subjects"][0]["subject_link"]
        self.assertIn("bridge", link["basis"])
        self.assertEqual(link["context_count"], 2)

    def test_unbound_association_never_joins_another_subject(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group("diag-1", selected=boundary(), instances=[instance("5gc-registration-mobility", "reg-ue1")]),
            group(
                "diag-2",
                selection_status="INSUFFICIENT_COMPARABLE_EVIDENCE",
                selected=None,
                instances=[instance("5gc-registration-mobility", "reg-unbound")],
                link={"basis": "unbound", "source_contexts": []},
            ),
        )
        self.run_cli(domains="5gc")
        subjects = self.domain_result()["diagnostic_subjects"]
        self.assertEqual(len(subjects), 2)
        self.assertEqual(subjects[1]["boundary_selection_status"], "INSUFFICIENT_COMPARABLE_EVIDENCE")
        self.assertIsNone(subjects[1]["first_abnormal_boundary"])

    def test_raw_orchestration_records_are_not_republished(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group("diag-1", selected=boundary(), instances=[instance()], link=subject_link("reg-ue1"))
        )
        self.run_cli(domains="5gc")
        published = (self.output / "analysis.json").read_text(encoding="utf-8")
        for forbidden in (
            '"ran_ue_ngap_id":',
            '"amf_ue_ngap_id":',
            '"sctp_association":',
            '"source_instance_id":',
            '"candidate_boundaries":',
            '"selected_boundary":',
        ):
            self.assertNotIn(forbidden, published)

    def test_primary_boundary_is_a_compatibility_view(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group("diag-1", selected=boundary(frame=11), instances=[instance()]),
            group("diag-2", selected=boundary(candidate="2-cand-1", frame=42), instances=[instance("5gc-registration-mobility", "reg-ue2")]),
        )
        self.run_cli(domains="5gc")
        result = self.domain_result()
        self.assertEqual(result["first_abnormal_boundary"]["frame_number"], 11)
        self.assertEqual(
            [subject["first_abnormal_boundary"]["frame_number"] for subject in result["diagnostic_subjects"]],
            [11, 42],
        )

    def test_subject_cap_is_bounded_and_reported(self) -> None:
        groups = [group(f"diag-{index}", selected=boundary(frame=index + 1), instances=[instance()]) for index in range(MODULE.MAX_DIAGNOSTIC_SUBJECTS + 3)]
        self.orchestration_factory = lambda: orchestration(*groups)
        self.run_cli(domains="5gc")
        result = self.domain_result()
        self.assertEqual(result["diagnostic_subject_count"], MODULE.MAX_DIAGNOSTIC_SUBJECTS)
        self.assertEqual(result["diagnostic_subjects_omitted"], 3)
        self.assertTrue(
            any("truncated" in item for item in self.read_report()["limitations"])
        )


# ---------------------------------------------------------------------------
# Text report
# ---------------------------------------------------------------------------


class RegistrationEvidenceRenderingTests(WorkflowTestCase):
    """Registration evidence rendering stays scenario-relevant and evidence-bounded."""

    def fake_pipeline(self, capture: Path, work_dir: Path, case_id: str):
        artifacts = work_dir / "5gc" / "fake-run" / "raw_skill_artifacts"
        artifacts.mkdir(parents=True, exist_ok=True)
        events = getattr(self, "registration_events", [])
        (artifacts / "5gc-registration-mobility-analysis.json").write_text(
            json.dumps({"analyses": [{"confidence": "MEDIUM", "events": events}]}),
            encoding="utf-8",
        )
        nas_lines = [json.dumps(event) for event in getattr(self, "nas_events", [])]
        (artifacts / "nas-5gs-events.jsonl").write_text(
            "\n".join(nas_lines) + ("\n" if nas_lines else ""),
            encoding="utf-8",
        )
        return self.summary_factory(), self.orchestration_factory(), artifacts

    def registration_summary(self) -> dict:
        summary = summary_selected()
        summary["selected_boundary"] = {
            **summary["selected_boundary"],
            "selected_procedure_stage": "registration-decision",
            "deviation_type": "PROTOCOL_REJECT_OBSERVED",
            "boundary_message": "Registration reject",
            "boundary_frame": 4,
        }
        self.summary_factory = lambda: summary
        return summary

    def test_registration_reject_95_is_named_and_skips_authentication_warning(self) -> None:
        self.registration_summary()
        self.registration_events = [{
            "frame_number": 4,
            "protocol": "NAS-5GS",
            "message_type": "Registration reject",
            "cause": {"code": 95, "name": "Semantically incorrect message", "family": "5GMM"},
        }]
        self.nas_events = [{"frame_number": 3, "requested_nssai": [{"sst": 1, "sd": None}]}]
        self.run_cli(domains="5gc")
        text = self.read_text()
        self.assertIn("5GC Registration Evidence", text)
        self.assertIn("Registration reject: frame 4", text)
        self.assertIn("cause 5GMM 95 Semantically incorrect message", text)
        self.assertIn("next checks:", text)
        self.assertNotIn("K/OPc mismatch", text)

    def test_authentication_failure_cause_20_keeps_evidence_safe_warning(self) -> None:
        self.registration_summary()
        self.registration_events = [{
            "frame_number": 11,
            "protocol": "NAS-5GS",
            "message_type": "Authentication failure",
            "cause": {"code": 20, "name": "MAC failure", "family": "5GMM"},
        }]
        self.nas_events = [{
            "frame_number": 5,
            "message_type": "Authentication request",
            "authentication": {"rand_present": True, "autn_present": True, "res_present": False, "auts_present": False},
        }]
        self.run_cli(domains="5gc")
        text = self.read_text()
        self.assertIn("cause 5GMM 20 MAC failure", text)
        self.assertIn("K/OPc mismatch", text)

    def test_authentication_reject_without_cause_does_not_invent_one(self) -> None:
        self.registration_summary()
        self.registration_events = [{
            "frame_number": 12,
            "protocol": "NAS-5GS",
            "message_type": "Authentication reject",
            "cause": {},
        }]
        self.run_cli(domains="5gc")
        text = self.read_text()
        self.assertIn("Authentication reject: frame 12", text)
        self.assertNotIn("cause 5GMM 20", text)

    def test_normal_registration_has_no_fabricated_reject(self) -> None:
        self.registration_summary()
        self.registration_events = [{
            "frame_number": 3,
            "protocol": "NAS-5GS",
            "message_type": "Registration request",
            "cause": {},
        }]
        self.run_cli(domains="5gc")
        text = self.read_text()
        self.assertNotIn("Registration reject:", text)


class TextReportTests(WorkflowTestCase):
    def test_required_sections_are_present(self) -> None:
        self.run_cli(domains="5gc")
        text = self.read_text()
        for section in TEXT_SECTIONS:
            self.assertIn(section, text, section)

    def test_subjects_are_enumerated_with_frame_evidence(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group("diag-1", selected=boundary(frame=11), instances=[instance()]),
            group("diag-2", selection_status="NO_ABNORMAL_BOUNDARY_OBSERVED", selected=None, instances=[instance("5gc-registration-mobility", "reg-ue2")]),
        )
        self.run_cli(domains="5gc")
        text = self.read_text()
        self.assertIn("diag-1", text)
        self.assertIn("diag-2", text)
        self.assertIn("Authentication failure", text)
        self.assertIn("NAS-5GS", text)
        self.assertIn("no subject has a selected abnormal boundary", self._text_without_boundary())

    def _text_without_boundary(self) -> str:
        self.output = self.base / "out-noboundary"
        self.orchestration_factory = lambda: orchestration(
            group("diag-1", selection_status="NO_ABNORMAL_BOUNDARY_OBSERVED", selected=None, instances=[instance()])
        )
        self.run_cli(domains="5gc")
        return self.read_text()

    def test_empty_sections_say_so_explicitly(self) -> None:
        self.orchestration_factory = lambda: {"diagnostic_groups": []}
        self.summary_factory = lambda: {**summary_selected(), "selection_status": "NO_DOMAIN_INPUTS", "selected_boundary": None}
        self.run_cli(domains="5gc")
        text = self.read_text()
        self.assertIn("no diagnostic group was established", text)
        self.assertIn("no component failure was recorded", text)


# ---------------------------------------------------------------------------
# Privacy
# ---------------------------------------------------------------------------


class PrivacyTests(WorkflowTestCase):
    def test_structured_identifiers_are_not_published(self) -> None:
        self.orchestration_factory = lambda: orchestration(
            group(
                "diag-1",
                selected=boundary(),
                instances=[
                    instance(
                        "5gc-registration-mobility",
                        "5gc-reg:/home/analyst/captures/fault.pcap:001010000000001",
                        suci="suci-0-001-01-0000-0-0-0000000001",
                        imsi="001010000000001",
                    )
                ],
                link=subject_link("reg-ue1"),
                limitations=["subscriber 001010000000001 observed at /home/analyst/fault.pcap"],
                additional=["collect C:\\Users\\analyst\\trace.pcap"],
            )
        )
        self.run_cli(domains="5gc")
        published = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        for forbidden in ("001010000000001", "suci-0-001", "/home/analyst", "analyst"):
            self.assertNotIn(forbidden, published)

    def test_frame_and_protocol_identity_survive_redaction(self) -> None:
        self.run_cli(domains="5gc")
        report = self.read_report()
        subject = report["domain_results"][0]["diagnostic_subjects"][0]
        self.assertEqual(subject["first_abnormal_boundary"]["frame_number"], 11)
        self.assertEqual(subject["first_abnormal_boundary"]["protocol"], "NAS-5GS")
        self.assertEqual(
            subject["first_abnormal_boundary"]["evidence_references"][0]["frame_number"], 11
        )

    def test_capture_digest_is_published_without_content(self) -> None:
        self.run_cli(domains="5gc")
        report = self.read_report()
        self.assertEqual(
            report["capture"]["sha256"], hashlib.sha256(self.capture.read_bytes()).hexdigest()
        )


# ---------------------------------------------------------------------------
# Path safety and publication
# ---------------------------------------------------------------------------


class PathSafetyTests(WorkflowTestCase):
    def test_identical_work_and_output_directory_is_refused(self) -> None:
        self.output = self.work
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        self.assertEqual(self.pipeline_calls, [])

    def test_nested_work_and_output_directories_are_refused(self) -> None:
        self.output = self.work / "report"
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        self.output = self.base / "outer"
        self.work = self.output / "work"
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        self.assertEqual(self.pipeline_calls, [])

    def test_work_directory_inside_repository_is_refused(self) -> None:
        self.work = ROOT / "tmp-should-never-exist"
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        self.assertFalse(self.work.exists())
        self.assertEqual(self.pipeline_calls, [])

    def test_output_directory_inside_benchmark_is_refused(self) -> None:
        self.output = FROZEN_BENCHMARK_DIR / "cases" / "public-5gc-auth-negative"
        before = sorted(path.name for path in self.output.iterdir())
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        self.assertEqual(sorted(path.name for path in self.output.iterdir()), before)

    def test_symlinked_output_directory_cannot_reach_benchmark(self) -> None:
        link = self.base / "link"
        try:
            link.symlink_to(FROZEN_BENCHMARK_DIR / "cases", target_is_directory=True)
        except (OSError, NotImplementedError):  # pragma: no cover - platform without symlinks
            self.skipTest("symlinks unavailable")
        self.output = link / "public-5gc-auth-negative"
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        self.assertFalse((self.output / "analysis.json").exists())

    def test_input_capture_is_not_modified(self) -> None:
        before = self.capture.read_bytes()
        self.run_cli(domains="5gc")
        self.assertEqual(self.capture.read_bytes(), before)

    def test_run_directories_are_unique(self) -> None:
        first = MODULE.create_run_directory(self.work)
        second = MODULE.create_run_directory(self.work)
        self.assertNotEqual(first, second)
        self.assertTrue(first.is_dir() and second.is_dir())
        self.assertEqual(list(first.iterdir()), [])


class PublicationTests(WorkflowTestCase):
    def test_existing_reports_are_not_overwritten_without_force(self) -> None:
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        original = (self.output / "analysis.json").read_text(encoding="utf-8")
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        self.assertEqual((self.output / "analysis.json").read_text(encoding="utf-8"), original)
        self.assertEqual(self.run_cli("--force", domains="5gc"), 0)

    def test_force_replaces_only_the_report_pair(self) -> None:
        self.work.mkdir(parents=True, exist_ok=True)
        sentinel = self.work / "keep-me.txt"
        sentinel.write_text("keep", encoding="utf-8")
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        self.assertEqual(self.run_cli("--force", domains="5gc"), 0)
        self.assertTrue(sentinel.is_file())
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

    def test_text_publication_failure_rolls_back_json(self) -> None:
        self.output.mkdir(parents=True, exist_ok=True)
        previous = '{"previous": true}\n'
        (self.output / "analysis.json").write_text(previous, encoding="utf-8")
        (self.output / "report.txt").mkdir()
        self.assertEqual(self.run_cli("--force", domains="5gc"), MODULE.EXIT_FAILED)
        self.assertEqual((self.output / "analysis.json").read_text(encoding="utf-8"), previous)

    def test_failed_run_after_success_records_a_failure_marker(self) -> None:
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        original = (self.output / "analysis.json").read_text(encoding="utf-8")
        self.capture.write_bytes(b"not a capture")
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        self.assertEqual((self.output / "analysis.json").read_text(encoding="utf-8"), original)
        marker = json.loads((self.output / "analysis.failure.json").read_text(encoding="utf-8"))
        self.assertEqual(marker["overall_execution_status"], "FAILED")
        self.assertEqual(marker["failure"]["code"], "MALFORMED_CAPTURE")

    def test_first_failure_writes_the_report_itself(self) -> None:
        self.capture.write_bytes(b"not a capture")
        self.assertEqual(self.run_cli(domains="5gc"), MODULE.EXIT_FAILED)
        self.assertTrue((self.output / "analysis.json").is_file())
        self.assertFalse((self.output / "analysis.failure.json").exists())


# ---------------------------------------------------------------------------
# Detection and unsupported domains
# ---------------------------------------------------------------------------


class EpcDomainTests(WorkflowTestCase):
    def test_epc_subject_preserves_procedure_local_deviation(self) -> None:
        self.run_cli(domains="epc")
        result = self.domain_result()
        subject = result["diagnostic_subjects"][0]
        self.assertRegex(subject["diagnostic_group_reference"], r"^epc-attach-[0-9a-f]+$")
        self.assertEqual(subject["boundary_selection_status"], "NOT_EVALUATED")
        self.assertIsNone(subject["first_abnormal_boundary"])
        deviations = subject["procedure_deviations"]
        self.assertEqual(deviations[0]["deviation_type"], "ATTACH_REJECT_OBSERVED")
        self.assertEqual(deviations[0]["frame_number"], 47)
        self.assertIn("EMM cause 19", deviations[0]["explanation"])
        self.assertEqual(
            [p["protocol"] for p in result["protocol_evidence"]],
            ["S1AP", "NAS-EPS", "GTPv2-C", "GTP-U"],
        )

    def test_epc_report_states_no_global_boundary(self) -> None:
        self.run_cli(domains="epc")
        report = self.read_report()
        result = self.domain_result()
        self.assertIsNone(result["first_abnormal_boundary"])
        self.assertEqual(result["boundary_selection_status"], "NOT_EVALUATED")
        self.assertTrue(
            any("boundary selection is not evaluated" in item for item in report["limitations"])
        )
        text = self.read_text()
        self.assertIn("NOT_EVALUATED", text)
        self.assertIn("ATTACH_REJECT_OBSERVED", text)

    def test_epc_report_never_claims_bearer_or_service_success(self) -> None:
        self.run_cli(domains="epc")
        published = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        lowered = published.lower()
        for forbidden in ("bearer_active", "pdn_connectivity_success", "user_plane_ready", "service_success"):
            self.assertNotIn(forbidden, lowered)
        self.assertIn("does not establish", lowered)

    def test_epc_extraction_failure_is_surfaced(self) -> None:
        def failing(capture, work_dir, case_id):
            raise MODULE.AnalysisError("EXTRACTION_FAILED", "S1AP extraction exited with 4")

        MODULE.execute_epc_pipeline = failing
        self.assertEqual(self.run_cli(domains="epc"), MODULE.EXIT_FAILED)
        result = self.domain_result()
        self.assertEqual(result["execution_status"], "FAILED")
        self.assertEqual(result["failure_code"], "EXTRACTION_FAILED")
        self.assertIsNone(result["first_abnormal_boundary"])

    def test_epc_without_attach_instance_is_insufficient_evidence(self) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: epc_payload(instances=0)
        self.assertEqual(self.run_cli(domains="epc"), MODULE.EXIT_INSUFFICIENT_EVIDENCE)
        result = self.domain_result()
        self.assertEqual(result["execution_status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(result["diagnostic_subject_count"], 0)
        self.assertTrue(result["degradation"])

    def test_mixed_request_keeps_three_domain_results(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "ngap", "nas-5gs", "s1ap"])
        self.assertEqual(self.run_cli(domains="5gc,epc,ims"), 0)
        report = self.read_report()
        self.assertEqual(report["overall_execution_status"], "COMPLETED")
        statuses = {result["domain"]: result["execution_status"] for result in report["domain_results"]}
        self.assertEqual(statuses, {"5gc": "COMPLETED", "epc": "COMPLETED", "ims": "COMPLETED"})

    def test_epc_execution_is_deterministic(self) -> None:
        first, second = self.base / "epc-a", self.base / "epc-b"
        self.output = first
        self.assertEqual(self.run_cli(domains="epc"), 0)
        self.output = second
        self.assertEqual(self.run_cli(domains="epc"), 0)
        for name in ("analysis.json", "report.txt"):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)


class EpcCapabilityTruthfulnessTests(WorkflowTestCase):
    def test_epc_report_never_claims_epc_is_unimplemented(self) -> None:
        self.run_cli(domains="epc")
        report = self.read_report()
        scope = report["interpretation"]["domain_scope"]
        self.assertIn("EPC coverage is bounded", scope)
        self.assertNotIn("EPC and IMS analysis are not implemented", scope)
        published = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        self.assertNotIn("EPC and IMS analysis are not implemented", published)
        self.assertNotIn("EPC and IMS report", published)

    def test_epc_text_report_states_bounded_scope(self) -> None:
        self.run_cli(domains="epc")
        text = self.read_text()
        self.assertIn("EPC coverage is bounded to EPS Attach procedure evidence", text)
        self.assertIn("IMS coverage is bounded", text)

    def test_failure_report_does_not_confuse_failure_with_missing_epc(self) -> None:
        self.capture.write_bytes(b"not a capture at all")
        self.assertEqual(self.run_cli(domains="epc"), MODULE.EXIT_FAILED)
        report = self.read_report()
        scope = report["interpretation"]["domain_scope"]
        self.assertIn("does not change which domains are implemented", scope)
        self.assertNotIn("EPC and IMS analysis are not implemented", scope)

    def test_mixed_interpretation_distinguishes_three_capabilities(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "ngap", "nas-5gs", "s1ap"])
        self.assertEqual(self.run_cli(domains="5gc,epc,ims"), 0)
        report = self.read_report()
        scope = report["interpretation"]["domain_scope"]
        for fragment in ("5GC coverage is bounded", "EPC coverage is bounded", "IMS coverage is bounded"):
            self.assertIn(fragment, scope)
        statuses = {result["domain"]: result["execution_status"] for result in report["domain_results"]}
        self.assertEqual(statuses, {"5gc": "COMPLETED", "epc": "COMPLETED", "ims": "COMPLETED"})

    def test_interpretation_never_claims_full_epc_support(self) -> None:
        self.run_cli(domains="epc")
        scope = self.read_report()["interpretation"]["domain_scope"].lower()
        self.assertIn("epc bearer lifecycle", scope)
        self.assertIn("not implemented", scope)
        for claim in ("complete epc analysis", "full epc support", "root cause engine"):
            self.assertNotIn(claim, scope)


class EpcEvidenceProjectionTests(WorkflowTestCase):
    def deviation(self) -> dict:
        self.run_cli(domains="epc")
        return self.domain_result()["diagnostic_subjects"][0]["procedure_deviations"][0]

    def test_attach_reject_preserves_frame_and_evidence(self) -> None:
        deviation = self.deviation()
        self.assertEqual(deviation["deviation_type"], "ATTACH_REJECT_OBSERVED")
        self.assertEqual(deviation["frame_number"], 47)
        self.assertEqual(len(deviation["evidence_refs"]), 1)
        reference = deviation["evidence_refs"][0]
        self.assertEqual(reference["frame_number"], 47)
        self.assertEqual(reference["protocol"], "NAS-EPS")
        self.assertEqual(reference["message_type"], "Attach reject")
        self.assertEqual(reference["evidence_level"], "OBSERVED")

    def test_observation_window_is_preserved(self) -> None:
        deviation = self.deviation()
        self.assertEqual(deviation["observation_window"], {"start_frame": 33, "end_frame": 47})

    def test_deviation_limitations_are_bounded_and_scrubbed(self) -> None:
        payload = epc_payload()
        payload["analysis"]["procedure_instances"][0]["deviations"][0]["limitations"] = [
            "underlying ESM evidence unavailable at /home/analyst/capture.pcap"
        ]
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload
        self.run_cli(domains="epc")
        limitations = self.deviation()["limitations"]
        self.assertEqual(len(limitations), 1)
        self.assertNotIn("/home/analyst", limitations[0])
        self.assertIn("redacted-path", limitations[0])

    def test_missing_source_evidence_is_never_invented(self) -> None:
        payload = epc_payload()
        payload["analysis"]["procedure_instances"][0]["deviations"][0]["evidence_refs"] = []
        payload["analysis"]["procedure_instances"][0]["deviations"][0]["observation_window"] = None
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload
        self.run_cli(domains="epc")
        deviation = self.deviation()
        self.assertEqual(deviation["evidence_refs"], [])
        self.assertIsNone(deviation["observation_window"])

    def test_unexpected_nested_evidence_cannot_leak(self) -> None:
        payload = epc_payload()
        deviation = payload["analysis"]["procedure_instances"][0]["deviations"][0]
        deviation["evidence_refs"] = [{
            "frame_number": 47,
            "protocol": "NAS-EPS",
            "message_type": "Attach reject",
            "evidence_level": "OBSERVED",
            "raw_payload": "00" * 40,
            "subscriber": "001010000000001",
            "nested": {"secret": "value"},
        }]
        deviation["observation_window"] = {"start_frame": 33, "end_frame": 47, "note": "extra"}
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload
        self.run_cli(domains="epc")
        published = json.dumps(self.domain_result()["diagnostic_subjects"][0])
        self.assertNotIn("raw_payload", published)
        self.assertNotIn("001010000000001", published)
        self.assertNotIn("secret", published)
        self.assertEqual(
            set(self.deviation()["evidence_refs"][0]),
            {"frame_number", "protocol", "message_type", "evidence_level"},
        )
        self.assertEqual(set(self.deviation()["observation_window"]), {"start_frame", "end_frame"})

    def test_evidence_truncation_is_visible(self) -> None:
        payload = epc_payload()
        payload["analysis"]["procedure_instances"][0]["deviations"][0]["evidence_refs"] = [
            {"frame_number": 40 + index, "protocol": "NAS-EPS", "message_type": "Attach reject",
             "evidence_level": "OBSERVED"}
            for index in range(MODULE.MAX_EVIDENCE_REFERENCES + 3)
        ]
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload
        self.run_cli(domains="epc")
        deviation = self.deviation()
        self.assertEqual(len(deviation["evidence_refs"]), MODULE.MAX_EVIDENCE_REFERENCES)
        self.assertEqual(deviation["evidence_refs_omitted"], 3)

    def test_subject_order_is_stable_across_runs(self) -> None:
        first, second = self.base / "ord-a", self.base / "ord-b"
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: epc_payload(instances=3)
        self.output = first
        self.assertEqual(self.run_cli(domains="epc"), 0)
        self.output = second
        self.assertEqual(self.run_cli(domains="epc"), 0)
        first_order = [s["diagnostic_group_reference"] for s in self.read_report()["domain_results"][0]["diagnostic_subjects"]]
        self.output = first
        again = [s["diagnostic_group_reference"] for s in self.read_report()["domain_results"][0]["diagnostic_subjects"]]
        self.assertEqual(first_order, again)

    def test_epc_boundary_stays_not_evaluated(self) -> None:
        self.run_cli(domains="epc")
        result = self.domain_result()
        self.assertIsNone(result["first_abnormal_boundary"])
        self.assertEqual(result["boundary_selection_status"], "NOT_EVALUATED")


class DetectionTests(WorkflowTestCase):
    def test_auto_selects_5gc_on_access_signaling(self) -> None:
        self.assertEqual(self.run_cli(domains="auto"), 0)
        report = self.read_report()
        self.assertEqual(report["requested_domains"], ["5gc"])
        self.assertEqual(report["workflow"]["selection_mode"], "auto")
        self.assertEqual(self.domain_result()["detection"]["status"], "CONFIRMED")

    def test_gtp_u_only_is_ambiguous_and_not_analyzed(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "gtp"])
        self.assertEqual(self.run_cli(domains="auto"), MODULE.EXIT_INSUFFICIENT_EVIDENCE)
        self.assertEqual(self.read_report()["requested_domains"], [])
        self.assertEqual(self.pipeline_calls, [])

    def test_pfcp_only_is_suspected_not_confirmed(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "pfcp"])
        self.assertEqual(self.run_cli(domains="auto"), MODULE.EXIT_INSUFFICIENT_EVIDENCE)
        self.assertTrue(any("SUSPECTED" in item for item in self.read_report()["limitations"]))

    def test_sip_only_selects_bounded_ims_but_keeps_attribution_suspected(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "sip"])
        self.assertEqual(self.run_cli(domains="auto"), 0)
        report = self.read_report()
        self.assertEqual(report["requested_domains"], ["ims"])
        result = self.domain_result()
        self.assertEqual(result["detection"]["status"], "SUSPECTED")
        self.assertNotEqual(result["detection"]["status"], "CONFIRMED")
        self.assertEqual(len(self.ims_pipeline_calls), 1)
        self.assertEqual(self.pipeline_calls, [])

    def test_epc_signaling_selects_the_epc_adapter(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "s1ap", "nas-eps"])
        self.assertEqual(self.run_cli(domains="auto"), 0)
        self.assertEqual(self.read_report()["requested_domains"], ["epc"])
        self.assertEqual(len(self.epc_pipeline_calls), 1)
        self.assertEqual(self.pipeline_calls, [])

    def test_mixed_5gc_and_epc_evidence_is_not_collapsed(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "ngap", "nas-5gs", "s1ap"])
        self.assertEqual(self.run_cli(domains="auto"), 0)
        report = self.read_report()
        self.assertEqual(report["overall_execution_status"], "COMPLETED")
        statuses = {result["domain"]: result["execution_status"] for result in report["domain_results"]}
        self.assertEqual(statuses, {"5gc": "COMPLETED", "epc": "COMPLETED"})
        self.assertEqual(len(self.pipeline_calls), 1)
        self.assertEqual(len(self.epc_pipeline_calls), 1)


class ImsAdapterContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.base = Path(self._temporary.name)
        self.capture = self.base / "fixture.pcap"
        self.capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 60)
        self.work = self.base / "work"
        self.work.mkdir()
        self._original_stage = MODULE._ims_stage

    def tearDown(self) -> None:
        MODULE._ims_stage = self._original_stage
        self._temporary.cleanup()

    def test_sip_no_plaintext_is_insufficient_not_failed(self) -> None:
        MODULE._ims_stage = lambda command, label: (3, "no plaintext")
        payload = MODULE.execute_ims_pipeline(
            self.capture, self.work, "case", {"SIP", "Diameter"}
        )
        self.assertEqual(payload["execution_status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(payload["ims_evidence"]["sip_protocol"]["extraction_status"], "NO_PLAINTEXT_EVENTS")
        self.assertEqual(payload["ims_evidence"]["session"]["analysis_status"], "UNAVAILABLE_SIP")

    def test_diameter_failure_preserves_sip_domain_results(self) -> None:
        def stage(command, label):
            if label == "SIP extractor":
                paths = [command[command.index(flag) + 1] for flag in ("--output", "--transaction-output", "--dialog-output")]
                Path(paths[0]).write_text('{"source_reference":"sip-event:fixture.pcap:1.1"}\n', encoding="utf-8")
                Path(paths[1]).write_text('{"transaction_count": 1, "transactions": []}\n', encoding="utf-8")
                Path(paths[2]).write_text('{"dialog_count": 1, "dialogs": []}\n', encoding="utf-8")
                return 0, ""
            if label == "IMS Registration analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(
                    json.dumps({"registration_attempts": [{"attempt_reference": "sip-registration:fixture.pcap:1.1", "registration_type": "INITIAL_REGISTRATION_CANDIDATE"}]}),
                    encoding="utf-8",
                )
                return 0, ""
            if label == "IMS Session analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(
                    json.dumps({"session_attempts": [{"attempt_reference": "ims-session:fixture.pcap:1.1", "stage_evidence": {}, "branches": [], "cancel_evidence": {"outcome": "NO_CANCEL_OBSERVED"}}]}),
                    encoding="utf-8",
                )
                return 0, ""
            if label == "Diameter Core extractor":
                return 4, "decoder failure"
            return 0, ""

        MODULE._ims_stage = stage
        payload = MODULE.execute_ims_pipeline(
            self.capture, self.work, "case", {"SIP", "Diameter"}
        )
        self.assertEqual(payload["execution_status"], "PARTIAL")
        self.assertEqual(payload["ims_evidence"]["registration"]["analysis_status"], "COMPLETED")
        self.assertEqual(payload["ims_evidence"]["session"]["analysis_status"], "COMPLETED")
        self.assertEqual(payload["ims_evidence"]["diameter_protocol"]["extraction_status"], "FAILED")

    def test_rx_failure_preserves_sip_and_cxdx_evidence(self) -> None:
        def stage(command, label):
            if label == "SIP extractor":
                paths = [command[command.index(flag) + 1] for flag in ("--output", "--transaction-output", "--dialog-output")]
                Path(paths[0]).write_text('{"source_reference":"sip-event:fixture.pcap:1.1"}\n', encoding="utf-8")
                Path(paths[1]).write_text('{"transaction_count": 1, "transactions": []}\n', encoding="utf-8")
                Path(paths[2]).write_text('{"dialog_count": 1, "dialogs": []}\n', encoding="utf-8")
                return 0, ""
            if label == "IMS Registration analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"registration_attempts": [{"attempt_reference": "sip-registration:fixture.pcap:1.1", "registration_type": "INITIAL_REGISTRATION_CANDIDATE"}]}), encoding="utf-8")
                return 0, ""
            if label == "IMS Session analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"session_attempts": [{"attempt_reference": "ims-session:fixture.pcap:1.1", "stage_evidence": {}, "branches": [], "cancel_evidence": {"outcome": "NO_CANCEL_OBSERVED"}}]}), encoding="utf-8")
                return 0, ""
            if label == "Diameter Core extractor":
                path = Path(command[command.index("--output") + 1])
                path.write_text('{"event": 1}\n', encoding="utf-8")
                return 0, ""
            if label == "Diameter Core correlator":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"transaction_count": 0, "transactions": []}), encoding="utf-8")
                return 0, ""
            if label == "Diameter IMS analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"completeness": {"observation_count": 1}, "observations": [{}]}), encoding="utf-8")
                return 0, ""
            if label == "Diameter IMS Rx analyzer":
                return 4, "rx application failure"
            return 0, ""

        MODULE._ims_stage = stage
        payload = MODULE.execute_ims_pipeline(
            self.capture, self.work, "case", {"SIP", "Diameter"}
        )
        evidence = payload["ims_evidence"]
        self.assertEqual(evidence["diameter_ims_rx"]["analysis_status"], "FAILED")
        self.assertEqual(evidence["registration"]["analysis_status"], "COMPLETED")
        self.assertEqual(evidence["session"]["analysis_status"], "COMPLETED")
        self.assertEqual(evidence["diameter_ims"]["analysis_status"], "COMPLETED")
        self.assertEqual(payload["execution_status"], "PARTIAL")

    def test_rx_no_observations_is_not_a_failure(self) -> None:
        def stage(command, label):
            if label == "SIP extractor":
                paths = [command[command.index(flag) + 1] for flag in ("--output", "--transaction-output", "--dialog-output")]
                Path(paths[0]).write_text('{"source_reference":"sip-event:fixture.pcap:1.1"}\n', encoding="utf-8")
                Path(paths[1]).write_text('{"transaction_count": 1, "transactions": []}\n', encoding="utf-8")
                Path(paths[2]).write_text('{"dialog_count": 1, "dialogs": []}\n', encoding="utf-8")
                return 0, ""
            if label == "IMS Registration analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"registration_attempts": []}), encoding="utf-8")
                return 0, ""
            if label == "IMS Session analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"session_attempts": []}), encoding="utf-8")
                return 0, ""
            if label == "Diameter Core extractor":
                path = Path(command[command.index("--output") + 1])
                path.write_text('{"event": 1}\n', encoding="utf-8")
                return 0, ""
            if label == "Diameter Core correlator":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"transaction_count": 0, "transactions": []}), encoding="utf-8")
                return 0, ""
            if label == "Diameter IMS analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"completeness": {"observation_count": 1}, "observations": [{}]}), encoding="utf-8")
                return 0, ""
            if label == "Diameter IMS Rx analyzer":
                return 3, "no rx observations"
            return 0, ""

        MODULE._ims_stage = stage
        payload = MODULE.execute_ims_pipeline(
            self.capture, self.work, "case", {"SIP", "Diameter"}
        )
        self.assertEqual(payload["ims_evidence"]["diameter_ims_rx"]["analysis_status"], "NO_RX_OBSERVATIONS")
        self.assertEqual(payload["execution_status"], "COMPLETED")

    def test_sip_and_cxdx_success_are_independent_inventories(self) -> None:
        def stage(command, label):
            if label == "SIP extractor":
                paths = [command[command.index(flag) + 1] for flag in ("--output", "--transaction-output", "--dialog-output")]
                Path(paths[0]).write_text('{"source_reference":"sip-event:fixture.pcap:1.1"}\n', encoding="utf-8")
                Path(paths[1]).write_text('{"transaction_count": 2, "transactions": []}\n', encoding="utf-8")
                Path(paths[2]).write_text('{"dialog_count": 1, "dialogs": []}\n', encoding="utf-8")
                return 0, ""
            if label == "IMS Registration analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"registration_attempts": []}), encoding="utf-8")
                return 0, ""
            if label == "IMS Session analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"session_attempts": []}), encoding="utf-8")
                return 0, ""
            if label == "Diameter Core extractor":
                path = Path(command[command.index("--output") + 1])
                path.write_text('{"event": 1}\n', encoding="utf-8")
                return 0, ""
            if label == "Diameter Core correlator":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"transaction_count": 1, "transactions": []}), encoding="utf-8")
                return 0, ""
            if label == "Diameter IMS analyzer":
                path = Path(command[command.index("--output") + 1])
                path.write_text(json.dumps({"completeness": {"observation_count": 1}, "observations": [{}]}), encoding="utf-8")
                return 0, ""
            return 0, ""

        MODULE._ims_stage = stage
        payload = MODULE.execute_ims_pipeline(
            self.capture, self.work, "case", {"SIP", "Diameter"}
        )
        self.assertEqual(payload["ims_evidence"]["cross_protocol_association"], "NOT_ESTABLISHED")
        self.assertEqual(payload["ims_evidence"]["registration"]["cross_protocol_association"], "NOT_ESTABLISHED")
        self.assertEqual(payload["ims_evidence"]["diameter_ims"]["observation_count"], 1)

    def test_session_evidence_counts_fork_and_release(self) -> None:
        document = {
            "session_attempts": [
                {
                    "attempt_reference": "ims-session:fixture.pcap:1.1",
                    "stage_evidence": {
                        "early_dialog_references": ["sip-dialog:fixture.pcap:2.1"],
                        "confirmed_dialog_references": ["sip-dialog:fixture.pcap:3.1", "sip-dialog:fixture.pcap:4.1"],
                    },
                    "cancel_evidence": {"outcome": "CANCEL_INVITE_SEQUENCE_OBSERVED"},
                    "branches": [
                        {"release": {"observations": [{"bye_transaction_reference": "sip-transaction:fixture.pcap:request:9.1"}]}}
                    ],
                }
            ]
        }
        evidence = MODULE._ims_session_evidence(document)
        self.assertEqual(evidence["early_dialog_count"], 1)
        self.assertEqual(evidence["confirmed_dialog_count"], 2)
        self.assertEqual(evidence["cancel_observation_count"], 1)
        self.assertEqual(evidence["bye_release_observation_count"], 1)


class ImsWorkflowTests(WorkflowTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "sip"])

    def run_ims(self, payload: dict) -> int:
        self.ims_payload_factory = staticmethod(lambda: payload)
        return self.run_cli(domains="ims")

    def ims_result(self) -> dict:
        return self.read_report()["domain_results"][0]

    def test_01_session_100_trying_exposed(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(session_attempts=1)), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["session"]["attempt_count"], 1)

    def test_02_session_180_ringing_exposed(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(early_dialogs=1)), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["session"]["early_dialog_count"], 1)

    def test_03_session_183_progress_exposed(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(early_dialogs=2)), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["session"]["early_dialog_count"], 2)

    def test_04_session_200_and_ack_exposed(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(confirmed_dialogs=1)), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["session"]["confirmed_dialog_count"], 1)

    def test_05_session_200_without_ack_remains_completed(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(confirmed_dialogs=1, session_attempts=1)), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["session"]["analysis_status"], "COMPLETED")

    def test_06_non_2xx_invite_session_status(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(session_attempts=1, confirmed_dialogs=0)), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["session"]["confirmed_dialog_count"], 0)

    def test_07_forked_dialog_count(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(confirmed_dialogs=2, early_dialogs=1)), 0)
        evidence = self.ims_result()["ims_evidence"]["session"]
        self.assertEqual(evidence["confirmed_dialog_count"], 2)

    def test_08_cancel_observation_count(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(cancel_observations=1)), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["session"]["cancel_observation_count"], 1)

    def test_09_bye_release_observation_count(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(bye_observations=1)), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["session"]["bye_release_observation_count"], 1)

    def test_10_bye_missing_response_is_counted(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(bye_observations=1, session_attempts=1)), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["session"]["bye_release_observation_count"], 1)

    def test_11_sip_without_register_or_invite_is_insufficient(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(
                execution_status="INSUFFICIENT_EVIDENCE",
                registration_status="INSUFFICIENT_EVIDENCE",
                registration_attempts=0,
                session_status="INSUFFICIENT_EVIDENCE",
                session_attempts=0,
                early_dialogs=0,
                confirmed_dialogs=0,
            )),
            MODULE.EXIT_INSUFFICIENT_EVIDENCE,
        )
        self.assertEqual(self.read_report()["overall_execution_status"], "INSUFFICIENT_EVIDENCE")

    def test_12_sip_without_plaintext_is_not_a_failure(self) -> None:
        payload = ims_payload(
            execution_status="INSUFFICIENT_EVIDENCE",
            sip_status="NO_PLAINTEXT_EVENTS",
            sip_events=0,
            sip_transactions=0,
            sip_dialogs=0,
            registration_status="UNAVAILABLE_SIP",
            registration_attempts=0,
            session_status="UNAVAILABLE_SIP",
            session_attempts=0,
            early_dialogs=0,
            confirmed_dialogs=0,
        )
        self.assertEqual(self.run_ims(payload), MODULE.EXIT_INSUFFICIENT_EVIDENCE)
        self.assertEqual(self.ims_result()["ims_evidence"]["sip_protocol"]["extraction_status"], "NO_PLAINTEXT_EVENTS")

    def test_13_register_challenge_sequence_exposed(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(registration_attempts=2, registration_types=["INITIAL_REGISTRATION_CANDIDATE"])),
            0,
        )
        registration = self.ims_result()["ims_evidence"]["registration"]
        self.assertEqual(registration["attempt_count"], 2)
        self.assertEqual(registration["analysis_status"], "COMPLETED")

    def test_14_register_without_final_response_is_not_success(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(registration_status="COMPLETED", registration_attempts=1)),
            0,
        )
        self.assertEqual(self.ims_result()["ims_evidence"]["registration"]["analysis_status"], "COMPLETED")
        self.assertEqual(self.ims_result()["ims_evidence"]["cross_protocol_association"], "NOT_ESTABLISHED")

    def test_15_cxdx_success_exposed(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(diameter_status="SUCCESS", diameter_events=4, diameter_transactions=2, cxdx_status="COMPLETED", cxdx_observations=2)),
            0,
        )
        evidence = self.ims_result()["ims_evidence"]
        self.assertEqual(evidence["diameter_ims"]["observation_count"], 2)
        self.assertEqual(evidence["diameter_protocol"]["event_count"], 4)

    def test_16_cxdx_failure_is_not_registration_failure(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(diameter_status="SUCCESS", diameter_events=4, diameter_transactions=2, cxdx_status="FAILED", cxdx_observations=0, execution_status="PARTIAL")),
            0,
        )
        result = self.ims_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["ims_evidence"]["registration"]["analysis_status"], "COMPLETED")

    def test_17_diameter_without_answer_is_independent(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(diameter_status="SUCCESS", diameter_events=2, diameter_transactions=1, cxdx_status="NO_CXD_OBSERVATIONS", cxdx_observations=0)),
            0,
        )
        self.assertEqual(self.ims_result()["ims_evidence"]["diameter_ims"]["analysis_status"], "NO_CXD_OBSERVATIONS")

    def test_18_diameter_present_without_cxdx(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(diameter_status="SUCCESS", diameter_events=3, diameter_transactions=1, cxdx_status="NO_CXD_OBSERVATIONS", cxdx_observations=0)),
            0,
        )
        self.assertEqual(self.ims_result()["ims_evidence"]["diameter_protocol"]["extraction_status"], "SUCCESS")

    def test_19_diameter_absent_is_not_failure(self) -> None:
        self.assertEqual(self.run_ims(ims_payload()), 0)
        self.assertEqual(self.ims_result()["ims_evidence"]["diameter_protocol"]["extraction_status"], "NOT_OBSERVED_IN_CAPTURE")

    def test_20_sip_and_diameter_independent_inventories(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(diameter_status="SUCCESS", diameter_events=4, diameter_transactions=2, cxdx_status="COMPLETED", cxdx_observations=1)),
            0,
        )
        evidence = self.ims_result()["ims_evidence"]
        self.assertEqual(evidence["cross_protocol_association"], "NOT_ESTABLISHED")
        self.assertEqual(evidence["registration"]["cross_protocol_association"], "NOT_ESTABLISHED")

    def test_21_no_subscriber_association_is_claimed(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(diameter_status="SUCCESS", diameter_events=4, diameter_transactions=2, cxdx_status="COMPLETED", cxdx_observations=1)), 0)
        text = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        self.assertNotIn("subscriber_association", text)
        self.assertIn("NOT_ESTABLISHED", text)

    def test_22_diameter_failure_preserves_sip(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(diameter_status="FAILED", degradation=["Diameter IMS evidence unavailable"], execution_status="PARTIAL")),
            0,
        )
        result = self.ims_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["ims_evidence"]["registration"]["analysis_status"], "COMPLETED")
        self.assertEqual(result["ims_evidence"]["session"]["analysis_status"], "COMPLETED")

    def test_23_explicit_ims_selection_runs_adapter(self) -> None:
        self.assertEqual(self.run_cli(domains="ims"), 0)
        self.assertEqual(len(self.ims_pipeline_calls), 1)

    def test_24_auto_selects_ims_when_sip_observed(self) -> None:
        self.assertEqual(self.run_cli(domains="auto"), 0)
        self.assertEqual(self.read_report()["requested_domains"], ["ims"])

    def test_25_generic_sip_is_not_confirmed_ims(self) -> None:
        self.assertEqual(self.run_cli(domains="auto"), 0)
        self.assertEqual(self.ims_result()["detection"]["status"], "SUSPECTED")

    def test_26_diameter_only_is_not_auto_selected(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "tcp", "diameter"])
        self.assertEqual(self.run_cli(domains="auto"), MODULE.EXIT_INSUFFICIENT_EVIDENCE)
        self.assertEqual(self.read_report()["requested_domains"], [])

    def test_27_sdp_rtp_only_is_not_auto_selected(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "sdp", "rtp"])
        self.assertEqual(self.run_cli(domains="auto"), MODULE.EXIT_INSUFFICIENT_EVIDENCE)
        self.assertEqual(self.read_report()["requested_domains"], [])

    def test_28_mixed_5gc_epc_ims(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "ngap", "nas-5gs", "s1ap", "sip"])
        self.assertEqual(self.run_cli(domains="auto"), 0)
        statuses = {item["domain"]: item["execution_status"] for item in self.read_report()["domain_results"]}
        self.assertEqual(statuses, {"5gc": "COMPLETED", "epc": "COMPLETED", "ims": "COMPLETED"})

    def test_29_ims_failure_does_not_corrupt_existing_domains(self) -> None:
        self.ims_payload_factory = staticmethod(lambda: ims_payload(execution_status="FAILED", degradation=["IMS component failed"]))
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "ngap", "nas-5gs", "sip"])
        self.assertEqual(self.run_cli(domains="5gc,ims"), 0)
        statuses = {item["domain"]: item["execution_status"] for item in self.read_report()["domain_results"]}
        self.assertEqual(statuses, {"5gc": "COMPLETED", "ims": "FAILED"})

    def test_30_corrupt_capture_fails(self) -> None:
        self.capture.write_bytes(b"not a capture")
        self.assertEqual(self.run_cli(domains="ims"), MODULE.EXIT_FAILED)

    def test_31_missing_tshark_is_reported(self) -> None:
        self.inventory_factory = lambda: (_ for _ in ()).throw(
            MODULE.AnalysisError("DECODER_UNAVAILABLE", "packet decoder is unavailable")
        )
        self.assertEqual(self.run_cli(domains="ims"), MODULE.EXIT_FAILED)
        self.assertEqual(self.read_report()["overall_execution_status"], "FAILED")

    def test_32_duplicate_or_stale_artifacts_are_not_reused(self) -> None:
        self.assertEqual(self.run_ims(ims_payload()), 0)
        first = (self.output / "analysis.json").read_bytes()
        self.ims_payload_factory = staticmethod(lambda: ims_payload())
        self.assertEqual(self.run_cli("--force", domains="ims"), 0)
        self.assertEqual(first, (self.output / "analysis.json").read_bytes())
        self.assertEqual(len(self.ims_pipeline_calls), 2)

    def test_33_mismatched_capture_provenance_is_domain_failure(self) -> None:
        self.ims_payload_factory = staticmethod(lambda: ims_payload(execution_status="FAILED", degradation=["cross-capture artifacts rejected"]))
        self.assertEqual(self.run_cli(domains="ims"), MODULE.EXIT_FAILED)
        self.assertEqual(self.ims_result()["execution_status"], "FAILED")

    def test_34_output_path_collision_is_rejected(self) -> None:
        self.output = self.work
        self.assertEqual(self.run_cli(domains="ims"), MODULE.EXIT_FAILED)

    def test_35_privacy_is_preserved_in_ims_report(self) -> None:
        self.assertEqual(self.run_ims(ims_payload(registration_attempts=2, session_attempts=1)), 0)
        text = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        for token in ("PRIVATE-CALLID", "PRIVATE-FTAG", "sip:alice", "nonce", "response="):
            self.assertNotIn(token, text)

    def test_36_deterministic_ims_report(self) -> None:
        first_output = self.output
        self.assertEqual(self.run_ims(ims_payload()), 0)
        first = (first_output / "analysis.json").read_bytes(), (first_output / "report.txt").read_bytes()
        second_output = self.base / "second"
        self.output = second_output
        self.assertEqual(self.run_ims(ims_payload()), 0)
        second = (second_output / "analysis.json").read_bytes(), (second_output / "report.txt").read_bytes()
        self.assertEqual(first, second)

    def test_37_partial_extraction_accounting(self) -> None:
        self.assertEqual(
            self.run_ims(ims_payload(execution_status="PARTIAL", sip_status="SUCCESS", diameter_status="FAILED", degradation=["Diameter extraction failed"])),
            0,
        )
        evidence = self.ims_result()["ims_evidence"]
        self.assertEqual(evidence["sip_protocol"]["extraction_status"], "SUCCESS")
        self.assertEqual(evidence["diameter_protocol"]["extraction_status"], "FAILED")

    def test_38_failed_execution_does_not_reuse_old_output(self) -> None:
        self.assertEqual(self.run_ims(ims_payload()), 0)
        self.ims_payload_factory = staticmethod(lambda: ims_payload(execution_status="FAILED", degradation=["IMS component failed"]))
        self.assertEqual(self.run_cli("--force", domains="ims"), MODULE.EXIT_FAILED)
        self.assertEqual(self.ims_result()["execution_status"], "FAILED")


class UnsupportedDomainTests(WorkflowTestCase):
    def test_epc_request_runs_bounded_attach_analysis(self) -> None:
        self.assertEqual(self.run_cli(domains="epc"), 0)
        report = self.read_report()
        self.assertEqual(report["overall_execution_status"], "COMPLETED")
        result = report["domain_results"][0]
        self.assertEqual(result["domain"], "epc")
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertEqual(result["diagnostic_subject_count"], 1)
        self.assertEqual(len(self.epc_pipeline_calls), 1)
        self.assertEqual(self.pipeline_calls, [])

    def test_ims_request_runs_bounded_analysis(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "sip"])
        self.assertEqual(self.run_cli(domains="ims"), 0)
        result = self.read_report()["domain_results"][0]
        self.assertEqual(result["domain"], "ims")
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertEqual(len(self.ims_pipeline_calls), 1)
        self.assertEqual(self.pipeline_calls, [])

    def test_mixed_request_keeps_each_domain_status(self) -> None:
        self.assertEqual(self.run_cli(domains="5gc,ims"), 0)
        report = self.read_report()
        self.assertEqual(report["overall_execution_status"], "COMPLETED")
        statuses = {result["domain"]: result["execution_status"] for result in report["domain_results"]}
        self.assertEqual(statuses, {"5gc": "COMPLETED", "ims": "COMPLETED"})

    def test_failed_domain_keeps_independent_ims_result_visible(self) -> None:
        def failing_pipeline(capture, work_dir, case_id):
            raise MODULE.AnalysisError("PIPELINE_FAILED", "adapter exited with 1")

        MODULE.execute_5gc_pipeline = failing_pipeline
        self.assertEqual(self.run_cli(domains="5gc,ims"), 0)
        report = self.read_report()
        statuses = {result["domain"]: result["execution_status"] for result in report["domain_results"]}
        self.assertEqual(statuses, {"5gc": "FAILED", "ims": "COMPLETED"})
        self.assertEqual(report["overall_execution_status"], "PARTIAL")

    def test_ims_adapter_is_registered(self) -> None:
        adapters = MODULE.build_domain_adapters(
            lambda capture, work_dir, case_id: ({}, None, work_dir),
            lambda capture, work_dir, case_id: {},
            lambda capture, work_dir, case_id, observed: ims_payload(),
        )
        self.assertIn(MODULE.DOMAIN_IMS, adapters)


# ---------------------------------------------------------------------------
# Determinism and benchmark invariance
# ---------------------------------------------------------------------------


class DeterminismTests(WorkflowTestCase):
    def test_repeated_runs_produce_identical_reports(self) -> None:
        first, second = self.base / "out-a", self.base / "out-b"
        self.output = first
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        self.output = second
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        for name in ("analysis.json", "report.txt"):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)

    def test_machine_paths_do_not_appear_in_reports(self) -> None:
        self.run_cli(domains="5gc")
        published = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        self.assertNotIn(str(self.base), published)
        self.assertNotIn(str(self.work), published)


class BenchmarkInvarianceTests(WorkflowTestCase):
    def _snapshot(self) -> dict[str, str]:
        return {
            str(path.relative_to(FROZEN_BENCHMARK_DIR)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(FROZEN_BENCHMARK_DIR.rglob("*"))
            if path.is_file()
        }

    def test_analysis_run_does_not_modify_the_frozen_benchmark(self) -> None:
        before = self._snapshot()
        self.assertEqual(self.run_cli(domains="5gc"), 0)
        self.assertEqual(self._snapshot(), before)


@unittest.skipUnless(
    SMOKE_CAPTURE,
    "set CORENET_SMOKE_CAPTURE to a local PCAP/PCAPNG to run the real end-to-end smoke test",
)
class ExternalCaptureSmokeTests(unittest.TestCase):
    """Real boundaries: tshark inventory plus the accepted 5GC pipeline."""

    def test_real_capture_runs_end_to_end(self) -> None:
        capture = Path(SMOKE_CAPTURE)
        self.assertTrue(capture.is_file(), SMOKE_CAPTURE)
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            output = base / "out"
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                exit_code = MODULE.main([
                    "--capture",
                    str(capture),
                    "--domains",
                    "5gc",
                    "--work-dir",
                    str(base / "work"),
                    "--output-dir",
                    str(output),
                ])
            self.assertEqual(exit_code, 0)
            report = json.loads((output / "analysis.json").read_text(encoding="utf-8"))
            self.assertEqual(report["overall_execution_status"], "COMPLETED")
            result = report["domain_results"][0]
            self.assertEqual(result["execution_status"], "COMPLETED")
            self.assertGreaterEqual(result["diagnostic_subject_count"], 1)
            for section in TEXT_SECTIONS:
                self.assertIn(section, (output / "report.txt").read_text(encoding="utf-8"))


class EpcSessionAdapterTests(WorkflowTestCase):
    """Unified EPC adapter behaviour for GTPv2-C session-control evidence."""

    def use_payload(self, payload: dict) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload

    def epc_result(self) -> dict:
        return self.domain_result()

    def test_gtpv2_only_capture_produces_usable_analysis(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "gtp", "gtpv2"])
        self.use_payload(epc_payload_with_session(instances=0))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertEqual(result["diagnostic_subject_count"], 4)
        self.assertTrue(all(s["subject_type"] == "EPC_SESSION_CONTROL" for s in result["diagnostic_subjects"]))
        self.assertIn("no EPS Attach procedure instance", " ".join(result["degradation"]))

    def test_attach_only_capture_keeps_accepted_result(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "s1ap", "nas-eps"])
        self.use_payload(epc_payload_with_session(instances=1, gtpv2_events=0))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        statuses = {item["protocol"]: item["extraction_status"] for item in result["protocol_evidence"]}
        self.assertEqual(statuses["GTPv2-C"], "NOT_OBSERVED_IN_CAPTURE")
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertTrue(all(s["subject_type"] == "EPS_ATTACH" for s in result["diagnostic_subjects"]))

    def test_mixed_capture_produces_both_subject_classes(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "s1ap", "nas-eps", "gtpv2"])
        self.use_payload(epc_payload_with_session(instances=1))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        types = {s["subject_type"] for s in self.epc_result()["diagnostic_subjects"]}
        self.assertEqual(types, {"EPS_ATTACH", "EPC_SESSION_CONTROL"})

    def test_auto_selection_identifies_epc_from_gtpv2_evidence(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "gtp", "gtpv2"])
        self.use_payload(epc_payload_with_session(instances=0))
        self.assertEqual(self.run_cli(domains="auto"), 0)
        self.assertEqual(self.read_report()["requested_domains"], ["epc"])

    def test_missing_optional_protocol_is_not_a_failure(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "s1ap", "nas-eps"])
        self.use_payload(epc_payload_with_session(instances=1, gtpv2_events=0))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        self.assertEqual(self.epc_result()["execution_status"], "COMPLETED")

    def test_gtpv2_extraction_failure_is_never_completed(self) -> None:
        def failing(capture, work_dir, case_id):
            raise MODULE.AnalysisError("EXTRACTION_FAILED", "GTPv2-C extraction exited with 4")

        MODULE.execute_epc_pipeline = failing
        self.assertEqual(self.run_cli(domains="epc"), MODULE.EXIT_FAILED)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "FAILED")
        self.assertEqual(result["failure_code"], "EXTRACTION_FAILED")
        self.assertIn("GTPv2-C extraction", result.get("failure_message") or "")

    def test_correlator_failure_is_surfaced(self) -> None:
        def failing(capture, work_dir, case_id):
            raise MODULE.AnalysisError(
                "EXTRACTION_FAILED", "GTPv2-C transaction correlation exited with 4"
            )

        MODULE.execute_epc_pipeline = failing
        self.assertEqual(self.run_cli(domains="epc"), MODULE.EXIT_FAILED)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "FAILED")
        self.assertIn("transaction correlation", result.get("failure_message") or "")

    def test_session_domain_failure_is_surfaced(self) -> None:
        def failing(capture, work_dir, case_id):
            raise MODULE.AnalysisError(
                "EXTRACTION_FAILED", "EPC session-control analysis exited with 5"
            )

        MODULE.execute_epc_pipeline = failing
        self.assertEqual(self.run_cli(domains="epc"), MODULE.EXIT_FAILED)
        self.assertEqual(self.epc_result()["failure_code"], "EXTRACTION_FAILED")

    def test_failed_epc_beside_successful_5gc_is_partial(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "ngap", "nas-5gs", "s1ap"])
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: (_ for _ in ()).throw(
            MODULE.AnalysisError("EXTRACTION_FAILED", "GTPv2-C extraction exited with 4")
        )
        self.assertEqual(self.run_cli(domains="5gc,epc"), 0)
        report = self.read_report()
        self.assertEqual(report["overall_execution_status"], "PARTIAL")
        statuses = {result["domain"]: result["execution_status"] for result in report["domain_results"]}
        self.assertEqual(statuses["5gc"], "COMPLETED")
        self.assertEqual(statuses["epc"], "FAILED")

    def test_no_attach_to_session_association_is_invented(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "s1ap", "nas-eps", "gtpv2"])
        self.use_payload(epc_payload_with_session(instances=1))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subjects = self.epc_result()["diagnostic_subjects"]
        attach = [s for s in subjects if s["subject_type"] == "EPS_ATTACH"]
        session = [s for s in subjects if s["subject_type"] == "EPC_SESSION_CONTROL"]
        self.assertTrue(attach and session)
        attach_references = {s["diagnostic_group_reference"] for s in attach}
        for subject in session:
            self.assertEqual(subject["attach_association"], "NOT_ESTABLISHED")
            self.assertNotIn(subject["diagnostic_group_reference"], attach_references)
            self.assertFalse(
                attach_references & set(subject.get("transaction_references") or [])
            )

    def test_no_s11_to_s5s8_link_is_invented(self) -> None:
        self.use_payload(epc_payload_with_session(instances=0))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subjects = self.epc_result()["diagnostic_subjects"]
        interfaces = {s["interface"] for s in subjects}
        self.assertIn("S11", interfaces)
        self.assertIn("S5/S8", interfaces)
        for subject in subjects:
            self.assertEqual(subject["cross_interface_association"], "NOT_ESTABLISHED")

    def test_epc_boundary_stays_not_evaluated(self) -> None:
        self.use_payload(epc_payload_with_session(instances=0))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["boundary_selection_status"], "NOT_EVALUATED")
        self.assertIsNone(result["first_abnormal_boundary"])
        for subject in result["diagnostic_subjects"]:
            self.assertEqual(subject["boundary_selection_status"], "NOT_EVALUATED")
            self.assertIsNone(subject["first_abnormal_boundary"])

    def test_session_report_is_deterministic(self) -> None:
        self.use_payload(epc_payload_with_session(instances=1))
        first, second = self.base / "session-a", self.base / "session-b"
        self.output = first
        self.assertEqual(self.run_cli(domains="epc"), 0)
        self.output = second
        self.assertEqual(self.run_cli(domains="epc"), 0)
        for name in ("analysis.json", "report.txt"):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)

    def test_session_subjects_publish_no_subscriber_identity(self) -> None:
        self.use_payload(epc_payload_with_session(instances=1))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        published = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        for forbidden in ("460020000000001", "1122334455667788", "919000001", "10.45.0.7"):
            self.assertNotIn(forbidden, published)

    def test_text_report_states_session_control_scope(self) -> None:
        self.use_payload(epc_payload_with_session(instances=0))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        text = self.read_text()
        self.assertIn("EPC_SESSION_CONTROL", text)
        self.assertIn("cross-interface association: NOT_ESTABLISHED", text)


class EpcBoundaryAdapterTests(WorkflowTestCase):
    """Unified EPC adapter behaviour for failure-boundary orchestration."""

    def use_payload(self, payload: dict) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload

    def epc_result(self) -> dict:
        return self.domain_result()

    def test_attach_only_runs_orchestration(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "s1ap", "nas-eps"])
        self.use_payload(epc_boundary_payload(attach_count=2, session=False))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["boundary_selection_status"], "EVALUATED_PER_SUBJECT")
        self.assertEqual(result["boundary_summary"]["status_counts"], {"SELECTED": 2})
        for subject in result["diagnostic_subjects"]:
            self.assertEqual(subject["boundary_selection_status"], "SELECTED")
            self.assertEqual(subject["boundary_confidence"], "HIGH")

    def test_gtpv2_only_runs_orchestration(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "gtp", "gtpv2"])
        self.use_payload(epc_boundary_payload(attach_count=0))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["boundary_selection_status"], "EVALUATED_PER_SUBJECT")
        session_subjects = [
            subject for subject in result["diagnostic_subjects"]
            if subject["subject_type"] == "EPC_SESSION_CONTROL"
        ]
        self.assertEqual(len(session_subjects), 4)
        for subject in session_subjects:
            self.assertEqual(subject["first_abnormal_boundary"]["frame_number"], 106)

    def test_mixed_capture_keeps_independent_boundaries(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "s1ap", "nas-eps", "gtpv2"])
        self.use_payload(epc_boundary_payload(attach_count=1))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subjects = self.epc_result()["diagnostic_subjects"]
        attach = [s for s in subjects if s["subject_type"] == "EPS_ATTACH"]
        session = [s for s in subjects if s["subject_type"] == "EPC_SESSION_CONTROL"]
        self.assertEqual(attach[0]["first_abnormal_boundary"]["frame_number"], 47)
        for subject in session:
            self.assertEqual(subject["first_abnormal_boundary"]["frame_number"], 106)
        references = {s["diagnostic_group_reference"] for s in subjects}
        self.assertEqual(len(references), len(subjects))

    def test_selected_boundary_preserves_exact_frame_evidence(self) -> None:
        self.use_payload(epc_boundary_payload(attach_count=1))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subject = self.epc_result()["diagnostic_subjects"][0]
        boundary = subject["first_abnormal_boundary"]
        self.assertEqual(boundary["frame_number"], 47)
        self.assertEqual(boundary["protocol"], "NAS-EPS")
        self.assertEqual(boundary["message_type"], "Attach reject")
        self.assertEqual(boundary["evidence_level"], "OBSERVED")
        self.assertEqual(boundary["evidence_refs"][0]["frame_number"], 47)
        self.assertEqual(boundary["ordering_basis"], "exact_frame_number")

    def test_no_global_epc_boundary_is_asserted(self) -> None:
        self.use_payload(epc_boundary_payload(attach_count=1))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertIsNone(result["first_abnormal_boundary"])
        self.assertEqual(result["boundary_selection_status"], "EVALUATED_PER_SUBJECT")
        self.assertIn("no single global EPC boundary", result["first_abnormal_boundary_reason"])

    def test_orchestration_failure_degrades_without_losing_domain_evidence(self) -> None:
        payload = epc_boundary_payload(attach_count=1)
        payload["boundary_analysis"] = None
        payload["boundary_error"] = {"code": "ORCHESTRATION_FAILED", "message": "orchestration exited with 5"}
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "ORCHESTRATION_FAILED")
        self.assertEqual(result["diagnostic_subject_count"], 5)
        for subject in result["diagnostic_subjects"]:
            self.assertEqual(subject["boundary_selection_status"], "NOT_EVALUATED")
            self.assertIsNone(subject["first_abnormal_boundary"])
        self.assertTrue(any("ORCHESTRATION_FAILED" in item for item in result["degradation"]))

    def test_report_text_shows_the_selected_boundary(self) -> None:
        self.use_payload(epc_boundary_payload(attach_count=1))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        text = self.read_text()
        self.assertIn("boundary: ATTACH_REJECT_OBSERVED at frame 47", text)
        self.assertIn("NAS-EPS Attach reject", text)

    def test_boundary_report_is_deterministic(self) -> None:
        self.use_payload(epc_boundary_payload(attach_count=1))
        first, second = self.base / "boundary-a", self.base / "boundary-b"
        self.output = first
        self.assertEqual(self.run_cli(domains="epc"), 0)
        self.output = second
        self.assertEqual(self.run_cli(domains="epc"), 0)
        for name in ("analysis.json", "report.txt"):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)

    def test_boundary_publication_is_privacy_safe(self) -> None:
        self.use_payload(epc_boundary_payload(attach_count=1))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        published = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        for forbidden in ("460020000000001", "1122334455667788", "919000001", "10.45.0.7"):
            self.assertNotIn(forbidden, published)

    def test_5gc_boundary_is_untouched_by_epc_orchestration(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "ngap", "nas-5gs", "s1ap"])
        self.use_payload(epc_boundary_payload(attach_count=1))
        self.assertEqual(self.run_cli(domains="5gc,epc"), 0)
        report = self.read_report()
        five = [r for r in report["domain_results"] if r["domain"] == "5gc"][0]
        self.assertEqual(five["execution_status"], "COMPLETED")
        self.assertIn("boundary_selection_status", five)




def default_bearer_analysis(instances: int = 1, *, links: bool = True, deviations: int = 0) -> dict:
    """A shaped EPC default-bearer analysis artifact used as adapter input."""
    payloads = []
    for index in range(instances):
        deviations_payload = [
            {
                "deviation_type": "DEFAULT_BEARER_ACTIVATION_REJECT_OBSERVED",
                "instance_reference": f"epc-default-bearer-{index:010x}",
                "protocol": "NAS-EPS",
                "message_type": "Activate default EPS bearer context reject",
                "frame_number": 60 + index,
                "esm_cause_code": 26,
                "esm_cause_name": "Insufficient resources",
                "eps_bearer_identity": 5,
                "evidence_level": "OBSERVED",
                "evidence_refs": [
                    {"protocol": "NAS-EPS", "frame_number": 60 + index, "message_type": "reject",
                     "evidence_level": "OBSERVED"}
                ],
                "observation_window": {"start_frame": 10, "end_frame": 70},
                "limitations": [],
            }
            for _ in range(deviations)
        ]
        payloads.append(
            {
                "instance_reference": f"epc-default-bearer-{index:010x}",
                "procedure": "eps-default-bearer",
                "ue_context": {
                    "capture_file": "fixture.pcap",
                    "sctp_association": "sctp-assoc-1",
                    "enb_ue_s1ap_id": 1 + index,
                    "mme_ue_s1ap_id": 9 + index,
                },
                "association_basis": "observed_identifier_pair:STRONG",
                "association_strength": "STRONG",
                "attach_link": {
                    "status": "ESTABLISHED",
                    "target_subject_reference": f"epc-attach-{index:010x}",
                    "link_basis": "same_capture_same_sctp_association_same_s1ap_ue_identifiers",
                    "supporting_identifiers": [{"identifier": "enb_ue_s1ap_id", "value": 1 + index}],
                    "limitations": [],
                },
                "stages": [
                    {
                        "stage_id": "pdn-connectivity-request",
                        "stage_label": "PDN connectivity request",
                        "status": "OBSERVED",
                        "conditional": False,
                        "message_count": 1,
                        "first_frame": 9,
                        "last_frame": 9,
                        "messages": [
                            {"protocol": "NAS-EPS", "frame_number": 9,
                             "message_type": "PDN connectivity request", "result": "REQUEST"}
                        ],
                        "limitations": [],
                    },
                    {
                        "stage_id": "default-bearer-activation-request",
                        "stage_label": "Default bearer activation request",
                        "status": "OBSERVED",
                        "conditional": False,
                        "message_count": 1,
                        "first_frame": 23,
                        "last_frame": 23,
                        "messages": [
                            {"protocol": "NAS-EPS", "frame_number": 23,
                             "message_type": "Activate default EPS bearer context request", "result": "REQUEST"}
                        ],
                        "limitations": [],
                    },
                    {
                        "stage_id": "default-bearer-activation-response",
                        "stage_label": "Default bearer activation response",
                        "status": "OBSERVED",
                        "conditional": False,
                        "message_count": 1,
                        "first_frame": 26,
                        "last_frame": 26,
                        "messages": [
                            {"protocol": "NAS-EPS", "frame_number": 26,
                             "message_type": "Activate default EPS bearer context accept", "result": "ACCEPT"}
                        ],
                        "limitations": [],
                    },
                ],
                "outcomes": [
                    "PDN_CONNECTIVITY_REQUEST_OBSERVED",
                    "DEFAULT_BEARER_ACTIVATION_REQUEST_OBSERVED",
                    "DEFAULT_BEARER_ACTIVATION_ACCEPT_OBSERVED",
                ],
                "bearer_context": {
                    "eps_bearer_identity": 5,
                    "eps_bearer_identity_basis": "decoded_activate_default_bearer_context_header",
                    "pdn_type": "IPv4",
                    "apn_present": True,
                    "apn_length": 8,
                    "pdn_address_present": True,
                    "pdn_address_family": "IPv4",
                    "qos_present": True,
                    "pco_present": False,
                },
                "erab_items": [
                    {
                        "operation": "INITIAL_CONTEXT_SETUP",
                        "list_role": "REQUEST",
                        "item_index": 0,
                        "erab_id": 5,
                        "qci": 9,
                        "arp_present": True,
                        "transport_layer_address": "192.168.64.128",
                        "transport_layer_address_family": "IPv4",
                        "gtp_teid": 49676,
                        "gtp_teid_hex": "0000c20c",
                        # An InitialContextSetupRequest advertises the SGW's S1-U
                        # receiving endpoint, so the item role is sgw_s1u.
                        "endpoint_role": "sgw_s1u",
                        "endpoint_role_basis": "initial_context_setup_request_erab_semantics",
                        "binding_basis": "pdml_grouped_ie",
                        "frame_number": 23,
                        "capture_file": "fixture.pcap",
                        "limitations": [],
                    }
                ],
                "esm_message_count": 3,
                "deviations": deviations_payload,
                "observation_window": {"start_frame": 9, "end_frame": 26},
                "evidence_refs": [
                    {"protocol": "NAS-EPS", "frame_number": 9, "message_type": "PDN connectivity request",
                     "evidence_level": "OBSERVED"}
                ],
                "limitations": ["only APN presence and length are published"],
                "additional_evidence_needed": [],
                "tunnel_links": [
                    {
                        "link_type": "s1ap_erab_to_gtpv2_bearer",
                        "status": "SUPPORTED",
                        "source_subject_reference": f"epc-default-bearer-{index:010x}",
                        "target_subject_reference": "gtpv2-frame:22",
                        "target_frame": 22,
                        "target_message_type": "Create Session Response",
                        "target_eps_bearer_identity": 5,
                        "source_frame": 23,
                        "s1u_transport_layer_address": "192.168.64.128",
                        "s1u_gtp_teid": 49676,
                        "link_basis": "exact_s1u_endpoint_equality_with_reviewed_interface_type",
                        "evidence_refs": [
                            {"protocol": "S1AP", "frame_number": 23, "message_type": None,
                             "evidence_level": "OBSERVED"},
                            {"protocol": "GTPv2-C", "frame_number": 22, "message_type": "Create Session Response",
                             "evidence_level": "OBSERVED"},
                        ],
                        "association_strength": "SUPPORTED",
                        "ordering": "gtpv2_precedes_s1ap",
                        "limitations": [],
                    }
                ]
                if links
                else [],
            }
        )
    return {
        "domain": "epc-procedures",
        "domain_version": "0.3.0",
        "analysis_name": "eps-default-bearer",
        "instance_count": len(payloads),
        "default_bearer_instances": payloads,
        "esm_observations": [],
        "esm_observation_count": 3 * len(payloads),
        "s1_erab_observations": [],
        "s1_erab_observation_count": len(payloads),
        "gtpv2_supporting_evidence": [],
        "gtpv2_supporting_evidence_count": 1,
        "established_links": [],
        "ambiguous_links": [],
        "unbound_evidence": [],
        "procedure_local_deviations": [
            item for payload in payloads for item in payload["deviations"]
        ],
        "procedure_local_deviation_count": deviations * len(payloads),
        "procedure_local_deviations_omitted": 0,
        "evidence_limitations": ["no reviewed identity bridge links this UE context to a session-control subject"],
        "additional_evidence_needed": [],
        "not_confirmed": ["an accepted ESM response is protocol-level evidence only"],
        "boundary_selection_status": "NOT_EVALUATED",
        "first_abnormal_boundary": None,
    }


def epc_payload_with_default_bearer(instances: int = 1, *, attach: int = 1, session: bool = True,
                                    links: bool = True, deviations: int = 0) -> dict:
    payload = epc_payload_with_session(instances=attach, gtpv2_events=12 if session else 0)
    payload["default_bearer_analysis"] = default_bearer_analysis(
        instances, links=links, deviations=deviations
    )
    payload["default_bearer_error"] = None
    return payload


class EpcDefaultBearerAdapterTests(WorkflowTestCase):
    """Unified EPC adapter behaviour for the default-bearer Domain."""

    def use_payload(self, payload: dict) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload

    def epc_result(self) -> dict:
        return self.domain_result()

    def default_bearer_subjects(self) -> list[dict]:
        return [
            subject
            for subject in self.epc_result()["diagnostic_subjects"]
            if subject["subject_type"] == "EPS_DEFAULT_BEARER"
        ]

    def test_default_bearer_subject_is_published(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "sctp", "s1ap", "nas-eps", "gtpv2"])
        self.use_payload(epc_payload_with_default_bearer())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subjects = self.default_bearer_subjects()
        self.assertEqual(len(subjects), 1)
        subject = subjects[0]
        self.assertEqual(subject["procedure_families"], ["eps-default-bearer"])
        self.assertEqual(subject["association_strength"], "STRONG")
        self.assertEqual(subject["attach_association"], "ESTABLISHED")
        self.assertEqual(subject["cross_interface_association"], "SUPPORTED")
        self.assertEqual(subject["request_frame"], 23)
        self.assertEqual(subject["response_frame"], 26)
        self.assertEqual(subject["bearer_contexts"][0]["ebi"], 5)
        self.assertEqual(subject["bearer_contexts"][0]["scope"], "bearer")

    def test_default_bearer_evidence_carries_exact_frames(self) -> None:
        self.use_payload(epc_payload_with_default_bearer())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subject = self.default_bearer_subjects()[0]
        self.assertEqual(subject["f_teid_evidence"][0]["teid"], 49676)
        self.assertEqual(subject["f_teid_evidence"][0]["frame_number"], 23)
        # An S1AP E-RAB item fixes the receiving role, never a GTPv2-C interface type.
        self.assertEqual(subject["f_teid_evidence"][0]["endpoint_role"], "sgw_s1u")
        self.assertEqual(
            subject["f_teid_evidence"][0]["endpoint_role_basis"],
            "initial_context_setup_request_erab_semantics",
        )
        self.assertEqual(subject["f_teid_evidence"][0]["source_protocols"], ["S1AP"])
        self.assertIsNone(subject["f_teid_evidence"][0]["interface_type"])
        self.assertEqual(
            subject["f_teid_evidence"][0]["interface_type_basis"],
            "s1ap_erab_item_advertises_no_gtpv2_interface_type",
        )
        self.assertEqual(subject["observation_window"], {"start_frame": 9, "end_frame": 26})
        stages = {stage["stage_id"]: stage for stage in subject["procedure_stages"]}
        self.assertEqual(stages["default-bearer-activation-request"]["status"], "OBSERVED")
        self.assertEqual(stages["default-bearer-activation-request"]["first_frame"], 23)

    def test_default_bearer_summary_is_published(self) -> None:
        self.use_payload(epc_payload_with_default_bearer())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        summaries = {item["procedure"]: item for item in self.epc_result()["procedure_summaries"]}
        self.assertEqual(summaries["eps-default-bearer"]["execution_status"], "EXECUTED")
        self.assertEqual(summaries["eps-default-bearer"]["instance_count"], 1)
        self.assertEqual(summaries["eps-default-bearer"]["established_link_count"], 1)

    def test_idle_mobility_summary_is_published(self) -> None:
        payload = epc_payload_with_default_bearer()
        payload["idle_mobility_analysis"] = {
            "analysis_type": "epc-idle-mobility",
            "analysis_version": "1.0.0",
            "procedure_records": [{
                "procedure_reference": "epc-idle-mobility-1",
                "family": "SERVICE_RECOVERY_PROCEDURE",
                "capture_file": "fixture.pcap",
                "outcome": "SERVICE_RECOVERY_ESTABLISHED",
                "observations": [],
            }],
            "relationships": [],
            "counts": {
                "procedure_record_count": 1,
                "relationship_count": 0,
                "established_relationship_count": 0,
                "candidate_relationship_count": 0,
            },
            "identity_projection": {"projected_reference_count": 1},
            "recovery_evidence": {"service_recovery_established": True},
        }
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        summaries = {item["procedure"]: item for item in self.epc_result()["procedure_summaries"]}
        summary = summaries["epc-idle-mobility"]
        self.assertEqual(summary["execution_status"], "EXECUTED")
        self.assertEqual(summary["instance_count"], 1)
        self.assertEqual(summary["temporary_identity_projected_count"], 1)
        self.assertTrue(summary["service_recovery_established"])
        self.assertFalse(summary["delivery_or_service_outcome_established"])

    def test_protected_limitations_reach_the_report(self) -> None:
        payload = epc_payload_with_default_bearer(links=False)
        payload["default_bearer_analysis"]["evidence_limitations"].append(
            "the enclosing NAS message is security protected and no decoded ESM message is visible"
        )
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        self.assertIn(
            "the enclosing NAS message is security protected and no decoded ESM message is visible",
            self.epc_result()["evidence_limitations"],
        )

    def test_no_default_bearer_subject_degrades_without_failing(self) -> None:
        payload = epc_payload_with_default_bearer(instances=0)
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertEqual(self.default_bearer_subjects(), [])
        self.assertTrue(
            any("no EPS default-bearer subject" in item for item in result["degradation"])
        )

    def test_default_bearer_failure_is_surfaced(self) -> None:
        payload = epc_payload_with_default_bearer()
        payload["default_bearer_analysis"] = None
        payload["default_bearer_error"] = {
            "code": "DEFAULT_BEARER_FAILED",
            "message": "EPC default-bearer analysis exited with 5",
        }
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "DEFAULT_BEARER_FAILED")
        self.assertTrue(any("DEFAULT_BEARER_FAILED" in item for item in result["degradation"]))
        self.assertEqual(result["diagnostic_subject_count"], 5)

    def test_old_epc_boundaries_are_unchanged(self) -> None:
        payload = epc_payload_with_default_bearer()
        payload["boundary_analysis"] = epc_boundary_payload(attach_count=1)["boundary_analysis"]
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        attach = [s for s in self.epc_result()["diagnostic_subjects"] if s["subject_type"] == "EPS_ATTACH"]
        self.assertEqual(attach[0]["first_abnormal_boundary"]["frame_number"], 47)
        self.assertEqual(attach[0]["boundary_selection_status"], "SELECTED")

    def test_default_bearer_boundary_stays_not_evaluated(self) -> None:
        payload = epc_payload_with_default_bearer(deviations=1)
        # Orchestration runs over the Attach subject only; the default-bearer
        # subject is not a reviewed orchestration input in this phase.
        payload["boundary_analysis"] = epc_boundary_payload(attach_count=1)["boundary_analysis"]
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subject = self.default_bearer_subjects()[0]
        self.assertEqual(subject["boundary_selection_status"], "NOT_EVALUATED")
        self.assertIsNone(subject["first_abnormal_boundary"])
        self.assertEqual(subject["candidate_boundary_count"], 0)
        self.assertEqual(subject["procedure_deviations"][0]["frame_number"], 60)
        result = self.epc_result()
        self.assertEqual(result["boundary_selection_status"], "EVALUATED_PER_SUBJECT")
        self.assertIsNone(result["first_abnormal_boundary"])

    def test_text_report_names_the_default_bearer_scope(self) -> None:
        self.use_payload(epc_payload_with_default_bearer())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        text = self.read_text()
        self.assertIn("EPS_DEFAULT_BEARER", text)
        self.assertIn("default bearer: interfaces S1-MME, S1-U", text)
        self.assertIn("DEFAULT_BEARER_ACTIVATION_ACCEPT_OBSERVED", text)

    def test_default_bearer_report_is_deterministic(self) -> None:
        self.use_payload(epc_payload_with_default_bearer())
        first, second = self.base / "db-a", self.base / "db-b"
        self.output = first
        self.assertEqual(self.run_cli(domains="epc"), 0)
        self.output = second
        self.assertEqual(self.run_cli(domains="epc"), 0)
        for name in ("analysis.json", "report.txt"):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)

    def test_default_bearer_publication_is_privacy_safe(self) -> None:
        self.use_payload(epc_payload_with_default_bearer())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        published = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        for forbidden in ("460020000000001", "1122334455667788", "919000001", "10.45.0.7", "internet"):
            self.assertNotIn(forbidden, published)

    def test_no_attach_to_session_fusion(self) -> None:
        self.use_payload(epc_payload_with_default_bearer())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        references = [
            subject["diagnostic_group_reference"] for subject in self.epc_result()["diagnostic_subjects"]
        ]
        self.assertEqual(len(references), len(set(references)))
        session_references = {
            subject["diagnostic_group_reference"]
            for subject in self.epc_result()["diagnostic_subjects"]
            if subject["subject_type"] == "EPC_SESSION_CONTROL"
        }
        for subject in self.default_bearer_subjects():
            self.assertNotIn(subject["diagnostic_group_reference"], session_references)




def s1u_analysis(streams: int = 1, *, supported: bool = True) -> dict:
    observations = []
    for index in range(streams):
        observations.append(
            {
                "stream_reference": f"epc-s1u-stream-{index:010x}",
                "stream_key": f"gtpu-path:fixture.pcap:127.0.0.37:2152:192.168.64.128:2152:teid49676",
                "capture_file": "fixture.pcap",
                "outer_source": "127.0.0.37",
                "outer_destination": "192.168.64.128",
                "udp_source_port": 2152,
                "udp_destination_port": 2152,
                "teid": 49676,
                "first_frame": 30 + index,
                "last_frame": 35 + index,
                "observed_g_pdu_packet_count": 6,
                "observed_payload_byte_count": 615,
                "byte_count_definition": "sum of the GTP-U Length field",
                "message_types": ["G-PDU"],
                "echo_observed": False,
                "end_marker_frames": [],
                "error_indication_frames": [],
                "user_plane_interface": "S1_U_CANDIDATE" if supported else "UNKNOWN_USER_PLANE_INTERFACE",
                "interface_basis": (
                    "matched_advertised_s1u_receiving_endpoint" if supported else "no_s1u_endpoint_evidence"
                ),
                "direction": "DOWNLINK" if supported else "UNKNOWN",
                "association_status": "SUPPORTED" if supported else "NOT_ESTABLISHED",
                "association_basis": (
                    "receiving_endpoint_equality_with_advertised_s1u_f_teid"
                    if supported
                    else "no_advertised_s1u_receiving_endpoint_matches_this_stream"
                ),
                "matched_subject_reference": "epc-default-bearer-0000000000" if supported else None,
                "matched_endpoint_role": "enodeb_s1u" if supported else None,
                "matched_endpoint_role_basis": (
                    "initial_context_setup_response_erab_semantics" if supported else None
                ),
                "matched_endpoint_source_protocols": ["S1AP"] if supported else [],
                "matched_endpoint_interface_types": [],
                "matched_endpoint_interface_type_names": [],
                "matched_endpoint_frames": [23] if supported else [],
                "competing_subject_references": [],
                "outcomes": ["G_PDU_OBSERVED", "DIRECTED_TUNNEL_TRAFFIC_OBSERVED"],
                "deviation_types": [] if supported else ["STREAM_BEARER_ASSOCIATION_UNBOUND"],
                "evidence_refs": [
                    {"protocol": "GTP-U", "frame_number": 30 + index, "message_type": "G-PDU",
                     "evidence_level": "OBSERVED"}
                ],
                "observation_window": {"start_frame": 30 + index, "end_frame": 35 + index},
                "limitations": [],
            }
        )
    return {
        "domain": "epc-procedures",
        "domain_version": "0.4.0",
        "analysis_name": "epc-s1u-observation",
        "procedure": "eps-s1u-observation",
        "stream_count": len(observations),
        "stream_observations": observations,
        "streams_omitted": 0,
        "supported_stream_count": len(observations) if supported else 0,
        "ambiguous_stream_count": 0,
        "unbound_stream_count": 0 if supported else len(observations),
        "observed_g_pdu_packet_count": 6 * len(observations),
        "observed_payload_byte_count": 615 * len(observations),
        "procedure_local_deviations": [],
        "procedure_local_deviation_count": 0,
        "procedure_local_deviations_omitted": 0,
        "evidence_limitations": ["packet counts are observations at the capture point"],
        "additional_evidence_needed": [],
        "not_confirmed": ["an observed G-PDU establishes packet visibility at the capture point only"],
        "boundary_selection_status": "NOT_APPLICABLE",
        "first_abnormal_boundary": None,
    }


def epc_payload_with_s1u(streams: int = 1, *, supported: bool = True, default_bearer: bool = True) -> dict:
    payload = epc_payload_with_default_bearer(instances=1 if default_bearer else 0)
    payload["s1u_analysis"] = s1u_analysis(streams, supported=supported)
    payload["s1u_error"] = None
    payload["gtpu_event_count"] = 16 if streams else 0
    payload["gtpu_stream_count"] = streams
    return payload


class EpcS1uAdapterTests(WorkflowTestCase):
    """Unified EPC adapter behaviour for S1-U GTP-U observation."""

    def use_payload(self, payload: dict) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload

    def epc_result(self) -> dict:
        return self.domain_result()

    def subjects(self, subject_type: str) -> list[dict]:
        return [
            subject
            for subject in self.epc_result()["diagnostic_subjects"]
            if subject["subject_type"] == subject_type
        ]

    def test_s1u_stream_becomes_a_diagnostic_subject(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "gtpu", "gtpv2", "s1ap"])
        self.use_payload(epc_payload_with_s1u())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subjects = self.subjects("EPC_S1U_OBSERVATION")
        self.assertEqual(len(subjects), 1)
        subject = subjects[0]
        self.assertEqual(subject["association_strength"], "SUPPORTED")
        self.assertEqual(subject["direction"], "DOWNLINK")
        self.assertEqual(subject["observed_g_pdu_packet_count"], 6)
        self.assertEqual(subject["observed_payload_byte_count"], 615)
        self.assertEqual(subject["boundary_selection_status"], "NOT_APPLICABLE")
        self.assertIsNone(subject["first_abnormal_boundary"])
        self.assertEqual(subject["interface_evidence"]["interfaces"], ["S1_U_CANDIDATE"])

    def test_supported_stream_is_attached_to_its_bearer_subject(self) -> None:
        self.use_payload(epc_payload_with_s1u())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        bearer = self.subjects("EPS_DEFAULT_BEARER")[0]
        self.assertIn("s1u_stream_references", bearer)
        self.assertEqual(len(bearer["s1u_stream_references"]), 1)

    def test_unbound_stream_is_not_attached(self) -> None:
        self.use_payload(epc_payload_with_s1u(supported=False))
        self.assertEqual(self.run_cli(domains="epc"), 0)
        bearer = self.subjects("EPS_DEFAULT_BEARER")[0]
        self.assertNotIn("s1u_stream_references", bearer)
        stream = self.subjects("EPC_S1U_OBSERVATION")[0]
        self.assertEqual(stream["association_strength"], "NOT_ESTABLISHED")
        self.assertEqual(stream["interface_evidence"]["interfaces"], ["UNKNOWN_USER_PLANE_INTERFACE"])

    def test_missing_gtpu_is_not_a_failure(self) -> None:
        payload = epc_payload_with_default_bearer()
        payload["s1u_analysis"] = None
        payload["s1u_error"] = None
        payload["gtpu_event_count"] = 0
        payload["gtpu_stream_count"] = 0
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertEqual(self.subjects("EPC_S1U_OBSERVATION"), [])
        statuses = {item["protocol"]: item["extraction_status"] for item in result["protocol_evidence"]}
        self.assertEqual(statuses["GTP-U"], "NOT_OBSERVED_IN_CAPTURE")
        self.assertTrue(
            any("no S1-U GTP-U stream was observed" in item for item in result["degradation"])
        )

    def test_s1u_domain_failure_is_surfaced(self) -> None:
        payload = epc_payload_with_default_bearer()
        payload["s1u_analysis"] = None
        payload["s1u_error"] = {
            "code": "S1U_OBSERVATION_FAILED",
            "message": "EPC S1-U observation exited with 5",
        }
        payload["gtpu_event_count"] = 16
        payload["gtpu_stream_count"] = 5
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "S1U_OBSERVATION_FAILED")
        self.assertTrue(any("S1U_OBSERVATION_FAILED" in item for item in result["degradation"]))
        self.assertEqual(len(self.subjects("EPS_DEFAULT_BEARER")), 1)

    def test_s1u_summary_is_published(self) -> None:
        self.use_payload(epc_payload_with_s1u())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        summaries = {item["procedure"]: item for item in self.epc_result()["procedure_summaries"]}
        self.assertEqual(summaries["eps-s1u-observation"]["execution_status"], "EXECUTED")
        self.assertEqual(summaries["eps-s1u-observation"]["stream_count"], 1)
        self.assertEqual(summaries["eps-s1u-observation"]["observed_g_pdu_packet_count"], 6)

    def test_default_bearer_boundary_reaches_the_report(self) -> None:
        payload = epc_payload_with_default_bearer(deviations=1)
        payload["boundary_analysis"] = epc_boundary_payload(attach_count=0)["boundary_analysis"]
        group = boundary_group(
            "epc-default-bearer-0000000000",
            "EPS_DEFAULT_BEARER",
            106,
            "PDN_CONNECTIVITY_REJECT_OBSERVED",
            "NAS-EPS",
            "PDN connectivity reject",
        )
        group["first_abnormal_boundary"]["esm_cause_code"] = 27
        group["first_abnormal_boundary"]["esm_cause_name"] = "Missing or unknown APN"
        group["related_attach_reference"] = "epc-attach-0000000000"
        payload["boundary_analysis"]["diagnostic_groups"].append(group)
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        bearer = self.subjects("EPS_DEFAULT_BEARER")[0]
        self.assertEqual(bearer["boundary_selection_status"], "SELECTED")
        self.assertEqual(bearer["first_abnormal_boundary"]["frame_number"], 106)
        self.assertEqual(bearer["first_abnormal_boundary"]["deviation_type"], "PDN_CONNECTIVITY_REJECT_OBSERVED")

    def test_text_report_names_the_s1u_scope(self) -> None:
        self.use_payload(epc_payload_with_s1u())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        text = self.read_text()
        self.assertIn("EPC_S1U_OBSERVATION", text)
        self.assertIn("S1-U stream: DOWNLINK", text)
        self.assertIn("6 G-PDU", text)

    def test_s1u_output_is_deterministic(self) -> None:
        self.use_payload(epc_payload_with_s1u())
        first, second = self.base / "s1u-a", self.base / "s1u-b"
        self.output = first
        self.assertEqual(self.run_cli(domains="epc"), 0)
        self.output = second
        self.assertEqual(self.run_cli(domains="epc"), 0)
        for name in ("analysis.json", "report.txt"):
            self.assertEqual((first / name).read_bytes(), (second / name).read_bytes(), name)

    def test_s1u_publication_is_privacy_safe(self) -> None:
        self.use_payload(epc_payload_with_s1u())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        published = (self.output / "analysis.json").read_text(encoding="utf-8") + self.read_text()
        for forbidden in ("460020000000001", "1122334455667788", "919000001", "10.45.0.7", "internet"):
            self.assertNotIn(forbidden, published)
        for claim in ("USER_RECEIVED_PACKET", "BEARER_DELIVERY_CONFIRMED", "APPLICATION_REACHABLE"):
            self.assertNotIn(claim, published)




class EpcUserPlaneDeclarationTests(WorkflowTestCase):
    """I01-I04: EPC user-plane declaration and truthful S1-U subject fields."""

    def use_payload(self, payload: dict) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload

    def epc_result(self) -> dict:
        return self.domain_result()

    def test_epc_pipeline_declares_an_unclassified_user_plane(self) -> None:
        source = (ROOT / "scripts" / "corenet-analyze.py").read_text(encoding="utf-8")
        self.assertIn('"--user-plane-interface",', source)
        self.assertIn('"unknown",', source)
        # The EPC path must never claim an N3 label for the traffic it observes.
        self.assertNotIn('"--user-plane-interface",\n            "n3",', source)

    def test_standalone_gtpu_default_stays_n3(self) -> None:
        path = ROOT / "skills" / "protocol" / "gtpu" / "scripts" / "gtpu_model.py"
        spec = importlib.util.spec_from_file_location("gtpu_model_under_test", path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        self.assertEqual(module.resolve_interface_label(None), "N3")
        self.assertEqual(module.resolve_interface_label("s1u"), "S1-U")
        self.assertEqual(module.resolve_interface_label("unknown"), "UNKNOWN_USER_PLANE_INTERFACE")

    def test_s1u_subject_publishes_match_and_association_separately(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "gtpu", "gtpv2", "s1ap"])
        payload = epc_payload_with_s1u()
        stream = payload["s1u_analysis"]["stream_observations"][0]
        stream["receiving_endpoint_match_status"] = "MATCHED"
        stream["receiving_endpoint_match_basis"] = "receiving_endpoint_equality_with_advertised_s1u_f_teid"
        stream["bearer_association_status"] = "SUPPORTED"
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subject = [
            item
            for item in self.epc_result()["diagnostic_subjects"]
            if item["subject_type"] == "EPC_S1U_OBSERVATION"
        ][0]
        self.assertEqual(subject["receiving_endpoint_match_status"], "MATCHED")
        self.assertEqual(subject["bearer_association_status"], "SUPPORTED")
        self.assertIn("endpoint match MATCHED", self.read_text())

    def test_s1ap_matched_endpoint_publishes_no_interface_type(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "gtpu", "gtpv2", "s1ap"])
        self.use_payload(epc_payload_with_s1u())
        self.assertEqual(self.run_cli(domains="epc"), 0)
        evidence = self.epc_result()["diagnostic_subjects"]
        stream = [item for item in evidence if item["subject_type"] == "EPC_S1U_OBSERVATION"][0]
        record = stream["f_teid_evidence"][0]
        self.assertEqual(record["endpoint_role"], "enodeb_s1u")
        self.assertEqual(record["endpoint_role_basis"], "initial_context_setup_response_erab_semantics")
        self.assertEqual(record["source_protocols"], ["S1AP"])
        # An S1AP E-RAB item advertises no GTPv2-C interface type.
        self.assertIsNone(record["interface_type"])
        self.assertIsNone(record["interface_type_name"])

    def test_gtpv2_matched_endpoint_publishes_the_advertised_interface_type(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "gtpu", "gtpv2", "s1ap"])
        payload = epc_payload_with_s1u()
        stream = payload["s1u_analysis"]["stream_observations"][0]
        stream["matched_endpoint_source_protocols"] = ["GTPv2-C", "S1AP"]
        stream["matched_endpoint_interface_types"] = [1]
        stream["matched_endpoint_interface_type_names"] = ["S1-U SGW GTP-U interface"]
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subject = [
            item
            for item in self.epc_result()["diagnostic_subjects"]
            if item["subject_type"] == "EPC_S1U_OBSERVATION"
        ][0]
        record = subject["f_teid_evidence"][0]
        self.assertEqual(record["interface_type"], 1)
        self.assertEqual(record["interface_type_name"], "S1-U SGW GTP-U interface")
        self.assertEqual(record["source_protocols"], ["GTPv2-C", "S1AP"])

    def test_matched_endpoint_without_owner_stays_unassociated(self) -> None:
        self.inventory_factory = lambda: inventory(["eth", "ip", "udp", "gtpu", "gtpv2"])
        payload = epc_payload_with_s1u(supported=False)
        stream = payload["s1u_analysis"]["stream_observations"][0]
        stream["receiving_endpoint_match_status"] = "MATCHED"
        stream["receiving_endpoint_match_basis"] = "receiving_endpoint_matched_without_bearer_owner"
        stream["bearer_association_status"] = "NOT_ESTABLISHED"
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        subject = [
            item
            for item in self.epc_result()["diagnostic_subjects"]
            if item["subject_type"] == "EPC_S1U_OBSERVATION"
        ][0]
        self.assertEqual(subject["receiving_endpoint_match_status"], "MATCHED")
        self.assertEqual(subject["bearer_association_status"], "NOT_ESTABLISHED")


def session_identity_analysis(
    *,
    contexts: int = 2,
    established: int = 2,
    correspondences: int = 1,
    identities: int = 1,
    bindings: int = 2,
    candidates: int = 2,
) -> dict:
    return {
        "domain": "epc-procedures",
        "analysis_name": "epc-session-identity",
        "analysis_version": "1.0.0",
        "hop_local_context_count": contexts,
        "established_hop_local_context_count": established,
        "endpoint_correspondence_count": correspondences,
        "session_identity_count": identities,
        "release_session_binding_count": bindings,
        "session_to_generation_count": candidates,
        "generation_closure_candidate_count": candidates,
        "established_closure_candidate_count": candidates,
        "ambiguous_association_count": 0,
        "unbound_evidence_count": 0,
        "hop_local_contexts": [],
        "cross_interface_candidates": [],
        "endpoint_correspondence_links": [],
        "session_identity_links": [],
        "release_session_bindings": [],
        "session_to_generation_links": [],
        "generation_closure_candidates": [],
        "ambiguous_associations": [],
        "unbound_evidence": [],
        "evidence_limitations": [],
        "additional_evidence_needed": [],
        "not_confirmed": [],
        "boundary_selection_status": "NOT_APPLICABLE",
        "first_abnormal_boundary": None,
        "boundary_note": "never selects an abnormal boundary",
    }


def lifecycle_analysis(
    *,
    families: int = 2,
    generations: int = 2,
    attributed: int = 5,
    unresolved: int = 1,
    aggregate: int = 6,
) -> dict:
    return {
        "domain": "epc-procedures",
        "analysis_name": "epc-bearer-lifecycle",
        "analysis_version": "1.0.0",
        "lifecycle_subject_count": generations,
        "advertisement_family_count": families,
        "generation_boundary_count": 0,
        "endpoint_reuse_observation_count": 0,
        "generation_scoped_observation_count": attributed,
        "unresolved_packet_observation_count": 1,
        "procedure_local_deviation_count": 0,
        "advertisement_families": [
            {
                "advertisement_family_reference": "epc-advertisement-family-0000000001",
                "family_classification": "SAME_TRANSACTION_ADVERTISEMENTS",
            },
            {
                "advertisement_family_reference": "epc-advertisement-family-0000000002",
                "family_classification": "SINGLE_ADVERTISEMENT",
            },
        ][:families],
        "lifecycle_subjects": [
            {
                "generation_reference": f"epc-bearer-generation-{index:010x}",
                "capture_file": "fixture.pcap",
                "receiving_endpoint_role": "sgw_s1u" if index % 2 == 0 else "enodeb_s1u",
                "reviewed_interface_type": 1 if index % 2 == 0 else 0,
                "generation_state": "OPEN_AT_CAPTURE_END",
                "observations": ["ALLOCATION_ADVERTISED", "RELEASE_STATUS_UNRESOLVED"],
                "observation_window": {"start_frame": 20 + index, "end_frame": 30 + index},
            }
            for index in range(generations)
        ],
        "accounting": {
            "aggregate_g_pdu_count": aggregate,
            "attributed_g_pdu_count": attributed,
            "unresolved_g_pdu_count": unresolved,
            "aggregate_payload_octets": aggregate * 100,
            "attributed_payload_octets": attributed * 100,
            "unresolved_payload_octets": unresolved * 100,
            "conserved_g_pdu": attributed + unresolved == aggregate,
            "conserved_payload_octets": True,
        },
        "evidence_limitations": ["no release transaction was observed"],
        "additional_evidence_needed": [],
        "not_confirmed": ["an advertisement family is not an EPS bearer"],
        "boundary_selection_status": "NOT_APPLICABLE",
        "first_abnormal_boundary": None,
    }


class EpcLifecycleIntegrationTests(WorkflowTestCase):
    """The unified EPC adapter publishes bounded lifecycle evidence."""

    def use_payload(self, payload: dict) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload

    def epc_result(self) -> dict:
        return self.domain_result()

    def test_lifecycle_evidence_is_published_without_new_subjects(self) -> None:
        payload = epc_payload_with_s1u()
        payload["lifecycle_analysis"] = lifecycle_analysis()
        payload["lifecycle_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        block = result["bearer_lifecycle"]
        self.assertEqual(block["advertisement_family_count"], 2)
        self.assertEqual(block["lifecycle_subject_count"], 2)
        self.assertTrue(block["accounting"]["conserved_g_pdu"])
        self.assertEqual(block["boundary_selection_status"], "NOT_APPLICABLE")
        subject_types = {subject["subject_type"] for subject in result["diagnostic_subjects"]}
        self.assertEqual(
            subject_types,
            {"EPS_ATTACH", "EPC_SESSION_CONTROL", "EPS_DEFAULT_BEARER", "EPC_S1U_OBSERVATION"},
            "generation evidence must not create an artificial diagnostic subject",
        )
        summary = [
            item
            for item in result["procedure_summaries"]
            if item.get("procedure") == "eps-bearer-lifecycle"
        ]
        self.assertEqual(len(summary), 1)
        self.assertEqual(summary[0]["execution_status"], "EXECUTED")

    def test_session_identity_summary_is_published(self) -> None:
        payload = epc_payload_with_s1u()
        payload["identity_analysis"] = session_identity_analysis()
        payload["identity_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        summaries = {item["procedure"]: item for item in self.epc_result()["procedure_summaries"]}
        self.assertEqual(summaries["epc-session-identity"]["execution_status"], "EXECUTED")
        self.assertEqual(summaries["epc-session-identity"]["instance_count"], 2)
        self.assertEqual(summaries["epc-session-identity"]["session_identity_count"], 1)
        self.assertEqual(summaries["epc-session-identity"]["release_session_binding_count"], 2)

    def test_session_identity_failure_degrades_but_preserves_evidence(self) -> None:
        payload = epc_payload_with_s1u()
        payload["identity_analysis"] = None
        payload["identity_error"] = {
            "code": "SESSION_IDENTITY_FAILED",
            "message": "session-identity analysis is unreadable",
        }
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "SESSION_IDENTITY_FAILED")
        self.assertTrue(
            any("session-identity analysis failed" in item for item in result["degradation"])
        )
        summaries = {item["procedure"]: item for item in result["procedure_summaries"]}
        self.assertEqual(summaries["epc-session-identity"]["execution_status"], "NO_SUBJECT")
        self.assertTrue(
            [
                subject
                for subject in result["diagnostic_subjects"]
                if subject["subject_type"] == "EPC_S1U_OBSERVATION"
            ]
        )


    def test_report_shows_lifecycle_accounting(self) -> None:
        payload = epc_payload_with_s1u()
        payload["lifecycle_analysis"] = lifecycle_analysis()
        payload["lifecycle_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        text = self.read_text()
        self.assertIn("Bearer Lifecycle Evidence", text)
        self.assertIn("5 attributed + 1 unresolved = 6 observed G-PDU", text)
        self.assertIn("boundary selection: NOT_APPLICABLE", text)

    def test_lifecycle_failure_degrades_but_preserves_evidence(self) -> None:
        payload = epc_payload_with_s1u()
        payload["lifecycle_analysis"] = None
        payload["lifecycle_error"] = {
            "code": "BEARER_LIFECYCLE_FAILED",
            "message": "transaction correlation is unreadable",
        }
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertIsNone(result["bearer_lifecycle"])
        self.assertEqual(result["failure_code"], "BEARER_LIFECYCLE_FAILED")
        self.assertTrue(
            any("bearer lifecycle analysis failed" in item for item in result["degradation"])
        )
        self.assertTrue(
            [subject for subject in result["diagnostic_subjects"] if subject["subject_type"] == "EPC_S1U_OBSERVATION"]
        )

    def test_missing_lifecycle_step_is_not_a_failure(self) -> None:
        payload = epc_payload_with_s1u()
        payload["lifecycle_analysis"] = None
        payload["lifecycle_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertIsNone(result["bearer_lifecycle"])


def release_narrative_analysis(
    *,
    subjects: int = 2,
    narratives: int = 2,
    groups: int = 1,
    accepted: int = 2,
    closures: int = 1,
    completeness: str = "COMPLETE",
) -> dict:
    """A bounded release-narrative document shaped like the published one."""
    records: list[dict] = []
    for index in range(narratives):
        proved = index < closures
        records.append(
            {
                "release_narrative_reference": f"epc-release-narrative-{index:010x}",
                "capture_file": "fixture.pcap",
                "narrative_subject_reference": f"epc-release-subject-{index:010x}",
                "session_context_reference": f"epc-session-context-{index:010x}",
                "interface_class": "S11" if index % 2 == 0 else "S5/S8",
                "narrative_group_reference": f"epc-release-group-{index % max(groups, 1):010x}",
                "release_transaction_reference": f"gtpv2-delete-session-{100 + index}-{index}",
                "release_request_frame": 200 + index,
                "release_confirmation_frame": 205 + index,
                "release_outcome_status": "ACCEPTED" if index < accepted else "UNRESOLVED",
                "release_outcome_basis": "accepted_cause_in_correlated_response",
                "release_session_binding_status": "ESTABLISHED",
                "release_session_binding_basis": (
                    "request_addresses_one_hop_local_control_plane_fteid_with_its_path_peer"
                ),
                "generation_closure_status": "ESTABLISHED" if proved else "NOT_ESTABLISHED",
                "generation_closure_basis": (
                    "accepted_release_response_bound_by_reviewed_session_context"
                    if proved
                    else "no_independently_proved_bearer_generation_closure"
                ),
                "release_effective_frame_proven": False,
                "proved_generations": (
                    [
                        {
                            "generation_reference": f"epc-bearer-generation-{index:010x}",
                            "receiving_endpoint_role": "sgw_s1u",
                        }
                    ]
                    if proved
                    else []
                ),
                "provenance_status": "VALIDATED",
            }
        )
    return {
        "domain": "epc-procedures",
        "analysis_name": "epc-release-narrative",
        "analysis_version": "1.0.0",
        "source_completeness": {
            "status": completeness,
            "exhaustive_coverage_proven": completeness == "COMPLETE",
            "limitation": None if completeness == "COMPLETE" else "truncated",
            "collections": [],
        },
        "narrative_subject_count": subjects,
        "narrative_subjects": [
            {
                "narrative_subject_reference": f"epc-release-subject-{index:010x}",
                "narrative_group_reference": f"epc-release-group-{index % max(groups, 1):010x}",
            }
            for index in range(subjects)
        ],
        "release_narrative_count": narratives,
        "release_narratives": records,
        "temporal_observation_count": narratives,
        "temporal_accounting": {
            "frame_level_evidence_supplied": True,
            "observed_g_pdu_event_count": 10,
            "assigned_to_release_window_count": 6,
            "unassigned_g_pdu_event_count": 4,
            "duplicate_assignment_count": 0,
            "conserved": True,
        },
        "evidence_limitations": [
            "a release narrative is not an abnormal failure boundary",
        ],
        "additional_evidence_needed": [],
        "not_confirmed": [
            "an accepted release outcome does not prove that user-plane forwarding stopped",
        ],
        "boundary_selection_status": "NOT_APPLICABLE",
        "first_abnormal_boundary": None,
    }


class EpcReleaseNarrativeIntegrationTests(WorkflowTestCase):
    """The unified EPC adapter publishes bounded release-narrative evidence."""

    def use_payload(self, payload: dict) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload

    def epc_result(self) -> dict:
        return self.domain_result()

    def summary(self, procedure: str) -> dict:
        entries = [
            item
            for item in self.epc_result()["procedure_summaries"]
            if item.get("procedure") == procedure
        ]
        self.assertEqual(len(entries), 1)
        return entries[0]

    def test_release_narrative_script_is_registered(self) -> None:
        script = MODULE.EPC_RELEASE_NARRATIVE_ANALYZE_SCRIPT
        self.assertTrue(script.is_file(), f"missing narrative CLI: {script}")

    def test_release_narrative_is_published_without_new_subjects(self) -> None:
        payload = epc_payload_with_s1u()
        payload["identity_analysis"] = session_identity_analysis()
        payload["identity_error"] = None
        payload["lifecycle_analysis"] = lifecycle_analysis()
        payload["lifecycle_error"] = None
        payload["release_narrative_analysis"] = release_narrative_analysis()
        payload["release_narrative_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        block = result["release_narrative"]
        self.assertIsNotNone(block)
        self.assertEqual(block["release_narrative_count"], 2)
        self.assertEqual(block["narrative_subject_count"], 2)
        self.assertEqual(len(block["narrative_groups"]), 1)
        self.assertEqual(block["source_completeness_status"], "COMPLETE")
        self.assertTrue(block["exhaustive_coverage_proven"])
        self.assertTrue(block["temporal_accounting"]["conserved"])
        self.assertEqual(block["boundary_selection_status"], "NOT_APPLICABLE")
        # The three release facts stay separate in the projection.
        first, second = block["release_narratives"]
        self.assertEqual(first["release_outcome_status"], "ACCEPTED")
        self.assertEqual(first["release_session_binding_status"], "ESTABLISHED")
        self.assertEqual(first["generation_closure_status"], "ESTABLISHED")
        self.assertFalse(first["release_effective_frame_proven"])
        self.assertEqual(second["generation_closure_status"], "NOT_ESTABLISHED")
        self.assertEqual(second["proved_generation_references"], [])
        subject_types = {subject["subject_type"] for subject in result["diagnostic_subjects"]}
        self.assertEqual(
            subject_types,
            {"EPS_ATTACH", "EPC_SESSION_CONTROL", "EPS_DEFAULT_BEARER", "EPC_S1U_OBSERVATION"},
            "release narrative evidence must not create an artificial diagnostic subject",
        )
        summary = self.summary("epc-release-narrative")
        self.assertEqual(summary["execution_status"], "EXECUTED")
        self.assertEqual(summary["instance_count"], 2)
        self.assertEqual(summary["accepted_release_count"], 2)
        self.assertEqual(summary["established_binding_count"], 2)
        self.assertEqual(summary["proved_generation_closure_count"], 1)
        self.assertEqual(result["degradation"], [])

    def test_release_narrative_failure_degrades_without_protocol_failure(self) -> None:
        payload = epc_payload_with_s1u()
        payload["identity_analysis"] = session_identity_analysis()
        payload["identity_error"] = None
        payload["lifecycle_analysis"] = lifecycle_analysis()
        payload["lifecycle_error"] = None
        payload["release_narrative_analysis"] = None
        payload["release_narrative_error"] = {
            "code": "RELEASE_NARRATIVE_FAILED",
            "message": "narrative input error",
        }
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertIsNone(result["release_narrative"])
        # Earlier EPC evidence survives the narrative failure.
        self.assertIsNotNone(result["bearer_lifecycle"])
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "RELEASE_NARRATIVE_FAILED")
        self.assertTrue(
            any("release narrative failed" in item for item in result["degradation"])
        )
        self.assertTrue(
            any(
                "no EPC protocol failure is asserted" in item
                for item in result["degradation"]
            )
        )

    def test_absent_release_narrative_leaves_no_block(self) -> None:
        payload = epc_payload_with_s1u()
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertIsNone(result["release_narrative"])
        self.assertEqual(result["degradation"], [])
        summary = self.summary("epc-release-narrative")
        self.assertEqual(summary["execution_status"], "NO_SUBJECT")

    def test_text_report_states_the_release_separation(self) -> None:
        payload = epc_payload_with_s1u()
        payload["identity_analysis"] = session_identity_analysis()
        payload["identity_error"] = None
        payload["lifecycle_analysis"] = lifecycle_analysis()
        payload["lifecycle_error"] = None
        payload["release_narrative_analysis"] = release_narrative_analysis()
        payload["release_narrative_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        text = self.read_text()
        self.assertIn("Release Narrative and Temporal Evidence", text)
        self.assertIn("effective instant proved False", text)
        self.assertIn("generation closure NOT_ESTABLISHED", text)
        self.assertIn(
            "boundary selection: NOT_APPLICABLE "
            "(a release narrative is not an abnormal failure boundary)",
            text,
        )

    def test_truncated_narrative_never_claims_exhaustive_coverage(self) -> None:
        payload = epc_payload_with_s1u()
        payload["identity_analysis"] = session_identity_analysis()
        payload["identity_error"] = None
        payload["lifecycle_analysis"] = lifecycle_analysis()
        payload["lifecycle_error"] = None
        payload["release_narrative_analysis"] = release_narrative_analysis(
            completeness="SOURCE_CANDIDATES_TRUNCATED"
        )
        payload["release_narrative_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        block = self.epc_result()["release_narrative"]
        self.assertEqual(block["source_completeness_status"], "SOURCE_CANDIDATES_TRUNCATED")
        self.assertFalse(block["exhaustive_coverage_proven"])


def evidence_audit_analysis(
    *,
    overall: str = "AUDIT_CONSISTENT",
    inconsistent: int = 0,
    findings: int = 0,
) -> dict:
    """A bounded evidence-audit ledger shaped like the published one."""
    return {
        "analysis_name": "epc-evidence-audit",
        "analysis_version": "1.0.0",
        "source_artifact_count": 6,
        "audit_record_count": 47,
        "audit_records_omitted": 0,
        "unresolved_audit_finding_count": findings,
        "audit_summary": {
            "overall_status": overall,
            "record_count": 47,
            "status_counts": {
                "VERIFIED_CONSISTENT": 47 - inconsistent,
                "INCONSISTENT": inconsistent,
            },
            "category_counts": {"REFERENCE_INTEGRITY": 11},
            "verified_count": 47 - inconsistent,
            "inconsistent_count": inconsistent,
            "ambiguous_count": 0,
            "source_truncated_count": 0,
            "source_metadata_invalid_count": 0,
            "not_independently_verifiable_count": 0,
            "not_applicable_count": 0,
        },
        "source_completeness": {
            "status": "COMPLETE",
            "exhaustive_coverage_proven": True,
        },
        "reference_integrity_summary": {
            "references_checked": 11,
            "references_resolved": 11,
            "references_missing": 0,
            "references_ambiguous": 0,
            "references_contradictory": 0,
            "references_not_independently_verifiable": 0,
        },
        "capture_scope_summary": {
            "capture_count": 1,
            "cross_capture_rejections": 0,
            "cross_capture_value_collisions": 0,
        },
        "temporal_integrity_summary": {
            "established_placement_count": 1,
            "not_established_placement_count": 0,
            "conflicted_partition_count": 0,
            "audit_verified_placement_count": 1,
            "missing_frame_evidence_count": 0,
            "frame_level_evidence_supplied": True,
        },
        "accounting_integrity_summary": {
            "audit_derived": {
                "source_counts_unchanged": True,
                "gtpu_event_g_pdu_count": 4,
                "gtpu_event_payload_octets": 400,
                "accounting_records_verified": 4,
                "accounting_records_inconsistent": 0,
            }
        },
        "unresolved_audit_findings": [
            {
                "audit_record_reference": f"epc-audit-record-{index:010x}",
                "audit_category": "REFERENCE_INTEGRITY",
                "audit_status": "INCONSISTENT",
                "limitation": "a published reference does not resolve",
            }
            for index in range(findings)
        ],
        "evidence_limitations": ["an audit finding is not a network failure"],
        "additional_evidence_needed": [],
        "not_confirmed": ["reference consistency is not a new proof"],
        "boundary_selection_status": "NOT_APPLICABLE",
        "first_abnormal_boundary": None,
    }


class EpcEvidenceAuditIntegrationTests(WorkflowTestCase):
    """The unified EPC adapter publishes the read-only audit without new subjects."""

    def use_payload(self, payload: dict) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload

    def epc_result(self) -> dict:
        return self.domain_result()

    def summary(self, procedure: str) -> dict:
        entries = [
            item
            for item in self.epc_result()["procedure_summaries"]
            if item.get("procedure") == procedure
        ]
        self.assertEqual(len(entries), 1)
        return entries[0]

    def test_evidence_audit_script_is_registered(self) -> None:
        script = MODULE.EPC_EVIDENCE_AUDIT_ANALYZE_SCRIPT
        self.assertTrue(script.is_file(), f"missing audit CLI: {script}")

    def test_evidence_audit_is_published_without_new_subjects(self) -> None:
        payload = epc_payload_with_s1u()
        payload["identity_analysis"] = session_identity_analysis()
        payload["identity_error"] = None
        payload["lifecycle_analysis"] = lifecycle_analysis()
        payload["lifecycle_error"] = None
        payload["release_narrative_analysis"] = release_narrative_analysis()
        payload["release_narrative_error"] = None
        payload["evidence_audit_analysis"] = evidence_audit_analysis()
        payload["evidence_audit_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        block = result["evidence_audit"]
        self.assertIsNotNone(block)
        self.assertEqual(block["overall_status"], "AUDIT_CONSISTENT")
        self.assertEqual(block["audit_record_count"], 47)
        self.assertTrue(block["accounting_integrity"]["producer_counts_unchanged"])
        self.assertEqual(block["boundary_selection_status"], "NOT_APPLICABLE")
        subject_types = {subject["subject_type"] for subject in result["diagnostic_subjects"]}
        self.assertEqual(
            subject_types,
            {"EPS_ATTACH", "EPC_SESSION_CONTROL", "EPS_DEFAULT_BEARER", "EPC_S1U_OBSERVATION"},
            "audit evidence must not create an artificial diagnostic subject",
        )
        summary = self.summary("epc-evidence-audit")
        self.assertEqual(summary["execution_status"], "EXECUTED")
        self.assertEqual(summary["instance_count"], 47)
        self.assertEqual(summary["overall_audit_status"], "AUDIT_CONSISTENT")
        self.assertEqual(result["degradation"], [])
        self.assertIsNone(result["first_abnormal_boundary"])

    def test_evidence_audit_failure_is_not_a_protocol_failure(self) -> None:
        payload = epc_payload_with_s1u()
        payload["identity_analysis"] = session_identity_analysis()
        payload["identity_error"] = None
        payload["lifecycle_analysis"] = lifecycle_analysis()
        payload["lifecycle_error"] = None
        payload["release_narrative_analysis"] = release_narrative_analysis()
        payload["release_narrative_error"] = None
        payload["evidence_audit_analysis"] = None
        payload["evidence_audit_error"] = {
            "code": "EVIDENCE_AUDIT_FAILED",
            "message": "audit input error",
        }
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertIsNone(result["evidence_audit"])
        self.assertIsNotNone(result["release_narrative"])
        self.assertIsNotNone(result["bearer_lifecycle"])
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "EVIDENCE_AUDIT_FAILED")
        self.assertTrue(
            any("evidence audit failed" in item for item in result["degradation"])
        )
        self.assertTrue(
            any("not a network failure" in item for item in result["degradation"])
        )
        self.assertEqual(self.summary("epc-evidence-audit")["execution_status"], "NO_SUBJECT")

    def test_absent_audit_leaves_no_block(self) -> None:
        payload = epc_payload_with_s1u()
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertIsNone(result["evidence_audit"])
        self.assertEqual(result["degradation"], [])

    def test_text_report_states_the_audit_separation(self) -> None:
        payload = epc_payload_with_s1u()
        payload["identity_analysis"] = session_identity_analysis()
        payload["identity_error"] = None
        payload["lifecycle_analysis"] = lifecycle_analysis()
        payload["lifecycle_error"] = None
        payload["release_narrative_analysis"] = release_narrative_analysis()
        payload["release_narrative_error"] = None
        payload["evidence_audit_analysis"] = evidence_audit_analysis(
            overall="AUDIT_LIMITED", findings=1
        )
        payload["evidence_audit_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        text = self.read_text()
        self.assertIn("Evidence Audit Ledger", text)
        self.assertIn("AUDIT_LIMITED", text)
        self.assertIn(
            "boundary selection: NOT_APPLICABLE "
            "(an audit finding is not an abnormal failure boundary)",
            text,
        )


def _dedicated_reference(frame: int, code: int) -> dict:
    return {
        "frame_number": frame,
        "message_type": "Create Bearer Request",
        "message_type_code": code,
        "sequence_number": 1,
        "header_teid": 0,
        "header_teid_state": "PRESENT",
        "message_occurrence": 1,
    }


def _dedicated_transaction(
    reference: str,
    family: str,
    index: int,
    completeness: str,
    outcome: str,
) -> dict:
    accepted = outcome == "CONTROL_ACCEPTED_OBSERVED"
    if outcome == "CONTROL_PARTIALLY_ACCEPTED_OBSERVED":
        outcome = "CONTROL_PARTIAL_OR_MIXED"
    return {
        "transaction_reference": reference,
        "protocol_transaction_reference": f"gtpv2-{family}-{index}",
        "capture": "fixture.pcap",
        "procedure_family": family,
        "correlation_status": "MATCHED",
        "correlation_strength": "STRONG",
        "correlation_basis": ["sequence_number"],
        "request": _dedicated_reference(10 + index, 95),
        "response": _dedicated_reference(11 + index, 96),
        "retransmissions": [],
        "frame_anchors": {"request_frame": 10 + index, "response_frame": 11 + index},
        "message_outcome": {
            "status": (
                "MESSAGE_ACCEPTED_OBSERVED" if accepted else "MESSAGE_PARTIALLY_ACCEPTED_OBSERVED"
            ),
            "cause": {
                "cause_code": 16 if accepted else 17,
                "cause_name": "Request accepted",
                "scope": "message",
            },
            "source_reference": _dedicated_reference(11 + index, 96),
            "limitations": [],
        },
        "transaction_outcome": outcome,
        "transaction_outcome_basis": ["message and item evidence summarized"],
        "request_bearer_item_references": [f"epc-db-item:{reference}:request:{index}:0:0"],
        "response_bearer_item_references": [f"epc-db-item:{reference}:response:{index}:0:0"],
        "request_top_level_ebi_references": [],
        "source_completeness_status": completeness,
        "evidence_limitations": [],
    }


def _dedicated_item(
    reference: str,
    family: str,
    index: int,
    side: str,
    outcome: str,
    completeness: str,
) -> dict:
    item_reference = f"epc-db-item:{reference}:{side.lower()}:{index}:0:0"
    return {
        "item_reference": item_reference,
        "capture": "fixture.pcap",
        "transaction_reference": reference,
        "procedure_family": family,
        "side": side,
        "frame_number": 11 + index,
        "message_occurrence": 1,
        "item_index": 0,
        "ebi": 7,
        "ebi_valid": True,
        "ebi_status": "VALID",
        "cause": {"cause_code": 16, "cause_name": "Request accepted", "scope": "bearer"},
        "item_outcome": outcome,
        "f_teids": [],
        "qos": {"present": True},
        "tft": {"present": True},
        "source_completeness_status": completeness,
        "evidence_limitations": [],
    }


def _dedicated_association(
    transaction_reference: str,
    index: int,
    request_reference: str | None,
    response_reference: str | None,
    *,
    status: str = "ITEM_ASSOCIATION_ESTABLISHED",
) -> dict:
    return {
        "association_reference": f"epc-db-assoc:{transaction_reference}:{index}",
        "capture": "fixture.pcap",
        "transaction_reference": transaction_reference,
        "request_item_reference": request_reference,
        "response_item_reference": response_reference,
        "request_top_level_ebi_reference": None,
        "ebi": 7 if status == "ITEM_ASSOCIATION_ESTABLISHED" else 0,
        "status": status,
        "basis": ["ebi"] if status == "ITEM_ASSOCIATION_ESTABLISHED" else ["no item pair"],
        "limitations": (
            []
            if status == "ITEM_ASSOCIATION_ESTABLISHED"
            else ["top-level EBI is not a grouped Bearer Context item"]
        ),
    }


def _dedicated_artifact(
    transactions: list[dict],
    items: list[dict],
    associations: list[dict],
    *,
    declared: dict[str, int] | None = None,
    omitted: dict[str, int] | None = None,
    completeness: str = "COMPLETE",
) -> dict:
    declared = declared or {
        "control_transactions": len(transactions),
        "bearer_items": len(items),
        "item_associations": len(associations),
    }
    omitted = omitted or {
        "control_transactions": max(0, declared["control_transactions"] - len(transactions)),
        "bearer_items": max(0, declared["bearer_items"] - len(items)),
        "item_associations": max(0, declared["item_associations"] - len(associations)),
    }
    transaction_outcomes: dict[str, int] = {}
    message_outcomes: dict[str, int] = {}
    for item in transactions:
        transaction_outcomes[item["transaction_outcome"]] = (
            transaction_outcomes.get(item["transaction_outcome"], 0) + 1
        )
        status = item["message_outcome"]["status"]
        message_outcomes[status] = message_outcomes.get(status, 0) + 1
    item_outcomes: dict[str, int] = {}
    for item in items:
        item_outcomes[item["item_outcome"]] = item_outcomes.get(item["item_outcome"], 0) + 1
    association_statuses: dict[str, int] = {}
    for item in associations:
        association_statuses[item["status"]] = association_statuses.get(item["status"], 0) + 1
    status = completeness
    if any(value > 0 for value in omitted.values()):
        status = "TRUNCATED" if completeness == "COMPLETE" else completeness
    return {
        "domain": "epc-procedures",
        "analysis_name": "epc-dedicated-bearer-control",
        "analysis_version": "1.0.0",
        "input_provenance": {
            "gtpv2_events": "gtpv2-events.jsonl",
            "transaction_artifact": "gtpv2-transactions.json",
            "session_identity": "epc-session-identity-analysis.json",
            "event_count": len(transactions) * 2,
            "protocol_transaction_count": declared["control_transactions"],
            "control_transaction_input_count": declared["control_transactions"],
        },
        "analysis_scope": {
            "procedures": ["create-bearer", "update-bearer", "delete-bearer"],
            "message_types": [95, 96, 97, 98, 99, 100],
            "transaction_correlation_source": "accepted GTPv2-C transaction artifact",
            "not_inferred": ["no dedicated-bearer activation is proven"],
        },
        "source_completeness": {
            "status": status,
            "exhaustive_coverage_proven": False,
            "reference_complete": not any(value > 0 for value in omitted.values()),
            "missing_references": [],
            "missing_reference_count": 0,
            "limitations": ["bounded publication is not exhaustive coverage"],
        },
        "control_transactions": transactions,
        "control_transaction_count": declared["control_transactions"],
        "control_transactions_omitted": omitted["control_transactions"],
        "bearer_item_observations": items,
        "bearer_item_observation_count": declared["bearer_items"],
        "bearer_item_observations_omitted": omitted["bearer_items"],
        "item_associations": associations,
        "item_association_count": declared["item_associations"],
        "item_associations_omitted": omitted["item_associations"],
        "session_identity_context": {
            "status": "NOT_ESTABLISHED",
            "artifact": "epc-session-identity-analysis.json",
            "captures": ["fixture.pcap"],
            "associated_transaction_references": [],
            "limitations": ["no join attempted"],
        },
        "outcome_summary": {
            "transaction_classification_counts": dict(sorted(transaction_outcomes.items())),
            "message_outcome_counts": dict(sorted(message_outcomes.items())),
            "item_outcome_counts": dict(sorted(item_outcomes.items())),
            "item_association_status_counts": dict(sorted(association_statuses.items())),
        },
        "unresolved_findings": [],
        "unresolved_finding_count": 0,
        "evidence_limitations": [
            "a correlated Create/Update/Delete Bearer transaction proves an observed signaling exchange only",
        ],
        "not_confirmed": [
            "no dedicated-bearer activation, modification or effective removal is proven",
        ],
        "bounded": True,
        "limits": {
            "control_transactions": 128,
            "bearer_items": 256,
            "item_associations": 256,
            "unresolved_findings": 64,
        },
    }


def dedicated_bearer_analysis(
    *,
    create: int = 2,
    update: int = 1,
    delete: int = 1,
    completeness: str = "COMPLETE",
    partial_item: bool = True,
) -> dict:
    """A complete, schema-conforming Dedicated Bearer Control artifact."""
    transactions: list[dict] = []
    items: list[dict] = []
    associations: list[dict] = []
    families = (("create-bearer", create), ("update-bearer", update), ("delete-bearer", delete))
    index = 0
    for family, count in families:
        for occurrence in range(count):
            reference = f"epc-db-tx:fixture.pcap:{family}-{index}"
            outcome = "CONTROL_ACCEPTED_OBSERVED"
            if partial_item and occurrence == 1:
                outcome = "CONTROL_PARTIAL_OR_MIXED"
            transactions.append(
                _dedicated_transaction(reference, family, index, completeness, outcome)
            )
            item_outcome = (
                "ITEM_CONTROL_ACCEPTED_OBSERVED"
                if outcome == "CONTROL_ACCEPTED_OBSERVED"
                else "ITEM_CONTROL_PARTIALLY_ACCEPTED_OBSERVED"
            )
            if family == "delete-bearer" and occurrence == 0:
                item_outcome = "ITEM_OUTCOME_UNRESOLVED"
            items.append(
                _dedicated_item(reference, family, index, "RESPONSE", item_outcome, completeness)
            )
            request_reference = f"epc-db-item:{reference}:request:{index}:0:0"
            associations.append(
                _dedicated_association(
                    reference, index, request_reference, items[-1]["item_reference"]
                )
            )
            associations.append(
                _dedicated_association(
                    reference,
                    index * 2 + 1,
                    None,
                    None,
                    status="ITEM_ASSOCIATION_NOT_ESTABLISHED",
                )
            )
            index += 1
    return _dedicated_artifact(transactions, items, associations, completeness=completeness)


def bounded_dedicated_bearer_analysis(
    *,
    declared_transactions: int,
    published_transactions: int,
    declared_items: int,
    published_items: int,
    declared_associations: int,
    published_associations: int,
) -> dict:
    """A schema-valid artifact whose declared totals exceed its published subset."""
    families = ("create-bearer", "update-bearer", "delete-bearer")
    transactions: list[dict] = []
    items: list[dict] = []
    associations: list[dict] = []
    for index in range(declared_transactions):
        family = families[index % len(families)]
        reference = f"epc-db-tx:fixture.pcap:{family}-{index}"
        transactions.append(
            _dedicated_transaction(
                reference, family, index, "TRUNCATED", "CONTROL_ACCEPTED_OBSERVED"
            )
        )
        items.append(
            _dedicated_item(
                reference,
                family,
                index,
                "REQUEST",
                "ITEM_REQUEST_EVIDENCE_ONLY",
                "TRUNCATED",
            )
        )
        items.append(
            _dedicated_item(
                reference,
                family,
                index,
                "RESPONSE",
                "ITEM_CONTROL_ACCEPTED_OBSERVED",
                "TRUNCATED",
            )
        )
        request_reference = f"epc-db-item:{reference}:request:{index}:0:0"
        response_reference = f"epc-db-item:{reference}:response:{index}:0:0"
        associations.append(
            _dedicated_association(reference, index * 2, request_reference, response_reference)
        )
        associations.append(
            _dedicated_association(
                reference,
                index * 2 + 1,
                None,
                None,
                status="ITEM_ASSOCIATION_NOT_ESTABLISHED",
            )
        )
    while len(items) < max(declared_items, published_items):
        index = len(items)
        items.append(
            _dedicated_item(
                transactions[0]["transaction_reference"],
                "create-bearer",
                index,
                "RESPONSE",
                "ITEM_CONTROL_ACCEPTED_OBSERVED",
                "TRUNCATED",
            )
        )
    while len(associations) < max(declared_associations, published_associations):
        index = len(associations)
        associations.append(
            _dedicated_association(
                transactions[0]["transaction_reference"],
                index,
                None,
                None,
                status="ITEM_ASSOCIATION_NOT_ESTABLISHED",
            )
        )
    artifact = _dedicated_artifact(
        transactions[:published_transactions],
        items[:published_items],
        associations[:published_associations],
        declared={
            "control_transactions": declared_transactions,
            "bearer_items": declared_items,
            "item_associations": declared_associations,
        },
        omitted={
            "control_transactions": declared_transactions - published_transactions,
            "bearer_items": declared_items - published_items,
            "item_associations": declared_associations - published_associations,
        },
        completeness="TRUNCATED",
    )
    artifact["outcome_summary"]["transaction_classification_counts"] = {
        "CONTROL_ACCEPTED_OBSERVED": declared_transactions
    }
    artifact["outcome_summary"]["message_outcome_counts"] = {
        "MESSAGE_ACCEPTED_OBSERVED": declared_transactions
    }
    artifact["outcome_summary"]["item_outcome_counts"] = {
        "ITEM_CONTROL_ACCEPTED_OBSERVED": declared_items // 2,
        "ITEM_REQUEST_EVIDENCE_ONLY": declared_items - declared_items // 2,
    }
    artifact["outcome_summary"]["item_association_status_counts"] = {
        "ITEM_ASSOCIATION_ESTABLISHED": declared_associations,
    }
    return artifact


class EpcDedicatedBearerIntegrationTests(WorkflowTestCase):
    """The unified EPC adapter publishes bounded dedicated-bearer evidence."""

    def use_payload(self, payload: dict) -> None:
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload

    def epc_result(self) -> dict:
        return self.domain_result()

    def summary(self, procedure: str) -> dict:
        entries = [
            item
            for item in self.epc_result()["procedure_summaries"]
            if item.get("procedure") == procedure
        ]
        self.assertEqual(len(entries), 1)
        return entries[0]

    def test_dedicated_bearer_script_is_registered(self) -> None:
        script = MODULE.EPC_DEDICATED_BEARER_ANALYZE_SCRIPT
        self.assertTrue(script.is_file(), f"missing dedicated-bearer CLI: {script}")
        self.assertEqual(
            script.name, "analyze_epc_dedicated_bearer_control.py"
        )

    def test_stage_launches_producer_with_accepted_paths(self) -> None:
        events = self.base / "gtpv2-events.jsonl"
        transactions = self.base / "gtpv2-transactions.json"
        identity = self.base / "epc-session-identity-analysis.json"
        events.write_text("{}\n", encoding="utf-8")
        transactions.write_text('{"transactions": []}', encoding="utf-8")
        identity.write_text('{"analysis_name": "epc-session-identity"}', encoding="utf-8")
        output = self.base / "epc-dedicated-bearer-control-analysis.json"
        commands: list[list[str]] = []

        def fake_run(command, description):
            commands.append(list(command))
            output.write_text(
                json.dumps(dedicated_bearer_analysis()), encoding="utf-8"
            )

        original = MODULE._run_component
        MODULE._run_component = fake_run
        try:
            analysis, error = MODULE._run_dedicated_bearer_stage(
                events, transactions, output, identity
            )
        finally:
            MODULE._run_component = original
        self.assertIsNone(error)
        self.assertEqual(analysis["analysis_name"], "epc-dedicated-bearer-control")
        command = commands[0]
        self.assertIn(str(MODULE.EPC_DEDICATED_BEARER_ANALYZE_SCRIPT), command)
        self.assertEqual(command[command.index("--gtpv2") + 1], str(events))
        self.assertEqual(command[command.index("--transactions") + 1], str(transactions))
        self.assertEqual(command[command.index("--output") + 1], str(output))
        self.assertEqual(command[command.index("--session-identity") + 1], str(identity))
        self.assertIn("--force", command)
        self.assertEqual(output.name, "epc-dedicated-bearer-control-analysis.json")

    def test_stage_rejects_incompatible_or_empty_output(self) -> None:
        events = self.base / "gtpv2-events.jsonl"
        transactions = self.base / "gtpv2-transactions.json"
        events.write_text("{}\n", encoding="utf-8")
        transactions.write_text('{"transactions": []}', encoding="utf-8")

        for payload in (
            {"analysis_name": "other", "control_transaction_count": 1},
            {"analysis_name": "epc-dedicated-bearer-control", "control_transaction_count": 0},
            {"analysis_name": "epc-dedicated-bearer-control"},
        ):
            output = self.base / f"out-{len(payload)}.json"
            original = MODULE._run_component
            MODULE._run_component = lambda command, description, payload=payload, output=output: output.write_text(
                json.dumps(payload), encoding="utf-8"
            )
            try:
                analysis, error = MODULE._run_dedicated_bearer_stage(
                    events, transactions, output
                )
            finally:
                MODULE._run_component = original
            self.assertIsNone(analysis)
            self.assertEqual(error["code"], MODULE.DEDICATED_BEARER_FAILURE_CODE)

    def test_stage_rejects_malformed_output_json(self) -> None:
        events = self.base / "events.jsonl"
        transactions = self.base / "transactions.json"
        events.write_text("{}\n", encoding="utf-8")
        transactions.write_text('{"transactions": []}', encoding="utf-8")
        output = self.base / "out.json"
        original = MODULE._run_component
        MODULE._run_component = lambda command, description: output.write_text(
            "{", encoding="utf-8"
        )
        try:
            analysis, error = MODULE._run_dedicated_bearer_stage(events, transactions, output)
        finally:
            MODULE._run_component = original
        self.assertIsNone(analysis)
        self.assertEqual(error["code"], MODULE.DEDICATED_BEARER_FAILURE_CODE)

    def test_transaction_counts_gate_the_producer(self) -> None:
        path = self.base / "gtpv2-transactions.json"
        path.write_text(
            json.dumps(
                {
                    "transactions": [
                        {"procedure_family": "create-bearer"},
                        {"procedure_family": "modify-bearer"},
                        {"procedure_family": "delete-bearer"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        counts = MODULE._dedicated_bearer_transaction_counts(path)
        self.assertEqual(
            counts, {"create-bearer": 1, "update-bearer": 0, "delete-bearer": 1}
        )
        self.assertTrue(MODULE._dedicated_bearer_requested(counts))
        self.assertFalse(
            MODULE._dedicated_bearer_requested(
                {"create-bearer": 0, "update-bearer": 0, "delete-bearer": 0}
            )
        )

    def test_three_family_counts_and_outcomes_are_separate(self) -> None:
        payload = epc_payload_with_s1u()
        payload["dedicated_bearer_analysis"] = dedicated_bearer_analysis()
        payload["dedicated_bearer_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        block = self.epc_result()["dedicated_bearer_control"]
        self.assertEqual(block["execution_status"], "EXECUTED")
        self.assertEqual(block["control_transaction_count"], 4)
        self.assertEqual(
            block["transaction_family_counts"],
            {"create-bearer": 2, "update-bearer": 1, "delete-bearer": 1},
        )
        self.assertEqual(block["bearer_item_observation_count"], 4)
        self.assertEqual(block["item_association_count"], 8)
        self.assertEqual(
            block["message_outcome_counts"],
            {
                "MESSAGE_ACCEPTED_OBSERVED": 3,
                "MESSAGE_PARTIALLY_ACCEPTED_OBSERVED": 1,
            },
        )
        self.assertEqual(
            block["item_outcome_counts"],
            {
                "ITEM_CONTROL_ACCEPTED_OBSERVED": 2,
                "ITEM_CONTROL_PARTIALLY_ACCEPTED_OBSERVED": 1,
                "ITEM_OUTCOME_UNRESOLVED": 1,
            },
        )
        self.assertNotEqual(
            block["message_outcome_counts"], block["item_outcome_counts"]
        )
        self.assertEqual(
            block["item_association_status_counts"],
            {
                "ITEM_ASSOCIATION_ESTABLISHED": 4,
                "ITEM_ASSOCIATION_NOT_ESTABLISHED": 4,
            },
        )
        self.assertEqual(block["source_completeness_status"], "COMPLETE")
        summary = self.summary("epc-dedicated-bearer-control")
        self.assertEqual(summary["execution_status"], "EXECUTED")
        self.assertEqual(summary["create_bearer_transaction_count"], 2)
        self.assertEqual(summary["update_bearer_transaction_count"], 1)
        self.assertEqual(summary["delete_bearer_transaction_count"], 1)

    def test_report_section_keeps_the_activation_disclaimer(self) -> None:
        payload = epc_payload_with_s1u()
        payload["dedicated_bearer_analysis"] = dedicated_bearer_analysis()
        payload["dedicated_bearer_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        text = self.read_text()
        self.assertIn("EPC Dedicated Bearer Control", text)
        self.assertIn("transactions: create 2, update 1, delete 1", text)
        self.assertIn(
            "do not prove end-to-end dedicated-bearer activation", text
        )
        for forbidden in ("bearer activation confirmed", "dedicated bearer success"):
            self.assertNotIn(forbidden, text.lower())

    def test_no_dedicated_evidence_is_not_a_failure(self) -> None:
        payload = epc_payload_with_s1u()
        payload["dedicated_bearer_analysis"] = None
        payload["dedicated_bearer_error"] = None
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "COMPLETED")
        self.assertEqual(
            result["dedicated_bearer_control"]["execution_status"],
            "NOT_OBSERVED_IN_CAPTURE",
        )
        self.assertEqual(
            result["dedicated_bearer_control"]["control_transaction_count"], 0
        )
        self.assertEqual(
            self.summary("epc-dedicated-bearer-control")["execution_status"],
            "NO_SUBJECT",
        )
        text = self.read_text()
        self.assertIn("NOT_OBSERVED_IN_CAPTURE", text)
        self.assertIn("not a parser failure or fabricated success", text)

    def test_producer_failure_degrades_but_preserves_evidence(self) -> None:
        payload = epc_payload_with_s1u()
        payload["dedicated_bearer_analysis"] = None
        payload["dedicated_bearer_error"] = {
            "code": "DEDICATED_BEARER_CONTROL_FAILED",
            "message": "transaction artifact unreadable",
        }
        self.use_payload(payload)
        self.assertEqual(self.run_cli(domains="epc"), 0)
        result = self.epc_result()
        self.assertEqual(result["execution_status"], "PARTIAL")
        self.assertEqual(result["failure_code"], "DEDICATED_BEARER_CONTROL_FAILED")
        self.assertEqual(
            result["dedicated_bearer_control"]["execution_status"], "FAILED"
        )
        self.assertEqual(
            self.summary("epc-dedicated-bearer-control")["execution_status"], "FAILED"
        )
        self.assertTrue(
            any("dedicated-bearer" in item for item in result["degradation"])
        )
        self.assertTrue(
            [
                subject
                for subject in result["diagnostic_subjects"]
                if subject["subject_type"] == "EPS_ATTACH"
            ]
        )

    def test_dedicated_output_is_deterministic(self) -> None:
        payload = epc_payload_with_s1u()
        payload["dedicated_bearer_analysis"] = dedicated_bearer_analysis()
        payload["dedicated_bearer_error"] = None
        self.use_payload(payload)
        first, second = self.base / "ded-a", self.base / "ded-b"
        self.output = first
        self.assertEqual(self.run_cli(domains="epc"), 0)
        self.output = second
        self.assertEqual(self.run_cli(domains="epc"), 0)
        for name in ("analysis.json", "report.txt"):
            self.assertEqual(
                (first / name).read_bytes(), (second / name).read_bytes(), name
            )



class DedicatedBearerArtifactContractTests(WorkflowTestCase):
    """The unified consumer validates the complete Domain output contract."""

    def stage(self, payload: dict) -> tuple[dict | None, dict | None]:
        events = self.base / "gtpv2-events.jsonl"
        transactions = self.base / "gtpv2-transactions.json"
        events.write_text("{}\n", encoding="utf-8")
        transactions.write_text('{"transactions": []}', encoding="utf-8")
        output = self.base / "epc-dedicated-bearer-control-analysis.json"
        original = MODULE._run_component
        MODULE._run_component = lambda command, label: output.write_text(
            json.dumps(payload), encoding="utf-8"
        )
        try:
            return MODULE._run_dedicated_bearer_stage(events, transactions, output)
        finally:
            MODULE._run_component = original

    def stage_writer(self, writer) -> tuple[dict | None, dict | None]:
        events = self.base / "gtpv2-events.jsonl"
        transactions = self.base / "gtpv2-transactions.json"
        events.write_text("{}\n", encoding="utf-8")
        transactions.write_text('{"transactions": []}', encoding="utf-8")
        output = self.base / "epc-dedicated-bearer-control-analysis.json"
        original = MODULE._run_component
        MODULE._run_component = writer
        try:
            return MODULE._run_dedicated_bearer_stage(events, transactions, output)
        finally:
            MODULE._run_component = original

    def assert_rejected(self, payload: dict) -> None:
        analysis, error = self.stage(payload)
        self.assertIsNone(analysis)
        self.assertIsNotNone(error)
        self.assertEqual(error["code"], MODULE.DEDICATED_BEARER_FAILURE_CODE)

    def test_complete_artifact_is_accepted(self) -> None:
        analysis, error = self.stage(dedicated_bearer_analysis())
        self.assertIsNone(error)
        self.assertIsNotNone(analysis)
        self.assertEqual(analysis["analysis_name"], "epc-dedicated-bearer-control")

    def test_legitimately_truncated_artifact_is_accepted(self) -> None:
        artifact = bounded_dedicated_bearer_analysis(
            declared_transactions=129,
            published_transactions=128,
            declared_items=257,
            published_items=256,
            declared_associations=257,
            published_associations=256,
        )
        analysis, error = self.stage(artifact)
        self.assertIsNone(error)
        self.assertIsNotNone(analysis)
        summary = MODULE._project_dedicated_bearer_control(analysis, None)
        self.assertEqual(summary["execution_status"], "EXECUTED")
        self.assertEqual(summary["control_transaction_count"], 129)
        self.assertEqual(summary["bearer_item_observation_count"], 257)
        self.assertEqual(summary["item_association_count"], 257)
        self.assertEqual(
            summary["producer_published_counts"],
            {"control_transactions": 128, "bearer_items": 256, "item_associations": 256},
        )
        self.assertEqual(
            summary["omitted_counts"],
            {"control_transactions": 1, "bearer_items": 1, "item_associations": 1},
        )

    def test_source_aggregates_and_visible_only_breakdowns_are_labelled(self) -> None:
        analysis, error = self.stage(
            bounded_dedicated_bearer_analysis(
                declared_transactions=129,
                published_transactions=128,
                declared_items=257,
                published_items=256,
                declared_associations=257,
                published_associations=256,
            )
        )
        self.assertIsNone(error)
        summary = MODULE._project_dedicated_bearer_control(analysis, None)
        self.assertEqual(
            summary["transaction_outcome_counts"], {"CONTROL_ACCEPTED_OBSERVED": 129}
        )
        self.assertEqual(
            summary["outcome_counts_basis"]["transaction_outcome_counts"], "SOURCE_DECLARED"
        )
        self.assertEqual(
            summary["outcome_counts_basis"]["transaction_family_counts"],
            "VISIBLE_SUBSET_ONLY",
        )
        self.assertIn("transaction_family_counts", summary["visible_subset_only_breakdowns"])

    def test_published_boundaries_are_accepted(self) -> None:
        for artifact in (
            bounded_dedicated_bearer_analysis(
                declared_transactions=128,
                published_transactions=128,
                declared_items=256,
                published_items=256,
                declared_associations=256,
                published_associations=256,
            ),
            bounded_dedicated_bearer_analysis(
                declared_transactions=129,
                published_transactions=128,
                declared_items=257,
                published_items=256,
                declared_associations=257,
                published_associations=256,
            ),
        ):
            analysis, error = self.stage(artifact)
            self.assertIsNone(error)

    def test_c096_compatible_shape_is_accepted(self) -> None:
        artifact = bounded_dedicated_bearer_analysis(
            declared_transactions=10,
            published_transactions=10,
            declared_items=16,
            published_items=16,
            declared_associations=22,
            published_associations=22,
        )
        families = ["create-bearer"] * 4 + ["update-bearer"] * 2 + ["delete-bearer"] * 4
        for transaction, family in zip(artifact["control_transactions"], families):
            transaction["procedure_family"] = family
        analysis, error = self.stage(artifact)
        self.assertIsNone(error)
        summary = MODULE._project_dedicated_bearer_control(analysis, None)
        self.assertEqual(
            summary["transaction_family_counts"],
            {"create-bearer": 4, "update-bearer": 2, "delete-bearer": 4},
        )
        self.assertEqual(summary["control_transaction_count"], 10)
        self.assertEqual(summary["bearer_item_observation_count"], 16)
        self.assertEqual(summary["item_association_count"], 22)

    def test_minimal_and_incomplete_artifacts_are_rejected(self) -> None:
        self.assert_rejected(
            {
                "analysis_name": "epc-dedicated-bearer-control",
                "control_transaction_count": 10,
            }
        )

        cases: list[tuple[str, dict]] = []
        base = dedicated_bearer_analysis()
        without_version = copy.deepcopy(base)
        del without_version["analysis_version"]
        cases.append(("missing version", without_version))
        unsupported = copy.deepcopy(base)
        unsupported["analysis_version"] = "2.0.0"
        cases.append(("unsupported version", unsupported))
        wrong_domain = copy.deepcopy(base)
        wrong_domain["domain"] = "5gc"
        cases.append(("wrong domain", wrong_domain))
        missing_completeness = copy.deepcopy(base)
        del missing_completeness["source_completeness"]
        cases.append(("missing source completeness", missing_completeness))
        missing_collection = copy.deepcopy(base)
        del missing_collection["control_transactions"]
        cases.append(("missing collection", missing_collection))
        wrong_types = copy.deepcopy(base)
        wrong_types["control_transactions"] = {}
        cases.append(("invalid collection type", wrong_types))
        missing_omitted = copy.deepcopy(base)
        del missing_omitted["control_transactions_omitted"]
        cases.append(("missing omitted count", missing_omitted))
        negative_omitted = copy.deepcopy(base)
        negative_omitted["control_transactions_omitted"] = -1
        cases.append(("negative omitted count", negative_omitted))
        boolean_count = copy.deepcopy(base)
        boolean_count["control_transaction_count"] = True
        cases.append(("boolean count", boolean_count))
        inconsistent = copy.deepcopy(base)
        inconsistent["control_transaction_count"] += 1
        cases.append(("declared/published/omitted inconsistency", inconsistent))
        outcome_mismatch = copy.deepcopy(base)
        outcome_mismatch["outcome_summary"]["transaction_classification_counts"] = {
            "CONTROL_ACCEPTED_OBSERVED": 1
        }
        cases.append(("outcome aggregate inconsistency", outcome_mismatch))
        invalid_outcome = copy.deepcopy(base)
        invalid_outcome["control_transactions"][0]["transaction_outcome"] = "SUCCESS"
        cases.append(("invalid outcome vocabulary", invalid_outcome))
        invalid_provenance = copy.deepcopy(base)
        invalid_provenance["input_provenance"] = {"gtpv2_events": None}
        cases.append(("invalid provenance", invalid_provenance))

        for label, payload in cases:
            with self.subTest(label=label):
                self.assert_rejected(payload)

    def test_missing_output_and_malformed_json_are_controlled_failures(self) -> None:
        analysis, error = self.stage_writer(lambda command, label: None)
        self.assertIsNone(analysis)
        self.assertEqual(error["code"], MODULE.DEDICATED_BEARER_FAILURE_CODE)

        def write_malformed(command, label):
            output = self.base / "epc-dedicated-bearer-control-analysis.json"
            output.write_text("{", encoding="utf-8")

        analysis, error = self.stage_writer(write_malformed)
        self.assertIsNone(analysis)
        self.assertEqual(error["code"], MODULE.DEDICATED_BEARER_FAILURE_CODE)

    def test_producer_subprocess_failure_is_a_controlled_failure(self) -> None:
        def fail(command, label):
            raise MODULE.AnalysisError("EXTRACTION_FAILED", "producer exited with 1")

        analysis, error = self.stage_writer(fail)
        self.assertIsNone(analysis)
        self.assertEqual(error["code"], MODULE.DEDICATED_BEARER_FAILURE_CODE)
        self.assertIn("producer exited with 1", error["message"])


class DedicatedBearerTimelineStageTests(WorkflowTestCase):
    """The unified path validates the timeline artifact contract."""

    def timeline(self, control: dict) -> dict:
        model_path = (
            MODULE.ROOT
            / "skills"
            / "domain"
            / "epc-procedures"
            / "scripts"
            / "epc_dedicated_bearer_timeline_model.py"
        )
        spec = importlib.util.spec_from_file_location("timeline_model_under_test", model_path)
        model = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(model)
        control_path = self.base / "control.json"
        control_path.write_text(json.dumps(control), encoding="utf-8")
        return model.build_timeline(
            control,
            [],
            [],
            control_path=control_path,
            nas_path=None,
            s1ap_path=None,
        )

    def test_valid_timeline_is_accepted(self) -> None:
        control = dedicated_bearer_analysis()
        timeline = self.timeline(control)
        output = self.base / "epc-dedicated-bearer-timeline-analysis.json"
        original = MODULE._run_component
        MODULE._run_component = lambda command, label: output.write_text(
            json.dumps(timeline), encoding="utf-8"
        )
        try:
            analysis, error = MODULE._run_dedicated_bearer_timeline_stage(
                self.base / "control.json",
                self.base / "nas.jsonl",
                self.base / "s1ap.jsonl",
                output,
            )
        finally:
            MODULE._run_component = original
        self.assertIsNone(error)
        self.assertIsNotNone(analysis)
        self.assertEqual(analysis["timeline_entry_count"], 4)

    def test_minimal_or_malformed_timeline_is_rejected(self) -> None:
        for payload in ({}, {"analysis_name": "epc-dedicated-bearer-timeline"}):
            with self.subTest(payload=payload):
                output = self.base / "epc-dedicated-bearer-timeline-analysis.json"
                original = MODULE._run_component

                def writer(command, label, p=payload):
                    output.write_text(json.dumps(p), encoding="utf-8")

                MODULE._run_component = writer
                try:
                    analysis, error = MODULE._run_dedicated_bearer_timeline_stage(
                        self.base / "control.json",
                        self.base / "nas.jsonl",
                        self.base / "s1ap.jsonl",
                        output,
                    )
                finally:
                    MODULE._run_component = original
                self.assertIsNone(analysis)
                self.assertEqual(error["code"], MODULE.DEDICATED_BEARER_TIMELINE_FAILURE_CODE)

    def test_timeline_failure_projection_is_never_completed(self) -> None:
        projected = MODULE._project_dedicated_bearer_timeline(
            None,
            {"code": MODULE.DEDICATED_BEARER_TIMELINE_FAILURE_CODE, "message": "boom"},
        )
        self.assertEqual(projected["execution_status"], "FAILED")
        self.assertEqual(projected["failure_code"], MODULE.DEDICATED_BEARER_TIMELINE_FAILURE_CODE)


class DedicatedBearerAttributionStageTests(WorkflowTestCase):
    """The unified path validates the optional attribution artifact contract."""

    def attribution(self, control: dict) -> dict:
        model_path = (
            MODULE.ROOT
            / "skills"
            / "domain"
            / "epc-procedures"
            / "scripts"
            / "epc_dedicated_bearer_attribution_model.py"
        )
        spec = importlib.util.spec_from_file_location("attribution_model_under_test", model_path)
        model = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(model)
        control_path = self.base / "control.json"
        identity_path = self.base / "identity.json"
        control_path.write_text(json.dumps(control), encoding="utf-8")
        identity_path.write_text(
            json.dumps(
                {
                    "analysis_name": "epc-session-identity",
                    "analysis_version": "1.0.0",
                    "hop_local_contexts": [],
                    "endpoint_correspondence_links": [],
                }
            ),
            encoding="utf-8",
        )
        return model.build_attribution(
            control,
            {
                "analysis_name": "epc-session-identity",
                "analysis_version": "1.0.0",
                "hop_local_contexts": [],
                "endpoint_correspondence_links": [],
            },
            [],
            [],
            [],
            control_path=control_path,
            identity_path=identity_path,
            gtpv2_path=None,
            nas_path=None,
            s1ap_path=None,
        )

    def test_valid_attribution_is_accepted(self) -> None:
        control = dedicated_bearer_analysis()
        attribution = self.attribution(control)
        output = self.base / "epc-dedicated-bearer-attribution-analysis.json"
        original = MODULE._run_component
        MODULE._run_component = lambda command, label: output.write_text(
            json.dumps(attribution), encoding="utf-8"
        )
        try:
            analysis, error = MODULE._run_dedicated_bearer_attribution_stage(
                self.base / "control.json",
                self.base / "identity.json",
                self.base / "gtpv2.jsonl",
                self.base / "nas.jsonl",
                self.base / "s1ap.jsonl",
                output,
            )
        finally:
            MODULE._run_component = original
        self.assertIsNone(error)
        self.assertIsNotNone(analysis)
        self.assertEqual(analysis["attribution_entry_count"], 4)

    def test_minimal_attribution_is_rejected(self) -> None:
        output = self.base / "epc-dedicated-bearer-attribution-analysis.json"
        original = MODULE._run_component
        MODULE._run_component = lambda command, label: output.write_text("{}", encoding="utf-8")
        try:
            analysis, error = MODULE._run_dedicated_bearer_attribution_stage(
                self.base / "control.json",
                self.base / "identity.json",
                self.base / "gtpv2.jsonl",
                self.base / "nas.jsonl",
                self.base / "s1ap.jsonl",
                output,
            )
        finally:
            MODULE._run_component = original
        self.assertIsNone(analysis)
        self.assertEqual(error["code"], MODULE.DEDICATED_BEARER_ATTRIBUTION_FAILURE_CODE)

    def test_failure_projection_is_never_completed(self) -> None:
        projected = MODULE._project_dedicated_bearer_attribution(
            None,
            {"code": MODULE.DEDICATED_BEARER_ATTRIBUTION_FAILURE_CODE, "message": "boom"},
        )
        self.assertEqual(projected["execution_status"], "FAILED")
        self.assertEqual(
            projected["failure_code"], MODULE.DEDICATED_BEARER_ATTRIBUTION_FAILURE_CODE
        )


class DiameterComponentFailureTests(unittest.TestCase):
    """A failed Diameter component is never read as absent Diameter evidence."""

    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.base = Path(self._temporary.name)
        self.capture = self.base / "fixture.pcapng"
        self.capture.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 60)
        self.work = self.base / "work"
        self._original = MODULE._run_component

    def tearDown(self) -> None:
        MODULE._run_component = self._original
        self._temporary.cleanup()

    @staticmethod
    def _output(command):
        return Path(command[command.index("--output") + 1])

    def joint_artifact(self, instances: int, observations: int) -> dict:
        return {
            "analysis_name": "epc-attach-s6a",
            "analysis_version": "1.0.0",
            "domain": "epc-procedures",
            "input_provenance": {
                "common_capture": {
                    "status": "VERIFIED_COORDINATED_CAPTURE_CONTEXT",
                    "basis": ["controlled_producer_invocations"],
                    "capture_digest_observed": True,
                    "artifacts_bound_to_capture": True,
                    "coordinated_run": {"run_id": "fixture-run"},
                }
            },
            "diagnostics": {
                "attach_incomplete_instance_count": 0,
                "diameter_matched_count": observations,
                "diameter_failure_reported_count": 0,
                "diameter_open_or_ambiguous_count": 0,
                "cross_protocol_attribution_established": False,
                "root_cause_inferred": False,
            },
            "identity_association": {"status": "INSUFFICIENT_EVIDENCE"},
            "attach_inventory": [
                {
                    "procedure_reference": f"epc-attach-{index:010x}",
                    "first_frame": index + 1,
                    "last_frame": index + 2,
                    "status": "OBSERVED",
                    "deviation_count": 0,
                }
                for index in range(instances)
            ],
            "attach_instances_omitted": 0,
            "diameter_inventory": [
                {"procedure": "AIR", "transaction_status": "MATCHED"}
                for _ in range(observations)
            ],
            "diameter_observations_omitted": 0,
            "timeline": [
                {
                    "family": "EPS_ATTACH",
                    "protocol": "NAS-EPS",
                    "frame_number": index + 1,
                    "message_occurrence": None,
                    "event_type": "Attach request",
                    "status": "OBSERVED",
                }
                for index in range(instances)
            ],
            "timeline_rows_omitted": 0,
            "timeline_ordering": "VERIFIED_COMMON_CAPTURE",
            "limitations": [],
            "not_confirmed": [],
        }

    def install(
        self,
        *,
        instances: int = 2,
        core: str = "success",
        core_exit: int = 6,
        correlation: str = "success",
        epc: str = "success",
        epc_exit: int = 6,
        joint: str = "success",
    ) -> None:
        def raise_failure(label: str, code: int) -> None:
            raise MODULE.AnalysisError("EXTRACTION_FAILED", f"{label} exited with {code}")

        def fake(command, label, **kwargs):
            output = self._output(command)
            if label == "S1AP extraction":
                output.write_text('{"event":"s1ap"}\n', encoding="utf-8")
                return True
            if label == "NAS-EPS extraction":
                output.write_text('{"event":"nas"}\n', encoding="utf-8")
                return True
            if label == "GTPv2-C extraction":
                output.write_text('{"event":"gtpv2"}\n', encoding="utf-8")
                return True
            if label == "GTPv2-C transaction correlation":
                output.write_text('{"transactions": []}', encoding="utf-8")
                return True
            if label == "EPC Attach analysis":
                output.write_text(
                    json.dumps(epc_payload(instances=instances)["analysis"]), encoding="utf-8"
                )
                return True
            if label == "Diameter Core extraction":
                if core == "failure":
                    raise_failure(label, core_exit)
                if core == "empty":
                    return False
                if core == "missing":
                    return True
                output.write_text(
                    '{"event":"diameter"}\n{"event":"diameter"}\n', encoding="utf-8"
                )
                return True
            if label == "Diameter Core correlation":
                if correlation == "failure":
                    raise_failure(label, 5)
                if correlation == "missing":
                    return True
                output.write_text('{"transactions": []}', encoding="utf-8")
                return True
            if label == "Diameter EPC analysis":
                if epc == "failure":
                    raise_failure(label, epc_exit)
                if epc == "empty":
                    return False
                if epc == "missing":
                    return True
                output.write_text(
                    json.dumps({"observations": [{}, {}]}), encoding="utf-8"
                )
                return True
            if label == "EPC Attach/S6a joint analysis":
                if joint == "failure":
                    raise_failure(label, 5)
                if joint == "missing":
                    return True
                output.write_text(
                    json.dumps(self.joint_artifact(instances, 2)), encoding="utf-8"
                )
                return True
            if label == "EPC failure-boundary orchestration":
                output.write_text("{}", encoding="utf-8")
                return True
            return True

        MODULE._run_component = fake

    def run_pipeline(self, **kwargs) -> dict:
        self.install(**kwargs)
        return MODULE.execute_epc_pipeline(self.capture, self.work, "fixture-case")

    def test_core_exit_three_is_neutral(self) -> None:
        payload = self.run_pipeline(core="empty")
        self.assertEqual(payload["diameter_status"], "NOT_OBSERVED_IN_CAPTURE")
        self.assertIsNone(payload["attach_s6a_error"])
        self.assertEqual(payload["diameter_event_count"], 0)
        self.assertIsNone(payload["attach_s6a_analysis"])

    def test_core_exit_six_is_component_failure(self) -> None:
        payload = self.run_pipeline(core="failure", core_exit=6)
        self.assertEqual(payload["diameter_status"], "COMPONENT_FAILED")
        self.assertEqual(
            payload["diameter_epc_error"]["code"], MODULE.DIAMETER_CORE_EXTRACTION_FAILURE
        )
        self.assertEqual(
            payload["diameter_epc_error"]["stage"], "DIAMETER_CORE_EXTRACTION"
        )
        self.assertIsNone(payload["attach_s6a_analysis"])

    def test_epc_exit_three_keeps_valid_core_events_neutral(self) -> None:
        payload = self.run_pipeline(epc="empty")
        self.assertEqual(payload["diameter_status"], "NO_S6A_OBSERVATIONS")
        self.assertEqual(payload["diameter_event_count"], 2)
        self.assertIsNone(payload["attach_s6a_error"])
        self.assertIsNone(payload["diameter_epc_analysis"])

    def test_epc_exit_six_is_component_failure(self) -> None:
        payload = self.run_pipeline(epc="failure", epc_exit=6)
        self.assertEqual(payload["diameter_status"], "COMPONENT_FAILED")
        self.assertEqual(
            payload["diameter_epc_error"]["code"], MODULE.DIAMETER_EPC_ANALYSIS_FAILURE
        )
        self.assertIsNone(payload["diameter_epc_analysis"])

    def test_core_invalid_input_exit_two_is_failure(self) -> None:
        payload = self.run_pipeline(core="failure", core_exit=2)
        self.assertEqual(payload["diameter_status"], "COMPONENT_FAILED")
        self.assertEqual(
            payload["diameter_epc_error"]["code"], MODULE.DIAMETER_CORE_EXTRACTION_FAILURE
        )

    def test_tshark_unavailable_is_failure(self) -> None:
        payload = self.run_pipeline(core="failure", core_exit=4)
        self.assertEqual(payload["diameter_status"], "COMPONENT_FAILED")
        self.assertEqual(
            payload["diameter_epc_error"]["code"], MODULE.DIAMETER_CORE_EXTRACTION_FAILURE
        )

    def test_tshark_decode_failure_is_failure(self) -> None:
        payload = self.run_pipeline(core="failure", core_exit=5)
        self.assertEqual(payload["diameter_status"], "COMPONENT_FAILED")
        self.assertEqual(
            payload["diameter_epc_error"]["code"], MODULE.DIAMETER_CORE_EXTRACTION_FAILURE
        )

    def test_core_correlation_failure_is_failure(self) -> None:
        payload = self.run_pipeline(correlation="failure")
        self.assertEqual(payload["diameter_status"], "COMPONENT_FAILED")
        self.assertEqual(
            payload["diameter_epc_error"]["code"],
            MODULE.DIAMETER_CORE_CORRELATION_FAILURE,
        )
        self.assertIsNone(payload["attach_s6a_analysis"])

    def test_missing_artifact_after_success_is_failure(self) -> None:
        for kwargs, expected in (
            ({"core": "missing"}, MODULE.DIAMETER_CORE_EXTRACTION_FAILURE),
            ({"correlation": "missing"}, MODULE.DIAMETER_CORE_CORRELATION_FAILURE),
            ({"epc": "missing"}, MODULE.DIAMETER_EPC_ANALYSIS_FAILURE),
            ({"joint": "missing"}, MODULE.ATTACH_S6A_JOINT_FAILURE),
        ):
            with self.subTest(**kwargs):
                payload = self.run_pipeline(**kwargs)
                self.assertEqual(payload["diameter_status"], "COMPONENT_FAILED")
                self.assertEqual(payload["attach_s6a_error"]["code"], expected)
                self.assertIsNone(payload["attach_s6a_analysis"])

    def test_failed_diameter_preserves_independently_valid_attach_evidence(self) -> None:
        payload = self.run_pipeline(core="failure", core_exit=6)
        self.assertEqual(payload["analysis"]["instance_count"], 2)
        self.assertEqual(payload["diameter_observation_count"], 0)
        self.assertIsNone(payload["diameter_epc_analysis"])
        self.assertIsNone(payload["attach_s6a_analysis"])

    def test_usable_attach_becomes_partial(self) -> None:
        payload = self.run_pipeline(core="failure", core_exit=6)
        result = MODULE.execute_epc_domain(
            self.capture, self.work, "fixture-case", {}, lambda *args: payload
        )
        self.assertEqual(result["execution_status"], MODULE.STATUS_PARTIAL)
        self.assertEqual(result["failure_code"], MODULE.ATTACH_S6A_JOINT_FAILURE)
        block = result["attach_s6a"]
        self.assertEqual(block["execution_status"], "FAILED")
        self.assertEqual(
            block["failure_code"], MODULE.DIAMETER_CORE_EXTRACTION_FAILURE
        )
        self.assertEqual(block["failure_stage"], "DIAMETER_CORE_EXTRACTION")

    def test_no_trustworthy_evidence_becomes_failed(self) -> None:
        payload = self.run_pipeline(core="failure", core_exit=6, instances=0)
        result = MODULE.execute_epc_domain(
            self.capture, self.work, "fixture-case", {}, lambda *args: payload
        )
        self.assertEqual(result["execution_status"], MODULE.STATUS_FAILED)
        self.assertEqual(result["failure_code"], MODULE.ATTACH_S6A_JOINT_FAILURE)

    def test_failed_component_invents_no_protocol_evidence(self) -> None:
        payload = self.run_pipeline(core="failure", core_exit=6)
        block = MODULE._project_attach_s6a(
            payload["attach_s6a_analysis"],
            payload["diameter_status"],
            payload["attach_s6a_error"],
            payload["diameter_event_count"],
            payload["diameter_observation_count"],
        )
        self.assertEqual(block["execution_status"], "FAILED")
        self.assertEqual(block["diameter_observation_count"], 0)
        self.assertEqual(block["attach_inventory"], [])
        self.assertEqual(block["diameter_inventory"], [])
        self.assertEqual(block["timeline"], [])


def attach_s6a_joint(
    timeline_rows: int,
    *,
    producer_omitted: int = 0,
    attach_rows: int = 2,
    attach_omitted: int = 0,
    diameter_rows: int = 4,
    diameter_omitted: int = 0,
) -> dict:
    return {
        "analysis_name": "epc-attach-s6a",
        "analysis_version": "1.0.0",
        "domain": "epc-procedures",
        "input_provenance": {
            "common_capture": {
                "status": "VERIFIED_COORDINATED_CAPTURE_CONTEXT",
                "basis": ["controlled_producer_invocations"],
                "capture_digest_observed": True,
                "artifacts_bound_to_capture": True,
                "coordinated_run": {"run_id": "fixture-run"},
            }
        },
        "diagnostics": {
            "attach_incomplete_instance_count": 0,
            "diameter_matched_count": diameter_rows,
            "diameter_failure_reported_count": 0,
            "diameter_open_or_ambiguous_count": 0,
            "cross_protocol_attribution_established": False,
            "root_cause_inferred": False,
        },
        "identity_association": {"status": "INSUFFICIENT_EVIDENCE"},
        "attach_inventory": [
            {
                "procedure_reference": f"epc-attach-{index:010x}",
                "first_frame": index + 1,
                "last_frame": index + 2,
                "status": "OBSERVED",
                "deviation_count": 0,
            }
            for index in range(attach_rows)
        ],
        "attach_instances_omitted": attach_omitted,
        "diameter_inventory": [
            {"procedure": "AIR", "transaction_status": "MATCHED"}
            for _ in range(diameter_rows)
        ],
        "diameter_observations_omitted": diameter_omitted,
        "timeline": [
            {
                "family": "EPS_ATTACH",
                "protocol": "NAS-EPS",
                "frame_number": index + 1,
                "message_occurrence": None,
                "event_type": "Attach request",
                "source_reference": f"attach-observation:epc-attach-{index + 1}",
                "status": "OBSERVED",
            }
            for index in range(timeline_rows)
        ],
        "timeline_rows_omitted": producer_omitted,
        "timeline_ordering": "VERIFIED_COMMON_CAPTURE",
        "limitations": [],
        "not_confirmed": [],
    }


class AttachS6aProjectionAccountingTests(WorkflowTestCase):
    """A truncated unified collection is never presented as the complete collection."""

    def project(self, joint: dict) -> dict:
        return MODULE._project_attach_s6a(
            joint, "EXECUTED", None, 2, len(joint["diameter_inventory"])
        )

    def test_zero_rows(self) -> None:
        block = self.project(attach_s6a_joint(0))
        self.assertEqual(block["timeline_row_count"], 0)
        self.assertEqual(block["timeline_source_row_count"], 0)
        self.assertEqual(block["timeline_rows_omitted"], 0)
        self.assertTrue(block["timeline_accounting_conserved"])

    def test_exactly_the_projection_limit(self) -> None:
        block = self.project(attach_s6a_joint(20))
        self.assertEqual(block["timeline_row_count"], 20)
        self.assertEqual(block["timeline_source_row_count"], 20)
        self.assertEqual(block["timeline_rows_omitted_by_projection"], 0)
        self.assertTrue(block["timeline_accounting_conserved"])

    def test_one_row_above_the_projection_limit(self) -> None:
        block = self.project(attach_s6a_joint(21))
        self.assertEqual(block["timeline_row_count"], 20)
        self.assertEqual(block["timeline_rows_omitted_by_projection"], 1)
        self.assertEqual(block["timeline_rows_omitted"], 1)
        self.assertTrue(block["timeline_accounting_conserved"])

    def test_primary_capture_twenty_two_rows(self) -> None:
        block = self.project(attach_s6a_joint(22))
        self.assertEqual(block["timeline_row_count"], 20)
        self.assertEqual(block["timeline_source_row_count"], 22)
        self.assertEqual(block["timeline_rows_omitted_by_producer"], 0)
        self.assertEqual(block["timeline_rows_omitted_by_projection"], 2)
        self.assertEqual(block["timeline_rows_omitted"], 2)
        self.assertTrue(block["timeline_accounting_conserved"])

    def test_secondary_capture_twenty_eight_rows(self) -> None:
        block = self.project(attach_s6a_joint(28))
        self.assertEqual(block["timeline_row_count"], 20)
        self.assertEqual(block["timeline_source_row_count"], 28)
        self.assertEqual(block["timeline_rows_omitted_by_projection"], 8)
        self.assertEqual(block["timeline_rows_omitted"], 8)
        self.assertTrue(block["timeline_accounting_conserved"])

    def test_upstream_and_projection_omissions_are_separate(self) -> None:
        block = self.project(attach_s6a_joint(22, producer_omitted=5))
        self.assertEqual(block["timeline_source_row_count"], 27)
        self.assertEqual(block["timeline_rows_omitted_by_producer"], 5)
        self.assertEqual(block["timeline_rows_omitted_by_projection"], 2)
        self.assertEqual(block["timeline_rows_omitted"], 7)
        self.assertEqual(block["timeline_row_count"], 20)
        self.assertTrue(block["timeline_accounting_conserved"])

    def test_attach_inventory_above_projection_limit(self) -> None:
        block = self.project(attach_s6a_joint(22, attach_rows=25, attach_omitted=3))
        self.assertEqual(block["attach_instance_count"], 25)
        self.assertEqual(block["attach_source_instance_count"], 28)
        self.assertEqual(block["attach_published_count"], 20)
        self.assertEqual(block["attach_instances_omitted_by_producer"], 3)
        self.assertEqual(block["attach_instances_omitted_by_projection"], 5)
        self.assertEqual(block["attach_instances_omitted"], 8)
        self.assertTrue(block["attach_accounting_conserved"])

    def test_diameter_inventory_above_projection_limit(self) -> None:
        block = self.project(attach_s6a_joint(22, diameter_rows=30, diameter_omitted=2))
        self.assertEqual(block["diameter_observation_count"], 30)
        self.assertEqual(block["diameter_source_observation_count"], 32)
        self.assertEqual(block["diameter_published_count"], 20)
        self.assertEqual(block["diameter_observations_omitted_by_producer"], 2)
        self.assertEqual(block["diameter_observations_omitted_by_projection"], 10)
        self.assertEqual(block["diameter_observations_omitted"], 12)
        self.assertTrue(block["diameter_accounting_conserved"])

    def test_retained_rows_keep_source_order_and_references(self) -> None:
        joint = attach_s6a_joint(28)
        block = self.project(joint)
        self.assertEqual(
            [row["source_reference"] for row in block["timeline"]],
            [row["source_reference"] for row in joint["timeline"][:20]],
        )
        self.assertEqual(
            len({row["source_reference"] for row in block["timeline"]}), 20
        )

    def test_json_and_text_reporting_agree(self) -> None:
        payload = epc_payload(instances=2)
        payload["attach_s6a_analysis"] = attach_s6a_joint(22)
        payload["diameter_status"] = "EXECUTED"
        payload["attach_s6a_error"] = None
        MODULE.execute_epc_pipeline = lambda capture, work_dir, case_id: payload
        self.assertEqual(self.run_cli(domains="epc"), 0)
        block = self.domain_result()["attach_s6a"]
        self.assertEqual(block["timeline_row_count"], 20)
        self.assertEqual(block["timeline_source_row_count"], 22)
        self.assertEqual(block["timeline_rows_omitted"], 2)
        text = self.read_text()
        self.assertIn(
            "timeline accounting: published 20 of source 22 "
            "(producer omitted 0, projection omitted 2, total omitted 2, conserved True)",
            text,
        )


class ImsRegistrationOutcomeSummaryTests(unittest.TestCase):
    def test_challenge_retry_association_is_not_terminal_rejection(self) -> None:
        document = {
            "registration_attempts": [
                {
                    "attempt_reference": "sip-registration:cap.pcapng:1.1",
                    "registration_type": "INITIAL_REGISTRATION_CANDIDATE",
                    "sip_outcome": "SUCCESS_RESPONSE_OBSERVED",
                    "authentication_evidence_status": "CHALLENGE_RETRY_ASSOCIATED",
                    "challenge_retry_association": {
                        "status": "CHALLENGE_RETRY_ASSOCIATED"
                    },
                    "challenge_event_references": ["sip-event:cap.pcapng:2.1"],
                    "retry_event_references": ["sip-event:cap.pcapng:4.1"],
                    "final_response_event_references": ["sip-event:cap.pcapng:5.1"],
                    "missing_evidence": [],
                    "conflict_findings": [],
                }
            ],
            "registration_procedures": [
                {
                    "procedure_reference": "ims-registration-procedure:cap.pcapng:1.1",
                    "procedure_status": "MULTI_HOP_OBSERVATION",
                    "member_attempt_references": [
                        "sip-registration:cap.pcapng:1.1"
                    ],
                    "sip_outcome": "SUCCESS_RESPONSE_OBSERVED",
                    "authentication_evidence_status": "CHALLENGE_RETRY_ASSOCIATED",
                    "authorization_present_before_challenge": False,
                    "challenge_event_references": ["sip-event:cap.pcapng:2.1"],
                    "authorized_request_event_references": [
                        "sip-event:cap.pcapng:4.1"
                    ],
                    "challenge_retry_association": {
                        "retry_transaction_reference": (
                            "sip-transaction:cap.pcapng:request:4.1"
                        )
                    },
                    "conflict_findings": [],
                }
            ],
        }
        summary = MODULE._ims_registration_evidence(document)
        self.assertEqual(summary["attempt_count"], 1)
        self.assertEqual(summary["procedure_count"], 1)
        self.assertEqual(summary["success_procedure_count"], 1)
        self.assertEqual(
            summary["challenge_retry_associated_procedure_count"], 1
        )
        self.assertEqual(summary["challenge_event_count"], 1)
        self.assertEqual(summary["retry_event_count"], 1)
        self.assertEqual(summary["challenge_retry_associated_count"], 1)
        self.assertEqual(summary["terminal_rejection_count"], 0)
        self.assertEqual(summary["success_response_count"], 1)
        self.assertEqual(
            summary["registration_attempt_outcomes"][0][
                "authentication_evidence_status"
            ],
            "CHALLENGE_RETRY_ASSOCIATED",
        )

    def test_terminal_rejection_is_counted_without_retry_association(self) -> None:
        document = {
            "registration_attempts": [
                {
                    "attempt_reference": "sip-registration:cap.pcapng:1.1",
                    "registration_type": "INITIAL_REGISTRATION_CANDIDATE",
                    "sip_outcome": "NEGATIVE_RESPONSE_OBSERVED",
                    "authentication_evidence_status": "CHALLENGE_WITHOUT_OBSERVED_RETRY",
                    "challenge_retry_association": {
                        "status": "CHALLENGE_WITHOUT_OBSERVED_RETRY"
                    },
                    "challenge_event_references": ["sip-event:cap.pcapng:2.1"],
                    "retry_event_references": [],
                    "final_response_event_references": ["sip-event:cap.pcapng:2.1"],
                    "missing_evidence": [],
                    "conflict_findings": [],
                }
            ]
        }
        summary = MODULE._ims_registration_evidence(document)
        self.assertEqual(summary["challenge_without_retry_count"], 1)
        self.assertEqual(summary["terminal_rejection_count"], 1)
        self.assertEqual(summary["negative_response_count"], 1)
        self.assertEqual(summary["success_response_count"], 0)


if __name__ == "__main__":
    unittest.main()
