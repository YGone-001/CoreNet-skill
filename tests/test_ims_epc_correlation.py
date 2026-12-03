"""Behavior tests for the IMS-EPC cross-layer evidence producer."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import ims_epc_correlation as correlation  # noqa: E402


def load_corenet_analyze():
    """Load the hyphenated CLI module without changing its on-disk name."""
    spec = importlib.util.spec_from_file_location(
        "corenet_analyze", SCRIPTS / "corenet-analyze.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["corenet_analyze"] = module
    spec.loader.exec_module(module)
    return module

CAPTURE = "cross-layer.pcap"
SHA = "a" * 64


def endpoint(name: str) -> str:
    return "endpoint-hmac-sha256:v1:" + hashlib.sha256(name.encode("utf-8")).hexdigest()


REMOTE = endpoint("remote")
LOCAL = endpoint("local")
RULE = "rule-hmac-sha256:v1:" + "1" * 64
RULE_TWO = "rule-hmac-sha256:v1:" + "2" * 64
TX = "epc-db-tx:%s:gtpv2-create-bearer-110-1-ebi-0-6" % CAPTURE
ITEM = "epc-db-item:%s:request:110:0:0" % TX
GEN = "epc-bearer-generation-0001"


def provenance() -> dict:
    return {"capture_files": [CAPTURE], "capture_sha256": SHA}


def gx_document(
    *,
    rule_reference: str = RULE,
    flow_direction: str = "UPLINK",
    extra_uplink: bool = False,
) -> dict:
    flows = [
        {
            "flow_reference": f"gx-rule-flow:{CAPTURE}:100.1:install.1.1.1",
            "direction": "DOWNLINK",
            "protocol": 17,
            "action": "permit",
            "source_endpoint_reference": REMOTE,
            "destination_endpoint_reference": LOCAL,
            "endpoint_reference_status": "ESTABLISHED",
            "flow_description_status": "DECODED",
            "source_event_reference": f"diameter-event:{CAPTURE}:100.1",
        },
        {
            "flow_reference": f"gx-rule-flow:{CAPTURE}:100.1:install.1.1.2",
            "direction": flow_direction,
            "protocol": 17,
            "action": "permit",
            "source_endpoint_reference": REMOTE,
            "destination_endpoint_reference": LOCAL,
            "endpoint_reference_status": "ESTABLISHED",
            "flow_description_status": "DECODED",
            "source_event_reference": f"diameter-event:{CAPTURE}:100.1",
        },
    ]
    if extra_uplink:
        flows.append(
            {
                "flow_reference": f"gx-rule-flow:{CAPTURE}:100.1:install.1.1.3",
                "direction": "UPLINK",
                "protocol": 17,
                "action": "permit",
                "source_endpoint_reference": REMOTE,
                "destination_endpoint_reference": LOCAL,
                "endpoint_reference_status": "ESTABLISHED",
                "flow_description_status": "DECODED",
                "source_event_reference": f"diameter-event:{CAPTURE}:100.1",
            }
        )
    return {
        "analysis_name": "diameter-gx",
        "analysis_version": "1.0.0",
        "input_provenance": provenance(),
        "sessions": [
            {
                "session_reference": f"gx-session:{CAPTURE}:1",
                "identity_status": "ESTABLISHED",
                "lifecycle_status": "INITIAL_AND_TERMINATION_OBSERVED",
                "first_frame": 100,
                "last_frame": 200,
            }
        ],
        "rule_inventory": {
            "rules": [
                {
                    "rule_reference": rule_reference,
                    "rule_origin": "DYNAMIC",
                    "install_frames": [100],
                    "remove_frames": [200],
                    "enforcement_status": "RULE_ENFORCEMENT_NOT_PROVEN",
                    "resource_release_status": "RESOURCE_RELEASE_NOT_PROVEN",
                    "session_references": [f"gx-session:{CAPTURE}:1"],
                }
            ]
        },
        "flow_inventory": {"flows": flows},
        "qos_inventory": {
            "qos_observations": [
                {
                    "rule_reference": rule_reference,
                    "qos_class_identifier": {"code": 1},
                    "guaranteed_bitrate_ul": 82000,
                    "guaranteed_bitrate_dl": 82000,
                }
            ]
        },
        "observations": [],
    }


def rx_document(*, direction: str = "out", capture: str = CAPTURE) -> dict:
    return {
        "analysis_name": "diameter-ims-rx",
        "analysis_version": "1.0.0",
        "input_provenance": {
            "capture_files": [capture],
            "capture_sha256": SHA if capture == CAPTURE else "b" * 64,
        },
        "observations": [{"observation_reference": f"diameter-rx:{CAPTURE}:90.1"}],
        "flow_inventory": {
            "endpoint_key_status": "PROVIDED",
            "flows": [
                {
                    "flow_reference": f"diameter-rx-flow:{CAPTURE}:90.1:1.1.1",
                    "direction": direction,
                    "protocol": 17,
                    "media_component_number": 1,
                    "flow_number": 1,
                    "source_endpoint_reference": REMOTE,
                    "destination_endpoint_reference": LOCAL,
                    "endpoint_reference_status": "ESTABLISHED",
                    "source_event_reference": f"diameter-event:{CAPTURE}:90.1",
                }
            ],
        },
    }


def sdp_document() -> dict:
    return {
        "analysis_name": "sdp-rtp",
        "analysis_version": "1.0.0",
        "input_provenance": provenance(),
        "messages": [
            {
                "frame_number": 80,
                "media_sections": [
                    {
                        "index": 0,
                        "media_type": "audio",
                        "direction": "sendrecv",
                        "protocol": "RTP/AVP",
                        "transport_endpoint": {
                            "endpoint_reference": LOCAL,
                            "endpoint_status": "ESTABLISHED",
                        },
                    }
                ],
            }
        ],
    }


def tft_filter(
    direction: str = "DOWNLINK",
    *,
    local: str = LOCAL,
    remote: str = REMOTE,
    status: str = "SUPPORTED",
) -> dict:
    return {
        "packet_filter_index": 0,
        "identifier": 1,
        "precedence": 0,
        "direction": direction,
        "direction_code": 1 if direction == "DOWNLINK" else 2,
        "protocol": 17,
        "filter_status": status,
        "local_endpoint_reference": local,
        "remote_endpoint_reference": remote,
        "endpoint_reference_status": "ESTABLISHED",
        "raw_values_published": False,
    }


def dedicated_bearer_document(
    *,
    filters: list[dict] | None = None,
    top_ebi: bool = True,
    qci: int = 1,
    gbr: int = 82,
) -> dict:
    return {
        "analysis_name": "epc-dedicated-bearer-control",
        "analysis_version": "1.0.0",
        "input_provenance": provenance(),
        "control_transactions": [
            {
                "transaction_reference": TX,
                "procedure_family": "create-bearer",
                "request": {"frame_number": 110, "message_type": "Create Bearer Request"},
                "response": {"frame_number": 120, "message_type": "Create Bearer Response"},
                "transaction_outcome": "CONTROL_OUTCOME_UNRESOLVED",
                "message_outcome": {"status": "MESSAGE_OUTCOME_UNRESOLVED"},
                "request_top_level_ebi_references": (
                    [f"epc-db-top-ebi:{CAPTURE}:110:6"] if top_ebi else []
                ),
            }
        ],
        "bearer_item_observations": [
            {
                "item_reference": ITEM,
                "transaction_reference": TX,
                "procedure_family": "create-bearer",
                "side": "REQUEST",
                "frame_number": 110,
                "ebi": 0,
                "ebi_status": "INVALID",
                "qos": {
                    "qci": qci,
                    "gbr_uplink_kbps": gbr,
                    "gbr_downlink_kbps": gbr,
                },
                "tft": {
                    "present": True,
                    "filters": filters
                    if filters is not None
                    else [tft_filter("DOWNLINK"), tft_filter("UPLINK")],
                },
                "item_outcome": "ITEM_REQUEST_EVIDENCE_ONLY",
            }
        ],
    }


def attribution_document(*, links: list[str] | None = None) -> dict:
    return {
        "input_provenance": provenance(),
        "attribution_entries": [
            {
                "entry_reference": f"epc-db-attribution:{CAPTURE}:1",
                "control_transaction_reference": TX,
                "control_outcome": "MESSAGE_OUTCOME_UNRESOLVED",
                "request_frame": 110,
                "response_frame": 120,
                "control_session": {
                    "status": "ESTABLISHED_BY_EVIDENCE",
                    "session_context_reference": f"epc-session-context:{CAPTURE}:1",
                },
                "nas_access": {"status": "NOT_OBSERVED"},
                "s1ap_access": {"status": "NOT_OBSERVED"},
                "established_links": (
                    links
                    if links is not None
                    else ["CONTROL_TO_SESSION", "CONTROL_TO_ERAB", "NAS_TO_S1AP"]
                ),
            }
        ],
    }


def lifecycle_document(*, duplicate_generation: bool = False) -> dict:
    subjects = [
        {
            "generation_reference": GEN,
            "generation_state": "OPEN_AT_CAPTURE_END",
            "receiving_endpoint_role": "sgw_s1u",
            "receiving_endpoint_teid": 46564,
            "reviewed_interface_type": 1,
            "observation_window": {"start_frame": 120, "end_frame": 120},
            "evidence_refs": [
                {"frame_number": 120, "message_type": "Create Bearer Response"}
            ],
        }
    ]
    if duplicate_generation:
        subjects.append(
            {
                "generation_reference": "epc-bearer-generation-0002",
                "generation_state": "OPEN_AT_CAPTURE_END",
                "evidence_refs": [
                    {"frame_number": 120, "message_type": "Create Bearer Response"}
                ],
            }
        )
    return {
        "input_provenance": provenance(),
        "lifecycle_subjects": subjects,
        "generation_scoped_s1u_observations": [
            {
                "generation_reference": GEN,
                "source_stream_reference": "epc-s1u-stream-0000000001",
                "association_status": "SUPPORTED",
                "direction": "UPLINK",
                "first_observed_frame": 130,
                "last_observed_frame": 134,
            }
        ],
    }


def rtp_document() -> dict:
    return {
        "input_provenance": provenance(),
        "source_streams": [
            {
                "source_stream_reference": "rtp-source-stream:0001",
                "source_endpoint_references": [REMOTE],
                "destination_endpoint_references": [LOCAL],
                "rtp_packet_count": 10,
                "first_frame_number": 130,
                "last_frame_number": 140,
            }
        ],
    }


def diagnostics_document(*, ownership: str = "LOGICAL_CALL_MEDIA_OWNERSHIP_ESTABLISHED") -> dict:
    return {
        "capture": {"name": CAPTURE, "sha256": SHA},
        "logical_calls": [
            {
                "logical_call_reference": f"logical-call:{CAPTURE}:1",
                "ownership_status": ownership,
                "dialog_branch_references": [f"sip-dialog:{CAPTURE}:80.1"],
                "member_ims_attempt_references": [f"ims-session:{CAPTURE}:80.1"],
                "accepted_media_sections": [
                    {
                        "message_reference": f"sip-event:{CAPTURE}:80.1",
                        "media_index": 0,
                    }
                ],
            }
        ],
    }


def base_documents(**overrides) -> dict:
    documents = {
        "rx": rx_document(),
        "gx": gx_document(),
        "sdp": sdp_document(),
        "epc_dedicated_bearer": dedicated_bearer_document(),
        "epc_attribution": attribution_document(),
        "epc_lifecycle": lifecycle_document(),
        "rtp_stream": rtp_document(),
        "ims_call_diagnostics": diagnostics_document(),
    }
    documents.update(overrides)
    return documents


def build(documents: dict) -> dict:
    return correlation.build_analysis(
        documents, capture_name=CAPTURE, capture_sha256=SHA
    )


def family(document: dict, name: str) -> dict:
    return document["completeness"]["family_counts"][name]


def relationships(document: dict, relationship_type: str) -> list[dict]:
    return [
        item
        for item in document["relationships"]
        if item["relationship_type"] == relationship_type
    ]


class IdentityTests(unittest.TestCase):
    def test_compatible_capture_and_key_domain(self) -> None:
        document = build(base_documents())
        self.assertEqual(
            document["identity_domain"]["status"],
            "COMPATIBLE_CAPTURE_SCOPED_HMAC_SHA256_V1",
        )
        self.assertTrue(document["identity_domain"]["key_domain_observed"])

    def test_cross_capture_rx_is_rejected(self) -> None:
        document = build(base_documents(rx=rx_document(capture="other.pcap")))
        self.assertEqual(
            document["identity_domain"]["status"],
            "INCOMPATIBLE_SOURCE_CAPTURE_OR_KEY_DOMAIN",
        )
        statuses = {
            item["status"] for item in relationships(document, "RX_MEDIA_FLOW_TO_GX_PCC_FLOW")
        }
        self.assertEqual(statuses, {"INVALID_SOURCE"})
        self.assertEqual(family(document, "RX_MEDIA_FLOW_TO_GX_PCC_FLOW")["established"], 0)

    def test_cross_capture_gx_is_rejected(self) -> None:
        gx = gx_document()
        gx["input_provenance"] = {
            "capture_files": ["other.pcap"],
            "capture_sha256": "e" * 64,
        }
        document = build(base_documents(gx=gx))
        self.assertEqual(
            relationships(document, "EPS_BEARER_TO_GX_PCC_RULE")[0]["status"],
            "INVALID_SOURCE",
        )
        self.assertEqual(
            family(document, "EPS_BEARER_TO_GX_PCC_RULE")["established"], 0
        )

    def test_missing_endpoint_references_are_insufficient(self) -> None:
        rx = rx_document()
        flow = rx["flow_inventory"]["flows"][0]
        flow["source_endpoint_reference"] = None
        flow["destination_endpoint_reference"] = None
        document = build(base_documents(rx=rx))
        self.assertEqual(
            relationships(document, "RX_MEDIA_FLOW_TO_GX_PCC_FLOW")[0]["status"],
            "INSUFFICIENT_EVIDENCE",
        )


class RxGxTests(unittest.TestCase):
    def test_direction_compatible_exact_pair_established(self) -> None:
        document = build(base_documents())
        rel = relationships(document, "RX_MEDIA_FLOW_TO_GX_PCC_FLOW")[0]
        self.assertEqual(rel["status"], "ESTABLISHED")
        self.assertTrue(rel["proof_dimensions"]["flow_compatibility_only"])
        self.assertIn("RX_REQUEST_CAUSED_PCC_RULE", rel["unsupported_conclusions"])
        self.assertEqual(rel["causal_attribution"], "NOT_ESTABLISHED")

    def test_direction_not_proven_stays_candidate(self) -> None:
        gx = gx_document(flow_direction="UPLINK")
        gx["flow_inventory"]["flows"] = [gx["flow_inventory"]["flows"][1]]
        document = build(base_documents(rx=rx_document(direction="out"), gx=gx))
        self.assertEqual(
            relationships(document, "RX_MEDIA_FLOW_TO_GX_PCC_FLOW")[0]["status"],
            "CANDIDATE",
        )

    def test_multiple_direction_candidates_are_ambiguous(self) -> None:
        document = build(
            base_documents(
                rx=rx_document(direction="in"), gx=gx_document(extra_uplink=True)
            )
        )
        self.assertEqual(
            relationships(document, "RX_MEDIA_FLOW_TO_GX_PCC_FLOW")[0]["status"],
            "AMBIGUOUS",
        )

    def test_no_paired_flow_is_not_observed(self) -> None:
        gx = gx_document()
        gx["flow_inventory"]["flows"] = []
        document = build(base_documents(gx=gx))
        self.assertEqual(
            relationships(document, "RX_MEDIA_FLOW_TO_GX_PCC_FLOW")[0]["status"],
            "NOT_OBSERVED",
        )


class GxBearerTests(unittest.TestCase):
    def test_tft_qos_and_scoped_ebi_establish_association(self) -> None:
        document = build(base_documents())
        rel = relationships(document, "EPS_BEARER_TO_GX_PCC_RULE")[0]
        self.assertEqual(rel["status"], "ESTABLISHED")
        self.assertEqual(rel["proof_dimensions"]["matched_filter_count"], 2)
        self.assertTrue(rel["proof_dimensions"]["scoped_bearer_identity"])
        self.assertIn("PCC_RULE_ENFORCEMENT", rel["unsupported_conclusions"])

    def test_missing_bearer_identity_stays_candidate(self) -> None:
        document = build(
            base_documents(epc_dedicated_bearer=dedicated_bearer_document(top_ebi=False))
        )
        self.assertEqual(
            relationships(document, "EPS_BEARER_TO_GX_PCC_RULE")[0]["status"],
            "CANDIDATE",
        )

    def test_qos_mismatch_stays_candidate(self) -> None:
        document = build(
            base_documents(epc_dedicated_bearer=dedicated_bearer_document(gbr=64))
        )
        self.assertEqual(
            relationships(document, "EPS_BEARER_TO_GX_PCC_RULE")[0]["status"],
            "CANDIDATE",
        )

    def test_tft_mismatch_is_not_observed(self) -> None:
        filters = [
            tft_filter("DOWNLINK", local=endpoint("other-local")),
            tft_filter("UPLINK", local=endpoint("other-local")),
        ]
        document = build(
            base_documents(epc_dedicated_bearer=dedicated_bearer_document(filters=filters))
        )
        self.assertEqual(
            relationships(document, "EPS_BEARER_TO_GX_PCC_RULE")[0]["status"],
            "NOT_OBSERVED",
        )

    def test_unsupported_tft_filter_never_matches(self) -> None:
        filters = [tft_filter("DOWNLINK", status="UNSUPPORTED_COMPONENT")]
        document = build(
            base_documents(epc_dedicated_bearer=dedicated_bearer_document(filters=filters))
        )
        self.assertEqual(relationships(document, "EPS_BEARER_TO_GX_PCC_RULE"), [])

    def test_multiple_rule_candidates_are_ambiguous(self) -> None:
        gx = gx_document()
        duplicate = json.loads(json.dumps(gx["rule_inventory"]["rules"][0]))
        duplicate["rule_reference"] = RULE_TWO
        gx["rule_inventory"]["rules"].append(duplicate)
        gx["qos_inventory"]["qos_observations"].append(
            {
                "rule_reference": RULE_TWO,
                "qos_class_identifier": {"code": 1},
                "guaranteed_bitrate_ul": 82000,
                "guaranteed_bitrate_dl": 82000,
            }
        )
        document = build(base_documents(gx=gx))
        self.assertEqual(
            relationships(document, "EPS_BEARER_TO_GX_PCC_RULE")[0]["status"],
            "AMBIGUOUS",
        )


class AccessAndTunnelTests(unittest.TestCase):
    def test_attribution_links_are_consumed_not_rebuilt(self) -> None:
        document = build(base_documents())
        self.assertEqual(
            family(document, "BEARER_ACCESS_ATTRIBUTION")["established"], 3
        )
        self.assertEqual(
            relationships(document, "EPS_BEARER_TO_ERAB")[0]["status"], "ESTABLISHED"
        )
        self.assertEqual(
            relationships(document, "ERAB_TO_NAS_EPS_BEARER")[0]["status"], "ESTABLISHED"
        )
        document = build(base_documents(epc_attribution=attribution_document(links=[])))
        self.assertEqual(
            family(document, "BEARER_ACCESS_ATTRIBUTION")["established"], 1
        )
        self.assertEqual(
            relationships(document, "EPS_BEARER_TO_ERAB")[0]["status"], "NOT_OBSERVED"
        )
        self.assertEqual(
            relationships(document, "ERAB_TO_NAS_EPS_BEARER")[0]["status"],
            "NOT_OBSERVED",
        )

    def test_shared_transaction_frame_links_generation(self) -> None:
        document = build(base_documents())
        rel = relationships(document, "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION")[0]
        self.assertEqual(rel["status"], "ESTABLISHED")
        self.assertEqual(rel["target_entity_reference"], GEN)

    def test_multiple_generations_are_ambiguous(self) -> None:
        document = build(
            base_documents(epc_lifecycle=lifecycle_document(duplicate_generation=True))
        )
        self.assertEqual(
            relationships(document, "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION")[0]["status"],
            "AMBIGUOUS",
        )

    def test_tunnel_to_rtp_never_infers_delivery(self) -> None:
        document = build(base_documents())
        rel = relationships(document, "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM")[0]
        self.assertEqual(rel["status"], "INSUFFICIENT_EVIDENCE")
        self.assertIn("RTP_DELIVERY", rel["unsupported_conclusions"])
        self.assertIn("RTP_DELIVERY", document["not_confirmed"])


class CallMediaGraphTests(unittest.TestCase):
    def test_accepted_media_section_is_established(self) -> None:
        document = build(base_documents())
        rel = relationships(document, "IMS_LOGICAL_CALL_TO_SDP_MEDIA")[0]
        self.assertEqual(rel["status"], "ESTABLISHED")
        self.assertEqual(rel["target_entity_reference"], f"sdp-media:{CAPTURE}:80.0")

    def test_unproven_call_media_ownership_stays_candidate(self) -> None:
        document = build(
            base_documents(
                ims_call_diagnostics=diagnostics_document(ownership="NOT_ESTABLISHED")
            )
        )
        self.assertEqual(
            relationships(document, "IMS_LOGICAL_CALL_TO_SDP_MEDIA")[0]["status"],
            "CANDIDATE",
        )

    def test_no_transitive_call_to_bearer_ownership(self) -> None:
        document = build(base_documents())
        types = {item["relationship_type"] for item in document["relationships"]}
        self.assertNotIn("IMS_LOGICAL_CALL_TO_GX_PCC_RULE", types)
        self.assertNotIn("IMS_LOGICAL_CALL_TO_EPS_BEARER", types)
        self.assertIn("IMS_CALL_SUCCESS", document["not_confirmed"])

    def test_established_relationships_have_source_frames(self) -> None:
        document = build(base_documents())
        for item in document["relationships"]:
            if item["status"] == "ESTABLISHED":
                self.assertTrue(item["source_frames"], item["relationship_reference"])


class EndpointContractTests(unittest.TestCase):
    def test_tft_endpoint_contract_matches_sdp_rtp_helper(self) -> None:
        sdp_scripts = (
            Path(__file__).resolve().parents[1]
            / "skills"
            / "protocol"
            / "sdp-rtp"
            / "scripts"
        )
        gtpv2_scripts = (
            Path(__file__).resolve().parents[1]
            / "skills"
            / "protocol"
            / "gtpv2"
            / "scripts"
        )
        sys.path.insert(0, str(sdp_scripts))
        sys.path.insert(0, str(gtpv2_scripts))
        import endpoint_reference as sdp_helper  # noqa: PLC0415
        import gtpv2_model  # noqa: PLC0415

        key = bytes(range(32))
        self.assertEqual(
            gtpv2_model.endpoint_reference(key, SHA, "10.0.0.5", 40006),
            sdp_helper.endpoint_reference(key, SHA, "10.0.0.5", 40006, "UDP"),
        )


class ConservationAndPrivacyTests(unittest.TestCase):
    def test_conservation_and_determinism(self) -> None:
        first = build(base_documents())
        second = build(base_documents())
        self.assertTrue(first["completeness"]["conservation"])
        self.assertEqual(
            first["completeness"]["relationship_produced_count"],
            first["completeness"]["relationship_published_count"]
            + first["completeness"]["relationship_omitted_count"],
        )
        self.assertEqual(
            json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True)
        )

    def test_no_raw_endpoint_or_identity_published(self) -> None:
        document = build(base_documents())
        serialized = json.dumps(document, sort_keys=True)
        for raw in (
            "10.0.0.1",
            "172.19.104.199",
            "RAW-SESSION-ID",
            "permit out 17",
            "ims-audio",
            "460020000000001",
        ):
            self.assertNotIn(raw, serialized)
        self.assertNotIn('"local_port"', serialized)
        self.assertNotIn('"remote_port"', serialized)
        self.assertFalse(document["privacy"]["raw_endpoints_published"])
        self.assertFalse(document["privacy"]["raw_identities_published"])
        self.assertEqual(document["identity_domain"]["cross_capture_linkage"], "PROHIBITED")

    def test_boundaries_distinguish_negative_and_missing(self) -> None:
        document = build(base_documents())
        names = {item["boundary_name"] for item in document["boundaries"]}
        self.assertIn("PCC_POLICY", names)
        self.assertIn("EPC_BEARER_PROCEDURE", names)
        self.assertIn("MEDIA_OBSERVATION", names)
        media = next(
            item for item in document["boundaries"] if item["boundary_name"] == "MEDIA_OBSERVATION"
        )
        self.assertIn("RTP_DELIVERY", media["unsupported_conclusions"])


class IntegrationTests(unittest.TestCase):
    def test_single_gx_invocation_and_artifact_publication(self) -> None:
        corenet_analyze = load_corenet_analyze()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()
            epc_run = work / "epc" / "runs" / "run-1"
            epc_run.mkdir(parents=True)
            ims_run = work / "ims" / "runs" / "run-2"
            media = ims_run / "media"
            media.mkdir(parents=True)
            paths = {
                epc_run / "diameter-gx-analysis.json": gx_document(),
                epc_run / "epc-dedicated-bearer-control-analysis.json": dedicated_bearer_document(),
                epc_run / "epc-dedicated-bearer-attribution-analysis.json": attribution_document(),
                epc_run / "epc-bearer-lifecycle-analysis.json": lifecycle_document(),
                ims_run / "diameter-ims-rx-analysis.json": rx_document(),
                ims_run / "sip-dialogs.json": {"input_provenance": provenance()},
                media / "sdp-analysis.json": sdp_document(),
                media / "ims-call-diagnostics.json": diagnostics_document(),
            }
            for path, content in paths.items():
                path.write_text(json.dumps(content), encoding="utf-8")
            capture = root / CAPTURE
            capture.write_bytes(b"capture")
            summary = corenet_analyze._execute_ims_epc_correlation(
                capture,
                SHA,
                work,
                epc_sources={"run_dir": str(epc_run)},
                ims_run_dir=str(ims_run),
                gx_artifact_path=epc_run / "diameter-gx-analysis.json",
                force=True,
            )
            self.assertEqual(summary["analysis_status"], "COMPLETED")
            self.assertEqual(summary["producer_invocations"].get("gx"), 1)
            self.assertEqual(
                sum(1 for key in summary["producer_invocations"] if key == "gx"), 1
            )
            artifact = Path(summary["artifact_path"])
            self.assertTrue(artifact.is_file())
            published = json.loads(artifact.read_text(encoding="utf-8"))
            self.assertEqual(published["analysis_name"], "ims-epc-correlation")
            self.assertTrue(published["completeness"]["conservation"])

    def test_parser_exposes_no_redundant_cross_layer_mode(self) -> None:
        corenet_analyze = load_corenet_analyze()

        parser = corenet_analyze.build_parser()
        options = {action.dest for action in parser._actions}
        self.assertIn("review_pack", options)
        self.assertNotIn("cross_layer", options)


if __name__ == "__main__":
    unittest.main()
