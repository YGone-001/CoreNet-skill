"""Tests for the bounded IMS-EPC cross-layer evidence producer.

The suite covers scoped identity, claim-aware traversal, missing-versus-negative
semantics, bilateral source provenance, privacy, and the positive tunnel path.
"""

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
S1U_STREAM = "epc-s1u-stream-0000000001"


def provenance() -> dict:
    return {"capture_files": [CAPTURE], "capture_sha256": SHA}


def gx_flow(
    index: int,
    direction: str,
    *,
    policy_context: str | None = None,
) -> dict:
    return {
        "flow_reference": f"gx-rule-flow:{CAPTURE}:100.1:install.1.1.{index}",
        "direction": direction,
        "protocol": 17,
        "action": "permit",
        "source_endpoint_reference": REMOTE,
        "destination_endpoint_reference": LOCAL,
        "endpoint_reference_status": "ESTABLISHED",
        "flow_description_status": "DECODED",
        "source_event_reference": f"diameter-event:{CAPTURE}:100.1",
        "policy_context_reference": policy_context,
    }


def gx_document(
    *,
    rule_reference: str = RULE,
    flow_direction: str = "UPLINK",
    extra_uplink: bool = False,
    policy_context: str | None = None,
) -> dict:
    flows = [gx_flow(1, "DOWNLINK", policy_context=policy_context)]
    flows.append(gx_flow(2, flow_direction, policy_context=policy_context))
    if extra_uplink:
        flows.append(gx_flow(3, "UPLINK", policy_context=policy_context))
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


def rx_document(
    *,
    direction: str = "out",
    capture: str = CAPTURE,
    policy_context: str | None = None,
    observations: list[dict] | None = None,
) -> dict:
    return {
        "analysis_name": "diameter-ims-rx",
        "analysis_version": "1.0.0",
        "input_provenance": {
            "capture_files": [capture],
            "capture_sha256": SHA if capture == CAPTURE else "b" * 64,
        },
        "observations": observations
        if observations is not None
        else [{"observation_reference": f"diameter-rx:{CAPTURE}:90.1"}],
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
                    "policy_context_reference": policy_context,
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


def bearer_item(
    *,
    item_reference: str = ITEM,
    transaction_reference: str = TX,
    side: str = "REQUEST",
    frame_number: int = 110,
    ebi: int = 0,
    ebi_valid: bool = False,
    filters: list[dict] | None = None,
    f_teids: list[dict] | None = None,
) -> dict:
    return {
        "item_reference": item_reference,
        "transaction_reference": transaction_reference,
        "procedure_family": "create-bearer",
        "side": side,
        "frame_number": frame_number,
        "ebi": ebi,
        "ebi_status": "VALID" if ebi_valid else "INVALID",
        "ebi_valid": ebi_valid,
        "qos": {"qci": 1, "gbr_uplink_kbps": 82, "gbr_downlink_kbps": 82},
        "tft": {
            "present": filters is not None,
            "filters": filters
            if filters is not None
            else [tft_filter("DOWNLINK"), tft_filter("UPLINK")],
        },
        "f_teids": f_teids or [],
        "item_outcome": "ITEM_REQUEST_EVIDENCE_ONLY",
    }


def dedicated_bearer_document(
    *,
    filters: list[dict] | None = None,
    top_ebi: int | None = 6,
    qci: int = 1,
    gbr: int = 82,
    accepted: bool = False,
    ebi: int = 0,
    ebi_valid: bool = False,
    include_response_item: bool = False,
    item_overrides: list[dict] | None = None,
    transaction_overrides: list[dict] | None = None,
) -> dict:
    if accepted:
        transaction_outcome = "CONTROL_ACCEPTED_OBSERVED"
        message_status = "MESSAGE_ACCEPTED_OBSERVED"
    else:
        transaction_outcome = "CONTROL_OUTCOME_UNRESOLVED"
        message_status = "MESSAGE_OUTCOME_UNRESOLVED"
    transaction = {
        "transaction_reference": TX,
        "procedure_family": "create-bearer",
        "request": {"frame_number": 110, "message_type": "Create Bearer Request"},
        "response": {"frame_number": 120, "message_type": "Create Bearer Response"},
        "transaction_outcome": transaction_outcome,
        "message_outcome": {"status": message_status},
        "request_top_level_ebi_references": (
            [f"epc-db-top-ebi:{CAPTURE}:110:{top_ebi}"] if top_ebi is not None else []
        ),
    }
    if transaction_overrides:
        transaction.update(transaction_overrides)
    items = [
        bearer_item(
            ebi=ebi,
            ebi_valid=ebi_valid,
            filters=filters,
        )
    ]
    if item_overrides is not None:
        items = item_overrides
    if include_response_item:
        items.append(
            bearer_item(
                item_reference=f"epc-db-item:{TX}:response:120:0:0",
                side="RESPONSE",
                frame_number=120,
                ebi=ebi,
                ebi_valid=ebi_valid,
                filters=[],
                f_teids=[{"interface_type": 1, "teid": 46564}],
            )
        )
    for item in items:
        item.setdefault("qos", {})["qci"] = qci
        item["qos"]["gbr_uplink_kbps"] = gbr
        item["qos"]["gbr_downlink_kbps"] = gbr
    return {
        "analysis_name": "epc-dedicated-bearer-control",
        "analysis_version": "1.0.0",
        "input_provenance": provenance(),
        "control_transactions": [transaction],
        "bearer_item_observations": items,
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


def lifecycle_document(
    *,
    duplicate_generation: bool = False,
    scoped_s1u: bool = True,
) -> dict:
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
                "receiving_endpoint_teid": 46564,
                "evidence_refs": [
                    {"frame_number": 120, "message_type": "Create Bearer Response"}
                ],
            }
        )
    document = {
        "input_provenance": provenance(),
        "lifecycle_subjects": subjects,
    }
    if scoped_s1u:
        document["generation_scoped_s1u_observations"] = [
            {
                "generation_reference": GEN,
                "source_stream_reference": S1U_STREAM,
                "association_status": "SUPPORTED",
                "direction": "UPLINK",
                "first_observed_frame": 130,
                "last_observed_frame": 134,
            }
        ]
    return document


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


def s1u_document() -> dict:
    return {
        "input_provenance": provenance(),
        "stream_observations": [
            {
                "stream_reference": S1U_STREAM,
                "outer_source": "10.0.0.40",
                "outer_destination": "10.0.0.50",
                "teid": 46564,
                "direction": "UPLINK",
            }
        ],
    }


def gtpu_streams_document(*, inner_remote: str = REMOTE, inner_local: str = LOCAL) -> dict:
    return {
        "capture_file": CAPTURE,
        "streams": [
            {
                "outer_source": "10.0.0.40",
                "outer_destination": "10.0.0.50",
                "teid": 46564,
                "tunnel_path_reference": "gtpu-path-hmac-sha256:v1:" + "9" * 64,
                "inner_flow_projection_status": "ESTABLISHED",
                "inner_flow_observations": [
                    {
                        "protocol": 17,
                        "observation_count": 4,
                        "first_frame": 131,
                        "last_frame": 133,
                        "source_endpoint_reference": inner_remote,
                        "destination_endpoint_reference": inner_local,
                        "endpoint_reference_status": "ESTABLISHED",
                        "raw_values_published": False,
                    }
                ],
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


def singular(document: dict, relationship_type: str) -> dict:
    items = relationships(document, relationship_type)
    assert len(items) == 1, (relationship_type, len(items))
    return items[0]


def boundary(document: dict, name: str) -> dict:
    return next(
        item for item in document["boundaries"] if item["boundary_name"] == name
    )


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
            item["status"]
            for item in relationships(
                document, "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY"
            )
        }
        self.assertEqual(statuses, {"INVALID_SOURCE"})
        self.assertEqual(
            family(document, "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY")["established"], 0
        )

    def test_cross_capture_gx_is_rejected(self) -> None:
        gx = gx_document()
        gx["input_provenance"] = {
            "capture_files": ["other.pcap"],
            "capture_sha256": "e" * 64,
        }
        document = build(base_documents(gx=gx))
        self.assertEqual(
            singular(document, "PCC_RULE_TO_BEARER_PROCEDURE_ITEM")["status"],
            "INVALID_SOURCE",
        )
        self.assertEqual(
            family(document, "PCC_RULE_TO_BEARER_PROCEDURE_ITEM")["established"], 0
        )

    def test_missing_endpoint_references_are_insufficient(self) -> None:
        rx = rx_document()
        flow = rx["flow_inventory"]["flows"][0]
        flow["source_endpoint_reference"] = None
        flow["destination_endpoint_reference"] = None
        document = build(base_documents(rx=rx))
        self.assertEqual(
            singular(document, "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY")["status"],
            "INSUFFICIENT_EVIDENCE",
        )


class RxGxTests(unittest.TestCase):
    def test_direction_compatible_pair_establishes_compatibility_only(self) -> None:
        document = build(base_documents())
        rel = singular(document, "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY")
        self.assertEqual(rel["status"], "ESTABLISHED")
        self.assertEqual(rel["relationship_scope"], "FLOW_COMPATIBILITY")
        self.assertTrue(rel["proof_dimensions"]["flow_compatibility_only"])
        self.assertIn("RX_REQUEST_CAUSED_PCC_RULE", rel["unsupported_conclusions"])
        self.assertEqual(rel["causal_attribution"], "NOT_ESTABLISHED")

    def test_endpoint_pair_alone_is_not_shared_policy_context(self) -> None:
        document = build(base_documents())
        context = singular(document, "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT")
        self.assertEqual(context["status"], "CANDIDATE")
        self.assertEqual(context["rejection_reason"], "NO_SHARED_POLICY_CONTEXT_BRIDGE")
        ownership = singular(document, "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP")
        self.assertEqual(ownership["status"], "NOT_OBSERVED")

    def test_explicit_shared_context_and_unique_rule_establish_ownership(self) -> None:
        document = build(
            base_documents(
                rx=rx_document(policy_context="policy-context:1"),
                gx=gx_document(policy_context="policy-context:1"),
            )
        )
        self.assertEqual(
            singular(document, "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT")["status"],
            "ESTABLISHED",
        )
        ownership = singular(document, "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP")
        self.assertEqual(ownership["status"], "ESTABLISHED")
        self.assertEqual(ownership["target_entity_reference"], RULE)
        self.assertEqual(ownership["causal_attribution"], "NOT_ESTABLISHED")

    def test_direction_not_proven_stays_candidate(self) -> None:
        gx = gx_document(flow_direction="UPLINK")
        gx["flow_inventory"]["flows"] = [gx["flow_inventory"]["flows"][1]]
        document = build(base_documents(rx=rx_document(direction="out"), gx=gx))
        self.assertEqual(
            singular(document, "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY")["status"],
            "CANDIDATE",
        )

    def test_multiple_direction_candidates_are_ambiguous(self) -> None:
        document = build(
            base_documents(
                rx=rx_document(direction="in"), gx=gx_document(extra_uplink=True)
            )
        )
        self.assertEqual(
            singular(document, "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY")["status"],
            "AMBIGUOUS",
        )

    def test_no_paired_flow_is_not_observed(self) -> None:
        gx = gx_document()
        gx["flow_inventory"]["flows"] = []
        document = build(base_documents(gx=gx))
        self.assertEqual(
            singular(document, "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY")["status"],
            "NOT_OBSERVED",
        )


class GxBearerTests(unittest.TestCase):
    def test_tft_correspondence_establishes_procedure_item_only(self) -> None:
        document = build(base_documents())
        procedure = singular(document, "PCC_RULE_TO_BEARER_PROCEDURE_ITEM")
        self.assertEqual(procedure["status"], "ESTABLISHED")
        self.assertEqual(procedure["relationship_scope"], "BEARER_PROCEDURE_ITEM")
        self.assertEqual(procedure["proof_dimensions"]["matched_filter_count"], 2)
        self.assertFalse(procedure["proof_dimensions"]["bearer_identity_claimed"])
        self.assertIn("DEDICATED_BEARER_IDENTITY", procedure["unsupported_conclusions"])

    def test_linked_ebi_is_not_an_assigned_dedicated_bearer_identity(self) -> None:
        document = build(base_documents())
        pdn = singular(document, "PCC_RULE_TO_PDN_CONTEXT")
        self.assertEqual(pdn["status"], "CANDIDATE")
        self.assertEqual(pdn["relationship_scope"], "PDN_CONTEXT")
        self.assertEqual(pdn["proof_dimensions"]["linked_ebi"], 6)
        self.assertFalse(pdn["proof_dimensions"]["linked_ebi_is_dedicated_bearer_identity"])
        identity = singular(document, "PCC_RULE_TO_EPS_BEARER_IDENTITY")
        self.assertEqual(identity["status"], "NOT_OBSERVED")
        self.assertEqual(identity["rejection_reason"], "BEARER_CONTEXT_EBI_NOT_ASSIGNED")
        self.assertFalse(identity["proof_dimensions"]["linked_ebi_substituted"])
        self.assertEqual(identity["proof_dimensions"]["bearer_context_ebi"], 0)

    def test_invalid_ebi_is_never_a_bearer_identity(self) -> None:
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(ebi=0, ebi_valid=False)
            )
        )
        identity = singular(document, "PCC_RULE_TO_EPS_BEARER_IDENTITY")
        self.assertEqual(identity["status"], "NOT_OBSERVED")
        self.assertEqual(identity["proof_dimensions"]["bearer_context_ebi_valid"], False)

    def test_valid_assigned_ebi_establishes_capture_local_identity(self) -> None:
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(ebi=5, ebi_valid=True)
            )
        )
        identity = singular(document, "PCC_RULE_TO_EPS_BEARER_IDENTITY")
        self.assertEqual(identity["status"], "ESTABLISHED")
        self.assertEqual(identity["relationship_scope"], "EPS_BEARER_IDENTITY")
        self.assertEqual(identity["proof_dimensions"]["bearer_context_ebi"], 5)
        self.assertIn("GLOBALLY_UNIQUE_EBI", identity["unsupported_conclusions"])

    def test_accepted_response_with_generation_establishes_bearer_generation(self) -> None:
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(
                    accepted=True,
                    ebi=5,
                    ebi_valid=True,
                    include_response_item=True,
                )
            )
        )
        generation = singular(document, "PCC_RULE_TO_EPS_BEARER_GENERATION")
        self.assertEqual(generation["status"], "ESTABLISHED")
        self.assertEqual(generation["relationship_scope"], "EPS_BEARER_GENERATION")
        self.assertEqual(generation["target_entity_reference"], GEN)
        self.assertEqual(
            generation["proof_dimensions"]["accepted_s1u_teid_observed"], True
        )

    def test_rejected_transaction_never_establishes_generation(self) -> None:
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(
                    accepted=False,
                    ebi=5,
                    ebi_valid=True,
                    include_response_item=True,
                    transaction_overrides={
                        "transaction_outcome": "CONTROL_REJECTED_OBSERVED",
                        "message_outcome": {"status": "MESSAGE_REJECTED_OBSERVED"},
                    },
                )
            )
        )
        generation = singular(document, "PCC_RULE_TO_EPS_BEARER_GENERATION")
        self.assertEqual(generation["status"], "NOT_OBSERVED")
        self.assertEqual(generation["rejection_reason"], "BEARER_PROCEDURE_NOT_ACCEPTED")

    def test_missing_tft_correspondence_is_not_observed(self) -> None:
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(filters=[])
            )
        )
        self.assertEqual(relationships(document, "PCC_RULE_TO_BEARER_PROCEDURE_ITEM"), [])

    def test_tft_mismatch_is_not_observed(self) -> None:
        filters = [
            tft_filter("DOWNLINK", local=endpoint("other-local")),
            tft_filter("UPLINK", local=endpoint("other-local")),
        ]
        document = build(
            base_documents(epc_dedicated_bearer=dedicated_bearer_document(filters=filters))
        )
        self.assertEqual(
            singular(document, "PCC_RULE_TO_BEARER_PROCEDURE_ITEM")["status"],
            "NOT_OBSERVED",
        )

    def test_unsupported_tft_filter_never_matches(self) -> None:
        filters = [tft_filter("DOWNLINK", status="UNSUPPORTED_COMPONENT")]
        document = build(
            base_documents(epc_dedicated_bearer=dedicated_bearer_document(filters=filters))
        )
        self.assertEqual(relationships(document, "PCC_RULE_TO_BEARER_PROCEDURE_ITEM"), [])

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
            singular(document, "PCC_RULE_TO_BEARER_PROCEDURE_ITEM")["status"],
            "AMBIGUOUS",
        )

    def test_ebi_reuse_across_transactions_stays_capture_local(self) -> None:
        second_tx = f"epc-db-tx:{CAPTURE}:gtpv2-create-bearer-140-1-ebi-0-7"
        second_item = f"epc-db-item:{second_tx}:request:140:0:0"
        items = [
            bearer_item(ebi=5, ebi_valid=True),
            bearer_item(
                item_reference=second_item,
                transaction_reference=second_tx,
                frame_number=140,
                ebi=5,
                ebi_valid=True,
            ),
        ]
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(
                    ebi=5,
                    ebi_valid=True,
                    item_overrides=items,
                    transaction_overrides=None,
                )
            )
        )
        identities = relationships(document, "PCC_RULE_TO_EPS_BEARER_IDENTITY")
        self.assertEqual(len(identities), 2)
        self.assertTrue(
            all(item["proof_dimensions"]["identity_scope"] == "CAPTURE_LOCAL_TRANSACTION_AND_F_TEID" for item in identities)
        )
        self.assertEqual(
            len({item["target_entity_reference"] for item in identities}),
            2,
        )


class AccessAndTunnelTests(unittest.TestCase):
    def test_attribution_links_are_consumed_not_rebuilt(self) -> None:
        document = build(base_documents())
        self.assertEqual(
            family(document, "BEARER_ACCESS_ATTRIBUTION")["established"], 3
        )
        self.assertEqual(
            singular(document, "EPS_BEARER_TO_ERAB")["status"], "ESTABLISHED"
        )
        self.assertEqual(
            singular(document, "ERAB_TO_NAS_EPS_BEARER")["status"], "ESTABLISHED"
        )
        document = build(base_documents(epc_attribution=attribution_document(links=[])))
        self.assertEqual(
            family(document, "BEARER_ACCESS_ATTRIBUTION")["established"], 1
        )
        self.assertEqual(
            singular(document, "EPS_BEARER_TO_ERAB")["status"], "NOT_OBSERVED"
        )
        self.assertEqual(
            singular(document, "ERAB_TO_NAS_EPS_BEARER")["status"], "NOT_OBSERVED"
        )

    def test_unresolved_procedure_never_links_tunnel_generation(self) -> None:
        document = build(base_documents())
        rel = singular(document, "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION")
        self.assertEqual(rel["status"], "NOT_OBSERVED")
        self.assertEqual(rel["rejection_reason"], "BEARER_PROCEDURE_NOT_ACCEPTED")

    def test_accepted_procedure_links_generation_by_response_f_teid(self) -> None:
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(
                    accepted=True,
                    ebi=5,
                    ebi_valid=True,
                    include_response_item=True,
                )
            )
        )
        rel = singular(document, "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION")
        self.assertEqual(rel["status"], "ESTABLISHED")
        self.assertEqual(rel["relationship_scope"], "TUNNEL_GENERATION")
        self.assertEqual(rel["target_entity_reference"], GEN)
        self.assertEqual(rel["proof_dimensions"]["generation_identity_basis"], "ACCEPTED_RESPONSE_F_TEID_GENERATION")
        self.assertIn("TUNNEL_ESTABLISHED", rel["unsupported_conclusions"])

    def test_multiple_generations_are_ambiguous(self) -> None:
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(
                    accepted=True,
                    ebi=5,
                    ebi_valid=True,
                    include_response_item=True,
                ),
                epc_lifecycle=lifecycle_document(duplicate_generation=True),
            )
        )
        self.assertEqual(
            singular(document, "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION")["status"],
            "AMBIGUOUS",
        )

    def test_tunnel_to_rtp_requires_decoder_proven_inner_flow(self) -> None:
        document = build(base_documents())
        rel = singular(document, "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM")
        self.assertEqual(rel["status"], "NOT_OBSERVED")
        self.assertEqual(rel["rejection_reason"], "DECODER_PROVEN_INNER_FLOW_NOT_OBSERVED")
        self.assertIn("RTP_DELIVERY", rel["unsupported_conclusions"])
        self.assertIn("RTP_DELIVERY", document["not_confirmed"])

    def test_tunnel_to_rtp_positive_inner_flow_path(self) -> None:
        document = build(
            base_documents(
                epc_s1u=s1u_document(),
                gtpu_streams=gtpu_streams_document(),
            )
        )
        rel = singular(document, "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM")
        self.assertEqual(rel["status"], "ESTABLISHED")
        self.assertEqual(rel["relationship_scope"], "MEDIA_OBSERVATION")
        self.assertEqual(rel["target_entity_reference"], "rtp-source-stream:0001")
        self.assertTrue(rel["proof_dimensions"]["decoder_proven_inner_flow"])
        self.assertTrue(rel["proof_dimensions"]["temporal_compatibility"])
        self.assertTrue(rel["proof_dimensions"]["tunnel_path_reference"].startswith("gtpu-path-hmac-sha256:v1:"))
        self.assertIn("RTP_DELIVERY", rel["unsupported_conclusions"])

    def test_rtp_outside_proven_tunnel_is_not_observed(self) -> None:
        document = build(
            base_documents(
                epc_s1u=s1u_document(),
                gtpu_streams=gtpu_streams_document(
                    inner_remote=endpoint("other-remote"),
                    inner_local=endpoint("other-local"),
                ),
            )
        )
        rel = singular(document, "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM")
        self.assertEqual(rel["status"], "NOT_OBSERVED")
        self.assertEqual(rel["rejection_reason"], "RTP_OUTSIDE_PROVEN_TUNNEL")

    def test_multiple_rtp_streams_are_ambiguous(self) -> None:
        rtp = rtp_document()
        rtp["source_streams"].append(
            {
                "source_stream_reference": "rtp-source-stream:0002",
                "source_endpoint_references": [REMOTE],
                "destination_endpoint_references": [LOCAL],
                "rtp_packet_count": 3,
                "first_frame_number": 132,
                "last_frame_number": 139,
            }
        )
        document = build(
            base_documents(
                epc_s1u=s1u_document(),
                gtpu_streams=gtpu_streams_document(),
                rtp_stream=rtp,
            )
        )
        self.assertEqual(
            singular(document, "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM")["status"],
            "AMBIGUOUS",
        )


class CallMediaGraphTests(unittest.TestCase):
    def test_accepted_media_section_is_established(self) -> None:
        document = build(base_documents())
        rel = singular(document, "IMS_LOGICAL_CALL_TO_SDP_MEDIA")
        self.assertEqual(rel["status"], "ESTABLISHED")
        self.assertEqual(rel["relationship_scope"], "LOGICAL_CALL_MEDIA")
        self.assertEqual(rel["target_entity_reference"], f"sdp-media:{CAPTURE}:80.0")

    def test_unproven_call_media_ownership_stays_candidate(self) -> None:
        document = build(
            base_documents(
                ims_call_diagnostics=diagnostics_document(ownership="NOT_ESTABLISHED")
            )
        )
        self.assertEqual(
            singular(document, "IMS_LOGICAL_CALL_TO_SDP_MEDIA")["status"],
            "CANDIDATE",
        )

    def test_no_transitive_call_to_bearer_ownership(self) -> None:
        document = build(base_documents())
        types = {item["relationship_type"] for item in document["relationships"]}
        self.assertNotIn("IMS_LOGICAL_CALL_TO_GX_PCC_RULE", types)
        self.assertNotIn("IMS_LOGICAL_CALL_TO_EPS_BEARER", types)
        self.assertIn("IMS_CALL_SUCCESS", document["not_confirmed"])

    def test_established_relationships_have_bilateral_source_provenance(self) -> None:
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(
                    accepted=True,
                    ebi=5,
                    ebi_valid=True,
                    include_response_item=True,
                ),
                epc_s1u=s1u_document(),
                gtpu_streams=gtpu_streams_document(),
            )
        )
        for item in document["relationships"]:
            if item["status"] == "ESTABLISHED":
                self.assertTrue(item["source_frames"], item["relationship_reference"])
                self.assertTrue(item["target_frames"], item["relationship_reference"])
                self.assertTrue(
                    item["source_evidence_references"], item["relationship_reference"]
                )


class ClaimTests(unittest.TestCase):
    def test_policy_claim_is_scoped_to_the_procedure_item(self) -> None:
        document = build(base_documents())
        rule_chain = next(
            chain
            for chain in document["chains"]
            if chain["chain_scope"] == "GX_RULE_EPOCH"
        )
        self.assertEqual(rule_chain["claim"], "POLICY_TO_BEARER_PROCEDURE_EVIDENCE")
        self.assertEqual(
            rule_chain["required_relationship_families"],
            ["PCC_RULE_TO_BEARER_PROCEDURE_ITEM"],
        )
        self.assertEqual(rule_chain["claim_status"], "PROVEN")

    def test_end_to_end_claim_never_completes_without_bearer_and_rtp(self) -> None:
        document = build(base_documents())
        chain = next(
            chain
            for chain in document["chains"]
            if chain["chain_scope"] == "CAPTURE_END_TO_END"
        )
        self.assertEqual(chain["claim_status"], "PARTIAL")
        self.assertEqual(chain["evidence_completeness"], "PARTIAL")
        self.assertIn("PCC_RULE_TO_EPS_BEARER_IDENTITY", chain["missing_required_families"])
        self.assertIn("GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM", chain["missing_required_families"])

    def test_candidate_edges_never_promote_the_end_to_end_claim(self) -> None:
        document = build(base_documents())
        chain = next(
            chain
            for chain in document["chains"]
            if chain["chain_scope"] == "CAPTURE_END_TO_END"
        )
        self.assertNotEqual(chain["claim_status"], "PROVEN")
        self.assertIn(
            "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT", chain["missing_required_families"]
        )


class BoundaryTests(unittest.TestCase):
    def test_missing_abort_result_is_missing_observation(self) -> None:
        rx = rx_document(
            observations=[
                {
                    "observation_reference": f"diameter-rx:{CAPTURE}:90.1",
                    "procedure_outcome": "ABORT_RESULT_NOT_OBSERVED",
                    "result": {"status": "MISSING"},
                }
            ]
        )
        document = build(base_documents(rx=rx))
        boundary_item = boundary(document, "RX_AUTHORIZATION")
        self.assertEqual(boundary_item["classification"], "MISSING_OBSERVATION")
        self.assertEqual(boundary_item["negative_evidence"], [])

    def test_negative_rx_result_is_an_observed_negative_outcome(self) -> None:
        rx = rx_document(
            observations=[
                {
                    "observation_reference": f"diameter-rx:{CAPTURE}:90.1",
                    "procedure_outcome": "AUTHORIZATION_REJECTED",
                    "result": {"base_result_codes": [5003]},
                }
            ]
        )
        document = build(base_documents(rx=rx))
        self.assertEqual(
            boundary(document, "RX_AUTHORIZATION")["classification"],
            "OBSERVED_NEGATIVE_OUTCOME",
        )

    def test_unresolved_bearer_outcome_is_not_a_negative_outcome(self) -> None:
        document = build(base_documents())
        boundary_item = boundary(document, "EPC_BEARER_PROCEDURE")
        self.assertEqual(
            boundary_item["classification"], "OBSERVED_UNRESOLVED_OUTCOME"
        )
        self.assertEqual(boundary_item["negative_evidence"], [])

    def test_rejected_bearer_outcome_is_a_negative_outcome(self) -> None:
        document = build(
            base_documents(
                epc_dedicated_bearer=dedicated_bearer_document(
                    transaction_overrides={
                        "transaction_outcome": "CONTROL_REJECTED_OBSERVED",
                        "message_outcome": {"status": "MESSAGE_REJECTED_OBSERVED"},
                    }
                )
            )
        )
        boundary_item = boundary(document, "EPC_BEARER_PROCEDURE")
        self.assertEqual(
            boundary_item["classification"], "OBSERVED_NEGATIVE_OUTCOME"
        )
        self.assertTrue(boundary_item["negative_evidence"])

    def test_media_boundary_never_confirms_delivery(self) -> None:
        document = build(base_documents())
        media = boundary(document, "MEDIA_OBSERVATION")
        self.assertIn("RTP_DELIVERY", media["unsupported_conclusions"])


class SchemaTests(unittest.TestCase):
    def test_schema_version_and_forward_migration_are_published(self) -> None:
        document = build(base_documents())
        self.assertEqual(document["schema_version"], "2.2.0")
        compatibility = document["schema_compatibility"]
        self.assertEqual(
            compatibility["previous_versions"], ["1.0.0", "2.0.0", "2.1.0"]
        )
        self.assertIn("EPS_BEARER_TO_GX_PCC_RULE", compatibility["migration"])
        self.assertIn("RX_MEDIA_FLOW_TO_GX_PCC_FLOW", compatibility["migration"])
        self.assertIn("claim_status", compatibility["migration"])
        self.assertIn("provenance_resolution", compatibility["migration"])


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
        document = build(
            base_documents(
                epc_s1u=s1u_document(),
                gtpu_streams=gtpu_streams_document(),
            )
        )
        serialized = json.dumps(document, sort_keys=True)
        for raw in (
            "10.0.0.1",
            "10.0.0.40",
            "10.0.0.50",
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


class PreflightIntegrityTests(unittest.TestCase):
    def test_ebi_zero_is_unassigned(self) -> None:
        document = build(base_documents())
        identity = singular(document, "PCC_RULE_TO_EPS_BEARER_IDENTITY")
        self.assertEqual(identity["proof_dimensions"]["ebi_value_domain"], "UNASSIGNED")
        self.assertEqual(identity["status"], "NOT_OBSERVED")

    def _identity_for(self, ebi: int, **capability: object) -> dict:
        bearer = dedicated_bearer_document(ebi=ebi, ebi_valid=True)
        bearer["bearer_item_observations"][0].update(capability)
        document = build(base_documents(epc_dedicated_bearer=bearer))
        return singular(document, "PCC_RULE_TO_EPS_BEARER_IDENTITY")

    def test_conventional_ebi_5_and_15_are_qualified_identity(self) -> None:
        for value in (5, 15):
            identity = self._identity_for(value)
            self.assertEqual(
                identity["proof_dimensions"]["ebi_value_domain"], "CONVENTIONAL"
            )
            self.assertTrue(identity["proof_dimensions"]["identity_range_qualified"])
            self.assertEqual(identity["status"], "ESTABLISHED")

    def test_extended_ebi_1_without_capability_stays_candidate(self) -> None:
        identity = self._identity_for(1)
        self.assertEqual(
            identity["proof_dimensions"]["ebi_value_domain"], "EXTENDED_RANGE"
        )
        self.assertEqual(
            identity["proof_dimensions"]["extended_range_capability"], "NOT_OBSERVED"
        )
        self.assertFalse(identity["proof_dimensions"]["identity_range_qualified"])
        self.assertEqual(identity["status"], "CANDIDATE")
        self.assertEqual(
            identity["rejection_reason"], "EXTENDED_EBI_CAPABILITY_NOT_ESTABLISHED"
        )

    def test_extended_ebi_4_with_verified_capability_is_established(self) -> None:
        identity = self._identity_for(
            4, extended_ebi_capability="SUPPORTED"
        )
        self.assertEqual(
            identity["proof_dimensions"]["extended_range_capability"], "SUPPORTED"
        )
        self.assertTrue(identity["proof_dimensions"]["identity_range_qualified"])
        self.assertEqual(identity["status"], "ESTABLISHED")

    def test_extended_ebi_4_with_unsupported_capability_is_not_identity(self) -> None:
        identity = self._identity_for(
            4, extended_ebi_capability="UNSUPPORTED"
        )
        self.assertEqual(identity["status"], "NOT_OBSERVED")
        self.assertEqual(
            identity["rejection_reason"], "EXTENDED_EBI_CAPABILITY_UNSUPPORTED"
        )

    def test_extended_ebi_4_with_conflicting_capability_is_contradictory(self) -> None:
        identity = self._identity_for(4, extended_ebi_conflict=True)
        self.assertEqual(identity["status"], "CONTRADICTORY_EVIDENCE")
        self.assertEqual(
            identity["rejection_reason"], "EXTENDED_EBI_CAPABILITY_CONFLICT"
        )

    def test_ebi_above_15_is_invalid_not_extended(self) -> None:
        for value in (16, 20):
            identity = self._identity_for(value)
            self.assertEqual(
                identity["proof_dimensions"]["ebi_value_domain"], "INVALID"
            )
            self.assertEqual(identity["status"], "NOT_OBSERVED")
            self.assertEqual(
                identity["rejection_reason"],
                "BEARER_CONTEXT_EBI_OUT_OF_ENCODED_DOMAIN",
            )

    def test_malformed_ebi_is_invalid(self) -> None:
        identity = self._identity_for(-1)
        self.assertEqual(identity["proof_dimensions"]["ebi_value_domain"], "INVALID")
        self.assertEqual(identity["rejection_reason"], "BEARER_CONTEXT_EBI_INVALID")

    def test_same_ebi_under_distinct_pdn_contexts_is_not_merged(self) -> None:
        second_tx = f"epc-db-tx:{CAPTURE}:gtpv2-create-bearer-140-1-ebi-0-7"
        second_item = f"epc-db-item:{second_tx}:request:140:0:0"
        bearer = dedicated_bearer_document(ebi=5, ebi_valid=True)
        bearer["control_transactions"].append(
            {
                "transaction_reference": second_tx,
                "procedure_family": "create-bearer",
                "request": {"frame_number": 140},
                "response": {"frame_number": 150},
                "transaction_outcome": "CONTROL_OUTCOME_UNRESOLVED",
                "message_outcome": {"status": "MESSAGE_OUTCOME_UNRESOLVED"},
                "request_top_level_ebi_references": [
                    f"epc-db-top-ebi:{CAPTURE}:140:7"
                ],
            }
        )
        bearer["bearer_item_observations"].append(
            bearer_item(
                item_reference=second_item,
                transaction_reference=second_tx,
                frame_number=140,
                ebi=5,
                ebi_valid=True,
            )
        )
        document = build(base_documents(epc_dedicated_bearer=bearer))
        identities = relationships(document, "PCC_RULE_TO_EPS_BEARER_IDENTITY")
        self.assertEqual(len(identities), 2)
        self.assertEqual(
            len({item["target_entity_reference"] for item in identities}), 2
        )
        pdn = relationships(document, "PCC_RULE_TO_PDN_CONTEXT")
        self.assertEqual(len(pdn), 2)
        self.assertEqual(
            {item["proof_dimensions"]["linked_ebi"] for item in pdn}, {6, 7}
        )

    def test_connected_witness_requires_one_component(self) -> None:
        relationships = [
            {
                "relationship_reference": "ims-epc-rel:0001",
                "relationship_type": "FAMILY_A",
                "source_entity_reference": "call-a:media",
                "target_entity_reference": "call-a:sdp",
                "status": "ESTABLISHED",
            },
            {
                "relationship_reference": "ims-epc-rel:0002",
                "relationship_type": "FAMILY_B",
                "source_entity_reference": "call-a:sdp",
                "target_entity_reference": "call-a:bearer",
                "status": "ESTABLISHED",
            },
        ]
        witness = correlation._connected_witness(
            relationships, [], ("FAMILY_A", "FAMILY_B"), set()
        )
        self.assertEqual(witness["witness_status"], "CONNECTED_COMPLETE")
        self.assertEqual(witness["witness_missing_families"], [])

    def test_disconnected_call_components_cannot_satisfy_the_claim(self) -> None:
        relationships = [
            {
                "relationship_reference": "ims-epc-rel:0001",
                "relationship_type": "FAMILY_A",
                "source_entity_reference": "call-a:media",
                "target_entity_reference": "call-a:sdp",
                "status": "ESTABLISHED",
            },
            {
                "relationship_reference": "ims-epc-rel:0002",
                "relationship_type": "FAMILY_B",
                "source_entity_reference": "call-b:bearer",
                "target_entity_reference": "call-b:tunnel",
                "status": "ESTABLISHED",
            },
        ]
        witness = correlation._connected_witness(
            relationships, [], ("FAMILY_A", "FAMILY_B"), set()
        )
        self.assertEqual(witness["witness_status"], "DISCONNECTED_PARTIAL")
        self.assertEqual(witness["component_count"], 2)
        self.assertIn("FAMILY_B", witness["witness_missing_families"])
        chain = correlation._chain_claim(
            "ims-epc-chain:test:end-to-end",
            "CAPTURE_END_TO_END",
            "CLAIM",
            "capture:test",
            ("FAMILY_A", "FAMILY_B"),
            relationships,
            [],
            set(),
        )
        self.assertEqual(chain["claim_status"], "PARTIAL")
        self.assertEqual(chain["witness_status"], "DISCONNECTED_PARTIAL")

    def test_entity_bridge_connects_item_to_procedure(self) -> None:
        relationships = [
            {
                "relationship_reference": "ims-epc-rel:0001",
                "relationship_type": "FAMILY_A",
                "source_entity_reference": "rule:1",
                "target_entity_reference": "item:1",
                "status": "ESTABLISHED",
            },
            {
                "relationship_reference": "ims-epc-rel:0002",
                "relationship_type": "FAMILY_B",
                "source_entity_reference": "tx:1",
                "target_entity_reference": "generation:1",
                "status": "ESTABLISHED",
            },
        ]
        entities = [
            {
                "entity_reference": "item:1",
                "entity_type": "EPS_BEARER_ITEM",
                "transaction_reference": "tx:1",
            }
        ]
        witness = correlation._connected_witness(
            relationships, entities, ("FAMILY_A", "FAMILY_B"), set()
        )
        self.assertEqual(witness["witness_status"], "CONNECTED_COMPLETE")
        self.assertIn(
            "EPS_BEARER_ITEM->EPC_BEARER_PROCEDURE",
            witness["implicit_entity_bridges"],
        )

    def test_fabricated_provenance_is_downgraded(self) -> None:
        relationship = {
            "relationship_reference": "ims-epc-rel:0001",
            "relationship_type": "FAMILY_A",
            "status": "ESTABLISHED",
            "source_evidence_references": ["event:test:100.1"],
            "target_evidence_references": ["fabricated:9999"],
            "source_frames": [100],
            "target_frames": [9999],
        }
        correlation._apply_provenance_resolution(
            [relationship], {100}, {"event:test:100.1"}
        )
        self.assertEqual(relationship["status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(
            relationship["provenance_resolution"]["status"], "UNRESOLVED"
        )
        self.assertEqual(
            relationship["rejection_reason"], "PROVENANCE_REFERENCE_UNRESOLVED"
        )

    def test_resolved_provenance_is_preserved(self) -> None:
        relationship = {
            "relationship_reference": "ims-epc-rel:0001",
            "relationship_type": "FAMILY_A",
            "status": "ESTABLISHED",
            "source_evidence_references": ["event:test:100.1"],
            "target_evidence_references": ["event:test:101.1"],
            "source_frames": [100],
            "target_frames": [101],
        }
        correlation._apply_provenance_resolution(
            [relationship], {100, 101}, {"event:test:100.1", "event:test:101.1"}
        )
        self.assertEqual(relationship["status"], "ESTABLISHED")
        self.assertEqual(relationship["provenance_resolution"]["status"], "RESOLVED")

    def test_diameter_redirect_is_not_a_rejection(self) -> None:
        self.assertEqual(
            correlation.classify_observed_outcome(
                "", {"base_result_codes": [3006]}
            ),
            "OBSERVED_REDIRECT_INDICATION",
        )
        self.assertEqual(
            correlation.classify_observed_outcome(
                "", {"base_result_codes": [3005]}
            ),
            "OBSERVED_NEGATIVE_OUTCOME",
        )
        self.assertEqual(
            correlation.classify_observed_outcome(
                "", {"base_result_codes": [1001]}
            ),
            "OBSERVED_CHALLENGE_OUTCOME",
        )
        self.assertEqual(
            correlation.classify_observed_outcome(
                "", {"base_result_codes": [6000]}
            ),
            "OBSERVED_UNKNOWN_RESULT_CODE",
        )
        self.assertEqual(
            correlation.classify_observed_outcome(
                "ABORT_RESULT_NOT_OBSERVED", {"status": "MISSING"}
            ),
            "MISSING_OBSERVATION",
        )

    def test_observed_cause_70_is_a_protocol_failure_outcome(self) -> None:
        bearer = dedicated_bearer_document(
            transaction_overrides={
                "transaction_outcome": "CONTROL_OUTCOME_UNRESOLVED",
                "message_outcome": {
                    "status": "MESSAGE_OUTCOME_UNRESOLVED",
                    "cause": {"cause_code": 70, "cause_name": "Mandatory IE missing"},
                },
            }
        )
        document = build(base_documents(epc_dedicated_bearer=bearer))
        boundary_item = boundary(document, "EPC_BEARER_PROCEDURE")
        self.assertEqual(
            boundary_item["classification"], "OBSERVED_NEGATIVE_OUTCOME"
        )
        self.assertTrue(
            any("70" in value for value in boundary_item["negative_evidence"])
        )

    def test_post_cleanup_cross_layer_artifact_remains_reviewable(self) -> None:
        module = load_corenet_analyze()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            cross = work / "ims-epc-correlation" / "runs" / "run-1"
            cross.mkdir(parents=True)
            artifact = cross / "ims-epc-correlation-analysis.json"
            artifact.write_text(json.dumps(build(base_documents())), encoding="utf-8")
            raw = work / "epc" / "runs" / "run-2"
            raw.mkdir(parents=True)
            (raw / "diameter-events.jsonl").write_text("{}", encoding="utf-8")
            module.cleanup_sensitive_intermediates(work)
            self.assertTrue(artifact.is_file())
            self.assertFalse((work / "epc" / "runs").exists())
            restored = json.loads(artifact.read_text(encoding="utf-8"))
            self.assertEqual(restored["schema_version"], "2.2.0")
            self.assertTrue(restored["provenance_resolution"]["status"])


class SemanticWitnessTests(unittest.TestCase):
    def _edge(self, reference, family, source, target, proof=None, provenance=True):
        edge = {
            "relationship_reference": reference,
            "relationship_type": family,
            "source_entity_reference": source,
            "target_entity_reference": target,
            "status": "ESTABLISHED",
            "proof_dimensions": proof or {},
            "capture_sha256": "a" * 64,
        }
        if provenance:
            edge["provenance_resolution"] = {"status": "RESOLVED"}
        return edge

    def _complete(self):
        entities = [
            {"entity_reference": "call:1", "entity_type": "IMS_LOGICAL_CALL"},
            {"entity_reference": "sdp:1", "entity_type": "SDP_MEDIA_SECTION"},
            {"entity_reference": "rx:1", "entity_type": "RX_MEDIA_FLOW"},
            {"entity_reference": "gxflow:1", "entity_type": "GX_RULE_FLOW"},
            {"entity_reference": "rule:1", "entity_type": "GX_PCC_RULE"},
            {
                "entity_reference": "item:1",
                "entity_type": "EPS_BEARER_ITEM",
                "transaction_reference": "tx:1",
            },
            {"entity_reference": "tx:1", "entity_type": "EPC_BEARER_PROCEDURE"},
            {
                "entity_reference": "gen:1",
                "entity_type": "GTP_U_TUNNEL_GENERATION",
                "observation_window": {"start_frame": 100, "end_frame": 200},
            },
            {
                "entity_reference": "rtp:1",
                "entity_type": "RTP_SOURCE_STREAM",
                "first_frame_number": 120,
                "last_frame_number": 180,
            },
        ]
        relationships = [
            self._edge("r1", "IMS_LOGICAL_CALL_TO_SDP_MEDIA", "call:1", "sdp:1"),
            self._edge("r2", "RX_MEDIA_FLOW_TO_SDP_MEDIA", "rx:1", "sdp:1"),
            self._edge("r3", "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY", "rx:1", "gxflow:1"),
            self._edge("r4", "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT", "rx:1", "gxflow:1"),
            self._edge("r5", "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP", "rx:1", "rule:1"),
            self._edge("r6", "PCC_RULE_TO_BEARER_PROCEDURE_ITEM", "rule:1", "item:1"),
            self._edge("r7", "PCC_RULE_TO_PDN_CONTEXT", "rule:1", "item:1"),
            self._edge(
                "r8",
                "PCC_RULE_TO_EPS_BEARER_IDENTITY",
                "rule:1",
                "item:1",
                {"identity_range_qualified": True},
            ),
            self._edge(
                "r9",
                "PCC_RULE_TO_EPS_BEARER_GENERATION",
                "rule:1",
                "gen:1",
                {"procedure_accepted": True},
            ),
            self._edge("r10", "EPS_BEARER_TO_CONTROL_SESSION_CONTEXT", "tx:1", "tx:1"),
            self._edge("r11", "EPS_BEARER_TO_ERAB", "tx:1", "tx:1"),
            self._edge("r12", "ERAB_TO_NAS_EPS_BEARER", "tx:1", "tx:1"),
            self._edge("r13", "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION", "tx:1", "gen:1"),
            self._edge("r14", "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM", "gen:1", "rtp:1"),
        ]
        return relationships, entities

    def _evaluate(self, relationships, entities):
        return correlation._semantic_witness(
            relationships,
            entities,
            correlation.END_TO_END_REQUIRED_FAMILIES,
            "call:1",
            "END_TO_END",
        )

    def test_complete_semantic_witness_is_valid(self):
        relationships, entities = self._complete()
        result = self._evaluate(relationships, entities)
        self.assertEqual(result["status"], "VALID", result["failed_checks"])
        self.assertEqual(result["root_entity_type"], "IMS_LOGICAL_CALL")

    def test_capture_identity_mismatch_is_rejected(self):
        relationships, entities = self._complete()
        relationships[3]["capture_sha256"] = "b" * 64
        result = self._evaluate(relationships, entities)
        self.assertIn("IDENTITY_DOMAIN", result["failed_checks"])

    def test_shared_sdp_between_two_calls_is_rejected(self):
        relationships, entities = self._complete()
        entities.append({"entity_reference": "call:2", "entity_type": "IMS_LOGICAL_CALL"})
        relationships.append(
            self._edge("r15", "IMS_LOGICAL_CALL_TO_SDP_MEDIA", "call:2", "sdp:1")
        )
        result = self._evaluate(relationships, entities)
        self.assertIn("SHARED_ENTITY_UNIQUENESS", result["failed_checks"])
        self.assertIn("UNIQUE_MEDIA_OWNER", result["failed_checks"])

    def test_weak_bridge_does_not_complete_the_claim(self):
        relationships, entities = self._complete()
        relationships = [
            edge
            for edge in relationships
            if edge["relationship_type"]
            not in (
                "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT",
                "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP",
            )
        ]
        result = self._evaluate(relationships, entities)
        self.assertIn("FAMILY_TYPE_DIRECTION", result["failed_checks"])

    def test_multiple_rx_contexts_for_one_rule_are_rejected(self):
        relationships, entities = self._complete()
        entities.append({"entity_reference": "rx:2", "entity_type": "RX_MEDIA_FLOW"})
        relationships.extend(
            [
                self._edge("r16", "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY", "rx:2", "gxflow:1"),
                self._edge("r17", "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT", "rx:2", "gxflow:1"),
                self._edge("r18", "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP", "rx:2", "rule:1"),
            ]
        )
        result = self._evaluate(relationships, entities)
        self.assertIn("SHARED_ENTITY_UNIQUENESS", result["failed_checks"])

    def test_incompatible_lifecycle_is_rejected(self):
        relationships, entities = self._complete()
        for entity in entities:
            if entity["entity_type"] == "RTP_SOURCE_STREAM":
                entity["first_frame_number"] = 500
                entity["last_frame_number"] = 600
        result = self._evaluate(relationships, entities)
        self.assertIn("LIFECYCLE_COMPATIBILITY", result["failed_checks"])

    def test_rejected_bearer_is_rejected(self):
        relationships, entities = self._complete()
        for edge in relationships:
            if edge["relationship_type"] == "PCC_RULE_TO_EPS_BEARER_GENERATION":
                edge["proof_dimensions"]["procedure_accepted"] = False
        result = self._evaluate(relationships, entities)
        self.assertIn("ACCEPTED_BEARER_GENERATION", result["failed_checks"])

    def test_unqualified_identity_is_rejected(self):
        relationships, entities = self._complete()
        for edge in relationships:
            if edge["relationship_type"] == "PCC_RULE_TO_EPS_BEARER_IDENTITY":
                edge["proof_dimensions"]["identity_range_qualified"] = False
        result = self._evaluate(relationships, entities)
        self.assertIn("QUALIFIED_BEARER_IDENTITY", result["failed_checks"])

    def test_missing_provenance_is_rejected(self):
        relationships, entities = self._complete()
        relationships[0].pop("provenance_resolution")
        result = self._evaluate(relationships, entities)
        self.assertIn("BILATERAL_PROVENANCE", result["failed_checks"])

    def test_candidate_edge_is_missing_family(self):
        relationships, entities = self._complete()
        relationships[3]["status"] = "CANDIDATE"
        result = self._evaluate(relationships, entities)
        self.assertIn("FAMILY_TYPE_DIRECTION", result["failed_checks"])

    def test_reused_bearer_item_is_rejected(self):
        relationships, entities = self._complete()
        entities.append(
            {
                "entity_reference": "item:2",
                "entity_type": "EPS_BEARER_ITEM",
                "transaction_reference": "tx:1",
            }
        )
        relationships.append(
            self._edge("r19", "PCC_RULE_TO_BEARER_PROCEDURE_ITEM", "rule:1", "item:2")
        )
        result = self._evaluate(relationships, entities)
        self.assertIn("SHARED_ENTITY_UNIQUENESS", result["failed_checks"])

    def test_rule_scoped_policy_witness_is_valid(self):
        entities = [
            {
                "entity_reference": "rule:1",
                "entity_type": "GX_PCC_RULE",
                "install_frames": [100],
                "remove_frames": [200],
            },
            {"entity_reference": "item:1", "entity_type": "EPS_BEARER_ITEM", "frame_number": 120},
            {"entity_reference": "item:2", "entity_type": "EPS_BEARER_ITEM", "frame_number": 130},
        ]
        relationships = [
            self._edge("r1", "PCC_RULE_TO_BEARER_PROCEDURE_ITEM", "rule:1", "item:1"),
            self._edge("r2", "PCC_RULE_TO_BEARER_PROCEDURE_ITEM", "rule:1", "item:2"),
        ]
        result = correlation._semantic_witness(
            relationships,
            entities,
            correlation.POLICY_CLAIM_FAMILIES,
            "rule:1",
            "POLICY_PROCEDURE",
        )
        self.assertEqual(result["status"], "VALID", result["failed_checks"])

    def test_policy_witness_outside_rule_epoch_is_rejected(self):
        entities = [
            {
                "entity_reference": "rule:1",
                "entity_type": "GX_PCC_RULE",
                "install_frames": [100],
                "remove_frames": [200],
            },
            {"entity_reference": "item:1", "entity_type": "EPS_BEARER_ITEM", "frame_number": 500},
        ]
        relationships = [
            self._edge("r1", "PCC_RULE_TO_BEARER_PROCEDURE_ITEM", "rule:1", "item:1"),
        ]
        result = correlation._semantic_witness(
            relationships,
            entities,
            correlation.POLICY_CLAIM_FAMILIES,
            "rule:1",
            "POLICY_PROCEDURE",
        )
        self.assertIn("LIFECYCLE_COMPATIBILITY", result["failed_checks"])

    def test_policy_witness_without_rule_epoch_fails_closed(self):
        entities = [
            {"entity_reference": "rule:1", "entity_type": "GX_PCC_RULE"},
            {"entity_reference": "item:1", "entity_type": "EPS_BEARER_ITEM", "frame_number": 120},
        ]
        relationships = [
            self._edge("r1", "PCC_RULE_TO_BEARER_PROCEDURE_ITEM", "rule:1", "item:1"),
        ]
        result = correlation._semantic_witness(
            relationships,
            entities,
            correlation.POLICY_CLAIM_FAMILIES,
            "rule:1",
            "POLICY_PROCEDURE",
        )
        self.assertIn("LIFECYCLE_COMPATIBILITY", result["failed_checks"])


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
            artifact = Path(summary["artifact_path"])
            self.assertTrue(artifact.is_file())
            published = json.loads(artifact.read_text(encoding="utf-8"))
            self.assertEqual(published["analysis_name"], "ims-epc-correlation")
            self.assertEqual(published["schema_version"], "2.2.0")
            self.assertTrue(published["completeness"]["conservation"])

    def test_parser_exposes_no_redundant_cross_layer_mode(self) -> None:
        corenet_analyze = load_corenet_analyze()

        parser = corenet_analyze.build_parser()
        options = {action.dest for action in parser._actions}
        self.assertIn("review_pack", options)
        self.assertNotIn("cross_layer", options)


if __name__ == "__main__":
    unittest.main()
