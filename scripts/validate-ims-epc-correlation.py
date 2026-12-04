#!/usr/bin/env python3
"""Validate the IMS-EPC cross-layer evidence producer contract."""

from __future__ import annotations

import hashlib
import json
import py_compile
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
MODULE = SCRIPTS / "ims_epc_correlation.py"
SCHEMA = ROOT / "shared" / "schemas" / "ims-epc-correlation.schema.json"
TESTS = ROOT / "tests" / "test_ims_epc_correlation.py"
ANALYZE = SCRIPTS / "corenet-analyze.py"
IMS_REVIEW = SCRIPTS / "ims_review.py"
EPC_REVIEW = SCRIPTS / "epc-evidence-review.py"
WORKFLOW = ROOT / ".github" / "workflows" / "validate.yml"

REQUIRED_FILES = (
    MODULE,
    SCHEMA,
    TESTS,
    ROOT / "docs" / "ARCHITECTURE.md",
    ROOT / "docs" / "ANALYSIS-WORKFLOW.md",
    WORKFLOW,
)

REQUIRED_TEST_TOKENS = (
    "test_compatible_capture_and_key_domain",
    "test_cross_capture_rx_is_rejected",
    "test_cross_capture_gx_is_rejected",
    "test_missing_endpoint_references_are_insufficient",
    "test_direction_compatible_pair_establishes_compatibility_only",
    "test_endpoint_pair_alone_is_not_shared_policy_context",
    "test_explicit_shared_context_and_unique_rule_establish_ownership",
    "test_direction_not_proven_stays_candidate",
    "test_multiple_direction_candidates_are_ambiguous",
    "test_no_paired_flow_is_not_observed",
    "test_tft_correspondence_establishes_procedure_item_only",
    "test_linked_ebi_is_not_an_assigned_dedicated_bearer_identity",
    "test_invalid_ebi_is_never_a_bearer_identity",
    "test_valid_assigned_ebi_establishes_capture_local_identity",
    "test_accepted_response_with_generation_establishes_bearer_generation",
    "test_rejected_transaction_never_establishes_generation",
    "test_tft_mismatch_is_not_observed",
    "test_unsupported_tft_filter_never_matches",
    "test_multiple_rule_candidates_are_ambiguous",
    "test_ebi_reuse_across_transactions_stays_capture_local",
    "test_attribution_links_are_consumed_not_rebuilt",
    "test_unresolved_procedure_never_links_tunnel_generation",
    "test_accepted_procedure_links_generation_by_response_f_teid",
    "test_multiple_generations_are_ambiguous",
    "test_tunnel_to_rtp_requires_decoder_proven_inner_flow",
    "test_tunnel_to_rtp_positive_inner_flow_path",
    "test_rtp_outside_proven_tunnel_is_not_observed",
    "test_multiple_rtp_streams_are_ambiguous",
    "test_accepted_media_section_is_established",
    "test_unproven_call_media_ownership_stays_candidate",
    "test_no_transitive_call_to_bearer_ownership",
    "test_established_relationships_have_bilateral_source_provenance",
    "test_policy_claim_is_scoped_to_the_procedure_item",
    "test_end_to_end_claim_never_completes_without_bearer_and_rtp",
    "test_candidate_edges_never_promote_the_end_to_end_claim",
    "test_missing_abort_result_is_missing_observation",
    "test_negative_rx_result_is_an_observed_negative_outcome",
    "test_unresolved_bearer_outcome_is_not_a_negative_outcome",
    "test_rejected_bearer_outcome_is_a_negative_outcome",
    "test_media_boundary_never_confirms_delivery",
    "test_schema_version_and_forward_migration_are_published",
    "test_ebi_zero_is_unassigned",
    "test_conventional_ebi_5_and_15_are_qualified_identity",
    "test_extended_ebi_1_without_capability_stays_candidate",
    "test_extended_ebi_4_with_verified_capability_is_established",
    "test_extended_ebi_4_with_unsupported_capability_is_not_identity",
    "test_extended_ebi_4_with_conflicting_capability_is_contradictory",
    "test_ebi_above_15_is_invalid_not_extended",
    "test_malformed_ebi_is_invalid",
    "test_same_ebi_under_distinct_pdn_contexts_is_not_merged",
    "test_connected_witness_requires_one_component",
    "test_disconnected_call_components_cannot_satisfy_the_claim",
    "test_entity_bridge_connects_item_to_procedure",
    "test_fabricated_provenance_is_downgraded",
    "test_resolved_provenance_is_preserved",
    "test_diameter_redirect_is_not_a_rejection",
    "test_observed_cause_70_is_a_protocol_failure_outcome",
    "test_post_cleanup_cross_layer_artifact_remains_reviewable",
    "test_conservation_and_determinism",
    "test_no_raw_endpoint_or_identity_published",
    "test_single_gx_invocation_and_artifact_publication",
)

REQUIRED_RELATIONSHIP_TYPES = {
    "IMS_LOGICAL_CALL_TO_SDP_MEDIA",
    "RX_MEDIA_FLOW_TO_SDP_MEDIA",
    "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY",
    "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT",
    "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP",
    "PCC_RULE_TO_BEARER_PROCEDURE_ITEM",
    "PCC_RULE_TO_PDN_CONTEXT",
    "PCC_RULE_TO_EPS_BEARER_IDENTITY",
    "PCC_RULE_TO_EPS_BEARER_GENERATION",
    "EPS_BEARER_TO_CONTROL_SESSION_CONTEXT",
    "EPS_BEARER_TO_ERAB",
    "ERAB_TO_NAS_EPS_BEARER",
    "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION",
    "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM",
}

CAPTURE = "validator.pcap"
SHA = "c" * 64


def endpoint(name: str) -> str:
    return "endpoint-hmac-sha256:v1:" + hashlib.sha256(name.encode()).hexdigest()


def boundary_classification(document: dict, name: str) -> str | None:
    for item in document.get("boundaries") or []:
        if item.get("boundary_name") == name:
            return item.get("classification")
    return None


def provenance() -> dict:
    return {"capture_files": [CAPTURE], "capture_sha256": SHA}


def scenario() -> dict:
    remote = endpoint("remote")
    local = endpoint("local")
    rule = "rule-hmac-sha256:v1:" + "3" * 64
    transaction = f"epc-db-tx:{CAPTURE}:gtpv2-create-bearer-110-1-ebi-0-6"
    item = f"epc-db-item:{transaction}:request:110:0:0"
    generation = "epc-bearer-generation-validator"
    packet_filter = {
        "direction": "DOWNLINK",
        "direction_code": 1,
        "protocol": 17,
        "filter_status": "SUPPORTED",
        "local_endpoint_reference": local,
        "remote_endpoint_reference": remote,
        "endpoint_reference_status": "ESTABLISHED",
        "raw_values_published": False,
    }
    uplink_filter = {**packet_filter, "direction": "UPLINK", "direction_code": 2}
    return {
        "rx": {
            "input_provenance": provenance(),
            "observations": [{}],
            "flow_inventory": {
                "flows": [
                    {
                        "flow_reference": f"diameter-rx-flow:{CAPTURE}:90.1:1.1.1",
                        "direction": "out",
                        "protocol": 17,
                        "source_endpoint_reference": remote,
                        "destination_endpoint_reference": local,
                        "endpoint_reference_status": "ESTABLISHED",
                        "source_event_reference": f"diameter-event:{CAPTURE}:90.1",
                    }
                ]
            },
        },
        "gx": {
            "input_provenance": provenance(),
            "sessions": [],
            "rule_inventory": {
                "rules": [
                    {
                        "rule_reference": rule,
                        "install_frames": [100],
                        "remove_frames": [200],
                        "session_references": [],
                    }
                ]
            },
            "flow_inventory": {
                "flows": [
                    {
                        "flow_reference": f"gx-rule-flow:{CAPTURE}:100.1:install.1.1.1",
                        "direction": "DOWNLINK",
                        "protocol": 17,
                        "source_endpoint_reference": remote,
                        "destination_endpoint_reference": local,
                        "endpoint_reference_status": "ESTABLISHED",
                        "source_event_reference": f"diameter-event:{CAPTURE}:100.1",
                    },
                    {
                        "flow_reference": f"gx-rule-flow:{CAPTURE}:100.1:install.1.1.2",
                        "direction": "UPLINK",
                        "protocol": 17,
                        "source_endpoint_reference": remote,
                        "destination_endpoint_reference": local,
                        "endpoint_reference_status": "ESTABLISHED",
                        "source_event_reference": f"diameter-event:{CAPTURE}:100.1",
                    },
                ]
            },
            "qos_inventory": {
                "qos_observations": [
                    {
                        "rule_reference": rule,
                        "qos_class_identifier": {"code": 1},
                        "guaranteed_bitrate_ul": 82000,
                        "guaranteed_bitrate_dl": 82000,
                    }
                ]
            },
        },
        "epc_dedicated_bearer": {
            "input_provenance": provenance(),
            "control_transactions": [
                {
                    "transaction_reference": transaction,
                    "procedure_family": "create-bearer",
                    "request": {"frame_number": 110},
                    "response": {"frame_number": 120},
                    "transaction_outcome": "CONTROL_OUTCOME_UNRESOLVED",
                    "request_top_level_ebi_references": [
                        f"epc-db-top-ebi:{CAPTURE}:110:6"
                    ],
                }
            ],
            "bearer_item_observations": [
                {
                    "item_reference": item,
                    "transaction_reference": transaction,
                    "frame_number": 110,
                    "ebi": 0,
                    "ebi_valid": False,
                    "qos": {
                        "qci": 1,
                        "gbr_uplink_kbps": 82,
                        "gbr_downlink_kbps": 82,
                    },
                    "tft": {"filters": [packet_filter, uplink_filter]},
                    "item_outcome": "ITEM_REQUEST_EVIDENCE_ONLY",
                }
            ],
        },
        "epc_attribution": {
            "input_provenance": provenance(),
            "attribution_entries": [
                {
                    "control_transaction_reference": transaction,
                    "request_frame": 110,
                    "response_frame": 120,
                    "control_session": {
                        "status": "ESTABLISHED_BY_EVIDENCE",
                        "session_context_reference": f"epc-session-context:{CAPTURE}:1",
                    },
                    "established_links": ["CONTROL_TO_SESSION"],
                }
            ],
        },
        "epc_lifecycle": {
            "input_provenance": provenance(),
            "lifecycle_subjects": [
                {
                    "generation_reference": generation,
                    "evidence_refs": [{"frame_number": 120}],
                }
            ],
        },
        "sdp": {
            "input_provenance": provenance(),
            "messages": [
                {
                    "frame_number": 80,
                    "media_sections": [
                        {
                            "index": 0,
                            "media_type": "audio",
                            "direction": "sendrecv",
                            "transport_endpoint": {
                                "endpoint_reference": local,
                                "endpoint_status": "ESTABLISHED",
                            },
                        }
                    ],
                }
            ],
        },
        "ims_call_diagnostics": {
            "capture": {"name": CAPTURE, "sha256": SHA},
            "logical_calls": [
                {
                    "logical_call_reference": f"logical-call:{CAPTURE}:1",
                    "ownership_status": "LOGICAL_CALL_MEDIA_OWNERSHIP_ESTABLISHED",
                    "dialog_branch_references": [f"sip-dialog:{CAPTURE}:80.1"],
                    "accepted_media_sections": [
                        {
                            "message_reference": f"sip-event:{CAPTURE}:80.1",
                            "media_index": 0,
                        }
                    ],
                }
            ],
        },
    }


def main() -> int:
    errors: list[str] = []

    for path in REQUIRED_FILES:
        if not path.is_file():
            errors.append(f"missing required file: {path.relative_to(ROOT)}")

    try:
        py_compile.compile(str(MODULE), doraise=True)
    except py_compile.PyCompileError as exc:
        errors.append(f"cross-layer module does not compile: {exc}")

    try:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"schema is unreadable: {exc}")
        schema = {}
    required = set(schema.get("required") or [])
    for key in (
        "analysis_name",
        "analysis_version",
        "schema_version",
        "capture",
        "input_provenance",
        "identity_domain",
        "completeness",
        "entities",
        "relationships",
        "chains",
        "boundaries",
        "privacy",
        "limitations",
        "not_confirmed",
    ):
        if key not in required:
            errors.append(f"schema does not require {key}")
    relationship_schema = (
        schema.get("properties", {}).get("relationships", {}).get("items", {})
    )
    types = set(
        relationship_schema.get("properties", {})
        .get("relationship_type", {})
        .get("enum", [])
    )
    for relationship_type in REQUIRED_RELATIONSHIP_TYPES:
        if relationship_type not in types:
            errors.append(f"schema lacks relationship type {relationship_type}")

    sys.path.insert(0, str(SCRIPTS))
    import ims_epc_correlation as correlation  # noqa: PLC0415

    remote = endpoint("remote")
    local = endpoint("local")
    documents = scenario()
    first = correlation.build_analysis(
        documents, capture_name=CAPTURE, capture_sha256=SHA
    )
    second = correlation.build_analysis(
        documents, capture_name=CAPTURE, capture_sha256=SHA
    )
    if json.dumps(first, sort_keys=True) != json.dumps(second, sort_keys=True):
        errors.append("analysis replay is not deterministic")
    if not first["completeness"]["conservation"]:
        errors.append("relationship conservation does not hold")
    if first["completeness"]["relationship_produced_count"] != (
        first["completeness"]["relationship_published_count"]
        + first["completeness"]["relationship_omitted_count"]
    ):
        errors.append("produced != published + omitted")
    if first["identity_domain"]["status"] != "COMPATIBLE_CAPTURE_SCOPED_HMAC_SHA256_V1":
        errors.append("compatible identity domain was not established")

    def only(name: str) -> dict:
        matches = [
            item for item in first["relationships"] if item["relationship_type"] == name
        ]
        return matches[0] if len(matches) == 1 else {}

    expected_status = {
        "IMS_LOGICAL_CALL_TO_SDP_MEDIA": "ESTABLISHED",
        "RX_MEDIA_FLOW_TO_GX_FLOW_COMPATIBILITY": "ESTABLISHED",
        "RX_MEDIA_FLOW_TO_GX_SHARED_POLICY_CONTEXT": "CANDIDATE",
        "RX_MEDIA_FLOW_TO_GX_POLICY_OWNERSHIP": "NOT_OBSERVED",
        "PCC_RULE_TO_BEARER_PROCEDURE_ITEM": "ESTABLISHED",
        "PCC_RULE_TO_PDN_CONTEXT": "CANDIDATE",
        "PCC_RULE_TO_EPS_BEARER_IDENTITY": "NOT_OBSERVED",
        "PCC_RULE_TO_EPS_BEARER_GENERATION": "NOT_OBSERVED",
        "EPS_BEARER_TO_GTP_U_TUNNEL_GENERATION": "NOT_OBSERVED",
    }
    for relationship_type, status in expected_status.items():
        item = only(relationship_type)
        if not item:
            errors.append(f"{relationship_type} was not published exactly once")
        elif item["status"] != status:
            errors.append(
                f"{relationship_type} status {item['status']} != {status}"
            )
    for item in first["relationships"]:
        if item["status"] == "ESTABLISHED" and (
            not item["source_frames"] or not item["target_frames"]
        ):
            errors.append(
                f"established relationship lacks bilateral frames: {item['relationship_reference']}"
            )
        if item["status"] == "ESTABLISHED" and not item["relationship_scope"]:
            errors.append(
                f"established relationship lacks a scope: {item['relationship_reference']}"
            )
    if any(
        item["relationship_type"].startswith("IMS_LOGICAL_CALL_TO_GX")
        or item["relationship_type"].startswith("IMS_LOGICAL_CALL_TO_EPS")
        for item in first["relationships"]
    ):
        errors.append("unsupported transitive call-to-bearer ownership was published")
    if only("GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM"):
        errors.append("tunnel-to-RTP ownership was published without inner-flow evidence")
    if first["schema_version"] != "2.2.0":
        errors.append("unexpected cross-layer schema version")
    if not first.get("schema_compatibility"):
        errors.append("schema compatibility and migration metadata are missing")
    if first.get("provenance_resolution", {}).get("status") not in (
        "ALL_ESTABLISHED_REFERENCES_RESOLVED",
        "UNRESOLVED_REFERENCES_PRESENT",
    ):
        errors.append("provenance resolution summary is missing")
    if first.get("provenance_resolution", {}).get("unresolved_relationship_count"):
        errors.append("valid scenario contains unresolved evidence references")
    for item in first["relationships"]:
        if item["status"] == "ESTABLISHED" and item.get("provenance_resolution", {}).get(
            "status"
        ) != "RESOLVED":
            errors.append(
                f"established relationship lacks resolved provenance: {item['relationship_reference']}"
            )
    identity = only("PCC_RULE_TO_EPS_BEARER_IDENTITY")
    if identity.get("proof_dimensions", {}).get("ebi_value_domain") != "UNASSIGNED":
        errors.append("EBI value domain is not published for the Linked-EBI scenario")
    redirect = correlation.classify_observed_outcome(
        "", {"base_result_codes": [3006]}
    )
    if redirect != "OBSERVED_REDIRECT_INDICATION":
        errors.append("Diameter redirect indication is misclassified")
    if correlation.classify_observed_outcome(
        "ABORT_RESULT_NOT_OBSERVED", {"status": "MISSING"}
    ) != "MISSING_OBSERVATION":
        errors.append("missing abort result is not classified as missing evidence")
    for chain in first["chains"]:
        if "witness_status" not in chain:
            errors.append("chain lacks a connected witness status")
    rule_chain = next(
        (
            chain
            for chain in first["chains"]
            if chain.get("chain_scope") == "GX_RULE_EPOCH"
        ),
        {},
    )
    if rule_chain.get("claim_status") != "PROVEN":
        errors.append("scoped policy chain claim was not proven for the valid scenario")
    end_to_end = next(
        (
            chain
            for chain in first["chains"]
            if chain.get("chain_scope") == "CAPTURE_END_TO_END"
        ),
        {},
    )
    if end_to_end.get("claim_status") == "PROVEN":
        errors.append("end-to-end claim was proven without bearer and RTP evidence")
    if boundary_classification(first, "RX_AUTHORIZATION") not in (
        "OBSERVED_UNRESOLVED_OUTCOME",
        "MISSING_OBSERVATION",
        "NOT_OBSERVED",
    ):
        errors.append("Rx boundary classification is not evidence-aware")
    if boundary_classification(first, "EPC_BEARER_PROCEDURE") != "OBSERVED_UNRESOLVED_OUTCOME":
        errors.append("unresolved bearer outcome was not classified as unresolved")

    positive = scenario()
    positive["epc_dedicated_bearer"]["control_transactions"][0].update(
        {
            "transaction_outcome": "CONTROL_ACCEPTED_OBSERVED",
            "message_outcome": {"status": "MESSAGE_ACCEPTED_OBSERVED"},
        }
    )
    positive["epc_dedicated_bearer"]["bearer_item_observations"][0].update(
        {"ebi": 5, "ebi_valid": True}
    )
    positive["epc_dedicated_bearer"]["bearer_item_observations"].append(
        {
            "item_reference": f"epc-db-item:{positive['epc_dedicated_bearer']['control_transactions'][0]['transaction_reference']}:response:120:0:0",
            "transaction_reference": positive["epc_dedicated_bearer"]["control_transactions"][0]["transaction_reference"],
            "side": "RESPONSE",
            "frame_number": 120,
            "ebi": 5,
            "ebi_valid": True,
            "tft": {"filters": []},
            "f_teids": [{"interface_type": 1, "teid": 46564}],
        }
    )
    positive["epc_s1u"] = {
        "input_provenance": provenance(),
        "stream_observations": [
            {
                "stream_reference": "epc-s1u-stream-0000000001",
                "outer_source": "10.0.0.40",
                "outer_destination": "10.0.0.50",
                "teid": 46564,
            }
        ],
    }
    positive["gtpu_streams"] = {
        "streams": [
            {
                "outer_source": "10.0.0.40",
                "outer_destination": "10.0.0.50",
                "teid": 46564,
                "tunnel_path_reference": "gtpu-path-hmac-sha256:v1:" + "9" * 64,
                "inner_flow_observations": [
                    {
                        "protocol": 17,
                        "observation_count": 2,
                        "first_frame": 131,
                        "last_frame": 133,
                        "source_endpoint_reference": remote,
                        "destination_endpoint_reference": local,
                        "endpoint_reference_status": "ESTABLISHED",
                    }
                ],
            }
        ]
    }
    positive["epc_lifecycle"]["generation_scoped_s1u_observations"] = [
        {
            "generation_reference": "epc-bearer-generation-validator",
            "source_stream_reference": "epc-s1u-stream-0000000001",
            "first_observed_frame": 130,
            "last_observed_frame": 134,
        }
    ]
    positive["rtp_stream"] = {
        "input_provenance": provenance(),
        "source_streams": [
            {
                "source_stream_reference": "rtp-source-stream:validator",
                "source_endpoint_references": [remote],
                "destination_endpoint_references": [local],
                "rtp_packet_count": 5,
                "first_frame_number": 130,
                "last_frame_number": 140,
            }
        ],
    }
    positive_document = correlation.build_analysis(
        positive, capture_name=CAPTURE, capture_sha256=SHA
    )
    tunnel_rtp = next(
        (
            item
            for item in positive_document["relationships"]
            if item["relationship_type"] == "GTP_U_TUNNEL_GENERATION_TO_RTP_STREAM"
        ),
        {},
    )
    if tunnel_rtp.get("status") != "ESTABLISHED":
        errors.append("positive decoder-proven tunnel-to-RTP path was not established")
    if not tunnel_rtp.get("source_frames") or not tunnel_rtp.get("target_frames"):
        errors.append("positive tunnel-to-RTP relationship lacks bilateral frames")
    positive_serialized = json.dumps(positive_document, sort_keys=True)
    for token in ("10.0.0.40", "10.0.0.50", '"local_port"', '"remote_port"'):
        if token in positive_serialized:
            errors.append(f"privacy leak in the positive artifact: {token}")

    serialized = json.dumps(first, sort_keys=True)
    for token in ("10.0.0.1", "172.19.", "local_port", "remote_port", "RAW-SESSION-ID"):
        if token in serialized:
            errors.append(f"privacy leak in the analysis artifact: {token}")
    if first["privacy"]["raw_endpoints_published"] is not False:
        errors.append("privacy contract reports raw endpoint publication")

    cross_capture = scenario()
    cross_capture["rx"]["input_provenance"] = {
        "capture_files": ["other.pcap"],
        "capture_sha256": "d" * 64,
    }
    rejected = correlation.build_analysis(
        cross_capture, capture_name=CAPTURE, capture_sha256=SHA
    )
    if rejected["identity_domain"]["status"] == "COMPATIBLE_CAPTURE_SCOPED_HMAC_SHA256_V1":
        errors.append("cross-capture artifact was not rejected")

    analyze_text = ANALYZE.read_text(encoding="utf-8")
    for marker in (
        "ims_epc_correlation",
        "_execute_ims_epc_correlation",
        "ims-epc-correlation-analysis.json",
        "ims-epc-correlation",
    ):
        if marker not in analyze_text:
            errors.append(f"unified CLI lacks integration marker: {marker}")
    review_text = IMS_REVIEW.read_text(encoding="utf-8")
    for marker in ("ims-epc-correlation-review.md", "build_cross_layer_review"):
        if marker not in review_text:
            errors.append(f"IMS review lacks cross-layer marker: {marker}")
    epc_review_text = EPC_REVIEW.read_text(encoding="utf-8")
    for marker in ("--gx-analysis", "--cross-layer-analysis", "_merge_supplementary"):
        if marker not in epc_review_text:
            errors.append(f"EPC review lacks marker: {marker}")

    test_text = TESTS.read_text(encoding="utf-8")
    for token in REQUIRED_TEST_TOKENS:
        if token not in test_text:
            errors.append(f"missing test coverage: {token}")

    workflow_text = WORKFLOW.read_text(encoding="utf-8")
    if "validate-ims-epc-correlation.py" not in workflow_text:
        errors.append("CI workflow does not run the cross-layer validator")

    with tempfile.TemporaryDirectory() as directory:
        artifact = Path(directory) / "artifact.json"
        artifact.write_text(json.dumps(first, sort_keys=True), encoding="utf-8")
        if artifact.stat().st_size <= 0:
            errors.append("analysis artifact could not be written")

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("ims-epc-correlation validation: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
