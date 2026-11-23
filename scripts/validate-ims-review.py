#!/usr/bin/env python3
"""Validate the offline IMS evidence review pack contract.

This validator builds a deterministic synthetic review pack and checks the
navigation, conservation, provenance, privacy and overwrite-protection contract
that the unified workflow relies on. It requires no capture and no network.
"""

from __future__ import annotations

import importlib.util
import json
import py_compile
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ims_review as review  # noqa: E402

REQUIRED_FILES = (
    "scripts/ims_review.py",
    "scripts/ims_rx_correlation.py",
    "tests/test_ims_review.py",
    "tests/test_ims_rx_correlation.py",
    "tests/test_ims_rx_review.py",
    "docs/ANALYSIS-WORKFLOW.md",
    "README.md",
)

REQUIRED_TEST_TOKENS = (
    "test_source_frame_navigation_resolves",
    "test_missing_source_reference_is_unresolved",
    "test_cross_capture_reference_rejected",
    "test_source_artifact_hash_mismatch_rejected",
    "test_duplicate_event_reference_detected",
    "test_registration_candidate_is_not_a_confirmed_retry",
    "test_unbound_403_is_observed_without_ownership",
    "test_bound_486_negative_outcome",
    "test_bound_503_negative_outcome",
    "test_forked_cancel_487_is_normal_termination",
    "test_full_versus_truncated_review",
    "test_optional_media_stage_absent",
    "test_sip_only_call_review_without_diagnostics",
    "test_empty_inventory_still_builds",
    "test_multiple_independent_calls",
    "test_conflicting_identity_is_not_merged",
    "test_deterministic_replay",
    "test_report_and_json_agree",
    "test_privacy_never_leaks_identities",
    "test_atomic_output_and_overwrite_protection",
)

RX_REQUIRED_TEST_TOKENS = (
    "test_exact_flow_to_sdp_and_rtp_source_stream",
    "test_direction_mismatch_is_not_promoted",
    "test_multiple_sdp_candidates_are_ambiguous",
    "test_cross_capture_association_is_rejected",
    "test_timestamp_proximity_never_creates_association",
    "test_session_id_is_never_joined_to_call_id",
    "test_rx_authorization_without_rtp",
    "test_rtp_without_rx_is_not_observed",
    "test_bearer_establishment_not_inferred",
    "test_rx_review_pack_generation",
    "test_missing_rx_is_not_observed_not_failed",
    "test_unreadable_rx_keeps_sip_evidence",
    "test_privacy_never_publishes_rx_values",
)

REQUIRED_DOC_GATES = (
    "IMS_REVIEW_PACK_GENERATED",
    "SOURCE_FRAME_NAVIGATION_VERIFIED",
    "COUNT_AND_OMISSION_CONSERVATION_VERIFIED",
    "PRIVACY_VERIFIED",
)

PRIVACY_TOKENS = ("PRIVATE-CALL-ID", "sip:alice@", "authorization-digest-secret")

CAPTURE = "validator.pcapng"
CAPTURE_SHA = "b" * 64


def _event(frame, occurrence, *, method=None, status=None):
    return {
        "source_reference": f"sip-event:{CAPTURE}:{frame}.{occurrence}",
        "frame_number": frame,
        "message_occurrence": occurrence,
        "capture_file": CAPTURE,
        "method": method,
        "status_code": status,
        "transaction_reference": None,
        "extraction_status": "OBSERVED",
        "call_id_reference": "PRIVATE-CALL-ID",
        "authorization": "authorization-digest-secret",
        "request_uri": "sip:alice@example.com",
    }


def _fixture(tmp: Path) -> Path:
    run = tmp / "run"
    (run / "media").mkdir(parents=True)
    events = [_event(1, 1, method="INVITE"), _event(2, 1, status=100), _event(3, 1, status=403)]
    with (run / "sip-events.jsonl").open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event) + "\n")
    (run / "sip-transactions.json").write_text(
        json.dumps({
            "analysis_version": "1.0.0",
            "transaction_count": 1,
            "transactions": [{
                "transaction_reference": f"sip-transaction:{CAPTURE}:request:1.1",
                "transaction_method": "INVITE",
                "request_frame": 1,
                "final_response_status_codes": [403],
                "observed_evidence_status": "RESPONSE_ONLY",
                "matching_status": "RESPONSE_ONLY",
                "missing_evidence": [],
                "conflict_findings": [],
            }],
        }),
        encoding="utf-8",
    )
    (run / "sip-dialogs.json").write_text(
        json.dumps({"analysis_version": "1.0.0", "dialog_count": 0, "dialogs": []}),
        encoding="utf-8",
    )
    result = {
        "observed_sip_outcome": "SIP_UNBOUND_FINAL_RESPONSE_OBSERVED",
        "logical_call_outcome": "UNRESOLVED_LOGICAL_CALL_OUTCOME",
        "boundary_classification": "SIP_UNBOUND_FINAL_RESPONSE_OBSERVED",
        "identity_ambiguity_present": False,
        "sip_response_ownership": {
            "transaction_ownership_established": False,
            "bound_final_response_count": 0,
            "unbound_final_response_count": 1,
            "unbound_response_event_references": [f"sip-event:{CAPTURE}:3.1"],
            "unbound_response_status_codes": [403],
        },
        "first_response_ownership_boundary": {
            "evidence_status": "UNBOUND_SIP_RESPONSE_OBSERVED",
            "reason_code": "VIA_SENT_BY_OR_TRANSPORT_MISMATCH",
            "frame_number": 3,
            "candidate_request_count": 1,
            "candidate_request_references": [f"sip-event:{CAPTURE}:1.1"],
            "ambiguity_status": "UNIQUE_CANDIDATE",
        },
        "excluded_interpretations": [],
        "next_checks": [],
    }
    diagnostics = {
        "capture": {"name": CAPTURE},
        "logical_call_count": 1,
        "accepted_logical_call_count": 0,
        "logical_calls": [{
            "logical_call_reference": f"ims-logical-call:{CAPTURE}:1.1",
            "grouping_status": "SINGLE_ATTEMPT",
            "grouping_accepted": False,
            "grouping_reason_codes": [],
            "ownership_status": "INSUFFICIENT_EVIDENCE",
            "member_ims_attempt_references": [f"ims-session:{CAPTURE}:1.1"],
            "member_sip_transaction_references": [],
            "dialog_branch_references": [],
            "source_stream_references": [],
            "shared_source_stream_references": [],
            "accepted_media_sections": [],
            "offer_answer_exchange_references": [],
            "candidate_rtp_transport_references": [],
            "repeated_sdp_observation_references": [],
            "unbound_sdp_message_references": [],
            "missing_and_ambiguous_evidence": [],
            "required_additional_evidence": [],
            "rtcp_evidence": {"ownership_status": "RTCP_NOT_OBSERVED"},
            "temporal_constraints": {"status": "LOGICAL_CALL_TEMPORAL_CONSTRAINT_INSUFFICIENT"},
            "last_supported_observation": {"frame_number": 3, "reference": "frame:3"},
            "first_supported_diagnostic_boundary": None,
            "diagnostic_review": {"diagnostic_result": result},
        }],
        "attempts": [],
        "ambiguity_inventory": [],
        "missing_evidence_inventory": [],
        "duplicate_observation_investigation": {},
    }
    (run / "media" / "ims-call-diagnostics.json").write_text(json.dumps(diagnostics), encoding="utf-8")
    (run / "ims-session-analysis.json").write_text(
        json.dumps({"session_attempts": [{
            "attempt_reference": f"ims-session:{CAPTURE}:1.1",
            "capture_file": CAPTURE,
            "initial_invite_event_reference": f"sip-event:{CAPTURE}:1.1",
            "initial_invite_transaction_reference": None,
            "invite_outcome": "NEGATIVE_FINAL_OBSERVED",
            "first_observed_frame": 1,
            "last_observed_frame": 3,
            "stage_evidence": {},
            "ack_evidence": {},
            "cancel_evidence": {"outcome": "NO_CANCEL_OBSERVED"},
            "branches": [],
        }]}),
        encoding="utf-8",
    )
    return run


def main() -> int:
    errors: list[str] = []

    for relative in REQUIRED_FILES:
        if not (ROOT / relative).is_file():
            errors.append(f"missing required file: {relative}")

    try:
        py_compile.compile(str(ROOT / "scripts" / "ims_review.py"), doraise=True)
    except py_compile.PyCompileError as exc:
        errors.append(f"ims_review.py does not compile: {exc}")

    test_source = (ROOT / "tests" / "test_ims_review.py").read_text(encoding="utf-8")
    for token in REQUIRED_TEST_TOKENS:
        if token not in test_source:
            errors.append(f"review test suite is missing coverage: {token}")

    rx_test_source = "\n".join(
        (ROOT / relative).read_text(encoding="utf-8")
        for relative in ("tests/test_ims_rx_correlation.py", "tests/test_ims_rx_review.py")
    )
    for token in RX_REQUIRED_TEST_TOKENS:
        if token not in rx_test_source:
            errors.append(f"Rx review test suite is missing coverage: {token}")

    workflow = (ROOT / "docs" / "ANALYSIS-WORKFLOW.md").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    documentation = workflow + "\n" + readme
    if "--review-pack" not in documentation:
        errors.append("documentation does not describe the --review-pack option")
    for gate in REQUIRED_DOC_GATES:
        if gate not in documentation:
            errors.append(f"documentation is missing review gate: {gate}")

    parser = _load_cli().build_parser()
    options = {action.dest for action in parser._actions}
    if "review_pack" not in options:
        errors.append("the unified CLI does not expose --review-pack")

    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        run = _fixture(base)
        sources = review.load_sources(run, capture_name=CAPTURE, capture_sha256=CAPTURE_SHA)
        files = review.build_review_pack(sources, overall_execution_status="PARTIAL", media_status=None)
        expected_names = {
            "index.md",
            "manifest.json",
            "evidence-index.json",
            "signaling-timeline.md",
            "registration-review.md",
            "call-review.md",
            "media-review.md",
            "rx-review.md",
            "unresolved-evidence.md",
        }
        if set(files) != expected_names:
            errors.append(f"review pack file set diverged: {sorted(files)}")
        manifest = json.loads(files["manifest.json"])
        index = json.loads(files["evidence-index.json"])
        if manifest["schema_version"] != review.REVIEW_SCHEMA_VERSION:
            errors.append("manifest schema version diverged from the module constant")
        for name, counts in manifest["collections"].items():
            if counts["produced"] != counts["published"] + counts["omitted"]:
                errors.append(f"collection {name} is not conserved")
        if index["cross_capture_entry_count"] != 0:
            errors.append("synthetic review reported a cross-capture reference")
        navigation = review.build_navigation(sources)
        resolved = review.resolve_reference(navigation, f"sip-event:{CAPTURE}:3.1")
        if resolved["status"] != "RESOLVED" or resolved["frame_number"] != 3:
            errors.append("source-frame navigation did not resolve the expected frame")
        missing = review.resolve_reference(navigation, f"sip-event:{CAPTURE}:999.1")
        if missing["status"] != "UNRESOLVED":
            errors.append("a missing source reference was not classified unresolved")
        if "SIP_UNBOUND_FINAL_RESPONSE_OBSERVED" not in files["call-review.md"]:
            errors.append("the unbound final-response review did not stay visible")
        if "VIA_SENT_BY_OR_TRANSPORT_MISMATCH" not in files["call-review.md"]:
            errors.append("the unbound-response reason code was not published")
        blob = "\n".join(files.values())
        for token in PRIVACY_TOKENS:
            if token in blob:
                errors.append(f"review output leaked a sensitive value: {token}")
        again = review.build_review_pack(sources, overall_execution_status="PARTIAL", media_status=None)
        if again != files:
            errors.append("review pack is not deterministic for the same inputs")
        destination = base / "out" / "ims-review"
        review.write_review_pack(destination, files)
        try:
            review.write_review_pack(destination, files)
        except review.ReviewError as exc:
            if exc.code != "OUTPUT_EXISTS":
                errors.append(f"unexpected overwrite error code: {exc.code}")
        else:
            errors.append("existing review pack was replaced without force")
        review.write_review_pack(destination, files, force=True)

    if errors:
        for error in errors:
            print(f"validate-ims-review: {error}", file=sys.stderr)
        return 1
    print("ims-review validation passed.")
    return 0


def _load_cli():
    spec = importlib.util.spec_from_file_location(
        "corenet_analyze_review_validator", ROOT / "scripts" / "corenet-analyze.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


if __name__ == "__main__":
    raise SystemExit(main())