#!/usr/bin/env python3
"""Deterministic tests for the offline IMS evidence review pack.

Every fixture is synthetic and sanitized. No raw capture is required and no
network service is contacted.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ims_review as review  # noqa: E402

CAPTURE = "sample.pcapng"
CAPTURE_SHA = "a" * 64


def _load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


corenet = _load_script("corenet_analyze_review", ROOT / "scripts" / "corenet-analyze.py")


# ---------------------------------------------------------------------------
# Synthetic artifact construction
# ---------------------------------------------------------------------------

SECRET_TOKENS = (
    "PRIVATE-CALL-ID",
    "sip:alice@registrar.example",
    "PRIVATE-NONCE-VALUE",
    "authorization-digest-secret",
    "10.55.66.77",
)


def _event(frame, occurrence, *, method=None, status=None, transaction=None, capture=CAPTURE):
    return {
        "source_reference": f"sip-event:{capture}:{frame}.{occurrence}",
        "frame_number": frame,
        "message_occurrence": occurrence,
        "capture_file": capture,
        "method": method,
        "status_code": status,
        "transaction_reference": transaction,
        "extraction_status": "OBSERVED",
        "message_type": "REQUEST" if method else "RESPONSE",
        "call_id_reference": "hmac-call-secret",
        "authorization": "authorization-digest-secret",
        "request_uri": "sip:alice@registrar.example",
    }


def _transaction(reference, method, request_frame, statuses, *, matching="MATCHED", response_frame=None):
    return {
        "transaction_reference": reference,
        "transaction_method": method,
        "request_frame": request_frame,
        "response_frame": response_frame,
        "final_response_status_codes": statuses,
        "observed_evidence_status": "FINAL_RESPONSE_OBSERVED" if statuses else "OPEN_IN_CAPTURE",
        "matching_status": matching,
        "missing_evidence": [],
        "conflict_findings": [],
    }


def _diagnostic_result(**overrides):
    result = {
        "observed_sip_outcome": "SIP_POSITIVE_FINAL_OUTCOME_OBSERVED",
        "logical_call_outcome": "ACCEPTED_INVITE_BRANCH_OBSERVED",
        "boundary_classification": "NO_ABNORMAL_EVIDENCE_OBSERVED",
        "diagnostic_completeness_status": "EVIDENCE_CHAIN_SUPPORTED",
        "identity_ambiguity_present": False,
        "sip_response_ownership": {
            "transaction_ownership_established": True,
            "bound_final_response_count": 1,
            "unbound_final_response_count": 0,
            "unbound_response_event_references": [],
            "unbound_response_status_codes": [],
        },
        "first_response_ownership_boundary": {},
        "excluded_interpretations": ["A SIP non-2xx response is not a root cause"],
        "next_checks": [],
    }
    result.update(overrides)
    return result


def _logical_call(reference, *, attempts, diagnostics_result=None, **overrides):
    call = {
        "logical_call_reference": reference,
        "grouping_status": "MULTI_HOP_PROVEN",
        "grouping_accepted": True,
        "grouping_reason_codes": ["NESTED_VIA_STACK"],
        "ownership_status": "LOGICAL_CALL_MEDIA_OWNED",
        "member_ims_attempt_references": list(attempts),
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
        "diagnostic_review": {"diagnostic_result": diagnostics_result or _diagnostic_result()},
    }
    call.update(overrides)
    return call


def _session_attempt(reference, invite_frame, *, outcome="ACCEPTED_2XX_OBSERVED", transaction=None):
    return {
        "attempt_reference": reference,
        "capture_file": CAPTURE,
        "initial_invite_event_reference": f"sip-event:{CAPTURE}:{invite_frame}.1",
        "initial_invite_transaction_reference": transaction,
        "invite_outcome": outcome,
        "first_observed_frame": invite_frame,
        "last_observed_frame": invite_frame + 1,
        "stage_evidence": {
            "provisional_response_event_references": [],
            "accepted_2xx_event_references": [],
            "negative_final_event_references": [],
        },
        "ack_evidence": {"ack_event_references": []},
        "cancel_evidence": {"outcome": "NO_CANCEL_OBSERVED"},
        "branches": [],
    }


def _write_run_dir(tmp: Path, *, events, transactions=None, dialogs=None, registration=None,
                   session=None, diagnostics=None, streams=None):
    run = tmp / "run"
    (run / "media").mkdir(parents=True, exist_ok=True)
    with (run / "sip-events.jsonl").open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event) + "\n")
    (run / "sip-transactions.json").write_text(
        json.dumps({
            "analysis_version": "1.0.0",
            "transaction_count": len(transactions or []),
            "transactions": transactions or [],
        }),
        encoding="utf-8",
    )
    (run / "sip-dialogs.json").write_text(
        json.dumps({"analysis_version": "1.0.0", "dialog_count": len(dialogs or []), "dialogs": dialogs or []}),
        encoding="utf-8",
    )
    if registration is not None:
        (run / "ims-registration-analysis.json").write_text(
            json.dumps(registration), encoding="utf-8"
        )
    if session is not None:
        (run / "ims-session-analysis.json").write_text(json.dumps(session), encoding="utf-8")
    if diagnostics is not None:
        (run / "media" / "ims-call-diagnostics.json").write_text(
            json.dumps(diagnostics), encoding="utf-8"
        )
    if streams is not None:
        (run / "media" / "rtp-stream-analysis.json").write_text(json.dumps(streams), encoding="utf-8")
        (run / "media" / "sdp-rtp-transport.json").write_text(
            json.dumps({"correlation_count": 1}), encoding="utf-8"
        )
        (run / "media" / "ims-media-signaling.json").write_text(
            json.dumps({"exchange_count": 1}), encoding="utf-8"
        )
        (run / "media" / "ims-media-session.json").write_text(
            json.dumps({"transport_observation_count": 1}), encoding="utf-8"
        )
    return run


def _build(tmp: Path, **kwargs):
    run = _write_run_dir(tmp, **kwargs)
    sources = review.load_sources(run, capture_name=CAPTURE, capture_sha256=CAPTURE_SHA)
    files = review.build_review_pack(sources, overall_execution_status="COMPLETED", media_status="SUCCESS")
    return run, sources, files


def _manifest(files):
    return json.loads(files["manifest.json"])


def _evidence(files):
    return json.loads(files["evidence-index.json"])


class ReviewBuilderTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.tmp = Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    # -- navigation ---------------------------------------------------------
    def test_source_frame_navigation_resolves(self):
        events = [
            _event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(2, 1, status=100, transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(3, 1, status=403, transaction=None),
        ]
        transactions = [_transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [403], matching="MATCHED")]
        _, _, files = _build(self.tmp, events=events, transactions=transactions)
        index = _evidence(files)
        self.assertEqual(index["entry_count"], index["resolved_entry_count"])
        frames = {entry["event_reference"]: entry["frame_number"] for entry in index["entries"]}
        self.assertEqual(frames[f"sip-event:{CAPTURE}:3.1"], 3)

    def test_missing_source_reference_is_unresolved(self):
        events = [_event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1")]
        transactions = [_transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [200])]
        _, sources, _ = _build(self.tmp, events=events, transactions=transactions)
        navigation = review.build_navigation(sources)
        resolved = review.resolve_reference(navigation, f"sip-event:{CAPTURE}:999.1")
        self.assertEqual(resolved["status"], "UNRESOLVED")
        self.assertIsNone(resolved["frame_number"])

    def test_cross_capture_reference_rejected(self):
        events = [_event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1")]
        transactions = [_transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [200])]
        _, sources, _ = _build(self.tmp, events=events, transactions=transactions)
        navigation = review.build_navigation(sources)
        resolved = review.resolve_reference(navigation, "sip-event:OTHER.pcapng:1.1")
        self.assertEqual(resolved["status"], "CROSS_CAPTURE")

    def test_cross_capture_artifact_is_rejected(self):
        events = [_event(1, 1, method="INVITE", transaction=None, capture="OTHER.pcapng")]
        run = _write_run_dir(self.tmp, events=events)
        sources = review.load_sources(run, capture_name=CAPTURE, capture_sha256=CAPTURE_SHA)
        statuses = {entry["artifact_type"]: entry.get("status") for entry in sources["artifacts"]}
        self.assertEqual(statuses["sip_events"], "CROSS_CAPTURE_ARTIFACT")
        files = review.build_review_pack(sources, overall_execution_status="COMPLETED", media_status=None)
        self.assertFalse(_manifest(files)["review_complete"])

    def test_source_artifact_hash_mismatch_rejected(self):
        events = [_event(1, 1, method="INVITE", transaction=None)]
        run = _write_run_dir(self.tmp, events=events)
        sources = review.load_sources(
            run,
            capture_name=CAPTURE,
            capture_sha256=CAPTURE_SHA,
            expected_artifact_hashes={"sip_events": "0" * 64},
        )
        statuses = {entry["artifact_type"]: entry.get("status") for entry in sources["artifacts"]}
        self.assertEqual(statuses["sip_events"], "HASH_MISMATCH")
        files = review.build_review_pack(sources, overall_execution_status="COMPLETED", media_status=None)
        self.assertFalse(_manifest(files)["review_complete"])

    def test_artifact_hash_is_recomputed_from_content(self):
        events = [_event(1, 1, method="INVITE", transaction=None)]
        run, sources, files = _build(self.tmp, events=events)
        path = run / "sip-events.jsonl"
        declared = _evidence(files)["artifact_hashes"]["sip_events"]
        self.assertEqual(declared, hashlib.sha256(path.read_bytes()).hexdigest())

    def test_duplicate_event_reference_detected(self):
        event = _event(1, 1, method="INVITE", transaction=None)
        events = [event, dict(event)]
        run = _write_run_dir(self.tmp, events=events)
        sources = review.load_sources(run, capture_name=CAPTURE, capture_sha256=CAPTURE_SHA)
        files = review.build_review_pack(sources, overall_execution_status="COMPLETED", media_status=None)
        index = _evidence(files)
        self.assertEqual(index["duplicate_reference_count"], 1)
        self.assertEqual(index["duplicate_references"], [f"sip-event:{CAPTURE}:1.1"])

    # -- registration -------------------------------------------------------
    def _registration(self, *, established):
        association = {
            "status": "ASSOCIATED" if established else "NOT_ASSOCIATED",
            "challenge_transaction_reference": f"sip-transaction:{CAPTURE}:request:1.1",
            "challenge_response_event_reference": f"sip-event:{CAPTURE}:2.1",
            "retry_transaction_reference": f"sip-transaction:{CAPTURE}:request:4.1" if established else None,
            "retry_request_event_reference": f"sip-event:{CAPTURE}:4.1" if established else None,
            "candidate_transaction_references": [f"sip-transaction:{CAPTURE}:request:4.1"],
            "basis": ["challenge_observed"],
            "missing_evidence": [] if established else ["AUTHORIZATION_NOT_OBSERVED"],
            "conflict_findings": [] if established else ["AUTHORIZATION_PRECEDED_CHALLENGE"],
        }
        return {
            "analysis_version": "1.3.0",
            "completeness": {"procedure_count": 1, "attempt_count": 1},
            "registration_procedures": [{
                "procedure_reference": f"ims-registration-procedure:{CAPTURE}:1.1",
                "capture_identity": CAPTURE,
                "procedure_status": "CANDIDATE_RETRY_CHAIN",
                "retry_association_status": association["status"],
                "retry_association_established": established,
                "member_attempt_references": [f"sip-registration:{CAPTURE}:1.1"],
                "member_transaction_references": [f"sip-transaction:{CAPTURE}:request:1.1"],
                "request_event_references": [f"sip-event:{CAPTURE}:1.1", f"sip-event:{CAPTURE}:4.1"],
                "response_event_references": [f"sip-event:{CAPTURE}:2.1"],
                "challenge_event_references": [f"sip-event:{CAPTURE}:2.1"],
                "authorized_request_event_references": [f"sip-event:{CAPTURE}:4.1"],
                "final_response_event_references": [f"sip-event:{CAPTURE}:2.1"],
                "final_response_status_codes": [401],
                "cseq_values": [609, 610],
                "via_branch_count": 2,
                "observation_count": 2,
                "sip_outcome": "AUTHENTICATION_CHALLENGE_OBSERVED",
                "authentication_evidence_status": "CHALLENGE_RETRY_ASSOCIATED" if established else "RETRY_NOT_ESTABLISHED",
                "challenge_retry_association": association,
                "authorization_present_before_challenge": not established,
                "missing_evidence": association["missing_evidence"],
                "conflict_findings": association["conflict_findings"],
            }],
            "registration_attempts": [],
        }

    def _registration_events(self):
        return [
            _event(1, 1, method="REGISTER", transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(2, 1, status=401),
            _event(4, 1, method="REGISTER", transaction=f"sip-transaction:{CAPTURE}:request:4.1"),
        ]

    def test_registration_candidate_is_not_a_confirmed_retry(self):
        _, _, files = _build(
            self.tmp,
            events=self._registration_events(),
            registration=self._registration(established=False),
        )
        text = files["registration-review.md"]
        self.assertIn("candidate", text.lower())
        self.assertIn("Confirmed retry associations: 0", text)
        self.assertIn("Retry association established | False", text)
        self.assertIn("AUTHORIZATION_PRECEDED_CHALLENGE", text)
        self.assertNotIn("CHALLENGE_RETRY_CHAIN", text)

    def test_registration_established_retry_is_published(self):
        _, _, files = _build(
            self.tmp,
            events=self._registration_events(),
            registration=self._registration(established=True),
        )
        text = files["registration-review.md"]
        self.assertIn("Retry association established | True", text)
        self.assertIn(f"sip-event:{CAPTURE}:4.1", text)

    # -- calls --------------------------------------------------------------
    def test_unbound_403_is_observed_without_ownership(self):
        events = [
            _event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(2, 1, status=100),
            _event(3, 1, status=403),
        ]
        transactions = [_transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [403], matching="RESPONSE_ONLY")]
        result = _diagnostic_result(
            observed_sip_outcome="SIP_UNBOUND_FINAL_RESPONSE_OBSERVED",
            logical_call_outcome="UNRESOLVED_LOGICAL_CALL_OUTCOME",
            boundary_classification="SIP_UNBOUND_FINAL_RESPONSE_OBSERVED",
            sip_response_ownership={
                "transaction_ownership_established": False,
                "bound_final_response_count": 0,
                "unbound_final_response_count": 1,
                "unbound_response_event_references": [f"sip-event:{CAPTURE}:3.1"],
                "unbound_response_status_codes": [403],
            },
            first_response_ownership_boundary={
                "evidence_status": "UNBOUND_SIP_RESPONSE_OBSERVED",
                "reason_code": "VIA_SENT_BY_OR_TRANSPORT_MISMATCH",
                "frame_number": 3,
                "candidate_request_count": 1,
                "candidate_request_references": [f"sip-event:{CAPTURE}:1.1"],
                "ambiguity_status": "UNIQUE_CANDIDATE",
            },
        )
        session = {"session_attempts": [_session_attempt(f"ims-session:{CAPTURE}:1.1", 1, outcome="NEGATIVE_FINAL_OBSERVED", transaction=f"sip-transaction:{CAPTURE}:request:1.1")]}
        diagnostics = {
            "capture": {"name": CAPTURE},
            "logical_call_count": 1,
            "accepted_logical_call_count": 0,
            "logical_calls": [_logical_call(f"ims-logical-call:{CAPTURE}:1.1", attempts=[f"ims-session:{CAPTURE}:1.1"], diagnostics_result=result, ownership_status="INSUFFICIENT_EVIDENCE")],
            "attempts": [],
            "ambiguity_inventory": [],
            "missing_evidence_inventory": [],
            "duplicate_observation_investigation": {},
        }
        _, _, files = _build(self.tmp, events=events, transactions=transactions, session=session, diagnostics=diagnostics)
        text = files["call-review.md"]
        self.assertIn("SIP_UNBOUND_FINAL_RESPONSE_OBSERVED", text)
        self.assertIn("VIA_SENT_BY_OR_TRANSPORT_MISMATCH", text)
        self.assertIn("transaction ownership is not established", text)
        self.assertIn("UNBOUND_FINAL_RESPONSE", files["unresolved-evidence.md"])
        self.assertNotIn("ACCEPTED_INVITE_BRANCH_OBSERVED", text)

    def _negative_call(self, status):
        events = [
            _event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(2, 1, status=status, transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
        ]
        transactions = [_transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [status])]
        session_attempt = _session_attempt(f"ims-session:{CAPTURE}:1.1", 1, outcome="NEGATIVE_FINAL_OBSERVED", transaction=f"sip-transaction:{CAPTURE}:request:1.1")
        session_attempt["stage_evidence"]["negative_final_event_references"] = [f"sip-event:{CAPTURE}:2.1"]
        session = {"session_attempts": [session_attempt]}
        result = _diagnostic_result(
            observed_sip_outcome="SIP_NEGATIVE_FINAL_OUTCOME_OBSERVED",
            logical_call_outcome="NEGATIVE_INVITE_OUTCOME_OBSERVED",
            boundary_classification="OBSERVED_NEGATIVE_SIP_OUTCOME",
        )
        diag_attempt = {
            "attempt_reference": f"ims-session:{CAPTURE}:1.1",
            "sip_final_outcome": {"classification": "SIP_NEGATIVE_FINAL_OUTCOME_OBSERVED", "final_status_codes": [status]},
        }
        diagnostics = {
            "capture": {"name": CAPTURE},
            "logical_call_count": 1,
            "accepted_logical_call_count": 0,
            "logical_calls": [_logical_call(f"ims-logical-call:{CAPTURE}:1.1", attempts=[f"ims-session:{CAPTURE}:1.1"], diagnostics_result=result, ownership_status="SIGNALING_ONLY")],
            "attempts": [diag_attempt],
            "ambiguity_inventory": [],
            "missing_evidence_inventory": [],
            "duplicate_observation_investigation": {},
        }
        return _build(self.tmp, events=events, transactions=transactions, session=session, diagnostics=diagnostics)

    def test_bound_486_negative_outcome(self):
        _, _, files = self._negative_call(486)
        text = files["call-review.md"]
        self.assertIn("SIP_NEGATIVE_FINAL_OUTCOME_OBSERVED", text)
        self.assertIn(f"sip-event:{CAPTURE}:2.1", text)
        self.assertNotIn("busy", text.lower())

    def test_bound_503_negative_outcome(self):
        _, _, files = self._negative_call(503)
        self.assertIn("SIP_NEGATIVE_FINAL_OUTCOME_OBSERVED", files["call-review.md"])
        self.assertNotIn("overload", files["call-review.md"].lower())

    def test_forked_cancel_487_is_normal_termination(self):
        events = [
            _event(124, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:124.1"),
            _event(234, 1, method="CANCEL", transaction=f"sip-transaction:{CAPTURE}:request:234.1"),
            _event(237, 1, status=200, transaction=f"sip-transaction:{CAPTURE}:request:234.1"),
            _event(398, 1, status=487, transaction=f"sip-transaction:{CAPTURE}:request:124.1"),
            _event(155, 1, status=200, transaction=f"sip-transaction:{CAPTURE}:request:155.1"),
        ]
        transactions = [
            _transaction(f"sip-transaction:{CAPTURE}:request:124.1", "INVITE", 124, [487]),
            _transaction(f"sip-transaction:{CAPTURE}:request:234.1", "CANCEL", 234, [200]),
            _transaction(f"sip-transaction:{CAPTURE}:request:155.1", "INVITE", 155, [200]),
        ]
        session_attempt = _session_attempt(f"ims-session:{CAPTURE}:124.1", 124, outcome="NEGATIVE_FINAL_OBSERVED", transaction=f"sip-transaction:{CAPTURE}:request:124.1")
        session_attempt["cancel_evidence"] = {
            "outcome": "CANCEL_INVITE_SEQUENCE_OBSERVED",
            "association_status": "ASSOCIATED",
            "cancel_request_event_references": [f"sip-event:{CAPTURE}:234.1"],
            "cancel_final_response_event_references": [f"sip-event:{CAPTURE}:237.1"],
            "invite_final_response_status": 487,
            "invite_transaction_termination_established": False,
        }
        session = {"session_attempts": [session_attempt]}
        diag_attempt = {
            "attempt_reference": f"ims-session:{CAPTURE}:124.1",
            "sip_final_outcome": {
                "classification": "SIP_CANCELLED_INVITE_OUTCOME_OBSERVED",
                "cancel_relationship_established": True,
                "cancel_request_event_references": [f"sip-event:{CAPTURE}:234.1"],
                "cancel_response_event_references": [f"sip-event:{CAPTURE}:237.1"],
                "cancel_response_status_codes": [200],
                "final_response_references": [f"sip-event:{CAPTURE}:398.1"],
                "final_status_codes": [487],
                "protocol_violation_findings": [],
            },
        }
        result = _diagnostic_result(
            observed_sip_outcome="SIP_CANCELLED_INVITE_OUTCOME_OBSERVED",
            logical_call_outcome="MIXED_FORK_OUTCOMES_OBSERVED",
            boundary_classification="OBSERVED_CANCELLED_SIP_OUTCOME",
            identity_ambiguity_present=True,
        )
        diagnostics = {
            "capture": {"name": CAPTURE},
            "logical_call_count": 1,
            "accepted_logical_call_count": 0,
            "logical_calls": [_logical_call(f"ims-logical-call:{CAPTURE}:122.1", attempts=[f"ims-session:{CAPTURE}:124.1"], diagnostics_result=result, grouping_status="AMBIGUOUS_MULTI_HOP", grouping_accepted=False)],
            "attempts": [diag_attempt],
            "ambiguity_inventory": [],
            "missing_evidence_inventory": [],
            "duplicate_observation_investigation": {},
        }
        _, _, files = _build(self.tmp, events=events, transactions=transactions, session=session, diagnostics=diagnostics)
        text = files["call-review.md"]
        self.assertIn("SIP_CANCELLED_INVITE_OUTCOME_OBSERVED", text)
        self.assertIn("cancel_frames=[234]", text)
        self.assertIn("invite_final_frames=[398]", text)
        self.assertIn("protocol_violation_findings=[]", text)
        self.assertIn("not a protocol violation", text)
        self.assertNotIn("OBSERVED_PROTOCOL_VIOLATION", text)

    def test_multiple_independent_calls(self):
        events = [
            _event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(2, 1, status=200, transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(10, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:10.1"),
            _event(11, 1, status=200, transaction=f"sip-transaction:{CAPTURE}:request:10.1"),
        ]
        transactions = [
            _transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [200]),
            _transaction(f"sip-transaction:{CAPTURE}:request:10.1", "INVITE", 10, [200]),
        ]
        session = {"session_attempts": [
            _session_attempt(f"ims-session:{CAPTURE}:1.1", 1, transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _session_attempt(f"ims-session:{CAPTURE}:10.1", 10, transaction=f"sip-transaction:{CAPTURE}:request:10.1"),
        ]}
        diagnostics = {
            "capture": {"name": CAPTURE},
            "logical_call_count": 2,
            "accepted_logical_call_count": 2,
            "logical_calls": [
                _logical_call(f"ims-logical-call:{CAPTURE}:1.1", attempts=[f"ims-session:{CAPTURE}:1.1"]),
                _logical_call(f"ims-logical-call:{CAPTURE}:10.1", attempts=[f"ims-session:{CAPTURE}:10.1"]),
            ],
            "attempts": [],
            "ambiguity_inventory": [],
            "missing_evidence_inventory": [],
            "duplicate_observation_investigation": {},
        }
        _, _, files = _build(self.tmp, events=events, transactions=transactions, session=session, diagnostics=diagnostics)
        self.assertIn("Logical calls: 2", files["call-review.md"])
        manifest = _manifest(files)
        self.assertEqual(manifest["collections"]["logical_calls"]["published"], 2)

    def test_conflicting_identity_is_not_merged(self):
        events = [
            _event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(2, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:2.1"),
        ]
        result = _diagnostic_result(
            observed_sip_outcome="SIP_OUTCOME_IDENTITY_AMBIGUOUS",
            logical_call_outcome="UNRESOLVED_LOGICAL_CALL_OUTCOME",
            boundary_classification="IDENTITY_AMBIGUITY",
            identity_ambiguity_present=True,
        )
        diagnostics = {
            "capture": {"name": CAPTURE},
            "logical_call_count": 1,
            "accepted_logical_call_count": 0,
            "logical_calls": [_logical_call(f"ims-logical-call:{CAPTURE}:1.1", attempts=[], diagnostics_result=result, grouping_status="AMBIGUOUS_MULTI_HOP", grouping_accepted=False, ownership_status="INSUFFICIENT_EVIDENCE")],
            "attempts": [],
            "ambiguity_inventory": [{"reference": f"ims-session:{CAPTURE}:1.1", "reason_code": "AMBIGUOUS_OWNERSHIP", "scope": "ATTEMPT"}],
            "missing_evidence_inventory": [],
            "duplicate_observation_investigation": {},
        }
        _, _, files = _build(self.tmp, events=events, diagnostics=diagnostics)
        text = files["call-review.md"]
        self.assertIn("AMBIGUOUS_MULTI_HOP", text)
        self.assertIn("Identity ambiguity | True", text)
        self.assertIn("AMBIGUOUS_OWNERSHIP", files["unresolved-evidence.md"])

    # -- media / optional stages -------------------------------------------
    def test_optional_media_stage_absent(self):
        events = [_event(1, 1, method="INVITE", transaction=None)]
        _, _, files = _build(self.tmp, events=events)
        self.assertIn("not observed", files["media-review.md"].lower())
        self.assertIn("No accepted SIP session or per-call diagnostic artifact", files["call-review.md"])
        manifest = _manifest(files)
        self.assertEqual(manifest["collections"]["source_streams"]["produced"], 0)
        self.assertTrue(manifest["review_complete"])

    def test_sip_only_call_review_without_diagnostics(self):
        events = [
            _event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(2, 1, status=100, transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(3, 1, status=486, transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
        ]
        transactions = [_transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [486])]
        attempt = _session_attempt(f"ims-session:{CAPTURE}:1.1", 1, outcome="NEGATIVE_FINAL_OBSERVED", transaction=f"sip-transaction:{CAPTURE}:request:1.1")
        attempt["stage_evidence"]["negative_final_event_references"] = [f"sip-event:{CAPTURE}:3.1"]
        session = {"session_attempts": [attempt]}
        _, _, files = _build(self.tmp, events=events, transactions=transactions, session=session)
        text = files["call-review.md"]
        self.assertIn("SIP_NEGATIVE_FINAL_OUTCOME_OBSERVED", text)
        self.assertIn(f"sip-event:{CAPTURE}:3.1", text)
        self.assertNotIn("Call review is not observed", text)
        self.assertEqual(_manifest(files)["collections"]["logical_calls"]["published"], 1)

    def test_empty_inventory_still_builds(self):
        _, _, files = _build(self.tmp, events=[])
        self.assertIn("not observed", files["registration-review.md"].lower())
        manifest = _manifest(files)
        self.assertEqual(manifest["collections"]["registration_procedures"]["produced"], 0)
        self.assertTrue(manifest["review_complete"])

    def test_media_source_streams_published(self):
        events = [_event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1")]
        transactions = [_transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [200])]
        streams = {
            "source_stream_count": 1,
            "unassigned_packet_count": 0,
            "rtcp_observation_status": "RTCP_NOT_OBSERVED",
            "source_streams": [{
                "source_stream_reference": f"rtp-source-stream:{CAPTURE}:9:abcd1234",
                "rtp_packet_count": 54,
                "first_frame_number": 139,
                "last_frame_number": 363,
                "sequence_validation_status": "VALIDATED",
                "observed_sequence_gap_count": 0,
                "unobserved_sequence_number_slot_count": 0,
                "duplicate_sequence_observation_count": 26,
                "out_of_order_packet_count": 0,
                "sequence_wrap_count": 0,
                "restart_pattern_count": 0,
                "missing_evidence": [],
                "conflict_findings": [],
            }],
        }
        diagnostics = {
            "capture": {"name": CAPTURE},
            "logical_call_count": 1,
            "accepted_logical_call_count": 1,
            "logical_calls": [_logical_call(
                f"ims-logical-call:{CAPTURE}:1.1",
                attempts=[],
                source_stream_references=[f"rtp-source-stream:{CAPTURE}:9:abcd1234"],
                accepted_media_sections=[f"sip-event:{CAPTURE}:1.1"],
                offer_answer_exchange_references=[f"ims-media-signaling:{CAPTURE}:1.1"],
            )],
            "attempts": [],
            "ambiguity_inventory": [],
            "missing_evidence_inventory": [],
            "duplicate_observation_investigation": {"classification_counts": {"MULTI_VANTAGE_SUPPORTED": 26}},
        }
        _, _, files = _build(self.tmp, events=events, transactions=transactions, diagnostics=diagnostics, streams=streams)
        text = files["media-review.md"]
        self.assertIn(f"rtp-source-stream:{CAPTURE}:9:abcd1234", text)
        self.assertIn("139-363", text)
        self.assertIn("No MOS", text)
        manifest = _manifest(files)
        self.assertEqual(manifest["collections"]["source_streams"]["published"], 1)

    # -- conservation / truncation -----------------------------------------
    def test_full_versus_truncated_review(self):
        events = [_event(frame, 1, method="OPTIONS") for frame in range(1, review.MAX_EVIDENCE_ENTRIES + 60)]
        _, _, files = _build(self.tmp, events=events)
        index = _evidence(files)
        self.assertEqual(index["omitted_entry_count"], 59)
        self.assertFalse(_manifest(files)["review_complete"])
        self.assertIn("additional event(s) omitted", files["signaling-timeline.md"])

    def test_count_conservation_invariants(self):
        events = [
            _event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(2, 1, status=200, transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
        ]
        transactions = [_transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [200])]
        _, _, files = _build(self.tmp, events=events, transactions=transactions)
        manifest = _manifest(files)
        for name, counts in manifest["collections"].items():
            self.assertEqual(
                counts["produced"],
                counts["published"] + counts["omitted"],
                msg=f"{name} is not conserved",
            )
            self.assertTrue(counts["conserved"], msg=name)

    # -- determinism / agreement / privacy ---------------------------------
    def test_deterministic_replay(self):
        events = [_event(1, 1, method="INVITE", transaction=None)]
        _, _, first = _build(self.tmp, events=events)
        second_dir = self.tmp / "second"
        second_dir.mkdir()
        _, _, second = _build(second_dir, events=events)
        self.assertEqual(first, second)

    def test_report_and_json_agree(self):
        events = [_event(1, 1, method="INVITE", transaction=None)]
        _, _, files = _build(self.tmp, events=events)
        summary = review.review_pack_summary(files)
        manifest = _manifest(files)
        self.assertEqual(summary["collections"], manifest["collections"])
        self.assertEqual(summary["entry_count"], _evidence(files)["entry_count"])
        self.assertEqual(summary["capture_sha256"], CAPTURE_SHA)

    def test_privacy_never_leaks_identities(self):
        events = [
            _event(1, 1, method="INVITE", transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
            _event(2, 1, status=200, transaction=f"sip-transaction:{CAPTURE}:request:1.1"),
        ]
        transactions = [_transaction(f"sip-transaction:{CAPTURE}:request:1.1", "INVITE", 1, [200])]
        _, _, files = _build(self.tmp, events=events, transactions=transactions)
        blob = "\n".join(files.values())
        for token in SECRET_TOKENS:
            self.assertNotIn(token, blob, msg=token)
        self.assertNotIn("PRIVATE-NONCE-VALUE", blob)

    # -- output publication -------------------------------------------------
    def test_atomic_output_and_overwrite_protection(self):
        events = [_event(1, 1, method="INVITE", transaction=None)]
        _, _, files = _build(self.tmp, events=events)
        destination = self.tmp / "out" / "ims-review"
        review.write_review_pack(destination, files)
        self.assertTrue((destination / "manifest.json").is_file())
        with self.assertRaises(review.ReviewError) as raised:
            review.write_review_pack(destination, files)
        self.assertEqual(raised.exception.code, "OUTPUT_EXISTS")
        review.write_review_pack(destination, files, force=True)
        leftovers = [path for path in destination.parent.iterdir() if path.name.startswith(".ims-review-")]
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()