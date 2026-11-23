#!/usr/bin/env python3
"""Deterministic tests for Rx evidence in the offline IMS review pack.

Every fixture is synthetic and sanitized. The review pack consumes accepted
producer artifacts only; no capture or decoder is required.
"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ims_review as review  # noqa: E402

CAPTURE = "rx-review.pcapng"
CAPTURE_SHA = "e" * 64
OTHER_CAPTURE = "other.pcapng"
FLOW_REFERENCE = f"diameter-rx-flow:{CAPTURE}:11.1:1.1.1"
OBSERVATION_REFERENCE = f"diameter-ims-rx:{CAPTURE}:11.1"
SECRETS = (
    "RAW-SESSION-ID-VALUE",
    "permit out 17 from 2001:db8::1 50000 to 2001:db8::2 40000",
    "RAW-SUBSCRIBER-IDENTITY",
)


def _event(frame, occurrence, method="INVITE"):
    return {
        "source_reference": f"sip-event:{CAPTURE}:{frame}.{occurrence}",
        "frame_number": frame,
        "message_occurrence": occurrence,
        "capture_file": CAPTURE,
        "method": method,
        "status_code": None,
        "transaction_reference": f"sip-transaction:{CAPTURE}:request:{frame}.{occurrence}",
        "extraction_status": "OBSERVED",
    }


def _rx_artifact(*, capture=CAPTURE, raw_session=True):
    observation = {
        "observation_reference": OBSERVATION_REFERENCE,
        "command_code": 265,
        "command_name": "AA",
        "request_message_name": "AAR",
        "answer_message_name": "AAA",
        "transaction_reference": f"diameter-transaction:{CAPTURE}:265:11.1",
        "correlation_status": "MATCHED",
        "request_frame": 11,
        "answer_frame": 12,
        "procedure_outcome": "AUTHORIZATION_SUCCESS_RESPONSE_OBSERVED",
        "result": {
            "status": "SINGLE_BASE",
            "base_result_codes": [2001],
            "experimental_result_codes": [],
            "header_error_flag": False,
        },
        "media_authorization": {
            "media_component_count": 1,
            "media_sub_component_count": 1,
            "flow_description_count": 2,
            "codec_data_present": True,
            "specific_actions": ["INDICATION_OF_LOSS_OF_BEARER"],
            "structure_proven": True,
            "undecoded_component_count": 0,
        },
        "bearer_evidence_status": "BEARER_ESTABLISHMENT_NOT_PROVEN",
        "rtp_delivery_status": "RTP_DELIVERY_NOT_PROVEN",
        "missing_evidence": ["MEDIA_BEARER_EVIDENCE"],
        "session_id": "RAW-SESSION-ID-VALUE" if raw_session else None,
        "subscription_id": "RAW-SUBSCRIBER-IDENTITY",
    }
    flow = {
        "flow_reference": FLOW_REFERENCE,
        "media_component_number": 1,
        "flow_number": 1,
        "direction": "out",
        "source_endpoint_reference": "endpoint-hmac-sha256:v1:" + "1" * 64,
        "destination_endpoint_reference": "endpoint-hmac-sha256:v1:" + "2" * 64,
        "endpoint_reference_status": "ESTABLISHED",
        "source_event_reference": f"diameter-event:{capture}:11.1",
        "flow_description": "permit out 17 from 2001:db8::1 50000 to 2001:db8::2 40000",
    }
    return {
        "analysis_name": "diameter-ims-rx",
        "analysis_version": "1.0.0",
        "capability": {"application_id": 16777236, "application_name": "Rx"},
        "command_inventory": [{
            "command_code": 265,
            "command_name": "AA",
            "request_name": "AAR",
            "answer_name": "AAA",
            "observation_count": 1,
        }],
        "input_provenance": {"capture_files": [capture], "capture_sha256": CAPTURE_SHA},
        "observations": [observation],
        "flow_inventory": {
            "endpoint_key_status": "PROVIDED",
            "flow_count": 1,
            "flows": [flow],
        },
        "completeness": {"observation_count": 1, "flow_count": 1},
    }


def _write_run(tmp: Path, *, rx="default", unreadable_rx=False):
    run = tmp / "run"
    (run / "media").mkdir(parents=True, exist_ok=True)
    with (run / "sip-events.jsonl").open("w", encoding="utf-8") as handle:
        handle.write(json.dumps(_event(1, 1)) + "\n")
    (run / "sip-transactions.json").write_text(
        json.dumps({"analysis_version": "1.0.0", "transaction_count": 0, "transactions": []}),
        encoding="utf-8",
    )
    (run / "sip-dialogs.json").write_text(
        json.dumps({"analysis_version": "1.0.0", "dialog_count": 0, "dialogs": []}),
        encoding="utf-8",
    )
    if unreadable_rx:
        (run / "diameter-ims-rx-analysis.json").write_text("{not-json", encoding="utf-8")
    elif rx == "default":
        (run / "diameter-ims-rx-analysis.json").write_text(
            json.dumps(_rx_artifact()), encoding="utf-8"
        )
    elif rx == "cross-capture":
        (run / "diameter-ims-rx-analysis.json").write_text(
            json.dumps(_rx_artifact(capture=OTHER_CAPTURE)), encoding="utf-8"
        )
    return run


def _build(tmp: Path, **kwargs):
    run = _write_run(tmp, **kwargs)
    sources = review.load_sources(run, capture_name=CAPTURE, capture_sha256=CAPTURE_SHA)
    files = review.build_review_pack(sources, overall_execution_status="PARTIAL", media_status=None)
    return run, sources, files


class RxReviewPackTestCase(unittest.TestCase):
    def setUp(self):
        self._temporary = tempfile.TemporaryDirectory()
        self.tmp = Path(self._temporary.name)

    def tearDown(self):
        self._temporary.cleanup()

    def test_rx_review_pack_generation(self):
        _, _, files = _build(self.tmp)
        self.assertIn("rx-review.md", files)
        text = files["rx-review.md"]
        self.assertIn("AAR/AAA", text)
        self.assertIn("MATCHED", text)
        self.assertIn("frame.number == 11", text)
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(manifest["collections"]["rx_observations"]["produced"], 1)
        self.assertEqual(manifest["collections"]["rx_observations"]["published"], 1)
        self.assertEqual(manifest["rx_evidence"]["status"], "COMPLETED")

    def test_rx_source_frames_navigate(self):
        _, sources, files = _build(self.tmp)
        navigation = review.build_navigation(sources)
        resolved = review.resolve_reference(navigation, OBSERVATION_REFERENCE)
        self.assertEqual(resolved["status"], "RESOLVED")
        self.assertEqual(resolved["frame_number"], 11)
        index = json.loads(files["evidence-index.json"])
        frames = {entry["event_reference"]: entry.get("frame_number") for entry in index["entries"]}
        self.assertEqual(frames[OBSERVATION_REFERENCE], 11)
        self.assertEqual(frames[FLOW_REFERENCE], 11)

    def test_missing_rx_is_not_observed_not_failed(self):
        _, _, files = _build(self.tmp, rx=None)
        text = files["rx-review.md"]
        self.assertIn("not observed", text)
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(manifest["collections"]["rx_observations"]["produced"], 0)
        self.assertEqual(manifest["rx_evidence"]["status"], "NOT_OBSERVED")
        self.assertIn("call-review.md", files)

    def test_unreadable_rx_keeps_sip_evidence(self):
        _, sources, files = _build(self.tmp, unreadable_rx=True)
        artifacts = {item["artifact_type"]: item for item in sources["artifacts"]}
        self.assertEqual(artifacts["rx_analysis"]["status"], "UNREADABLE")
        index = json.loads(files["evidence-index.json"])
        references = {entry["event_reference"] for entry in index["entries"]}
        self.assertIn("sip-event:rx-review.pcapng:1.1", references)
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(manifest["collections"]["sip_events"]["produced"], 1)
        self.assertEqual(manifest["rx_evidence"]["status"], "NOT_OBSERVED")

    def test_cross_capture_rx_artifact_is_rejected(self):
        _, sources, files = _build(self.tmp, rx="cross-capture")
        artifacts = {item["artifact_type"]: item for item in sources["artifacts"]}
        self.assertEqual(artifacts["rx_analysis"]["status"], "CROSS_CAPTURE_ARTIFACT")
        self.assertIn("not observed", files["rx-review.md"])

    def test_deterministic_replay(self):
        _, _, first = _build(self.tmp)
        _, _, second = _build(self.tmp)
        self.assertEqual(first, second)

    def test_json_and_markdown_agree(self):
        _, _, files = _build(self.tmp)
        manifest = json.loads(files["manifest.json"])
        text = files["rx-review.md"]
        self.assertIn("Rx observations: 1", text)
        self.assertIn("flows: 1", text)
        self.assertEqual(manifest["collections"]["rx_observations"]["produced"], 1)

    def test_privacy_never_publishes_rx_values(self):
        _, _, files = _build(self.tmp)
        combined = "\n".join(files.values())
        for secret in SECRETS:
            self.assertNotIn(secret, combined)


if __name__ == "__main__":
    unittest.main()
