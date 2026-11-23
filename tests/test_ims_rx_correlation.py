#!/usr/bin/env python3
"""Deterministic tests for bounded Rx-to-SDP/RTP flow association.

All fixtures are synthetic, sanitized and capture-scoped. No capture, decoder or
network service is required.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ims_rx_correlation as rxcorr  # noqa: E402

CAPTURE = "rx-sample.pcapng"
CAPTURE_SHA = "c" * 64
OTHER_CAPTURE = "other.pcapng"
OTHER_SHA = "d" * 64
EP_UE = "endpoint-hmac-sha256:v1:" + "1" * 64
EP_REMOTE = "endpoint-hmac-sha256:v1:" + "2" * 64
EP_UNKNOWN = "endpoint-hmac-sha256:v1:" + "3" * 64


def _provenance(capture=CAPTURE, sha=CAPTURE_SHA):
    return {"capture_files": [capture], "capture_sha256": sha}


def _flow(reference="diameter-rx-flow:rx-sample.pcapng:1.1:1.1.1", *,
          source=EP_UE, destination=EP_REMOTE, direction="out", frame=11,
          capture=CAPTURE, session_id=None, timestamp=None):
    return {
        "flow_reference": reference,
        "media_component_number": 1,
        "flow_number": 1,
        "direction": direction,
        "source_endpoint_reference": source,
        "destination_endpoint_reference": destination,
        "endpoint_reference_status": "ESTABLISHED",
        "source_event_reference": f"diameter-event:{capture}:{frame}.1",
        "session_id": session_id,
        "timestamp": timestamp,
    }


def _rx(flows, *, capture=CAPTURE, sha=CAPTURE_SHA, observation=True):
    return {
        "analysis_name": "diameter-ims-rx",
        "input_provenance": _provenance(capture, sha),
        "capability": {"application_id": 16777236},
        "observations": ([{"observation_reference": f"diameter-ims-rx:{capture}:11.1"}]
                         if observation else []),
        "flow_inventory": {
            "endpoint_key_status": "PROVIDED",
            "flow_count": len(flows),
            "flows": flows,
        },
    }


def _media(index=0, endpoint=EP_REMOTE, direction="sendrecv", message="sip-event:rx-sample.pcapng:10.1",
           frame=10):
    return {
        "index": index,
        "media_type": "audio",
        "mid": None,
        "direction": direction,
        "transport_endpoint": {
            "endpoint_reference": endpoint,
            "endpoint_status": "ESTABLISHED",
            "transport": "UDP",
        },
        "message_reference": message,
        "frame_number": frame,
    }


def _sdp(media_sections, *, capture=CAPTURE, sha=CAPTURE_SHA, call_id=None):
    messages = {}
    for section in media_sections:
        message_reference = section["message_reference"]
        message = messages.setdefault(
            message_reference,
            {
                "source_reference": message_reference,
                "frame_number": section["frame_number"],
                "capture_file": capture,
                "capture_sha256": sha,
                "media_sections": [],
            },
        )
        message["media_sections"].append(section)
    return {
        "input_provenance": _provenance(capture, sha),
        "messages": list(messages.values()),
        "call_id": call_id,
    }


def _transport(sections, *, capture=CAPTURE, sha=CAPTURE_SHA, streams=None):
    return {
        "input_provenance": _provenance(capture, sha),
        "correlations": [{
            "correlation_reference": f"sdp-rtp:{capture}:{section['message_reference']}:{section['index']}",
            "association_status": "MATCHED_ENDPOINT",
            "endpoint_references": [section["transport_endpoint"]["endpoint_reference"]],
            "sdp_media_sections": [{
                "message_reference": section["message_reference"],
                "media_index": section["index"],
            }],
            "rtp_udp_stream_references": streams or ["rtp-stream:rx-sample.pcapng:0"],
            "match_directions": ["FORWARD"],
        } for section in sections],
    }


class RxSdpRtpAssociationTestCase(unittest.TestCase):
    def test_exact_flow_to_sdp_and_rtp_source_stream(self):
        media = _media()
        association = rxcorr.build_rx_association(_rx([_flow()]), _sdp([media]), _transport([media]))
        self.assertEqual(association["status"], "COMPLETED")
        flow = association["flows"][0]
        self.assertEqual(flow["sdp_association_status"], "MATCHED")
        self.assertEqual(flow["sdp_reason_code"], "EXACT_CAPTURE_SCOPED_ENDPOINT_MATCH")
        self.assertEqual(flow["rtp_association_status"], "MATCHED")
        self.assertEqual(flow["rtp_stream_references"], ["rtp-stream:rx-sample.pcapng:0"])
        self.assertEqual(flow["media_flow_association"], "MEDIA_FLOW_ASSOCIATION_ESTABLISHED")
        self.assertEqual(association["rx_to_rtp_association"], "VERIFIED")

    def test_endpoint_mismatch_is_not_established(self):
        association = rxcorr.build_rx_association(
            _rx([_flow(destination=EP_UNKNOWN)]), _sdp([_media()]), _transport([_media()])
        )
        flow = association["flows"][0]
        self.assertEqual(flow["sdp_association_status"], "NOT_ESTABLISHED")
        self.assertEqual(flow["sdp_reason_code"], "NO_SDP_MEDIA_ENDPOINT_MATCH")
        self.assertNotEqual(flow["media_flow_association"], "MEDIA_FLOW_ASSOCIATION_ESTABLISHED")

    def test_multiple_sdp_candidates_are_ambiguous(self):
        media_a = _media(index=0, message="sip-event:rx-sample.pcapng:10.1")
        media_b = _media(index=1, message="sip-event:rx-sample.pcapng:12.1", frame=12)
        association = rxcorr.build_rx_association(
            _rx([_flow()]), _sdp([media_a, media_b]), _transport([media_a, media_b])
        )
        flow = association["flows"][0]
        self.assertEqual(flow["sdp_association_status"], "AMBIGUOUS")
        self.assertEqual(flow["sdp_reason_code"], "MULTIPLE_SDP_MEDIA_CANDIDATES")
        self.assertEqual(len(flow["sdp_candidates"]), 2)
        self.assertNotEqual(flow["media_flow_association"], "MEDIA_FLOW_ASSOCIATION_ESTABLISHED")

    def test_multiple_rx_flow_candidates_keep_each_flow_separate(self):
        reference_a = "diameter-rx-flow:rx-sample.pcapng:1.1:1.1.1"
        reference_b = "diameter-rx-flow:rx-sample.pcapng:1.1:1.1.2"
        flows = [
            _flow(reference_a, direction="out"),
            _flow(reference_b, source=EP_REMOTE, destination=EP_UE, direction="in"),
        ]
        media = _media()
        association = rxcorr.build_rx_association(_rx(flows), _sdp([media]), _transport([media]))
        self.assertEqual(len(association["flows"]), 2)
        for item in association["flows"]:
            self.assertEqual(item["sdp_association_status"], "MATCHED")
            self.assertEqual(item["media_flow_association"], "MEDIA_FLOW_ASSOCIATION_ESTABLISHED")

    def test_direction_mismatch_is_not_promoted(self):
        media = _media(direction="inactive")
        association = rxcorr.build_rx_association(_rx([_flow()]), _sdp([media]), _transport([media]))
        flow = association["flows"][0]
        self.assertEqual(flow["direction_status"], "MISMATCH")
        self.assertEqual(flow["sdp_association_status"], "NOT_ESTABLISHED")
        self.assertEqual(flow["sdp_reason_code"], "SDP_DIRECTION_INACTIVE")

    def test_restrictive_sdp_direction_requires_owner_evidence(self):
        media = _media(direction="sendonly")
        association = rxcorr.build_rx_association(_rx([_flow()]), _sdp([media]), _transport([media]))
        flow = association["flows"][0]
        self.assertEqual(flow["direction_status"], "NOT_PROVEN")
        self.assertEqual(flow["sdp_association_status"], "CANDIDATE")
        self.assertEqual(flow["sdp_reason_code"], "SDP_DIRECTION_REQUIRES_OWNER_EVIDENCE")
        self.assertNotEqual(flow["media_flow_association"], "MEDIA_FLOW_ASSOCIATION_ESTABLISHED")

    def test_rx_authorization_without_rtp(self):
        media = _media()
        association = rxcorr.build_rx_association(_rx([_flow()]), _sdp([media]), None)
        flow = association["flows"][0]
        self.assertEqual(flow["sdp_association_status"], "MATCHED")
        self.assertEqual(flow["rtp_association_status"], "NOT_OBSERVED")
        self.assertEqual(flow["rtp_reason_code"], "NO_RTP_SOURCE_STREAM_FOR_MATCHED_SDP_MEDIA")
        self.assertEqual(flow["media_flow_association"], "MEDIA_FLOW_ASSOCIATION_NOT_ESTABLISHED")
        self.assertEqual(association["rx_to_rtp_association"], "NOT_ESTABLISHED")

    def test_rtp_without_rx_is_not_observed(self):
        media = _media()
        association = rxcorr.build_rx_association(None, _sdp([media]), _transport([media]))
        self.assertEqual(association["status"], "NOT_OBSERVED")
        self.assertEqual(association["flows"], [])

    def test_cross_capture_association_is_rejected(self):
        media = _media()
        other_sdp = _sdp([media], capture=OTHER_CAPTURE, sha=OTHER_SHA)
        association = rxcorr.build_rx_association(
            _rx([_flow()]), other_sdp, _transport([media], capture=OTHER_CAPTURE, sha=OTHER_SHA)
        )
        self.assertEqual(association["status"], "CROSS_CAPTURE_CONTAMINATION")
        flow = association["flows"][0]
        self.assertEqual(flow["sdp_association_status"], "NOT_ESTABLISHED")
        self.assertEqual(flow["sdp_reason_code"], "CROSS_CAPTURE_REFERENCE")
        self.assertEqual(flow["rtp_reason_code"], "CROSS_CAPTURE_REFERENCE")

    def test_timestamp_proximity_never_creates_association(self):
        media = _media(frame=10)
        close_in_time = _flow(destination=EP_UNKNOWN, frame=11, timestamp=10.001)
        association = rxcorr.build_rx_association(_rx([close_in_time]), _sdp([media]), None)
        self.assertEqual(association["flows"][0]["sdp_association_status"], "NOT_ESTABLISHED")
        far_in_time = _flow(frame=9000, timestamp=9000.0)
        association = rxcorr.build_rx_association(_rx([far_in_time]), _sdp([media]), None)
        self.assertEqual(association["flows"][0]["sdp_association_status"], "MATCHED")

    def test_session_id_is_never_joined_to_call_id(self):
        media = _media()
        flow = _flow(destination=EP_UNKNOWN, session_id="shared-identifier")
        sdp = _sdp([media], call_id="shared-identifier")
        association = rxcorr.build_rx_association(_rx([flow]), sdp, None)
        self.assertEqual(association["flows"][0]["sdp_association_status"], "NOT_ESTABLISHED")

    def test_flow_without_endpoint_reference_is_insufficient(self):
        flow = _flow(source=None, destination=None)
        association = rxcorr.build_rx_association(_rx([flow]), _sdp([_media()]), None)
        self.assertEqual(association["flows"][0]["sdp_association_status"], "INSUFFICIENT_EVIDENCE")
        self.assertEqual(association["flows"][0]["sdp_reason_code"], "FLOW_ENDPOINT_REFERENCE_UNAVAILABLE")

    def test_bearer_establishment_not_inferred(self):
        media = _media()
        association = rxcorr.build_rx_association(_rx([_flow()]), _sdp([media]), None)
        self.assertTrue(association["rx_authorization_reported"])
        self.assertNotIn("bearer", {key for flow in association["flows"] for key in flow})
        self.assertNotEqual(association["flows"][0]["media_flow_association"], "MEDIA_FLOW_ASSOCIATION_ESTABLISHED")


if __name__ == "__main__":
    unittest.main()
