#!/usr/bin/env python3
"""Standalone tests for the bounded NAS-EPS Protocol Skill."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PACKAGE = Path(__file__).resolve().parents[1]
SCRIPTS = PACKAGE / "scripts"
EXTRACT = SCRIPTS / "extract-nas-eps.py"
TIMELINE = SCRIPTS / "nas_eps_timeline.py"
EXAMPLES = PACKAGE / "examples"

sys.path.insert(0, str(SCRIPTS))
import nas_eps_esm  # noqa: E402
import nas_eps_model as model  # noqa: E402


def run(script: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *args], capture_output=True, text=True, check=False
    )


def read_events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ExtractorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.base = Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def extract(self, fixture: str, name: str = "events.jsonl", extra: tuple[str, ...] = ()) -> Path:
        output = self.base / name
        completed = run(
            EXTRACT, str(EXAMPLES / "extracted" / fixture), "--output", str(output), *extra
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return output

    # N1 / N2 / N6 ---------------------------------------------------------
    def test_attach_flow_identities(self) -> None:
        events = read_events(self.extract("attach-flow.jsonl"))
        self.assertEqual([event["message_type"] for event in events], ["Attach request", "Attach reject"])
        self.assertEqual(events[0]["procedure"], "eps-attach")
        self.assertEqual(events[0]["result"], "REQUEST")
        self.assertEqual(events[1]["result"], "REJECT")

    def test_attach_accept_and_complete(self) -> None:
        events = read_events(self.extract("attach-accept-complete.jsonl"))
        self.assertEqual(
            [event["message_type"] for event in events], ["Attach accept", "Attach complete"]
        )
        self.assertEqual([event["result"] for event in events], ["ACCEPT", "COMPLETE"])
        self.assertTrue(all(event["ciphered_payload_present"] for event in events))

    def test_authentication_request_and_response(self) -> None:
        events = read_events(self.extract("authentication.jsonl"))
        self.assertEqual(
            [event["message_type"] for event in events],
            ["Authentication request", "Authentication response"],
        )
        self.assertEqual([event["procedure"] for event in events], ["authentication", "authentication"])
        self.assertEqual([event["direction"] for event in events], ["downlink", "uplink"])

    # N3 / N5 / N7 ---------------------------------------------------------
    def test_authentication_failure_preserves_cause(self) -> None:
        events = read_events(self.extract("auth-failure.jsonl"))
        self.assertEqual(events[0]["message_type"], "Authentication failure")
        self.assertEqual(events[0]["emm_cause"], {"value": 20, "name": "MAC failure"})
        self.assertEqual(events[1]["message_type"], "Authentication reject")
        self.assertEqual(events[1]["emm_cause"], {"value": 3, "name": "Illegal UE"})

    def test_security_mode_reject_preserves_cause(self) -> None:
        events = read_events(self.extract("security-reject.jsonl"))
        self.assertEqual(events[0]["message_type"], "Security mode reject")
        self.assertEqual(events[0]["emm_cause"]["value"], 24)
        self.assertEqual(events[0]["procedure"], "security-mode-control")

    def test_attach_reject_preserves_cause(self) -> None:
        events = read_events(self.extract("attach-flow.jsonl"))
        self.assertEqual(events[1]["emm_cause"], {"value": 19, "name": "ESM failure"})

    # N4 / K ---------------------------------------------------------------
    def test_security_mode_control_is_separate_from_authentication(self) -> None:
        security = read_events(self.extract("security-mode.jsonl", name="security.jsonl"))
        authentication = read_events(self.extract("authentication.jsonl", name="auth.jsonl"))
        self.assertEqual(
            [event["procedure"] for event in security], ["security-mode-control", "security-mode-control"]
        )
        self.assertEqual(
            [event["procedure"] for event in authentication], ["authentication", "authentication"]
        )
        self.assertNotEqual(
            {event["procedure"] for event in security}, {event["procedure"] for event in authentication}
        )

    # N8 -------------------------------------------------------------------
    def test_protected_inner_message_is_not_fabricated(self) -> None:
        events = read_events(self.extract("protected-inner.jsonl"))
        self.assertEqual(events[0]["message_type"], "Security mode complete")
        self.assertEqual(events[0]["support_status"], "SUPPORTED")
        for event in events[1:]:
            self.assertIsNone(event["message_type"])
            self.assertEqual(event["support_status"], "PROTECTED_INNER_MESSAGE_UNAVAILABLE")
            self.assertTrue(event["protected_inner_message_unavailable"])
            self.assertTrue(event["ciphered_payload_present"])

    # N9 -------------------------------------------------------------------
    def test_esm_container_presence_without_decoding(self) -> None:
        events = read_events(self.extract("esm-container.jsonl"))
        event = events[0]
        self.assertTrue(event["esm_container_present"])
        self.assertEqual(event["esm_container_length"], 5)
        self.assertNotIn("esm_message_type", event)
        self.assertNotIn("apn", json.dumps(event).lower())

    # N10 ------------------------------------------------------------------
    def test_no_subscriber_or_authentication_material_is_published(self) -> None:
        forbidden_keys = {
            "imsi", "imei", "imeisv", "guti", "tmsi", "msisdn", "supi", "suci",
            "rand", "autn", "res", "xres", "kasme", "key", "identity_value",
            "esm_msg_cont", "ciphered_msg", "msg_auth_code", "nas_pdu",
        }
        for fixture in ("attach-flow.jsonl", "authentication.jsonl", "identity.jsonl", "protected-inner.jsonl"):
            events = read_events(self.extract(fixture, name=f"{fixture}.out"))
            for event in events:
                self.assertFalse(forbidden_keys & set(event), event)
                for value in event.values():
                    if isinstance(value, str):
                        self.assertNotRegex(value, r"\d{14,}")
                self.assertNotRegex(json.dumps(event), r"\b[0-9a-fA-F]{32,}\b")

    def test_identity_type_reports_only_the_numeric_value(self) -> None:
        events = read_events(self.extract("identity.jsonl"))
        self.assertEqual(events[0]["identity_type_value"], 1)
        self.assertIsNone(events[1]["identity_type_value"])
        self.assertNotIn("identity_value", json.dumps(events[0]))

    # Shared ---------------------------------------------------------------
    def test_expected_events_match_committed_golden_files(self) -> None:
        cases = {
            "attach-flow.jsonl": "attach-flow-events.jsonl",
            "attach-accept-complete.jsonl": "attach-accept-complete-events.jsonl",
            "authentication.jsonl": "authentication-events.jsonl",
            "identity.jsonl": "identity-events.jsonl",
            "auth-failure.jsonl": "auth-failure-events.jsonl",
            "security-mode.jsonl": "security-mode-events.jsonl",
            "security-reject.jsonl": "security-reject-events.jsonl",
            "protected-inner.jsonl": "protected-inner-events.jsonl",
            "esm-container.jsonl": "esm-container-events.jsonl",
            "unsupported.jsonl": "unsupported-events.jsonl",
            "mobility.jsonl": "mobility-events.jsonl",
        }
        for fixture, expected in cases.items():
            with self.subTest(fixture=fixture):
                produced = read_events(self.extract(fixture, name=f"{fixture}.out"))
                golden = read_events(EXAMPLES / "expected" / expected)
                self.assertEqual(produced, golden)

    def test_unsupported_and_unknown_messages_are_explicit(self) -> None:
        events = read_events(self.extract("unsupported.jsonl"))
        self.assertEqual(events[0]["support_status"], "UNSUPPORTED")
        self.assertEqual(events[0]["message_type"], "GUTI reallocation command")
        self.assertEqual(events[1]["support_status"], "UNKNOWN")
        self.assertIsNone(events[1]["message_type"])

    def test_classic_service_request_uses_the_special_security_header(self) -> None:
        events = read_events(self.extract("mobility.jsonl"))
        classic = events[0]
        self.assertEqual(classic["message_type"], "Service request")
        self.assertEqual(classic["support_status"], "SUPPORTED")
        self.assertEqual(classic["protection"], "SERVICE_REQUEST")
        self.assertIsNone(classic["message_type_code"])
        self.assertEqual(classic["mobility"]["variant"], "CLASSIC")

    def test_extended_and_control_plane_variants_are_identity_only(self) -> None:
        events = read_events(self.extract("mobility.jsonl"))
        extended, control_plane = events[1], events[2]
        self.assertEqual(extended["mobility"]["variant"], "EXTENDED")
        self.assertEqual(control_plane["mobility"]["variant"], "CONTROL_PLANE")
        for event in (extended, control_plane):
            self.assertEqual(event["mobility"]["variant_support"], "IDENTITY_ONLY")

    def test_service_reject_is_an_explicit_negative_outcome(self) -> None:
        events = read_events(self.extract("mobility.jsonl"))
        reject = events[3]
        self.assertEqual(reject["message_type"], "Service reject")
        self.assertEqual(reject["result"], "REJECT")
        self.assertEqual(reject["emm_cause"], {"value": 40, "name": "No EPS bearer context activated"})
        self.assertEqual(reject["mobility"]["variant"], "REJECT")

    def test_tau_completion_rules_depend_on_new_identity(self) -> None:
        events = read_events(self.extract("mobility.jsonl"))
        request, accept_with_guti, complete, reject, accept_without_guti = events[4:9]
        self.assertEqual(request["mobility"]["update_type"]["value"], 3)
        self.assertTrue(request["mobility"]["periodic_update"])
        self.assertFalse(request["mobility"]["active_flag"])
        self.assertEqual(
            accept_with_guti["mobility"]["completion_rule"],
            "TAU_COMPLETE_REQUIRED_AFTER_NEW_GUTI",
        )
        self.assertEqual(complete["message_type"], "Tracking area update complete")
        self.assertEqual(reject["result"], "REJECT")
        self.assertEqual(reject["emm_cause"]["value"], 12)
        self.assertEqual(
            accept_without_guti["mobility"]["completion_rule"],
            "TAU_COMPLETE_NOT_REQUIRED_WITHOUT_NEW_GUTI",
        )

    def test_detach_direction_and_switch_off_are_preserved(self) -> None:
        events = read_events(self.extract("mobility.jsonl"))
        ue_detach, network_detach, accept = events[9:12]
        self.assertEqual(ue_detach["mobility"]["detach_initiator"], "UE_INITIATED")
        self.assertTrue(ue_detach["mobility"]["switch_off"])
        self.assertEqual(network_detach["mobility"]["detach_initiator"], "NETWORK_INITIATED")
        self.assertEqual(accept["message_type"], "Detach accept")

    def test_protected_nas_stays_unavailable(self) -> None:
        events = read_events(self.extract("mobility.jsonl"))
        protected = events[12]
        self.assertEqual(protected["support_status"], "PROTECTED_INNER_MESSAGE_UNAVAILABLE")
        self.assertIsNone(protected["message_type"])
        self.assertNotIn("mobility", protected)

    def test_keyed_nas_identity_projection_stays_partial_without_plmn(self) -> None:
        key = self.base / "identity.key"
        key.write_bytes(b"k" * 32)
        os.chmod(key, 0o600)
        events = read_events(self.extract(
            "identity-projection.jsonl",
            extra=("--identity-key-file", str(key), "--capture-sha256", "a" * 64),
        ))
        identity = events[0]["mobility"]["temporary_identity"]
        self.assertEqual(identity["status"], "PARTIAL_IDENTITY")
        self.assertIsNone(identity["reference"])
        self.assertEqual(identity["completeness"], "PARTIAL")
        self.assertNotIn("11223344", json.dumps(events))

    def test_no_raw_temporary_identity_is_published(self) -> None:
        events = read_events(self.extract("mobility.jsonl"))
        serialised = json.dumps(events)
        self.assertNotIn("11223344", serialised)
        self.assertNotIn("55667788", serialised)
        for event in events:
            mobility = event.get("mobility")
            if mobility:
                self.assertIn(
                    mobility["temporary_identity_reference_status"],
                    {"NOT_OBSERVED", "KEY_UNAVAILABLE"},
                )

    def test_deterministic_output(self) -> None:
        first = self.base / "a.jsonl"
        second = self.base / "b.jsonl"
        run(EXTRACT, str(EXAMPLES / "extracted" / "attach-flow.jsonl"), "--output", str(first))
        run(EXTRACT, str(EXAMPLES / "extracted" / "attach-flow.jsonl"), "--output", str(second))
        self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_trace_projection_contract(self) -> None:
        trace = self.base / "trace.jsonl"
        completed = run(
            EXTRACT,
            str(EXAMPLES / "extracted" / "attach-flow.jsonl"),
            "--output", str(self.base / "events.jsonl"),
            "--trace-output", str(trace),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        projected = read_events(trace)
        self.assertEqual(projected[0]["protocol"], "NAS-EPS")
        self.assertEqual(projected[0]["interface"], "N1")
        self.assertEqual(projected[1]["result"]["code"], 19)

    def test_malformed_input_fails_visibly(self) -> None:
        completed = run(
            EXTRACT,
            str(EXAMPLES / "extracted" / "malformed.jsonl"),
            "--output", str(self.base / "malformed.jsonl"),
        )
        self.assertEqual(completed.returncode, 5)
        self.assertFalse((self.base / "malformed.jsonl").exists())

    def test_missing_required_field_fails_visibly(self) -> None:
        completed = run(
            EXTRACT,
            str(EXAMPLES / "extracted" / "missing-required.jsonl"),
            "--output", str(self.base / "missing.jsonl"),
        )
        self.assertEqual(completed.returncode, 5)
        self.assertIn("frame.time_epoch", completed.stderr)

    def test_existing_output_is_not_overwritten_without_force(self) -> None:
        output = self.base / "events.jsonl"
        output.write_text("keep-me\n", encoding="utf-8")
        completed = run(EXTRACT, str(EXAMPLES / "extracted" / "attach-flow.jsonl"), "--output", str(output))
        self.assertEqual(completed.returncode, 7)
        self.assertEqual(output.read_text(encoding="utf-8"), "keep-me\n")


class TimelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.base = Path(self._temporary.name)
        self.events = self.base / "events.jsonl"
        run(EXTRACT, str(EXAMPLES / "extracted" / "auth-failure.jsonl"), "--output", str(self.events))

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_text_timeline_renders_cause_and_protection(self) -> None:
        completed = run(TIMELINE, str(self.events), "--format", "text")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("Authentication failure", completed.stdout)
        self.assertIn("cause=emm:20:MAC failure", completed.stdout)
        self.assertIn("protection=PLAIN", completed.stdout)

    def test_json_timeline_contract(self) -> None:
        completed = run(TIMELINE, str(self.events), "--format", "json")
        payload = json.loads(completed.stdout)
        self.assertEqual(len(payload["events"]), 2)
        self.assertEqual(payload["events"][0]["procedure"], "authentication")

    def test_timeline_rejects_malformed_events(self) -> None:
        broken = self.base / "broken.jsonl"
        broken.write_text("[]\n", encoding="utf-8")
        completed = run(TIMELINE, str(broken))
        self.assertEqual(completed.returncode, 5)


class ModelTests(unittest.TestCase):
    def test_protected_without_identity_is_unavailable_not_missing(self) -> None:
        name, status, procedure = model.resolve_message(None, "INTEGRITY_AND_CIPHERED")
        self.assertIsNone(name)
        self.assertEqual(status, "PROTECTED_INNER_MESSAGE_UNAVAILABLE")
        self.assertIsNone(procedure)

    def test_plain_without_identity_is_unknown(self) -> None:
        _, status, _ = model.resolve_message(None, "PLAIN")
        self.assertEqual(status, "UNKNOWN")

    def test_known_message_outside_scope_is_unsupported(self) -> None:
        name, status, procedure = model.resolve_message(80, "PLAIN")
        self.assertEqual(name, "GUTI reallocation command")
        self.assertEqual(status, "UNSUPPORTED")
        self.assertIsNone(procedure)

    def test_tracking_area_update_is_now_supported(self) -> None:
        name, status, procedure = model.resolve_message(72, "PLAIN")
        self.assertEqual(name, "Tracking area update request")
        self.assertEqual(status, "SUPPORTED")
        self.assertEqual(procedure, "tracking-area-update")

    def test_classic_service_request_has_no_message_identity(self) -> None:
        name, status, procedure = model.resolve_message(None, "SERVICE_REQUEST")
        self.assertEqual(name, "Service request")
        self.assertEqual(status, "SUPPORTED")
        self.assertEqual(procedure, "service-request")

    def test_dedicated_bearer_esm_activation_is_supported(self) -> None:
        messages = nas_eps_esm.flat_esm_messages(
            {
                "frame.number": "100",
                "nas-eps.nas_msg_esm_type": "197,198",
                "nas-eps.bearer_id": "7",
                "nas-eps.esm.proc_trans_id": "0",
                "nas-eps.security_header_type": "2",
            },
            "fixture.pcap",
        )
        self.assertEqual([item["message_type_code"] for item in messages], [197, 198])
        self.assertEqual(
            [item["support_status"] for item in messages], ["SUPPORTED", "SUPPORTED"]
        )
        self.assertEqual(
            [item["procedure"] for item in messages],
            ["dedicated-bearer-activation", "dedicated-bearer-activation"],
        )
        self.assertEqual([item["result"] for item in messages], ["REQUEST", "ACCEPT"])
        self.assertEqual([item["eps_bearer_identity"] for item in messages], [7, 7])

    def test_dedicated_bearer_esm_modify_and_deactivate_are_supported(self) -> None:
        messages = nas_eps_esm.flat_esm_messages(
            {
                "frame.number": "101",
                "nas-eps.nas_msg_esm_type": "201,202,205,206",
                "nas-eps.bearer_id": "7",
            },
            "fixture.pcap",
        )
        self.assertEqual(
            [item["message_type_code"] for item in messages], [201, 202, 205, 206]
        )
        self.assertEqual(
            [item["procedure"] for item in messages],
            [
                "dedicated-bearer-modification",
                "dedicated-bearer-modification",
                "dedicated-bearer-deactivation",
                "dedicated-bearer-deactivation",
            ],
        )
        self.assertTrue(all(item["support_status"] == "SUPPORTED" for item in messages))

    def test_hexadecimal_message_type_is_accepted(self) -> None:
        event = model.normalize_record(
            {
                "frame.number": "1",
                "frame.time_epoch": "1741719000.000001000",
                "nas-eps.nas_msg_emm_type": "0x41",
                "nas-eps.security_header_type": "0",
            },
            "capture.pcap",
        )
        self.assertEqual(event["message_type"], "Attach request")
        self.assertEqual(event["protection"], "PLAIN")

    def test_comma_joined_security_header_uses_first_value(self) -> None:
        event = model.normalize_record(
            {
                "frame.number": "1",
                "frame.time_epoch": "1741719000.000001000",
                "nas-eps.nas_msg_emm_type": "0x5e",
                "nas-eps.security_header_type": "4,0,1,0",
            },
            "capture.pcap",
        )
        self.assertEqual(event["security_header_type"], 4)
        self.assertEqual(event["protection"], "INTEGRITY_AND_CIPHERED_NEW_CONTEXT")


if __name__ == "__main__":
    unittest.main()


class EsmTests(unittest.TestCase):
    """Bounded ESM evidence: message identity, container binding and privacy."""

    @classmethod
    def setUpClass(cls) -> None:
        import nas_eps_esm

        cls.esm = nas_eps_esm
        cls.container = nas_eps_esm.pdml_esm_index(
            (EXAMPLES / "pdml" / "esm-container.pdml").read_text(encoding="utf-8"),
            "esm-container.pdml",
        )
        cls.reject = nas_eps_esm.pdml_esm_index(
            (EXAMPLES / "pdml" / "esm-reject.pdml").read_text(encoding="utf-8"),
            "esm-reject.pdml",
        )

    def item(self, index: dict, frame: int) -> dict:
        return index[frame][0]

    # E01 -----------------------------------------------------------------
    def test_pdn_connectivity_request_is_decoded(self) -> None:
        item = self.item(self.container, 9)
        self.assertEqual(item["message_type_code"], 208)
        self.assertEqual(item["message_type"], "PDN connectivity request")
        self.assertEqual(item["support_status"], "SUPPORTED")
        self.assertEqual(item["procedure"], "pdn-connectivity")
        self.assertEqual(item["result"], "REQUEST")
        self.assertEqual(item["pdn_type"], {"value": 1, "name": "IPv4"})
        self.assertEqual(item["request_type"]["value"], 1)

    # E02 -----------------------------------------------------------------
    def test_pdn_connectivity_reject_preserves_esm_cause(self) -> None:
        item = self.item(self.reject, 47)
        self.assertEqual(item["message_type_code"], 209)
        self.assertEqual(item["result"], "REJECT")
        self.assertEqual(item["esm_cause"], {"value": 27, "name": "Missing or unknown APN"})

    # E03 -----------------------------------------------------------------
    def test_activate_default_bearer_request_is_decoded(self) -> None:
        item = self.item(self.container, 23)
        self.assertEqual(item["message_type_code"], 193)
        self.assertEqual(item["message_type"], "Activate default EPS bearer context request")
        self.assertEqual(item["procedure"], "default-bearer-activation")
        self.assertEqual(item["qos_present"], True)
        self.assertEqual(item["pdn_address_present"], True)
        self.assertEqual(item["pdn_address_family"], "IPv4")

    # E04 -----------------------------------------------------------------
    def test_activate_default_bearer_accept_is_decoded(self) -> None:
        item = self.item(self.container, 26)
        self.assertEqual(item["message_type_code"], 194)
        self.assertEqual(item["result"], "ACCEPT")
        self.assertEqual(item["eps_bearer_identity"], 5)

    # E05 -----------------------------------------------------------------
    def test_two_esm_occurrences_in_one_record_keep_distinct_identity(self) -> None:
        record = {
            "frame.number": "234",
            "nas-eps.nas_msg_esm_type": "0xc7,0xc7",
            "nas-eps.bearer_id": "7",
            "nas-eps.esm.proc_trans_id": "0",
            "nas-eps.esm.cause": "45",
        }
        items = self.esm.flat_esm_messages(record, "fixture.pcap")
        self.assertEqual([item["occurrence_index"] for item in items], [0, 1])
        self.assertEqual(len({item["evidence"]["source"] for item in items}), 2)
        self.assertTrue(all(item["message_type_code"] == 199 for item in items))

    def test_activation_reject_preserves_its_cause(self) -> None:
        record = {
            "frame.number": "70",
            "frame.time_epoch": "1792857019.100000000",
            "nas-eps.security_header_type": "2",
            "nas-eps.nas_msg_emm_type": "0x62",
            "nas-eps.nas_msg_esm_type": "0xc3",
            "nas-eps.bearer_id": "5",
            "nas-eps.esm.proc_trans_id": "1",
            "nas-eps.esm.cause": "26",
        }
        event = model.normalize_record(record, "flat.jsonl")
        item = event["esm_messages"][0]
        self.assertEqual(item["message_type"], "Activate default EPS bearer context reject")
        self.assertEqual(item["result"], "REJECT")
        self.assertEqual(item["esm_cause"], {"value": 26, "name": "Insufficient resources"})
        self.assertEqual(item["binding_basis"], "flat_fields")

    # E06 -----------------------------------------------------------------
    def test_esm_information_request_and_response_stay_distinct(self) -> None:
        request = self.item(self.reject, 43)
        response = self.item(self.reject, 45)
        self.assertEqual(request["message_type"], "ESM information request")
        self.assertEqual(response["message_type"], "ESM information response")
        self.assertEqual(request["result"], "REQUEST")
        self.assertEqual(response["result"], "RESPONSE")
        self.assertFalse(request["apn_present"])
        self.assertTrue(response["apn_present"])

    # E07 -----------------------------------------------------------------
    def test_ebi_and_pti_are_separate_fields(self) -> None:
        activation = self.item(self.container, 23)
        self.assertEqual(activation["eps_bearer_identity"], 5)
        self.assertEqual(activation["procedure_transaction_identity"], 1)
        information = self.item(self.reject, 43)
        self.assertEqual(information["eps_bearer_identity"], 0)
        self.assertEqual(information["procedure_transaction_identity"], 2)
        self.assertNotEqual(
            activation["eps_bearer_identity"], activation["procedure_transaction_identity"]
        )

    # E08 -----------------------------------------------------------------
    def test_equal_pti_in_different_frames_does_not_merge(self) -> None:
        items = [self.item(self.container, frame) for frame in (9, 23, 26)]
        self.assertEqual([item["procedure_transaction_identity"] for item in items], [1, 1, 1])
        self.assertEqual(len({item["evidence"]["source"] for item in items}), 3)
        self.assertEqual([item["frame_number"] for item in items], [9, 23, 26])

    # E09 -----------------------------------------------------------------
    def test_container_binding_comes_from_the_dissector_tree(self) -> None:
        activation = self.item(self.container, 23)
        self.assertEqual(activation["container"]["kind"], "esm_message_container")
        self.assertEqual(activation["container"]["enclosing_emm_message_type"], "Attach accept")
        self.assertEqual(activation["container"]["enclosing_emm_message_type_code"], 66)
        self.assertEqual(activation["container"]["basis"], "pdml_esm_container_ie")
        self.assertEqual(activation["binding_basis"], "pdml_grouped_ie")
        reject = self.item(self.reject, 47)
        self.assertEqual(reject["container"]["enclosing_emm_message_type"], "Attach reject")
        standalone = self.item(self.reject, 43)
        self.assertEqual(standalone["container"]["kind"], "standalone")

    # E10 -----------------------------------------------------------------
    def test_ciphered_inner_esm_is_unavailable_not_absent(self) -> None:
        record = {
            "frame.number": "50",
            "frame.time_epoch": "1792857019.200000000",
            "nas-eps.security_header_type": "2",
            "nas-eps.ciphered_msg": "aa:bb:cc:dd:ee:ff",
            "nas-eps.msg_auth_code": "11:22:33:44",
        }
        event = model.normalize_record(record, "flat.jsonl")
        self.assertEqual(event["support_status"], "PROTECTED_INNER_MESSAGE_UNAVAILABLE")
        self.assertTrue(event["protected_inner_message_unavailable"])
        self.assertEqual(event["esm_messages"], [])

    # E11 -----------------------------------------------------------------
    def test_existing_emm_projection_is_unchanged(self) -> None:
        record = {
            "frame.number": "1",
            "frame.time_epoch": "1792857019.300000000",
            "nas-eps.security_header_type": "0",
            "nas-eps.nas_msg_emm_type": "0x41",
            "nas-eps.emm.eps_att_type": "1",
            "nas-eps.emm.type_of_id": "1",
            "s1ap.procedureCode": "12",
        }
        event = model.normalize_record(record, "flat.jsonl")
        self.assertEqual(event["message_type"], "Attach request")
        self.assertEqual(event["procedure"], "eps-attach")
        self.assertEqual(event["result"], "REQUEST")
        self.assertEqual(event["direction"], "uplink")
        self.assertEqual(event["direction_basis"], "enclosing_s1ap_procedure")
        self.assertEqual(event["attach_type"], {"value": 1, "name": "EPS attach"})
        self.assertEqual(event["esm_messages"], [])

    # E12 -----------------------------------------------------------------
    def test_esm_evidence_never_publishes_values(self) -> None:
        payload = json.dumps(self.container) + json.dumps(self.reject)
        for forbidden in (
            "apn.test",
            "198.51.100.7",
            "internet",
            "10.45.0.",
            "3221227470",
            "460020000000001",
        ):
            self.assertNotIn(forbidden, payload)
        activation = self.item(self.container, 23)
        self.assertTrue(activation["apn_present"])
        self.assertEqual(activation["apn_length"], 8)
        self.assertNotIn("apn_name", activation)
        self.assertNotIn("pdn_address", activation)

    def test_direction_follows_the_enclosing_s1ap_message(self) -> None:
        from pathlib import Path

        events = read_events(Path(EXAMPLES / "expected" / "attach-flow-events.jsonl"))
        self.assertTrue(all(event["esm_messages"] == [] for event in events))
        self.assertEqual([event["direction"] for event in events], ["uplink", "downlink"])
