#!/usr/bin/env python3
"""Validate the bounded EPC idle-mode and mobility Domain contract."""

from __future__ import annotations

import argparse
import importlib.util
import json
import py_compile
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "domain" / "epc-procedures"

REQUIRED = (
    "references/idle-mobility.md",
    "references/idle-mobility-playbooks.md",
    "schemas/epc-idle-mobility-analysis.schema.json",
    "scripts/epc_idle_mobility_model.py",
    "scripts/analyze_epc_idle_mobility.py",
    "tests/test_epc_idle_mobility.py",
)

FORBIDDEN_KEYS = {
    "imsi", "imei", "guti", "tmsi", "msisdn", "s_tmsi", "m_tmsi",
    "raw_identity", "identity_value", "key", "hmac_key",
}

LIFECYCLE_MARKER = re.compile(r"(?i)\bphase\s*[0-9]+\b|\bmilestone\s*[a-z]?[0-9]+\b")
LONG_DIGITS = re.compile(r"\d{14,}")


def load_model():
    path = SKILL / "scripts" / "epc_idle_mobility_model.py"
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location("epc_idle_mobility_under_test", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _nas(frame, message, result, mobility=None):
    return {
        "capture_file": "capture.pcap",
        "frame_number": frame,
        "message_type": message,
        "result": result,
        "mobility": mobility or {},
        "evidence": {"level": "OBSERVED", "source": f"nas#{frame}"},
    }


def validate(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    skill = root / "skills" / "domain" / "epc-procedures"

    def fail(message: str) -> None:
        errors.append(message)

    if not skill.is_dir():
        return ["missing Skill directory: skills/domain/epc-procedures"]
    for relative in REQUIRED:
        if not (skill / relative).is_file():
            fail(f"missing required file: skills/domain/epc-procedures/{relative}")
    if errors:
        return errors

    schema_path = skill / "schemas" / "epc-idle-mobility-analysis.schema.json"
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        fail(f"invalid schema: {exc}")
        schema = {}
    required = set(schema.get("required", []))
    for field in (
        "procedure_records",
        "relationships",
        "lifecycle_dimensions",
        "identity_projection",
        "recovery_evidence",
        "boundary_selection_status",
    ):
        if field not in required:
            fail(f"schema does not require '{field}'")

    skill_md = (skill / "SKILL.md").read_text(encoding="utf-8")
    for marker in ("Idle-Mode and Service Recovery", "0.13.0", "references/idle-mobility.md"):
        if marker not in skill_md:
            fail(f"SKILL.md is missing '{marker}'")

    for path in sorted(skill.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".md", ".py", ".yaml", ".json", ".jsonl", ".txt"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if LIFECYCLE_MARKER.search(text):
            fail(f"lifecycle marker in {path.relative_to(root)}")

    for script in (skill / "scripts").glob("*.py"):
        try:
            py_compile.compile(str(script), doraise=True)
        except py_compile.PyCompileError as exc:
            fail(f"script does not compile: {script.name}: {exc}")

    model = load_model()
    if model.REL_ESTABLISHED == "CANDIDATE":
        fail("relationship status vocabulary is collapsed")
    if model.ANALYSIS_NAME != "epc-idle-mobility":
        fail("unexpected analysis name")

    try:
        document, timeline = model.analyze(nas_path=_write_temp([
            _nas(10, "Tracking area update request", "REQUEST", {}),
            _nas(11, "Tracking area update accept", "ACCEPT", {
                "completion_rule": "TAU_COMPLETE_REQUIRED_AFTER_NEW_GUTI",
            }),
            _nas(12, "Service request", "REQUEST", {
                "variant": "CLASSIC", "variant_support": "SUPPORTED",
            }),
            _nas(13, "Service reject", "REJECT", {
                "variant": "REJECT", "variant_support": "SUPPORTED",
            }),
        ]))
    except Exception as exc:  # pragma: no cover - defensive
        fail(f"idle-mobility analysis failed: {exc}")
        document, timeline = {}, []

    if document:
        if document.get("boundary_selection_status") != "NOT_EVALUATED":
            fail("the capability must not select a global boundary")
        if document.get("first_abnormal_boundary") is not None:
            fail("the capability must not publish a first abnormal boundary")
        if not document.get("procedure_records"):
            fail("the representative analysis produced no procedure record")
        if not any(
            record["outcome"] == "TAU_REQUIRED_COMPLETE_NOT_OBSERVED"
            for record in document["procedure_records"]
        ):
            fail("a required missing TAU Complete must stay explicitly unresolved")
        if not any(
            record["outcome"] == "SERVICE_REJECT_OBSERVED"
            for record in document["procedure_records"]
        ):
            fail("a Service Reject must stay an explicit negative outcome")
        for record in document["procedure_records"]:
            for forbidden in FORBIDDEN_KEYS & set(record):
                fail(f"procedure record publishes forbidden identity field '{forbidden}'")
        serialised = json.dumps(document)
        if LONG_DIGITS.search(serialised):
            fail("analysis publishes a long digit run that may be an identifier")
        established = [
            item for item in document.get("relationships", [])
            if item.get("association_status") == "ESTABLISHED"
            and "RECOVERY" in item.get("relationship_type", "")
        ]
        if established:
            fail("an EPC recovery relationship must not be established from this bounded evidence")
        scenarios = {
            item.get("scenario")
            for item in document.get("scenario_applicability", {}).get("scenarios", [])
        }
        if "TRACKING_AREA_UPDATE" not in scenarios:
            fail("the representative analysis did not report its TAU scenario")
        if not timeline:
            fail("the representative analysis produced no timeline row")

    # A positive witness must establish the supported relationships. Rejecting
    # every possible association is not a completed correlation implementation.
    try:
        positive = _positive_sample(model)
    except Exception as exc:  # pragma: no cover - defensive
        fail(f"positive recovery witness failed: {exc}")
        positive = {}
    if positive:
        statuses = {
            (item.get("relationship_type"), item.get("association_status"))
            for item in positive.get("relationships", [])
        }
        for required_pair in (
            ("PAGING_TO_SERVICE_REQUEST", "ESTABLISHED"),
            ("LOGICAL_BEARER_CONTINUITY_ACROSS_ACCESS_RELEASE", "ESTABLISHED"),
            ("RECOVERED_TUNNEL_GENERATION", "ESTABLISHED"),
            ("POST_RECOVERY_PACKET_OBSERVATION", "ESTABLISHED"),
        ):
            if required_pair not in statuses:
                fail(f"positive witness did not establish {required_pair[0]}")
        outcomes = {record.get("outcome") for record in positive.get("procedure_records", [])}
        if "SERVICE_RECOVERY_ESTABLISHED" not in outcomes:
            fail("positive witness did not establish a service-recovery procedure")
        recovery = positive.get("recovery_evidence") or {}
        if recovery.get("delivery_or_service_outcome_established") is not False:
            fail("a positive recovery witness must not claim delivery or service success")
        projection = positive.get("identity_projection") or {}
        if not projection.get("projected_reference_count"):
            fail("positive witness published no keyed temporary identity reference")
        if LONG_DIGITS.search(json.dumps(positive)):
            fail("positive witness publishes a long digit run that may be an identifier")

    return errors


def _projected_identity() -> dict:
    """Synthetic normalized artifact with independently supplied MME scope."""
    return {
        "identity_type": "S-TMSI",
        "status": "PROJECTED",
        "status_basis": "keyed_capture_scoped_projection",
        "completeness": "COMPLETE",
        "reference": "corenet-epc-tid:v1:" + "a" * 32,
        "canonicalization": "corenet-epc-temporary-identity:v1",
        "key_domain": "capture_scoped_hmac_sha256",
        "capture_sha256": "b" * 64,
        "allocation_scope": {
            "plmn_identity": "00f110",
            "mme_group_id": 17,
            "mme_code": 1,
            "scope_status": "PLMN_AND_MME_CODE_OBSERVED",
            "missing_components": [],
            "invalid_components": [],
        },
        "raw_identity_published": False,
        "limitations": [],
    }


def _positive_sample(model) -> dict:
    import tempfile

    capture = "witness.pcap"

    def s1ap(frame, message, enb=None, mme=None, paging=None, erab=None):
        event = {
            "capture_file": capture,
            "frame_number": frame,
            "timestamp": f"2026-01-01T00:00:{frame:02d}Z",
            "message_type": message,
            "result": "REQUEST",
            "context_key": f"s1ap-context:{capture}:sctp-assoc-1:e{enb}:m{mme}",
            "enb_ue_s1ap_id": enb,
            "mme_ue_s1ap_id": mme,
            "sctp": {"association_id": 1},
            "evidence": {"level": "OBSERVED", "source": f"s1ap#{frame}"},
        }
        if paging is not None:
            event["paging"] = paging
            event["temporary_identity"] = paging["temporary_identity"]
        if message == "InitialUEMessage":
            event["temporary_identity"] = _projected_identity()
        if erab is not None:
            event["erab_items"] = erab
        return event

    s1ap_events = [
        s1ap(10, "Paging", paging={
            "paging_identity_present": True,
            "tac_values": [1],
            "temporary_identity": _projected_identity(),
        }),
        s1ap(6, "UEContextReleaseCommand", enb=6, mme=1),
        s1ap(20, "InitialUEMessage", enb=7),
        s1ap(21, "InitialContextSetupRequest", enb=7, mme=1, erab=[
            {"erab_id": 5, "list_role": "REQUEST", "frame_number": 21}
        ]),
        s1ap(22, "InitialContextSetupResponse", enb=7, mme=1, erab=[
            {"erab_id": 5, "list_role": "SUCCESS", "frame_number": 22}
        ]),
    ]
    nas_events = [{
        "capture_file": capture,
        "frame_number": 20,
        "message_type": "Service request",
        "result": "REQUEST",
        "mobility": {"variant": "CLASSIC", "variant_support": "SUPPORTED"},
        "evidence": {"level": "OBSERVED", "source": "nas#20"},
    }]
    gtpv2_events = [
        {
            "capture_file": capture,
            "frame_number": 30,
            "message_type": "Modify Bearer Request",
            "message_type_code": 34,
            "source": {"address": "10.0.0.1"},
            "destination": {"address": "10.0.0.9"},
            "evidence": {"level": "OBSERVED", "source": "gtpv2#30"},
        },
        {
            "capture_file": capture,
            "frame_number": 31,
            "message_type": "Modify Bearer Response",
            "message_type_code": 35,
            "source": {"address": "10.0.0.9"},
            "destination": {"address": "10.0.0.1"},
            "evidence": {"level": "OBSERVED", "source": "gtpv2#31"},
        },
    ]
    transactions = {"transactions": [{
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
    }]}
    identity = {"hop_local_contexts": [{
        "session_context_reference": "epc-session-context-positive",
        "capture_file": capture,
        "association_status": "ESTABLISHED",
        "control_plane_fteids": [{"address": "10.0.0.9", "teid": 1, "scope": "message"}],
        "bearer_user_plane_fteids": [{"eps_bearer_identity": 5, "address": "10.0.0.9", "teid": 77}],
    }]}
    lifecycle = {"lifecycle_subjects": [
        {
            "generation_reference": "generation-pre-release",
            "capture_file": capture,
            "receiving_endpoint_address": "10.0.0.9",
            "receiving_endpoint_teid": 55,
            "receiving_endpoint_role": "enodeb_s1u",
            "generation_state": "OPEN_AT_CAPTURE_END",
            "observation_window": {"start_frame": 5, "end_frame": 6},
            "evidence_refs": [{"frame_number": 5, "message_type": "Modify Bearer Request"}],
        },
        {
            "generation_reference": "generation-post-recovery",
            "capture_file": capture,
            "receiving_endpoint_address": "10.0.0.9",
            "receiving_endpoint_teid": 77,
            "receiving_endpoint_role": "enodeb_s1u",
            "generation_state": "OPEN_AT_CAPTURE_END",
            "observation_window": {"start_frame": 31, "end_frame": 31},
            "evidence_refs": [{"frame_number": 31, "message_type": "Modify Bearer Response"}],
        },
    ]}
    gtpu_events = [{
        "capture_file": capture,
        "frame_number": 40,
        "header": {"teid": 77, "message_type": "G-PDU"},
        "outer": {"destination_address": "10.0.0.9", "source_address": "10.0.0.1"},
        "evidence": {"level": "OBSERVED", "source": "gtpu#40"},
    }]
    directory = Path(tempfile.mkdtemp())

    def dump(name, rows):
        path = directory / name
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        return path

    def document(name, payload):
        path = directory / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    result, _timeline = model.analyze(
        s1ap_path=dump("s1ap.jsonl", s1ap_events),
        nas_path=dump("nas.jsonl", nas_events),
        gtpv2_path=dump("gtpv2.jsonl", gtpv2_events),
        transactions_path=document("transactions.json", transactions),
        identity_path=document("identity.json", identity),
        lifecycle_path=document("lifecycle.json", lifecycle),
        gtpu_path=dump("gtpu.jsonl", gtpu_events),
    )
    return result


def _write_temp(rows: list[dict]) -> Path:
    import tempfile

    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", suffix=".jsonl", delete=False
    )
    with handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")
    return Path(handle.name)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    errors = validate(args.root.resolve())
    if errors:
        print("epc idle-mobility validation failed:", file=sys.stderr)
        print("\n".join(f"- {error}" for error in errors), file=sys.stderr)
        return 1
    print("epc idle-mobility validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
