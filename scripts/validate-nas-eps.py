#!/usr/bin/env python3
"""Validate the standalone nas-eps Protocol Skill contract."""

from __future__ import annotations

import argparse
import importlib.util
import json
import py_compile
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED = (
    "SKILL.md",
    "README.md",
    "manifest.yaml",
    "references/protocol-model.md",
    "references/message-map.md",
    "references/field-reference.md",
    "references/protection-rules.md",
    "references/failure-cases.md",
    "scripts/nas_eps_model.py",
    "scripts/nas_eps_esm.py",
    "scripts/extract-nas-eps.py",
    "scripts/nas_eps_timeline.py",
    "schemas/nas-eps-event.schema.json",
    "schemas/trace-event.schema.json",
    "filters/wireshark.txt",
    "tests/test_nas_eps.py",
    "examples/pdml/esm-container.pdml",
    "examples/pdml/esm-reject.pdml",
)

# Reviewed ESM message identities that the bounded subset must support.
ESM_SUPPORTED = (193, 194, 195, 197, 198, 199, 201, 202, 203, 205, 206, 208, 209, 217, 218, 232)

# Values that must never appear in published ESM evidence.
ESM_FORBIDDEN = ("internet", "apn.test", "10.45.0.", "198.51.100.7")

FIXTURES = {
    "examples/extracted/attach-flow.jsonl": "examples/expected/attach-flow-events.jsonl",
    "examples/extracted/attach-accept-complete.jsonl": "examples/expected/attach-accept-complete-events.jsonl",
    "examples/extracted/authentication.jsonl": "examples/expected/authentication-events.jsonl",
    "examples/extracted/identity.jsonl": "examples/expected/identity-events.jsonl",
    "examples/extracted/auth-failure.jsonl": "examples/expected/auth-failure-events.jsonl",
    "examples/extracted/security-mode.jsonl": "examples/expected/security-mode-events.jsonl",
    "examples/extracted/security-reject.jsonl": "examples/expected/security-reject-events.jsonl",
    "examples/extracted/protected-inner.jsonl": "examples/expected/protected-inner-events.jsonl",
    "examples/extracted/esm-container.jsonl": "examples/expected/esm-container-events.jsonl",
    "examples/extracted/unsupported.jsonl": "examples/expected/unsupported-events.jsonl",
    "examples/extracted/mobility.jsonl": "examples/expected/mobility-events.jsonl",
}

ERROR_FIXTURES = (
    "examples/extracted/malformed.jsonl",
    "examples/extracted/missing-required.jsonl",
)

FORBIDDEN_EVENT_KEYS = {
    "imsi",
    "imei",
    "imeisv",
    "guti",
    "tmsi",
    "msisdn",
    "supi",
    "suci",
    "rand",
    "autn",
    "res",
    "xres",
    "key",
    "identity_value",
    "esm_msg_cont",
    "ciphered_msg",
    "msg_auth_code",
    "nas_pdu",
}

LIFECYCLE_MARKER = re.compile(r"(?i)\bphase\s*[0-9]+\b|\bmilestone\s*[a-z]?[0-9]+\b")
HEX_BLOB = re.compile(r"\b[0-9a-fA-F]{64,}\b")
LONG_DIGITS = re.compile(r"\d{14,}")


def load_esm_model():
    path = ROOT / "skills" / "protocol" / "nas-eps" / "scripts" / "nas_eps_esm.py"
    spec = importlib.util.spec_from_file_location("nas_eps_esm_under_test", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def load_model():
    path = ROOT / "skills" / "protocol" / "nas-eps" / "scripts" / "nas_eps_model.py"
    spec = importlib.util.spec_from_file_location("nas_eps_model_under_test", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def read_jsonl(path: Path) -> list[dict]:
    records: list[dict] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path.name} line {number}: {exc.msg}") from exc
        if not isinstance(record, dict):
            raise ValueError(f"{path.name} line {number}: record is not an object")
        records.append(record)
    return records


def manifest_version(text):
    for line in text.splitlines():
        if line.startswith("version:"):
            return line.split(":", 1)[1].strip()
    return None


def validate(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    skill = root / "skills" / "protocol" / "nas-eps"

    def fail(message: str) -> None:
        errors.append(message)

    if not skill.is_dir():
        return ["missing Skill directory: skills/protocol/nas-eps"]

    for relative in REQUIRED:
        if not (skill / relative).is_file():
            fail(f"missing required file: skills/protocol/nas-eps/{relative}")
    if errors:
        return errors

    manifest = (skill / "manifest.yaml").read_text(encoding="utf-8")
    if not re.search(r"(?m)^name:\s*nas-eps\s*$", manifest):
        fail("manifest name must be nas-eps")
    if not re.search(r"(?m)^category:\s*protocol\s*$", manifest):
        fail("manifest category must be protocol")
    if not re.search(r"(?m)^version:\s*\d+\.\d+\.\d+\s*$", manifest):
        fail("manifest version must be a semantic version")

    for schema_name in ("schemas/nas-eps-event.schema.json", "schemas/trace-event.schema.json"):
        try:
            schema = json.loads((skill / schema_name).read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            fail(f"invalid JSON schema {schema_name}: {exc}")
            continue
        if schema_name.endswith("nas-eps-event.schema.json"):
            required = set(schema.get("required", []))
            for field in ("frame_number", "message_type", "support_status", "protection", "evidence"):
                if field not in required:
                    fail(f"event schema does not require '{field}'")

    # The published contract must describe the bounded ESM capability that the
    # code actually implements, and must not still exclude it.
    includes_block = manifest.split("scope:", 1)[-1].split("excludes:", 1)[0]
    excludes_block = manifest.split("excludes:", 1)[-1]
    if "bounded ESM message identity" not in includes_block:
        fail("manifest scope must include bounded ESM message identity")
    for required in ("eps bearer identity", "esm cause", "apn presence"):
        if required not in includes_block.lower():
            fail(f"manifest scope must include the reviewed ESM evidence '{required}'")
    for stale in ("no ESM decoding", "ESM message semantics"):
        if stale.lower() in excludes_block.lower():
            fail(f"manifest must not exclude the implemented bounded ESM evidence: '{stale}'")
    if "complete ESM state machine" not in excludes_block:
        fail("manifest must keep the complete ESM state machine out of scope")

    skill_text = (skill / "SKILL.md").read_text(encoding="utf-8")
    readme_text = (skill / "README.md").read_text(encoding="utf-8")
    for name, text in (("SKILL.md", skill_text), ("README.md", readme_text)):
        if "No ESM decoding" in text or "ESM container is reported by presence and length only" in text:
            fail(f"{name} still claims that ESM is not decoded")
        if "bounded ESM" not in text.lower() and "ESM message" not in text:
            fail(f"{name} does not describe the bounded ESM capability")
    if "complete ESM state machine" not in skill_text:
        fail("SKILL.md must state that the complete ESM state machine stays out of scope")
    declared_version = manifest_version(manifest)
    if declared_version is None or declared_version not in skill_text:
        fail("SKILL.md does not state the manifest version")
    if declared_version is not None and declared_version not in readme_text:
        fail("README.md does not state the manifest version")

    skill_md = (skill / "SKILL.md").read_text(encoding="utf-8")
    for section in ("## Scope", "## Non-Goals", "## Inputs", "## Outputs"):
        if section not in skill_md:
            fail(f"SKILL.md is missing the '{section}' section")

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

    for fixture in ERROR_FIXTURES:
        if not (skill / fixture).is_file():
            fail(f"missing error fixture: {fixture}")

    model = load_model()
    for fixture, expected in FIXTURES.items():
        fixture_path = skill / fixture
        expected_path = skill / expected
        if not fixture_path.is_file() or not expected_path.is_file():
            fail(f"missing fixture or expected file: {fixture} -> {expected}")
            continue
        try:
            records = read_jsonl(fixture_path)
            produced = [model.normalize_record(record, fixture_path.name) for record in records]
            golden = read_jsonl(expected_path)
        except (ValueError, model.InputError) as exc:
            fail(f"{fixture}: {exc}")
            continue
        if produced != golden:
            fail(f"{fixture}: produced events do not match {expected}")
        for event in golden:
            forbidden = FORBIDDEN_EVENT_KEYS & set(event)
            if forbidden:
                fail(f"{expected}: publishes forbidden evidence field(s) {sorted(forbidden)}")
            serialised = json.dumps(event)
            if HEX_BLOB.search(serialised):
                fail(f"{expected}: publishes a long hex payload blob")
            if LONG_DIGITS.search(serialised):
                fail(f"{expected}: publishes a long digit run that may be an identifier")

    esm = load_esm_model()
    if set(ESM_SUPPORTED) != set(esm.SUPPORTED_ESM_MESSAGES):
        fail("ESM supported message set does not match the reviewed subset")
    for fixture, frames in (
        ("esm-container.pdml", (9, 23, 26)),
        ("esm-reject.pdml", (43, 45, 47)),
    ):
        path = skill / "examples" / "pdml" / fixture
        try:
            index = esm.pdml_esm_index(path.read_text(encoding="utf-8"), fixture)
        except ValueError as exc:
            fail(f"{fixture}: {exc}")
            continue
        if tuple(sorted(index)) != frames:
            fail(f"{fixture}: ESM frames do not match the reviewed fixture")
            continue
        for frame, items in index.items():
            if not items:
                fail(f"{fixture}: frame {frame} produced no ESM message")
            for item in items:
                if item["message_type_code"] not in ESM_SUPPORTED and item["support_status"] == "SUPPORTED":
                    fail(f"{fixture}: an unreviewed ESM message is marked SUPPORTED")
                if item["binding_basis"] != "pdml_grouped_ie":
                    fail(f"{fixture}: an ESM message lost its dissector binding")
                if item["apn_length"] is not None and not item["apn_present"]:
                    fail(f"{fixture}: an APN length is published without APN presence")
                serialised = json.dumps(item)
                for forbidden in ESM_FORBIDDEN:
                    if forbidden in serialised:
                        fail(f"{fixture}: publishes forbidden ESM value '{forbidden}'")
                if HEX_BLOB.search(serialised):
                    fail(f"{fixture}: publishes a long hex payload blob")

    esm_reject = esm.pdml_esm_index(
        (skill / "examples" / "pdml" / "esm-reject.pdml").read_text(encoding="utf-8"), "esm-reject.pdml"
    )
    reject = esm_reject[47][0]
    if reject["esm_cause"] != {"value": 27, "name": "Missing or unknown APN"}:
        fail("the PDN connectivity reject fixture lost its reviewed ESM cause")
    if reject["container"]["enclosing_emm_message_type"] != "Attach reject":
        fail("the PDN connectivity reject fixture lost its enclosing NAS message")

    protected = read_jsonl(skill / "examples/expected/protected-inner-events.jsonl")
    unavailable = [event for event in protected if event["support_status"] == "PROTECTED_INNER_MESSAGE_UNAVAILABLE"]
    if not unavailable:
        fail("protected inner messages must be reported as unavailable")
    for event in unavailable:
        if event["message_type"] is not None:
            fail("a protected inner message must not be given an invented identity")

    authentication = {event["procedure"] for event in read_jsonl(skill / "examples/expected/authentication-events.jsonl")}
    security = {event["procedure"] for event in read_jsonl(skill / "examples/expected/security-mode-events.jsonl")}
    if authentication != {"authentication"}:
        fail("authentication messages must carry the authentication procedure family")
    if security != {"security-mode-control"}:
        fail("security mode messages must carry the security-mode-control procedure family")

    attach = read_jsonl(skill / "examples/expected/attach-flow-events.jsonl")
    if attach[1]["emm_cause"]["value"] != 19:
        fail("attach reject must preserve the observed EMM cause value")

    mobility = read_jsonl(skill / "examples/expected/mobility-events.jsonl")
    by_frame = {event["frame_number"]: event for event in mobility}
    classic = by_frame[200]
    if classic["support_status"] != "SUPPORTED" or classic["message_type"] != "Service request":
        fail("the classic Service Request must be supported through its dedicated security header")
    if classic["message_type_code"] is not None:
        fail("the classic Service Request must not invent an ordinary EMM message identity")
    if by_frame[201]["mobility"]["variant_support"] != "IDENTITY_ONLY":
        fail("the Extended Service Request must stay identity-only")
    if by_frame[202]["mobility"]["variant_support"] != "IDENTITY_ONLY":
        fail("the Control plane Service Request must stay identity-only")
    if by_frame[203]["result"] != "REJECT" or by_frame[203]["emm_cause"]["value"] != 40:
        fail("Service Reject must preserve its reviewed negative outcome and EMM cause")
    if by_frame[204]["mobility"]["update_type"]["value"] != 3:
        fail("a periodic TAU request must preserve its update type")
    if by_frame[205]["mobility"]["completion_rule"] != "TAU_COMPLETE_REQUIRED_AFTER_NEW_GUTI":
        fail("a TAU Accept that allocates a new identity must require TAU Complete")
    if by_frame[208]["mobility"]["completion_rule"] != "TAU_COMPLETE_NOT_REQUIRED_WITHOUT_NEW_GUTI":
        fail("a TAU Accept without a new identity must not require TAU Complete")
    if by_frame[207]["result"] != "REJECT" or by_frame[207]["emm_cause"]["value"] != 12:
        fail("TAU Reject must preserve its reviewed negative outcome and EMM cause")
    if by_frame[209]["mobility"]["detach_initiator"] != "UE_INITIATED":
        fail("an uplink Detach Request must stay UE-initiated")
    if by_frame[210]["mobility"]["detach_initiator"] != "NETWORK_INITIATED":
        fail("a downlink Detach Request must stay network-initiated")
    if by_frame[212]["support_status"] != "PROTECTED_INNER_MESSAGE_UNAVAILABLE":
        fail("a protected NAS envelope without a readable identity must stay unavailable")
    serialised = json.dumps(mobility)
    for forbidden in ("11223344", "55667788"):
        if forbidden in serialised:
            fail("a mobility event republishes a raw temporary identity")
    for event in mobility:
        info = event.get("mobility")
        if info and info.get("temporary_identity_reference_status") not in {
            "NOT_OBSERVED",
            "KEY_UNAVAILABLE",
        }:
            fail("an unkeyed mobility event must not project a temporary identity")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    errors = validate(args.root.resolve())
    if errors:
        print("nas-eps validation failed:", file=sys.stderr)
        print("\n".join(f"- {error}" for error in errors), file=sys.stderr)
        return 1
    print("nas-eps validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
