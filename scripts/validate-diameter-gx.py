#!/usr/bin/env python3
"""Validate the standalone diameter-gx Protocol Skill contract."""

from __future__ import annotations

import importlib.util
import json
import py_compile
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "protocol" / "diameter-gx"
SCRIPTS = SKILL / "scripts"
EXAMPLES = SKILL / "examples"
EXPECTED = EXAMPLES / "expected"
CLI = SCRIPTS / "analyze-diameter-gx.py"
SCHEMA = SKILL / "schemas" / "diameter-gx-analysis.schema.json"

sys.path.insert(0, str(SCRIPTS))
import diameter_gx_model as model  # noqa: E402

REQUIRED = (
    "SKILL.md",
    "README.md",
    "manifest.yaml",
    "references/standards.md",
    "references/commands.md",
    "references/avp-reference.md",
    "references/ip-can-session-evidence.md",
    "references/pcc-rule-evidence.md",
    "references/qos-flow-evidence.md",
    "references/evidence-model.md",
    "references/privacy.md",
    "references/failure-cases.md",
    "scripts/diameter_gx_model.py",
    "scripts/analyze-diameter-gx.py",
    "schemas/diameter-gx-analysis.schema.json",
    "tests/test_diameter_gx.py",
    "examples/core/events.jsonl",
    "examples/core/transactions.json",
    "examples/expected/analysis.json",
    "examples/expected/timeline.txt",
)

REQUIRED_TEST_TOKENS = (
    "test_gx_application_id_constant",
    "test_same_command_under_gy_ignored",
    "test_unknown_gx_command_preserved_without_semantics",
    "test_matched_ccr_cca",
    "test_open_request",
    "test_response_only",
    "test_ambiguous_answer",
    "test_retransmission_duplicate_events",
    "test_command_identity_mismatch_rejected",
    "test_cross_capture_reference_rejected",
    "test_uncovered_gx_event_rejected",
    "test_initial_update_termination_lifecycle",
    "test_update_without_initial",
    "test_termination_without_answer",
    "test_conflicting_request_numbers",
    "test_multiple_sessions",
    "test_event_request_type_not_lifecycle",
    "test_dynamic_rule_install_definition",
    "test_predefined_rule_name_and_base_reference",
    "test_rule_removal_instruction",
    "test_rule_report_status_and_failure",
    "test_transaction_success_with_rule_failure",
    "test_report_without_observed_installation_history",
    "test_definition_conflict",
    "test_ambiguous_rule_ownership",
    "test_grouped_avp_structure_proven",
    "test_undecoded_grouped_avp_not_proven",
    "test_wrong_vendor_rejected",
    "test_qos_arp_gbr_mbr_evidence",
    "test_invalid_flow_description",
    "test_sensitive_values_not_published",
    "test_base_success",
    "test_reviewed_base_failure",
    "test_unknown_result_code",
    "test_dual_result_not_conflicting",
    "test_header_error_flag_independent",
    "test_flow_endpoint_references_with_key",
    "test_deterministic_replay",
)

PRIVACY_TOKENS = (
    "RAW-SESSION-ID",
    "gx-session-one.example",
    "ims-audio",
    "ims-video",
    "10.0.0.10",
    "10.0.0.20",
    "permit out 17",
    "IMSI",
)

FORBIDDEN_TOKENS = (
    "rule_enforced",
    "bearer_established_success",
    "media_delivered",
    "audio_success",
    "root_cause",
    "call_success",
)


def run(command: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(command, capture_output=True, text=True, check=False)


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def main() -> int:
    errors: list[str] = []
    for relative in REQUIRED:
        if not (SKILL / relative).is_file():
            errors.append(f"missing required file: {relative}")
    with tempfile.TemporaryDirectory() as compile_directory:
        for script in SCRIPTS.glob("*.py"):
            try:
                py_compile.compile(str(script), cfile=str(Path(compile_directory) / f"{script.stem}.pyc"), doraise=True)
            except py_compile.PyCompileError as exc:
                errors.append(f"compile failure {script.name}: {exc}")
    if errors:
        for error in errors:
            print(f"validate-diameter-gx: {error}", file=sys.stderr)
        return 1

    test_source = (SKILL / "tests" / "test_diameter_gx.py").read_text(encoding="utf-8")
    for token in REQUIRED_TEST_TOKENS:
        if token not in test_source:
            errors.append(f"test suite is missing coverage: {token}")

    with tempfile.TemporaryDirectory() as temporary:
        output = Path(temporary) / "analysis.json"
        timeline = Path(temporary) / "timeline.txt"
        completed = run([
            sys.executable, str(CLI),
            "--events", str(EXAMPLES / "core" / "events.jsonl"),
            "--transactions", str(EXAMPLES / "core" / "transactions.json"),
            "--output", str(output),
            "--timeline-output", str(timeline),
            "--force",
        ])
        if completed.returncode != 0:
            errors.append(f"producer failed: {completed.stderr.strip()}")
        else:
            if output.read_bytes() != (EXPECTED / "analysis.json").read_bytes():
                errors.append("analysis JSON differs from the committed expectation")
            if timeline.read_bytes() != (EXPECTED / "timeline.txt").read_bytes():
                errors.append("timeline differs from the committed expectation")
            document = load_json(output)
            try:
                model.validate_analysis(document)
            except model.InputError as exc:
                errors.append(f"semantic validation failed: {exc}")
            try:
                import jsonschema
                jsonschema.validate(document, load_json(SCHEMA))
            except ImportError:
                pass
            except Exception as exc:  # noqa: BLE001
                errors.append(f"schema validation failed: {exc}")
            capability = document.get("capability", {})
            if capability.get("application_id") != model.GX_APPLICATION_ID:
                errors.append("application_id is not the Gx Application-ID")
            if capability.get("application_name") != "Gx":
                errors.append("application_name is not Gx")
            if not document.get("observations"):
                errors.append("example fixture produced no Gx observation")
            if document.get("rule_inventory", {}).get("rule_identity_status") != "ABSENT":
                errors.append("keyless example must not claim established rule identities")
            summary = document.get("rule_inventory", {}).get("summary", {})
            if summary.get("install_instruction_count", 0) < 1:
                errors.append("example fixture did not exercise a rule installation instruction")
            if summary.get("remove_instruction_count", 0) < 1:
                errors.append("example fixture did not exercise a rule removal instruction")
            if summary.get("failure_report_count", 0) < 1:
                errors.append("example fixture did not exercise a rule failure report")
            for observation in document.get("observations", []):
                if observation.get("rule_enforcement_status") != "RULE_ENFORCEMENT_NOT_PROVEN":
                    errors.append("observation asserts rule enforcement")
                if observation.get("bearer_status") != "BEARER_ESTABLISHMENT_NOT_PROVEN":
                    errors.append("observation asserts bearer establishment")
                if observation.get("media_status") != "MEDIA_DELIVERY_NOT_PROVEN":
                    errors.append("observation asserts media delivery")
            text = output.read_text(encoding="utf-8") + timeline.read_text(encoding="utf-8")
            for token in PRIVACY_TOKENS:
                if token in text:
                    errors.append(f"output leaked a sensitive value: {token}")
            for token in FORBIDDEN_TOKENS:
                if token in text:
                    errors.append(f"output contains a forbidden verdict token: {token}")
            again = Path(temporary) / "again.json"
            completed = run([
                sys.executable, str(CLI),
                "--events", str(EXAMPLES / "core" / "events.jsonl"),
                "--transactions", str(EXAMPLES / "core" / "transactions.json"),
                "--output", str(again),
                "--force",
            ])
            if completed.returncode != 0 or again.read_bytes() != output.read_bytes():
                errors.append("deterministic replay failed")

    # Diameter Core compatibility: the Gx vocabulary remains an additive extension.
    spec = importlib.util.spec_from_file_location(
        "diameter_core_model", ROOT / "skills" / "protocol" / "diameter-core" / "scripts" / "diameter_core_model.py"
    )
    core = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(core)
    for code in (1001, 1002, 1003, 1016, 1018, 1034, 1058):
        if code not in core.THREEGPP_GROUPED_AVP_CODES:
            errors.append(f"Diameter Core does not mark AVP {code} as grouped")
    identity = core.avp_identity(1005, 10415, True)
    if identity["namespace"] != "3GPP" or not identity["sensitive"]:
        errors.append("Diameter Core does not classify Charging-Rule-Name as a sensitive 3GPP AVP")
    if 263 not in core.BASE_REVIEWED_VALUE_CODES:
        errors.append("Diameter Core is missing the internal Session-Id projection")
    cc_request = core.avp_identity(416, None, False)
    if cc_request["name"] != "CC-Request-Type":
        errors.append("Diameter Core does not review CC-Request-Type")

    if errors:
        for error in errors:
            print(f"validate-diameter-gx: {error}", file=sys.stderr)
        return 1
    print("diameter-gx validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
