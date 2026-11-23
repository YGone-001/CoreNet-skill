#!/usr/bin/env python3
"""Validate the standalone diameter-ims-rx Protocol Skill contract."""

from __future__ import annotations

import json
import py_compile
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "protocol" / "diameter-ims-rx"
SCRIPTS = SKILL / "scripts"
EXAMPLES = SKILL / "examples"
EXPECTED = EXAMPLES / "expected"
CLI = SCRIPTS / "analyze-diameter-ims-rx.py"
SCHEMA = SKILL / "schemas" / "diameter-ims-rx-analysis.schema.json"

sys.path.insert(0, str(SCRIPTS))
import diameter_ims_rx_model as model  # noqa: E402

REQUIRED = (
    "SKILL.md",
    "README.md",
    "manifest.yaml",
    "references/standards.md",
    "references/commands.md",
    "references/avp-reference.md",
    "references/evidence-model.md",
    "references/privacy.md",
    "references/failure-cases.md",
    "scripts/diameter_ims_rx_model.py",
    "scripts/analyze-diameter-ims-rx.py",
    "schemas/diameter-ims-rx-analysis.schema.json",
    "tests/test_diameter_ims_rx.py",
    "examples/core/events.jsonl",
    "examples/core/transactions.json",
    "examples/expected/analysis.json",
    "examples/expected/timeline.txt",
)

REQUIRED_TEST_TOKENS = (
    "test_rx_application_id_constant",
    "test_same_command_under_other_application_is_ignored",
    "test_matched_aar_aaa",
    "test_open_aar",
    "test_response_only_aaa",
    "test_ambiguous_answer",
    "test_rar_raa_asr_asa_str_sta",
    "test_command_identity_mismatch_rejected",
    "test_cross_transport_contamination_rejected",
    "test_wrong_vendor_rejected_for_grouped_code",
    "test_vendor_13019_isolation",
    "test_media_component_and_sub_component_structure",
    "test_undecoded_grouped_avp_not_proven",
    "test_unknown_mandatory_avp_preserved",
    "test_sensitive_values_not_published",
    "test_base_result_2001",
    "test_reviewed_experimental_result",
    "test_dual_result_not_conflicting",
    "test_duplicate_result",
    "test_header_error_flag_independent_of_result",
    "test_flow_direction_and_endpoint_unavailable_without_key",
    "test_flow_endpoint_references_with_key",
)

PRIVACY_TOKENS = ("RAW-SESSION-ID", "permit out 17", "10.0.0.1", "10.0.0.2", "IMSI")

FORBIDDEN_TOKENS = (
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
            print(f"validate-diameter-ims-rx: {error}", file=sys.stderr)
        return 1

    test_source = (SKILL / "tests" / "test_diameter_ims_rx.py").read_text(encoding="utf-8")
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
            if capability.get("application_id") != model.RX_APPLICATION_ID:
                errors.append("application_id is not the Rx Application-ID")
            if capability.get("application_name") != "Rx":
                errors.append("application_name is not Rx")
            if not document.get("observations"):
                errors.append("example fixture produced no Rx observation")
            for observation in document.get("observations", []):
                if observation.get("bearer_evidence_status") != "BEARER_ESTABLISHMENT_NOT_PROVEN":
                    errors.append("observation asserts bearer establishment")
                if observation.get("rtp_delivery_status") != "RTP_DELIVERY_NOT_PROVEN":
                    errors.append("observation asserts RTP delivery")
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

    # Core compatibility: the additive reviewed_value projection must not change
    # the public privacy classification.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "diameter_core_model", ROOT / "skills" / "protocol" / "diameter-core" / "scripts" / "diameter_core_model.py"
    )
    core = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(core)
    if not hasattr(core, "THREEGPP_REVIEWED_VALUE_CODES"):
        errors.append("Diameter Core is missing the reviewed_value extension")
    identity = core.avp_identity(507, 10415, True)
    if identity["namespace"] != "3GPP" or identity["safe"]:
        errors.append("Diameter Core changed the public classification of Flow-Description")

    if errors:
        for error in errors:
            print(f"validate-diameter-ims-rx: {error}", file=sys.stderr)
        return 1
    print("diameter-ims-rx validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())