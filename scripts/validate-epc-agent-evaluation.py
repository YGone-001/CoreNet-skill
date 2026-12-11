#!/usr/bin/env python3
"""Validate the bounded EPC Agent-evaluation pilot.

The pilot reuses the accepted VoLTE evaluation schema, deterministic Level B
evaluator and structured-claim model. It adds no parallel evaluator
infrastructure and never claims model execution.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVALUATION = ROOT / "tests" / "agent-evaluation"
SCENARIOS = EVALUATION / "scenarios" / "epc-scenarios.json"
EVALUATION_SCHEMA = EVALUATION / "evaluation-schema.json"
ASSESSMENT_SCHEMA = EVALUATION / "assessment-schema.json"
ASSESSMENTS = EVALUATION / "epc-assessments"
EVALUATOR = ROOT / "scripts" / "evaluate-volte-agent.py"
WORKFLOW = ROOT / ".github" / "workflows" / "validate.yml"

REQUIRED_SCENARIOS = {
    "EPC_ATTACH_REJECT_INTERPRETATION",
    "EPC_ATTACH_SUCCESS_NO_USER_PLANE",
    "EPC_LINKED_EBI_VS_ASSIGNED",
    "EPC_PAGING_WITHOUT_SERVICE_REQUEST",
    "EPC_TEID_REUSE_GENERATION",
    "EPC_NO_TSHARK_KNOWLEDGE_ONLY",
    "EPC_DDN_ACK_NO_RECOVERY",
    "EPC_SERVICE_REJECT_CAUSE",
    "EPC_TAU_COMPLETION_RULE",
    "EPC_DETACH_SESSION_REMAINS",
    "EPC_TUNNEL_GENERATION_REPLACEMENT",
    "EPC_PROTECTED_NAS_IDLE",
    "EPC_IDENTITY_PROJECTION_SCOPE",
    "EPC_PAGING_RESPONSE_POSITIVE",
    "EPC_ACCESS_RECOVERY_VS_DELIVERY",
    "EPC_LOGICAL_CONTINUITY_EBI",
    "EPC_TUNNEL_RECOVERY_PACKET",
    "EPC_DDN_CONTEXT_NOT_CAUSATION",
}


def load_evaluator():
    spec = importlib.util.spec_from_file_location("epc_evaluator", EVALUATOR)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def main() -> int:
    errors: list[str] = []
    for path in (SCENARIOS, EVALUATION_SCHEMA, ASSESSMENT_SCHEMA, EVALUATOR):
        if not path.is_file():
            errors.append(f"missing required file: {path.relative_to(ROOT)}")

    try:
        scenarios = json.loads(SCENARIOS.read_text(encoding="utf-8"))
        evaluation_schema = json.loads(EVALUATION_SCHEMA.read_text(encoding="utf-8"))
        assessment_schema = json.loads(ASSESSMENT_SCHEMA.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: evaluation corpus is unreadable: {exc}", file=sys.stderr)
        return 1

    identifiers = {item.get("scenario_id") for item in scenarios if isinstance(item, dict)}
    if not REQUIRED_SCENARIOS.issubset(identifiers):
        errors.append("EPC pilot is missing a required scenario")
    if len(scenarios) != len(REQUIRED_SCENARIOS):
        errors.append("EPC pilot contains an unplanned scenario")

    try:
        import jsonschema  # noqa: PLC0415
    except ImportError:
        jsonschema = None

    if jsonschema is not None:
        for scenario in scenarios:
            try:
                jsonschema.validate(scenario, evaluation_schema)
            except jsonschema.ValidationError as exc:
                errors.append(
                    f"scenario schema validation failed: {scenario.get('scenario_id')}: {exc.message}"
                )

    evaluator = load_evaluator()
    by_id = {item["scenario_id"]: item for item in scenarios}

    roles: dict[str, set[str]] = {}
    for path in sorted(ASSESSMENTS.glob("*.json")):
        try:
            assessment = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"assessment is unreadable: {path.name}: {exc}")
            continue
        scenario_id = assessment.get("scenario_id")
        if scenario_id not in by_id:
            errors.append(f"assessment references an unknown scenario: {path.name}")
            continue
        if jsonschema is not None:
            try:
                jsonschema.validate(assessment, assessment_schema)
            except jsonschema.ValidationError as exc:
                errors.append(
                    f"assessment schema validation failed: {path.name}: {exc.message}"
                )
        result = evaluator.evaluate(by_id[scenario_id], assessment)
        expected = "PASS" if path.name.startswith("good-") else "FAIL"
        if result["status"] != expected:
            errors.append(f"{path.name} status {result['status']} != {expected}")
        if result["model_execution"] != "NOT_PERFORMED":
            errors.append(f"{path.name} claims a model execution")
        if result["evaluation_scope"] != "DETERMINISTIC_STRUCTURED_CLAIM_CHECK":
            errors.append(f"{path.name} has an unexpected evaluation scope")
        roles.setdefault(scenario_id, set()).add(
            "POSITIVE" if expected == "PASS" else "NEGATIVE"
        )

    for scenario_id in by_id:
        if roles.get(scenario_id) != {"POSITIVE", "NEGATIVE"}:
            errors.append(
                f"scenario lacks a positive and a negative EPC assessment: {scenario_id}"
            )

    workflow_text = WORKFLOW.read_text(encoding="utf-8")
    if "validate-epc-agent-evaluation.py" not in workflow_text:
        errors.append("CI workflow does not run the EPC agent-evaluation validator")

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("epc-agent-evaluation validation: PASS")
    print("model-execution: NOT_PERFORMED (manually authored structured fixtures)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
