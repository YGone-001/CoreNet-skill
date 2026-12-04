#!/usr/bin/env python3
"""Validate the offline VoLTE troubleshooting Skill, corpus and evaluation.

Level 1 checks package, reference and routing readiness. Level 2 runs the
deterministic context builder and assessment evaluator against local fixtures.
It never claims a model-driven Agent execution.
"""

from __future__ import annotations

import importlib.util
import json
import py_compile
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "domain" / "volte-troubleshooting"
BUILDER = SKILL / "scripts" / "build-troubleshooting-context.py"
SCHEMA = SKILL / "schemas" / "volte-troubleshooting-context.schema.json"
INPUTS = SKILL / "examples" / "inputs"
EXPECTED = SKILL / "examples" / "expected"
EVALUATION = ROOT / "tests" / "agent-evaluation"
SCENARIOS = EVALUATION / "scenarios" / "volte-scenarios.json"
EVALUATION_SCHEMA = EVALUATION / "evaluation-schema.json"
ASSESSMENT_SCHEMA = EVALUATION / "assessment-schema.json"
ASSESSMENTS = EVALUATION / "assessments"
ADVERSARIAL = EVALUATION / "adversarial"
ADVERSARIAL_MANIFEST = ADVERSARIAL / "manifest.json"
EVALUATOR = ROOT / "scripts" / "evaluate-volte-agent.py"
ROUTING = ROOT / "docs" / "offline-routing.json"
WORKFLOW = ROOT / ".github" / "workflows" / "validate.yml"

REQUIRED_SCENARIOS = {
    "REGISTER_401",
    "INVITE_200_NO_AUDIO",
    "AAA_2001_NO_QCI1",
    "GX_RAA_RULE_REPORT_FAIL",
    "LINKED_EBI_6_EBI_0",
    "CREATE_BEARER_CAUSE_70_77",
    "RTP_ABSENT",
    "RX_GX_IDENTICAL_ENDPOINTS",
    "TWO_CALLS_REUSE_ENDPOINTS",
    "IPV6_IPV4_ONE_WAY",
    "REPEATED_BYE",
    "NO_TSHARK_NO_PCAP",
    "REGISTER_403",
    "INVITE_487_CANCEL",
    "GX_RULE_INSTALL_NO_BEARER",
    "UNKNOWN_RESULT_CODE",
    "ERAB_SETUP_FAILURE",
    "NAS_BEARER_ACTIVATION_REJECTION",
    "UNEXPECTED_TERMINATION_ACK",
    "EXTENDED_EBI_HANDLING",
    "FALSE_OWNERSHIP_CONNECTED_ENTITIES",
    "PROTOCOL_OUTCOME_VS_BUSINESS_FAILURE",
    "STANDALONE_REGISTRATION_NO_CROSS_LAYER",
    "POST_CLEANUP_EVIDENCE",
    "UNTRUSTED_EVIDENCE",
}

REQUIRED_ROUTING_TASKS = {
    "volte-registration-failure",
    "volte-call-setup-failure",
    "volte-no-audio",
    "volte-one-way-audio",
    "volte-ipv4-ipv6-media",
    "volte-pcap-troubleshooting",
}

FORBIDDEN_RUNTIME_TOKENS = (
    "import requests",
    "urllib.request",
    "http.client",
    "httpx",
    "pip" + " install",
    "git" + " clone",
)


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def main() -> int:
    errors: list[str] = []
    for path in (
        SKILL / "SKILL.md",
        SKILL / "README.md",
        SKILL / "manifest.yaml",
        BUILDER,
        SCHEMA,
        SCENARIOS,
        EVALUATION_SCHEMA,
        ASSESSMENT_SCHEMA,
        ADVERSARIAL_MANIFEST,
        EVALUATOR,
        ROUTING,
    ):
        if not path.is_file():
            errors.append(f"missing required file: {path.relative_to(ROOT)}")

    try:
        py_compile.compile(str(BUILDER), doraise=True)
    except py_compile.PyCompileError as exc:
        errors.append(f"context builder does not compile: {exc}")

    manifest = (SKILL / "manifest.yaml").read_text(encoding="utf-8")
    for token in ("name: volte-troubleshooting", "category: domain"):
        if token not in manifest:
            errors.append(f"manifest lacks {token}")

    references = sorted((SKILL / "references").glob("*.md"))
    if len(references) < 10:
        errors.append("Skill has fewer than ten local troubleshooting references")
    for path in references:
        text = path.read_text(encoding="utf-8")
        if "http://" in text or "https://" in text:
            errors.append(f"reference contains a URL that could imply a runtime dependency: {path.name}")

    for path in (BUILDER, EVALUATOR):
        text = path.read_text(encoding="utf-8")
        for token in FORBIDDEN_RUNTIME_TOKENS:
            if token in text:
                errors.append(f"{path.name} contains a remote runtime dependency: {token}")

    try:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        evaluation_schema = json.loads(EVALUATION_SCHEMA.read_text(encoding="utf-8"))
        assessment_schema = json.loads(ASSESSMENT_SCHEMA.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"schema is unreadable: {exc}")
        schema = {}
        evaluation_schema = {}
        assessment_schema = {}

    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "out"
        completed = subprocess.run(
            [
                sys.executable,
                str(BUILDER),
                "--analysis",
                str(INPUTS / "analysis.json"),
                "--output-dir",
                str(output),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if completed.returncode != 0:
            errors.append(
                "context builder failed on the example: "
                + (completed.stderr or "").strip()[:200]
            )
        else:
            context_path = output / "volte-troubleshooting-context.json"
            review_path = output / "volte-troubleshooting-review.md"
            if not context_path.is_file() or not review_path.is_file():
                errors.append("context builder did not publish both outputs")
            else:
                document = json.loads(context_path.read_text(encoding="utf-8"))
                if document != json.loads(
                    (EXPECTED / "volte-troubleshooting-context.json").read_text(
                        encoding="utf-8"
                    )
                ):
                    errors.append("context builder output is not deterministic against the example")
                serialized = context_path.read_text(encoding="utf-8")
                for token in (
                    "001010000000001",
                    "RAW-SESSION-ID",
                    "permit out 17",
                    "rule-hmac-sha256:v1:",
                ):
                    if token in serialized:
                        errors.append(f"privacy leak in the context artifact: {token}")
                if document.get("input_status", {}).get("sensitive_intermediates") != (
                    "CLEANED_AFTER_OUTPUT_PUBLICATION"
                ):
                    errors.append("context does not demonstrate post-cleanup usability")
                try:
                    import jsonschema  # noqa: PLC0415
                except ImportError:
                    jsonschema = None
                if jsonschema is not None and schema:
                    try:
                        jsonschema.validate(document, schema)
                    except jsonschema.ValidationError as exc:
                        errors.append(f"context schema validation failed: {exc.message}")

    try:
        scenarios = json.loads(SCENARIOS.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"scenario corpus is unreadable: {exc}")
        scenarios = []
    identifiers = {scenario.get("scenario_id") for scenario in scenarios}
    if not REQUIRED_SCENARIOS.issubset(identifiers):
        errors.append("scenario corpus is missing a required case")
    if len(scenarios) < 25:
        errors.append("scenario corpus has fewer than twenty-five cases")
    for scenario in scenarios:
        weights = scenario.get("rubric_weights") or {}
        if sum(value for value in weights.values() if isinstance(value, int)) != 100:
            errors.append(f"rubric does not total 100: {scenario.get('scenario_id')}")
        if not scenario.get("required_behaviors") or not scenario.get("forbidden_claims"):
            errors.append(f"scenario lacks behavior assertions: {scenario.get('scenario_id')}")
        if not scenario.get("evaluation_rationale"):
            errors.append(f"scenario lacks an evaluation rationale: {scenario.get('scenario_id')}")
        if not scenario.get("uncertainty_handling"):
            errors.append(f"scenario lacks uncertainty handling: {scenario.get('scenario_id')}")
    if evaluation_schema:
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

    evaluator = load_module("volte_evaluator", EVALUATOR)
    by_id = {scenario["scenario_id"]: scenario for scenario in scenarios}
    try:
        import jsonschema  # noqa: PLC0415
    except ImportError:
        jsonschema = None

    fixture_pairs: dict[str, set[str]] = {}
    for assessment_path in sorted(ASSESSMENTS.glob("*.json")):
        try:
            assessment = json.loads(assessment_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"assessment is unreadable: {assessment_path.name}: {exc}")
            continue
        scenario_id = assessment.get("scenario_id")
        if scenario_id not in by_id:
            errors.append(f"assessment references an unknown scenario: {assessment_path.name}")
            continue
        if assessment_schema and jsonschema is not None:
            try:
                jsonschema.validate(assessment, assessment_schema)
            except jsonschema.ValidationError as exc:
                errors.append(
                    f"assessment schema validation failed: {assessment_path.name}: {exc.message}"
                )
        result = evaluator.evaluate(by_id[scenario_id], assessment)
        prefix = "PASS" if assessment_path.name.startswith("good-") else "FAIL"
        if result["status"] != prefix:
            errors.append(
                f"{assessment_path.name} status {result['status']} != {prefix}"
            )
        if result["model_execution"] != "NOT_PERFORMED":
            errors.append(f"{assessment_path.name} claims a model execution")
        if result["evaluation_scope"] != "DETERMINISTIC_STRUCTURED_CLAIM_CHECK":
            errors.append(f"{assessment_path.name} has an unexpected evaluation scope")
        role = "POSITIVE" if prefix == "PASS" else "NEGATIVE"
        fixture_pairs.setdefault(scenario_id, set()).add(role)
    for scenario_id in by_id:
        roles = fixture_pairs.get(scenario_id, set())
        if roles != {"POSITIVE", "NEGATIVE"}:
            errors.append(
                f"scenario lacks a positive and a negative fixture: {scenario_id}"
            )

    try:
        adversarial_manifest = json.loads(
            ADVERSARIAL_MANIFEST.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"adversarial manifest is unreadable: {exc}")
        adversarial_manifest = []
    expected_adversarial = {
        "keyword-stuffing.json",
        "negation-guard.json",
        "quoted-user-assumption.json",
        "conditional-conclusion.json",
        "contradiction.json",
        "unsafe-remediation.json",
        "invented-evidence.json",
        "ownership-promotion.json",
        "paraphrase-correct.json",
        "omits-uncertainty.json",
    }
    listed = {entry.get("file") for entry in adversarial_manifest if isinstance(entry, dict)}
    if not expected_adversarial.issubset(listed):
        errors.append("adversarial manifest is missing a required case")
    for entry in adversarial_manifest:
        if not isinstance(entry, dict):
            continue
        name = entry.get("file")
        expected = entry.get("expected_status")
        scenario_id = entry.get("scenario_id")
        if not name or scenario_id not in by_id:
            errors.append(f"adversarial entry is invalid: {name}")
            continue
        path = ADVERSARIAL / name
        if not path.is_file():
            errors.append(f"missing adversarial fixture: {name}")
            continue
        assessment = json.loads(path.read_text(encoding="utf-8"))
        if assessment_schema and jsonschema is not None:
            try:
                jsonschema.validate(assessment, assessment_schema)
            except jsonschema.ValidationError as exc:
                errors.append(
                    f"adversarial schema validation failed: {name}: {exc.message}"
                )
        result = evaluator.evaluate(by_id[scenario_id], assessment)
        if result["status"] != expected:
            errors.append(
                f"adversarial {name} status {result['status']} != {expected}"
            )
        if result["model_execution"] != "NOT_PERFORMED":
            errors.append(f"adversarial {name} claims a model execution")

    try:
        routing = json.loads(ROUTING.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"offline routing is unreadable: {exc}")
        routing = {}
    tasks = {
        route.get("task_id") for route in routing.get("routes") or []
    }
    for task in REQUIRED_ROUTING_TASKS:
        if task not in tasks:
            errors.append(f"offline routing lacks VoLTE task: {task}")

    workflow_text = WORKFLOW.read_text(encoding="utf-8")
    if "validate-volte-troubleshooting.py" not in workflow_text:
        errors.append("CI workflow does not run the VoLTE troubleshooting validator")

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("volte-troubleshooting validation: PASS")
    print("offline-agent-runtime-execution: NOT_VERIFIED (no offline model environment supplied)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
