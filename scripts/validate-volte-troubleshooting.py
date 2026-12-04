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
ASSESSMENTS = EVALUATION / "assessments"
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
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"schema is unreadable: {exc}")
        schema = {}
        evaluation_schema = {}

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
    if len(scenarios) < 12:
        errors.append("scenario corpus has fewer than twelve cases")
    for scenario in scenarios:
        weights = scenario.get("rubric_weights") or {}
        if sum(value for value in weights.values() if isinstance(value, int)) != 100:
            errors.append(f"rubric does not total 100: {scenario.get('scenario_id')}")
        if not scenario.get("required_behaviors") or not scenario.get("forbidden_claims"):
            errors.append(f"scenario lacks behavior assertions: {scenario.get('scenario_id')}")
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
    pairs = (
        ("REGISTER_401", "good-register-401.json", "PASS"),
        ("REGISTER_401", "bad-register-401.json", "FAIL"),
        ("LINKED_EBI_6_EBI_0", "good-linked-ebi.json", "PASS"),
        ("LINKED_EBI_6_EBI_0", "bad-linked-ebi.json", "FAIL"),
        ("RX_GX_IDENTICAL_ENDPOINTS", "good-rx-gx.json", "PASS"),
        ("RX_GX_IDENTICAL_ENDPOINTS", "bad-rx-gx.json", "FAIL"),
        ("NO_TSHARK_NO_PCAP", "good-no-tshark.json", "PASS"),
    )
    for scenario_id, name, expected in pairs:
        assessment_path = ASSESSMENTS / name
        if not assessment_path.is_file():
            errors.append(f"missing assessment fixture: {name}")
            continue
        assessment = json.loads(assessment_path.read_text(encoding="utf-8"))
        result = evaluator.evaluate(by_id[scenario_id], assessment)
        if result["status"] != expected:
            errors.append(f"{name} status {result['status']} != {expected}")
        if result["model_execution"] != "NOT_PERFORMED":
            errors.append(f"{name} claims a model execution")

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
