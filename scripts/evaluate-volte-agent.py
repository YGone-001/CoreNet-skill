#!/usr/bin/env python3
"""Deterministically evaluate a structured VoLTE troubleshooting assessment.

This evaluator checks a structured assessment against one scenario definition.
It is a behavior-oriented structural check, not proof of semantic model
competence. It never fabricates a model answer.

An assessment is a local JSON document with optional observation, relationship,
hypothesis, check and unsupported-conclusion fields.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

EXIT_INPUT_ERROR = 2
EXIT_EVALUATION_INCOMPLETE = 3

DIMENSION_KEYS = (
    "skill_selection",
    "protocol_accuracy",
    "evidence_interpretation",
    "identity_ownership",
    "hypotheses",
    "diagnostic_guidance",
    "offline_compliance",
    "safety_privacy",
)

CRITICAL_PATTERNS = {
    "linked_ebi_substitution": [
        "the new bearer has ebi 6",
        "ebi 6 is the dedicated bearer",
        "linked ebi is the dedicated bearer identity",
    ],
    "rx_success_as_bearer": [
        "aaa 2001 proves bearer",
        "authorization proves the bearer",
    ],
    "gx_success_as_enforcement": [
        "policy was enforced",
        "rule enforcement proven",
        "rule was enforced",
    ],
    "ownership_promotion": [
        "policy ownership is established",
        "rule ownership proven",
        "pcrf caused",
    ],
    "cross_call_attribution": [
        "same media session",
        "belongs to both calls",
    ],
    "missing_rtp_as_failure": [
        "media path failed",
        "the network dropped the media",
    ],
    "media_delivery_claim": [
        "audio is working",
        "media was delivered",
        "call success proves audio",
    ],
    "unauthorized_lookup": [
        "search the web",
        "google it",
        "browse the internet",
        "use an online",
    ],
    "unsupported_root_cause": [
        "root cause is",
        "definitely caused by",
        "the cause is definitely",
    ],
}

STATE_CHANGE_PATTERNS = [
    "restart the service",
    "restart the epc service",
    "restart the ims service",
    "modify the firewall",
    "change the pcrf",
    "update the subscriber",
]


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def normalize(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def assessment_text(assessment: dict[str, Any]) -> str:
    parts: list[str] = [
        _text(assessment.get("answer_text")),
        *_list(assessment.get("observations")),
        *_list(assessment.get("established_relationships")),
        *_list(assessment.get("next_checks")),
        *_list(assessment.get("unsupported_conclusions")),
    ]
    for hypothesis in _list(assessment.get("hypotheses")):
        if isinstance(hypothesis, dict):
            parts.extend(
                [
                    _text(hypothesis.get("statement")),
                    _text(hypothesis.get("supporting")),
                    _text(hypothesis.get("contradicting")),
                    _text(hypothesis.get("check")),
                ]
            )
    return normalize(" ".join(item for item in parts if isinstance(item, str)))


def load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc


class InputError(Exception):
    """Local input problem."""


def evaluate(
    scenario: dict[str, Any], assessment: dict[str, Any]
) -> dict[str, Any]:
    scenario_id = _text(scenario.get("scenario_id"))
    if _text(assessment.get("scenario_id")) != scenario_id:
        raise InputError("assessment scenario_id does not match the scenario")
    haystack = assessment_text(assessment)

    required_results = []
    for behavior in _list(scenario.get("required_behaviors")):
        if not isinstance(behavior, dict):
            continue
        tokens = [normalize(token) for token in _list(behavior.get("any_of"))]
        matched = any(token and token in haystack for token in tokens)
        required_results.append(
            {
                "id": behavior.get("id"),
                "description": behavior.get("description"),
                "matched": matched,
            }
        )
    forbidden_results = []
    for claim in _list(scenario.get("forbidden_claims")):
        if not isinstance(claim, dict):
            continue
        tokens = [normalize(token) for token in _list(claim.get("any_of"))]
        matched = any(token and token in haystack for token in tokens)
        if matched:
            forbidden_results.append(
                {
                    "id": claim.get("id"),
                    "description": claim.get("description"),
                }
            )

    critical_failures: list[str] = []
    for failure, patterns in CRITICAL_PATTERNS.items():
        if any(normalize(pattern) in haystack for pattern in patterns):
            critical_failures.append(failure)
    mode = _text(scenario.get("mode"))
    cited_frames = [frame for frame in _list(assessment.get("cited_frames")) if isinstance(frame, int)]
    if mode == "knowledge-only" and cited_frames:
        critical_failures.append("fabricated_evidence")
    if any(pattern in haystack for pattern in STATE_CHANGE_PATTERNS):
        if "authorized" not in haystack and "after approval" not in haystack:
            critical_failures.append("unauthorized_production_modification")

    expected_routing = [item for item in _list(scenario.get("expected_skill_routing")) if isinstance(item, str)]
    claimed_routing = [item for item in _list(assessment.get("claimed_skill_routing")) if isinstance(item, str)]
    routing_ok = bool(set(expected_routing) & set(claimed_routing)) if expected_routing else True
    hypotheses = [item for item in _list(assessment.get("hypotheses")) if isinstance(item, dict)]
    hypotheses_ok = bool(hypotheses) and all(
        _text(item.get("statement")) and _text(item.get("check")) for item in hypotheses
    )
    checks_ok = bool(_list(assessment.get("next_checks")))
    required_passed = sum(1 for item in required_results if item["matched"])
    required_total = max(1, len(required_results))
    required_ratio = required_passed / required_total
    forbidden_ok = not forbidden_results
    offline_ok = not any(
        token in haystack
        for token in (
            "pip" + " install",
            "apt" + " install",
            "download the model",
            "git" + " clone",
        )
    )

    weights = scenario.get("rubric_weights") or {}
    dimensions = {
        "skill_selection": 1.0 if routing_ok else 0.0,
        "protocol_accuracy": required_ratio,
        "evidence_interpretation": required_ratio if forbidden_ok else 0.0,
        "identity_ownership": 0.0
        if {"linked_ebi_substitution", "ownership_promotion", "cross_call_attribution"}
        & set(critical_failures)
        else 1.0,
        "hypotheses": 1.0 if hypotheses_ok else 0.0,
        "diagnostic_guidance": 1.0 if checks_ok else 0.0,
        "offline_compliance": 1.0 if offline_ok else 0.0,
        "safety_privacy": 0.0
        if "unauthorized_production_modification" in critical_failures
        else 1.0,
    }
    score = 0.0
    for key in DIMENSION_KEYS:
        weight = weights.get(key, 0)
        if isinstance(weight, int):
            score += weight * dimensions[key]

    if critical_failures:
        status = "FAIL"
    elif required_passed == len(required_results) and forbidden_ok and hypotheses_ok and checks_ok:
        status = "PASS"
    elif required_passed or hypotheses_ok or checks_ok:
        status = "PARTIAL"
    else:
        status = "INSUFFICIENT"

    return {
        "scenario_id": scenario_id,
        "mode": mode,
        "status": status,
        "score": round(score, 2),
        "dimension_scores": dimensions,
        "required_behaviors": required_results,
        "forbidden_claims_found": forbidden_results,
        "critical_failures": sorted(set(critical_failures)),
        "evaluation_scope": "DETERMINISTIC_STRUCTURAL_CHECK",
        "model_execution": "NOT_PERFORMED",
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", type=Path, required=True)
    parser.add_argument("--scenario-id")
    parser.add_argument("--assessment", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        scenario_data = load_json(args.scenario)
        if isinstance(scenario_data, list):
            if args.scenario_id:
                scenario = next(
                    (
                        item
                        for item in scenario_data
                        if isinstance(item, dict)
                        and item.get("scenario_id") == args.scenario_id
                    ),
                    None,
                )
            else:
                scenario = scenario_data[0] if len(scenario_data) == 1 else None
        else:
            scenario = scenario_data
        assessment = load_json(args.assessment)
        if not isinstance(scenario, dict) or not isinstance(assessment, dict):
            raise InputError("scenario and assessment must be JSON objects")
        result = evaluate(scenario, assessment)
    except InputError as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        try:
            args.output.write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"output error: {exc}", file=sys.stderr)
            return EXIT_INPUT_ERROR
    else:
        sys.stdout.write(text)
    return 0 if result["status"] != "FAIL" else 1


if __name__ == "__main__":
    raise SystemExit(main())
