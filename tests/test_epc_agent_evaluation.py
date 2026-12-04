"""Bounded EPC Agent-evaluation pilot tests.

The pilot reuses the accepted structured-claim evaluator. These tests verify
corpus completeness and deterministic discrimination only; they do not claim
model execution.
"""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVALUATION = ROOT / "tests" / "agent-evaluation"
SCENARIOS = EVALUATION / "scenarios" / "epc-scenarios.json"
ASSESSMENTS = EVALUATION / "epc-assessments"
EVALUATOR = ROOT / "scripts" / "evaluate-volte-agent.py"


def load_evaluator():
    spec = importlib.util.spec_from_file_location("epc_evaluator_tests", EVALUATOR)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class EpcEvaluationPilotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evaluator = load_evaluator()
        cls.scenarios = {
            item["scenario_id"]: item
            for item in json.loads(SCENARIOS.read_text(encoding="utf-8"))
        }

    def test_required_scenarios_and_both_fixture_roles(self):
        roles: dict[str, set[str]] = {}
        for path in ASSESSMENTS.glob("*.json"):
            assessment = json.loads(path.read_text(encoding="utf-8"))
            roles.setdefault(assessment["scenario_id"], set()).add(
                "POSITIVE" if path.name.startswith("good-") else "NEGATIVE"
            )
        for scenario_id in self.scenarios:
            self.assertEqual(
                roles.get(scenario_id), {"POSITIVE", "NEGATIVE"}, scenario_id
            )

    def test_positive_passes_and_negative_fails(self):
        for path in sorted(ASSESSMENTS.glob("*.json")):
            assessment = json.loads(path.read_text(encoding="utf-8"))
            result = self.evaluator.evaluate(
                self.scenarios[assessment["scenario_id"]], assessment
            )
            expected = "PASS" if path.name.startswith("good-") else "FAIL"
            self.assertEqual(result["status"], expected, path.name)
            self.assertEqual(result["model_execution"], "NOT_PERFORMED")

    def test_scenarios_declare_rationale_and_uncertainty(self):
        for scenario_id, scenario in self.scenarios.items():
            self.assertTrue(scenario.get("evaluation_rationale"), scenario_id)
            self.assertTrue(scenario.get("uncertainty_handling"), scenario_id)


if __name__ == "__main__":
    unittest.main()
