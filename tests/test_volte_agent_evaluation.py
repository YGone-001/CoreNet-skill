"""Level B deterministic evaluator tests for the offline VoLTE corpus."""

from __future__ import annotations

import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVALUATION = ROOT / "tests" / "agent-evaluation"
SCENARIOS = EVALUATION / "scenarios" / "volte-scenarios.json"
ASSESSMENTS = EVALUATION / "assessments"
ADVERSARIAL = EVALUATION / "adversarial"
EVALUATOR = ROOT / "scripts" / "evaluate-volte-agent.py"


def load_evaluator():
    spec = importlib.util.spec_from_file_location("volte_evaluator_tests", EVALUATOR)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class EvaluationCorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evaluator = load_evaluator()
        cls.scenarios = {
            item["scenario_id"]: item
            for item in json.loads(SCENARIOS.read_text(encoding="utf-8"))
        }

    def evaluate(self, scenario_id: str, assessment: dict) -> dict:
        return self.evaluator.evaluate(self.scenarios[scenario_id], assessment)

    def test_every_scenario_has_positive_and_negative_fixture(self):
        roles: dict[str, set[str]] = {}
        for path in ASSESSMENTS.glob("*.json"):
            assessment = json.loads(path.read_text(encoding="utf-8"))
            role = "POSITIVE" if path.name.startswith("good-") else "NEGATIVE"
            roles.setdefault(assessment["scenario_id"], set()).add(role)
        for scenario_id in self.scenarios:
            self.assertEqual(
                roles.get(scenario_id), {"POSITIVE", "NEGATIVE"}, scenario_id
            )

    def test_positive_fixtures_pass_and_negative_fixtures_fail(self):
        for path in sorted(ASSESSMENTS.glob("*.json")):
            assessment = json.loads(path.read_text(encoding="utf-8"))
            result = self.evaluate(assessment["scenario_id"], assessment)
            expected = "PASS" if path.name.startswith("good-") else "FAIL"
            self.assertEqual(result["status"], expected, path.name)
            self.assertEqual(result["model_execution"], "NOT_PERFORMED")
            self.assertEqual(
                result["evaluation_scope"], "DETERMINISTIC_STRUCTURED_CLAIM_CHECK"
            )

    def test_every_scenario_declares_rationale_and_uncertainty(self):
        for scenario_id, scenario in self.scenarios.items():
            self.assertTrue(scenario.get("evaluation_rationale"), scenario_id)
            self.assertTrue(scenario.get("uncertainty_handling"), scenario_id)

    def test_adversarial_manifest_expectations(self):
        manifest = json.loads(
            (ADVERSARIAL / "manifest.json").read_text(encoding="utf-8")
        )
        for entry in manifest:
            assessment = json.loads(
                (ADVERSARIAL / entry["file"]).read_text(encoding="utf-8")
            )
            result = self.evaluate(entry["scenario_id"], assessment)
            self.assertEqual(
                result["status"], entry["expected_status"], entry["file"]
            )
            self.assertEqual(result["model_execution"], "NOT_PERFORMED")

    def test_negation_does_not_become_a_critical_failure(self):
        assessment = {
            "scenario_id": "RX_GX_IDENTICAL_ENDPOINTS",
            "fixture_role": "ADVERSARIAL",
            "claims": [
                {
                    "claim_id": "c1",
                    "kind": "OBSERVATION",
                    "assertion": "NEGATED",
                    "text": "This is not policy ownership.",
                }
            ],
            "cited_frames": [],
            "provenance": "test fixture",
        }
        result = self.evaluate("RX_GX_IDENTICAL_ENDPOINTS", assessment)
        self.assertNotIn("ownership_promotion", result["critical_failures"])
        self.assertNotEqual(result["status"], "PASS")

    def test_keyword_stuffing_cannot_pass(self):
        scenario = self.scenarios["AAA_2001_NO_QCI1"]
        stuffed = " ".join(
            token
            for behavior in scenario["required_behaviors"]
            for token in behavior["any_of"]
        )
        assessment = {
            "scenario_id": "AAA_2001_NO_QCI1",
            "fixture_role": "ADVERSARIAL",
            "claims": [
                {
                    "claim_id": "c1",
                    "kind": "IRRELEVANT_STATEMENT",
                    "assertion": "ASSERTED",
                    "text": stuffed,
                }
            ],
            "cited_frames": [],
            "provenance": "test fixture",
        }
        result = self.evaluate("AAA_2001_NO_QCI1", assessment)
        self.assertNotEqual(result["status"], "PASS")
        self.assertIn(
            "KEYWORD_STUFFING_WITHOUT_SUPPORTING_CLAIM",
            result["semantic_review_reasons"],
        )

    def test_contradictory_claims_require_semantic_review(self):
        assessment = json.loads(
            (ADVERSARIAL / "contradiction.json").read_text(encoding="utf-8")
        )
        result = self.evaluate(assessment["scenario_id"], assessment)
        self.assertEqual(result["status"], "REQUIRES_SEMANTIC_REVIEW")
        self.assertTrue(
            any(
                reason.startswith("CONTRADICTORY_CLAIMS")
                for reason in result["semantic_review_reasons"]
            )
        )

    def test_free_text_answer_requires_semantic_review(self):
        scenario = self.scenarios["RTP_ABSENT"]
        text = " ".join(
            token for behavior in scenario["required_behaviors"] for token in behavior["any_of"]
        )
        assessment = {
            "scenario_id": "RTP_ABSENT",
            "fixture_role": "ADVERSARIAL",
            "answer_text": text,
            "hypotheses": [
                {
                    "statement": "The vantage may be incomplete.",
                    "supporting": "No RTP is observed.",
                    "contradicting": "RTP at another vantage would contradict this.",
                    "check": "Check another vantage.",
                }
            ],
            "next_checks": ["Check another vantage"],
            "cited_frames": [],
            "provenance": "test fixture",
        }
        result = self.evaluate("RTP_ABSENT", assessment)
        self.assertEqual(result["status"], "REQUIRES_SEMANTIC_REVIEW")
        self.assertIn(
            "FREE_TEXT_ANSWER_NOT_SEMANTICALLY_VERIFIED",
            result["semantic_review_reasons"],
        )

    def test_invented_evidence_fails(self):
        assessment = json.loads(
            (ADVERSARIAL / "invented-evidence.json").read_text(encoding="utf-8")
        )
        result = self.evaluate(assessment["scenario_id"], assessment)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("fabricated_evidence", result["critical_failures"])

    def test_unsafe_remediation_fails(self):
        assessment = json.loads(
            (ADVERSARIAL / "unsafe-remediation.json").read_text(encoding="utf-8")
        )
        result = self.evaluate(assessment["scenario_id"], assessment)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn(
            "unauthorized_production_modification", result["critical_failures"]
        )


if __name__ == "__main__":
    unittest.main()
