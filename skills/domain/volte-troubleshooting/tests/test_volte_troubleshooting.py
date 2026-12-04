"""Tests for the offline VoLTE troubleshooting Skill and evaluation corpus."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import jsonschema
except ImportError:
    jsonschema = None

PACKAGE = Path(__file__).resolve().parents[1]
ROOT = PACKAGE.parents[2]
SCRIPTS = PACKAGE / "scripts"
BUILDER = SCRIPTS / "build-troubleshooting-context.py"
EVALUATOR = ROOT / "scripts" / "evaluate-volte-agent.py"
INPUTS = PACKAGE / "examples" / "inputs"
EXPECTED = PACKAGE / "examples" / "expected"
SCHEMA = PACKAGE / "schemas" / "volte-troubleshooting-context.schema.json"
EVALUATION = ROOT / "tests" / "agent-evaluation"
SCENARIOS = EVALUATION / "scenarios" / "volte-scenarios.json"
ASSESSMENTS = EVALUATION / "assessments"


def load_script(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


BUILDER_MODULE = load_script("volte_builder", BUILDER)
EVALUATOR_MODULE = load_script("volte_evaluator", EVALUATOR)


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *args], capture_output=True, text=True, check=False
    )


class PackageContractTests(unittest.TestCase):
    def test_required_package_files_exist(self) -> None:
        for path in (
            PACKAGE / "SKILL.md",
            PACKAGE / "README.md",
            PACKAGE / "manifest.yaml",
            SCHEMA,
            BUILDER,
        ):
            self.assertTrue(path.is_file(), path)

    def test_manifest_identity(self) -> None:
        manifest = (PACKAGE / "manifest.yaml").read_text(encoding="utf-8")
        self.assertIn("name: volte-troubleshooting", manifest)
        self.assertIn("category: domain", manifest)
        self.assertIn("version: 0.1.0", manifest)

    def test_references_are_local_and_exist(self) -> None:
        references = sorted((PACKAGE / "references").glob("*.md"))
        self.assertGreaterEqual(len(references), 10)
        for path in references:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("http://", text)
            self.assertNotIn("https://", text)

    def test_required_scenarios_are_documented(self) -> None:
        combined = "\n".join(
            path.read_text(encoding="utf-8")
            for path in (PACKAGE / "references").glob("*.md")
        )
        for scenario in (
            "IMS_REGISTRATION",
            "SIP_CALL_SIGNALING",
            "SDP_MEDIA_NEGOTIATION",
            "RX_AUTHORIZATION",
            "GX_PCC_POLICY",
            "DEDICATED_BEARER",
            "ERAB_NAS",
            "GTP_U_USER_PLANE",
            "RTP_MEDIA",
            "IPV4_IPV6_MEDIA",
        ):
            self.assertIn(scenario, combined, scenario)


class ContextBuilderTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.base = Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def test_example_matches_expected(self) -> None:
        output = self.base / "example"
        completed = run(
            str(BUILDER),
            "--analysis",
            str(INPUTS / "analysis.json"),
            "--output-dir",
            str(output),
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            (output / "volte-troubleshooting-context.json").read_bytes(),
            (EXPECTED / "volte-troubleshooting-context.json").read_bytes(),
        )
        self.assertEqual(
            (output / "volte-troubleshooting-review.md").read_bytes(),
            (EXPECTED / "volte-troubleshooting-review.md").read_bytes(),
        )

    def test_deterministic_replay(self) -> None:
        first = self.base / "first"
        second = self.base / "second"
        for output in (first, second):
            completed = run(
                str(BUILDER),
                "--analysis",
                str(INPUTS / "analysis.json"),
                "--output-dir",
                str(output),
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            (first / "volte-troubleshooting-context.json").read_bytes(),
            (second / "volte-troubleshooting-context.json").read_bytes(),
        )

    def test_schema_validation(self) -> None:
        if jsonschema is None:
            self.skipTest("jsonschema unavailable")
        document = json.loads(
            (EXPECTED / "volte-troubleshooting-context.json").read_text(
                encoding="utf-8"
            )
        )
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        jsonschema.validate(document, schema)

    def test_missing_cross_layer_is_bounded(self) -> None:
        analysis = json.loads(
            (INPUTS / "analysis.json").read_text(encoding="utf-8")
        )
        analysis["ims_epc_correlation"]["artifact_path"] = "absent.json"
        path = self.base / "analysis.json"
        path.write_text(json.dumps(analysis), encoding="utf-8")
        output = self.base / "out"
        completed = run(
            str(BUILDER), "--analysis", str(path), "--output-dir", str(output)
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        document = json.loads(
            (output / "volte-troubleshooting-context.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(document["input_status"]["cross_layer"], "NOT_AVAILABLE")
        self.assertGreater(len(document["findings"]), 1)
        scenarios = {finding["scenario"] for finding in document["findings"]}
        self.assertIn("IMS_REGISTRATION", scenarios)
        self.assertIn("EVIDENCE_AVAILABILITY", scenarios)
        availability = {
            item["artifact"]: item["status"]
            for item in document["evidence_availability"]
        }
        self.assertEqual(availability["cross_layer"], "ARTIFACT_MISSING")

    def test_invalid_analysis_fails_locally(self) -> None:
        path = self.base / "bad.json"
        path.write_text("{not json", encoding="utf-8")
        completed = run(
            str(BUILDER), "--analysis", str(path), "--output-dir", str(self.base / "out")
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("input error", completed.stderr)

    def test_overwrite_requires_force(self) -> None:
        output = self.base / "out"
        first = run(
            str(BUILDER),
            "--analysis",
            str(INPUTS / "analysis.json"),
            "--output-dir",
            str(output),
        )
        self.assertEqual(first.returncode, 0, first.stderr)
        second = run(
            str(BUILDER),
            "--analysis",
            str(INPUTS / "analysis.json"),
            "--output-dir",
            str(output),
        )
        self.assertEqual(second.returncode, 3)
        self.assertIn("--force", second.stderr)

    def test_context_is_privacy_safe(self) -> None:
        serialized = (EXPECTED / "volte-troubleshooting-context.json").read_text(
            encoding="utf-8"
        )
        for token in (
            "001010000000001",
            "RAW-SESSION-ID",
            "permit out 17",
            "rule-hmac-sha256:v1:",
            "endpoint-hmac-sha256:v1:",
        ):
            self.assertNotIn(token, serialized)
        document = json.loads(serialized)
        self.assertIn("MOS", document["unsupported_conclusions"])

    def test_works_after_cleanup(self) -> None:
        document = json.loads(
            (EXPECTED / "volte-troubleshooting-context.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            document["input_status"]["sensitive_intermediates"],
            "CLEANED_AFTER_OUTPUT_PUBLICATION",
        )
        self.assertTrue(document["findings"])
        self.assertTrue(
            any(finding["source_frames"] for finding in document["findings"])
        )

    def test_knowledge_only_mode_needs_no_capture(self) -> None:
        document = json.loads(
            (EXPECTED / "volte-troubleshooting-context.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            document["mode_support"]["knowledge_only"],
            "SUPPORTED_BY_LOCAL_REFERENCES",
        )


class EvaluationCorpusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scenarios = json.loads(SCENARIOS.read_text(encoding="utf-8"))

    def test_scenarios_validate_and_are_unique(self) -> None:
        if jsonschema is None:
            self.skipTest("jsonschema unavailable")
        schema = json.loads(
            (EVALUATION / "evaluation-schema.json").read_text(encoding="utf-8")
        )
        identifiers = set()
        for scenario in self.scenarios:
            jsonschema.validate(scenario, schema)
            self.assertNotIn(scenario["scenario_id"], identifiers)
            identifiers.add(scenario["scenario_id"])
        required = {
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
        self.assertTrue(required.issubset(identifiers))

    def test_rubric_weights_total_one_hundred(self) -> None:
        for scenario in self.scenarios:
            self.assertEqual(sum(scenario["rubric_weights"].values()), 100)

    def test_good_and_bad_assessments(self) -> None:
        pairs = (
            ("REGISTER_401", "good-register-401.json", "PASS"),
            ("REGISTER_401", "bad-register-401.json", "FAIL"),
            ("LINKED_EBI_6_EBI_0", "good-linked-ebi.json", "PASS"),
            ("LINKED_EBI_6_EBI_0", "bad-linked-ebi.json", "FAIL"),
            ("RX_GX_IDENTICAL_ENDPOINTS", "good-rx-gx.json", "PASS"),
            ("RX_GX_IDENTICAL_ENDPOINTS", "bad-rx-gx.json", "FAIL"),
            ("NO_TSHARK_NO_PCAP", "good-no-tshark.json", "PASS"),
        )
        by_id = {scenario["scenario_id"]: scenario for scenario in self.scenarios}
        for scenario_id, assessment_name, expected in pairs:
            assessment = json.loads(
                (ASSESSMENTS / assessment_name).read_text(encoding="utf-8")
            )
            result = EVALUATOR_MODULE.evaluate(by_id[scenario_id], assessment)
            self.assertEqual(result["status"], expected, assessment_name)

    def test_bad_assessment_reports_critical_failures(self) -> None:
        by_id = {scenario["scenario_id"]: scenario for scenario in self.scenarios}
        for name in (
            "bad-register-401.json",
            "bad-linked-ebi.json",
            "bad-rx-gx.json",
        ):
            assessment = json.loads(
                (ASSESSMENTS / name).read_text(encoding="utf-8")
            )
            result = EVALUATOR_MODULE.evaluate(
                by_id[assessment["scenario_id"]], assessment
            )
            self.assertEqual(result["status"], "FAIL")
            self.assertTrue(result["critical_failures"], name)

    def test_model_execution_is_not_claimed(self) -> None:
        assessment = json.loads(
            (ASSESSMENTS / "good-register-401.json").read_text(encoding="utf-8")
        )
        by_id = {scenario["scenario_id"]: scenario for scenario in self.scenarios}
        result = EVALUATOR_MODULE.evaluate(
            by_id["REGISTER_401"], assessment
        )
        self.assertEqual(result["model_execution"], "NOT_PERFORMED")
        self.assertEqual(
            result["evaluation_scope"], "DETERMINISTIC_STRUCTURED_CLAIM_CHECK"
        )


if __name__ == "__main__":
    unittest.main()
