"""Behaviour tests for offline Agent readiness and intermediate hardening."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

DIAMETER_EXTRACT = ROOT / "skills" / "protocol" / "diameter-core" / "scripts" / "extract-diameter-core.py"
ROUTING = ROOT / "docs" / "offline-routing.json"
KNOWLEDGE = ROOT / "docs" / "IMS-EPC-EVIDENCE-KNOWLEDGE.md"
OFFLINE_GUIDE = ROOT / "docs" / "OFFLINE-AGENT.md"

REQUIRED_TASKS = {
    "explain-rx-aar-aaa",
    "explain-pcc-rule-installation",
    "diagnose-create-bearer-rejection",
    "explain-linked-ebi",
    "investigate-volte-no-audio",
    "investigate-5gc-registration",
    "interpret-gtpu-tunnel-ownership",
    "review-sip-rejection",
}

FORBIDDEN_RUNTIME_TOKENS = (
    "import requests",
    "urllib.request",
    "http.client",
    "httpx",
    "pip install",
    "git clone",
)


def load_corenet_analyze():
    spec = importlib.util.spec_from_file_location(
        "corenet_analyze", SCRIPTS / "corenet-analyze.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules["corenet_analyze"] = module
    spec.loader.exec_module(module)
    return module


class OfflineRoutingTests(unittest.TestCase):
    def test_routing_is_local_and_complete(self) -> None:
        routing = json.loads(ROUTING.read_text(encoding="utf-8"))
        self.assertEqual(routing["schema_version"], "1.0.0")
        modes = {mode["id"] for mode in routing["modes"]}
        self.assertEqual(modes, {"knowledge-only", "evidence-assisted", "local-pcap"})
        tasks = {route["task_id"] for route in routing["routes"]}
        self.assertEqual(tasks, REQUIRED_TASKS)
        for route in routing["routes"]:
            for skill in route["primary_skills"]:
                self.assertTrue((ROOT / skill / "SKILL.md").is_file(), skill)
            for reference in route["references"]:
                self.assertTrue((ROOT / reference).is_file(), reference)
            for entrypoint in route["entrypoints"]:
                self.assertTrue((ROOT / entrypoint).is_file(), entrypoint)

    def test_local_knowledge_covers_required_explanations(self) -> None:
        text = KNOWLEDGE.read_text(encoding="utf-8")
        for token in (
            "Linked EBI",
            "AAA 2001",
            "PCC enforcement",
            "Missing response versus observed negative response",
            "endpoint equality",
            "VoLTE bearer-procedure rejection",
            "tunnel generation with RTP",
        ):
            self.assertIn(token, text)
        self.assertIn("offline-first", OFFLINE_GUIDE.read_text(encoding="utf-8").lower())

    def test_executable_code_has_no_remote_runtime_dependency(self) -> None:
        for pattern in ("scripts/*.py", "skills/**/scripts/*.py"):
            for path in ROOT.glob(pattern):
                if path.resolve() == Path(__file__).resolve():
                    continue
                if path.name == "validate-offline-readiness.py":
                    continue
                text = path.read_text(encoding="utf-8")
                for token in FORBIDDEN_RUNTIME_TOKENS:
                    self.assertNotIn(token, text, path)


class MissingPrerequisiteTests(unittest.TestCase):
    def test_missing_input_fails_locally(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            completed = subprocess.run(
                [
                    sys.executable,
                    str(DIAMETER_EXTRACT),
                    str(Path(directory) / "absent.pcap"),
                    "--output",
                    str(Path(directory) / "events.jsonl"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("input", completed.stderr.lower())

    def test_missing_decoder_reports_tool_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "dummy.pcap"
            capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 16)
            empty_bin = Path(directory) / "bin"
            empty_bin.mkdir()
            environment = dict(os.environ)
            environment["PATH"] = str(empty_bin)
            environment.pop("TSHARK_PATH", None)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(DIAMETER_EXTRACT),
                    str(capture),
                    "--output",
                    str(Path(directory) / "events.jsonl"),
                ],
                capture_output=True,
                text=True,
                check=False,
                env=environment,
            )
        self.assertEqual(completed.returncode, 4)
        self.assertIn("tshark", completed.stderr.lower())


class IntermediateHardeningTests(unittest.TestCase):
    def test_cleanup_removes_raw_runs_but_keeps_published_cross_layer(self) -> None:
        module = load_corenet_analyze()
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            raw = work / "epc" / "runs" / "run-1"
            raw.mkdir(parents=True)
            (raw / "sip-events.jsonl").write_text("{}", encoding="utf-8")
            cross = work / "ims-epc-correlation" / "runs" / "run-2"
            cross.mkdir(parents=True)
            (cross / "ims-epc-correlation-analysis.json").write_text(
                "{}", encoding="utf-8"
            )
            keys = work / "keys"
            keys.mkdir()
            (keys / ("a" * 64 + ".key")).write_bytes(b"k" * 32)
            result = module.cleanup_sensitive_intermediates(work)
            self.assertFalse((work / "epc" / "runs").exists())
            self.assertTrue((cross / "ims-epc-correlation-analysis.json").is_file())
            self.assertFalse((keys / ("a" * 64 + ".key")).exists())
            self.assertTrue(result["identity_keys_removed"])
            self.assertIn("retention", result)

    def test_hardening_reports_the_real_platform(self) -> None:
        module = load_corenet_analyze()
        with tempfile.TemporaryDirectory() as directory:
            status = module.harden_sensitive_intermediates(Path(directory))
        if os.name == "posix":
            self.assertEqual(status, "ENFORCED_POSIX_0700_0600")
        else:
            self.assertEqual(status, "NOT_ENFORCED_NON_POSIX_PLATFORM")

    def test_parser_exposes_offline_and_retention_options(self) -> None:
        module = load_corenet_analyze()
        parser = module.build_parser()
        options = {action.dest for action in parser._actions}
        self.assertIn("offline", options)
        self.assertIn("keep_sensitive_intermediates", options)


if __name__ == "__main__":
    unittest.main()
