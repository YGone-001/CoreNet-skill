#!/usr/bin/env python3
"""Validate offline Agent readiness for supported CoreNet Skill workflows.

The validator combines static contract checks with behaviour checks:

* local documentation, routing, Skill and entrypoint existence;
* a runtime remote-dependency scan over executable Python;
* knowledge-sufficiency tokens for the required offline explanations;
* missing-input and missing-decoder behaviour; and
* optional network-isolated execution of bounded local entrypoints.

It never claims a check that did not run. Isolation that is unavailable on the
current platform is reported as NOT RUN.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OFFLINE_DOC = ROOT / "docs" / "OFFLINE-AGENT.md"
KNOWLEDGE_DOC = ROOT / "docs" / "IMS-EPC-EVIDENCE-KNOWLEDGE.md"
ROUTING = ROOT / "docs" / "offline-routing.json"
AGENTS = ROOT / "AGENTS.md"
README = ROOT / "README.md"
ANALYSIS_WORKFLOW = ROOT / "docs" / "ANALYSIS-WORKFLOW.md"

REQUIRED_FILES = (
    OFFLINE_DOC,
    KNOWLEDGE_DOC,
    ROUTING,
    AGENTS,
    README,
    ANALYSIS_WORKFLOW,
)

# A supported offline operation must be explainable without an online source.
REQUIRED_KNOWLEDGE_TOKENS = (
    "Linked EBI",
    "AAA 2001",
    "PCC enforcement",
    "Missing response versus observed negative response",
    "endpoint equality",
    "VoLTE bearer-procedure rejection",
    "tunnel generation with RTP",
)

# Executable code must not acquire a remote runtime dependency.
FORBIDDEN_RUNTIME_TOKENS = (
    "import requests",
    "urllib.request",
    "urllib.error",
    "http.client",
    "httpx",
    "socket.create_connection",
    "pip install",
    "git clone",
)

DIAMETER_EXTRACT = ROOT / "skills" / "protocol" / "diameter-core" / "scripts" / "extract-diameter-core.py"
DIAMETER_PDML = ROOT / "skills" / "protocol" / "diameter-core" / "examples" / "pdml" / "base-exchange.pdml"
GTPU_SUMMARIZE = ROOT / "skills" / "protocol" / "gtpu" / "scripts" / "summarize-gtpu.py"
GTPU_EVENTS = (
    ROOT / "skills" / "protocol" / "gtpu" / "examples" / "expected" / "inner-packets-events.jsonl"
)


def executable_sources() -> list[Path]:
    sources: list[Path] = []
    for pattern in ("scripts/*.py", "skills/**/scripts/*.py"):
        sources.extend(ROOT.glob(pattern))
    own = Path(__file__).resolve()
    # Validator modules declare the forbidden-token vocabulary itself; they are
    # development tooling, not supported runtime entrypoints.
    return sorted(
        {
            path
            for path in sources
            if path.is_file()
            and path.resolve() != own
            and not path.name.startswith("validate-")
        }
    )


def check_structure(errors: list[str]) -> dict:
    for path in REQUIRED_FILES:
        if not path.is_file():
            errors.append(f"missing required offline file: {path.relative_to(ROOT)}")
    try:
        routing = json.loads(ROUTING.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"offline routing is unreadable: {exc}")
        return {}
    if routing.get("schema_version") != "1.0.0":
        errors.append("offline routing schema_version is not 1.0.0")
    modes = {mode.get("id") for mode in routing.get("modes") or []}
    for mode in ("knowledge-only", "evidence-assisted", "local-pcap"):
        if mode not in modes:
            errors.append(f"offline routing lacks mode {mode}")
    routes = routing.get("routes") or []
    if len(routes) < 8:
        errors.append("offline routing exposes fewer than the eight required tasks")
    seen_tasks: set[str] = set()
    for route in routes:
        task_id = route.get("task_id")
        if not isinstance(task_id, str) or task_id in seen_tasks:
            errors.append(f"invalid or duplicate offline route task_id: {task_id}")
            continue
        seen_tasks.add(task_id)
        for key in ("primary_skills", "references", "entrypoints", "local_answers"):
            values = route.get(key)
            if not isinstance(values, list) or not values:
                errors.append(f"offline route {task_id} lacks {key}")
                continue
            for value in values:
                if not isinstance(value, str):
                    errors.append(f"offline route {task_id} has a non-string {key} entry")
                    continue
                if key == "local_answers":
                    continue
                if not (ROOT / value).exists():
                    errors.append(f"offline route {task_id} references a missing path: {value}")
        for skill in route.get("primary_skills") or []:
            if not (ROOT / skill / "SKILL.md").is_file():
                errors.append(f"offline route {task_id} names a Skill without SKILL.md: {skill}")
    for task in (
        "explain-rx-aar-aaa",
        "explain-pcc-rule-installation",
        "diagnose-create-bearer-rejection",
        "explain-linked-ebi",
        "investigate-volte-no-audio",
        "investigate-5gc-registration",
        "interpret-gtpu-tunnel-ownership",
        "review-sip-rejection",
    ):
        if task not in seen_tasks:
            errors.append(f"offline routing lacks required task {task}")
    return routing


def check_knowledge(errors: list[str]) -> None:
    try:
        text = KNOWLEDGE_DOC.read_text(encoding="utf-8")
    except OSError:
        return
    for token in REQUIRED_KNOWLEDGE_TOKENS:
        if token not in text:
            errors.append(f"knowledge document lacks required explanation: {token}")
    offline_text = OFFLINE_DOC.read_text(encoding="utf-8")
    if "offline-first" not in offline_text.lower():
        errors.append("offline policy statement is missing from the offline guide")
    agents_text = AGENTS.read_text(encoding="utf-8")
    if "offline-first" not in agents_text.lower():
        errors.append("AGENTS.md lacks the permanent offline-first governance statement")


def check_runtime_dependencies(errors: list[str]) -> list[str]:
    findings: list[str] = []
    for path in executable_sources():
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for token in FORBIDDEN_RUNTIME_TOKENS:
            if token in text:
                findings.append(f"{path.relative_to(ROOT)} contains {token}")
    errors.extend(findings)
    return findings


def run_command(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False,
        **kwargs,
    )


def check_missing_input(errors: list[str]) -> None:
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "events.jsonl"
        completed = run_command(
            [
                sys.executable,
                str(DIAMETER_EXTRACT),
                str(Path(directory) / "absent.pcap"),
                "--output",
                str(output),
            ]
        )
        if completed.returncode == 0:
            errors.append("missing input did not fail predictably")
        if "input" not in (completed.stderr or "").lower():
            errors.append("missing input error is not actionable")


def check_missing_decoder(errors: list[str]) -> None:
    with tempfile.TemporaryDirectory() as directory:
        capture = Path(directory) / "dummy.pcap"
        capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 16)
        output = Path(directory) / "events.jsonl"
        empty_bin = Path(directory) / "bin"
        empty_bin.mkdir()
        environment = dict(os.environ)
        environment["PATH"] = str(empty_bin)
        environment.pop("TSHARK_PATH", None)
        completed = run_command(
            [
                sys.executable,
                str(DIAMETER_EXTRACT),
                str(capture),
                "--output",
                str(output),
            ],
            env=environment,
        )
        if completed.returncode != 4:
            errors.append(
                "a missing local decoder did not return the documented tool-unavailable exit code"
            )
        if "tshark" not in (completed.stderr or "").lower():
            errors.append("missing decoder message does not name the prerequisite")


def check_isolated_execution(errors: list[str]) -> str:
    if not (DIAMETER_EXTRACT.is_file() and DIAMETER_PDML.is_file()):
        errors.append("isolated execution fixtures are missing")
        return "NOT_RUN_MISSING_FIXTURE"
    if os.name != "posix" or shutil.which("unshare") is None:
        return "NOT_RUN_NO_ISOLATION_MECHANISM"
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "diameter-events.jsonl"
        command = [
            "unshare",
            "-n",
            sys.executable,
            str(DIAMETER_EXTRACT),
            str(DIAMETER_PDML),
            "--output",
            str(output),
        ]
        completed = run_command(command)
        if completed.returncode != 0:
            errors.append(
                "network-isolated Diameter extraction failed: "
                + (completed.stderr or completed.stdout or "").strip()[:300]
            )
            return "FAILED"
        if not output.is_file() or output.stat().st_size == 0:
            errors.append("network-isolated Diameter extraction produced no events")
            return "FAILED"
    if GTPU_SUMMARIZE.is_file() and GTPU_EVENTS.is_file():
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "gtpu-streams.json"
            completed = run_command(
                [
                    "unshare",
                    "-n",
                    sys.executable,
                    str(GTPU_SUMMARIZE),
                    str(GTPU_EVENTS),
                    "--output",
                    str(output),
                ]
            )
            if completed.returncode != 0:
                errors.append("network-isolated GTP-U summarization failed")
                return "FAILED"
    return "EXECUTED_IN_NETWORK_NAMESPACE"


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    execute = "--execute" in arguments
    errors: list[str] = []
    check_structure(errors)
    check_knowledge(errors)
    check_runtime_dependencies(errors)
    check_missing_input(errors)
    check_missing_decoder(errors)
    isolation = (
        check_isolated_execution(errors)
        if execute
        else "NOT_RUN_EXECUTE_NOT_REQUESTED"
    )
    for path in (DIAMETER_PDML, GTPU_EVENTS, GTPU_SUMMARIZE):
        if not path.exists():
            errors.append(f"offline behaviour fixture is missing: {path.relative_to(ROOT)}")
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        print(f"isolation: {isolation}", file=sys.stderr)
        return 1
    print("offline-readiness validation: PASS")
    print(f"isolation: {isolation}")
    print("agent-runtime-execution: NOT_VERIFIED (no offline model environment supplied)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
