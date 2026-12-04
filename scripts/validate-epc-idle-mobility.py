#!/usr/bin/env python3
"""Validate the bounded EPC idle-mode and mobility Domain contract."""

from __future__ import annotations

import argparse
import importlib.util
import json
import py_compile
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "domain" / "epc-procedures"

REQUIRED = (
    "references/idle-mobility.md",
    "references/idle-mobility-playbooks.md",
    "schemas/epc-idle-mobility-analysis.schema.json",
    "scripts/epc_idle_mobility_model.py",
    "scripts/analyze_epc_idle_mobility.py",
    "tests/test_epc_idle_mobility.py",
)

FORBIDDEN_KEYS = {
    "imsi", "imei", "guti", "tmsi", "msisdn", "s_tmsi", "m_tmsi",
    "raw_identity", "identity_value", "key", "hmac_key",
}

LIFECYCLE_MARKER = re.compile(r"(?i)\bphase\s*[0-9]+\b|\bmilestone\s*[a-z]?[0-9]+\b")
LONG_DIGITS = re.compile(r"\d{14,}")


def load_model():
    path = SKILL / "scripts" / "epc_idle_mobility_model.py"
    sys.path.insert(0, str(path.parent))
    spec = importlib.util.spec_from_file_location("epc_idle_mobility_under_test", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _nas(frame, message, result, mobility=None):
    return {
        "capture_file": "capture.pcap",
        "frame_number": frame,
        "message_type": message,
        "result": result,
        "mobility": mobility or {},
        "evidence": {"level": "OBSERVED", "source": f"nas#{frame}"},
    }


def validate(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    skill = root / "skills" / "domain" / "epc-procedures"

    def fail(message: str) -> None:
        errors.append(message)

    if not skill.is_dir():
        return ["missing Skill directory: skills/domain/epc-procedures"]
    for relative in REQUIRED:
        if not (skill / relative).is_file():
            fail(f"missing required file: skills/domain/epc-procedures/{relative}")
    if errors:
        return errors

    schema_path = skill / "schemas" / "epc-idle-mobility-analysis.schema.json"
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        fail(f"invalid schema: {exc}")
        schema = {}
    required = set(schema.get("required", []))
    for field in ("procedure_records", "relationships", "lifecycle_dimensions", "boundary_selection_status"):
        if field not in required:
            fail(f"schema does not require '{field}'")

    skill_md = (skill / "SKILL.md").read_text(encoding="utf-8")
    for marker in ("Idle-Mode and Service Recovery", "0.12.0", "references/idle-mobility.md"):
        if marker not in skill_md:
            fail(f"SKILL.md is missing '{marker}'")

    for path in sorted(skill.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".md", ".py", ".yaml", ".json", ".jsonl", ".txt"}:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        if LIFECYCLE_MARKER.search(text):
            fail(f"lifecycle marker in {path.relative_to(root)}")

    for script in (skill / "scripts").glob("*.py"):
        try:
            py_compile.compile(str(script), doraise=True)
        except py_compile.PyCompileError as exc:
            fail(f"script does not compile: {script.name}: {exc}")

    model = load_model()
    if model.REL_ESTABLISHED == "CANDIDATE":
        fail("relationship status vocabulary is collapsed")
    if model.ANALYSIS_NAME != "epc-idle-mobility":
        fail("unexpected analysis name")

    try:
        document, timeline = model.analyze(nas_path=_write_temp([
            _nas(10, "Tracking area update request", "REQUEST", {}),
            _nas(11, "Tracking area update accept", "ACCEPT", {
                "completion_rule": "TAU_COMPLETE_REQUIRED_AFTER_NEW_GUTI",
            }),
            _nas(12, "Service request", "REQUEST", {
                "variant": "CLASSIC", "variant_support": "SUPPORTED",
            }),
            _nas(13, "Service reject", "REJECT", {
                "variant": "REJECT", "variant_support": "SUPPORTED",
            }),
        ]))
    except Exception as exc:  # pragma: no cover - defensive
        fail(f"idle-mobility analysis failed: {exc}")
        document, timeline = {}, []

    if document:
        if document.get("boundary_selection_status") != "NOT_EVALUATED":
            fail("the capability must not select a global boundary")
        if document.get("first_abnormal_boundary") is not None:
            fail("the capability must not publish a first abnormal boundary")
        if not document.get("procedure_records"):
            fail("the representative analysis produced no procedure record")
        if not any(
            record["outcome"] == "TAU_REQUIRED_COMPLETE_NOT_OBSERVED"
            for record in document["procedure_records"]
        ):
            fail("a required missing TAU Complete must stay explicitly unresolved")
        if not any(
            record["outcome"] == "SERVICE_REJECT_OBSERVED"
            for record in document["procedure_records"]
        ):
            fail("a Service Reject must stay an explicit negative outcome")
        for record in document["procedure_records"]:
            for forbidden in FORBIDDEN_KEYS & set(record):
                fail(f"procedure record publishes forbidden identity field '{forbidden}'")
        serialised = json.dumps(document)
        if LONG_DIGITS.search(serialised):
            fail("analysis publishes a long digit run that may be an identifier")
        established = [
            item for item in document.get("relationships", [])
            if item.get("association_status") == "ESTABLISHED"
            and "RECOVERY" in item.get("relationship_type", "")
        ]
        if established:
            fail("an EPC recovery relationship must not be established from this bounded evidence")
        scenarios = {
            item.get("scenario")
            for item in document.get("scenario_applicability", {}).get("scenarios", [])
        }
        if "TRACKING_AREA_UPDATE" not in scenarios:
            fail("the representative analysis did not report its TAU scenario")
        if not timeline:
            fail("the representative analysis produced no timeline row")

    return errors


def _write_temp(rows: list[dict]) -> Path:
    import tempfile

    handle = tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", suffix=".jsonl", delete=False
    )
    with handle:
        for row in rows:
            handle.write(json.dumps(row) + "\n")
    return Path(handle.name)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    errors = validate(args.root.resolve())
    if errors:
        print("epc idle-mobility validation failed:", file=sys.stderr)
        print("\n".join(f"- {error}" for error in errors), file=sys.stderr)
        return 1
    print("epc idle-mobility validation passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
