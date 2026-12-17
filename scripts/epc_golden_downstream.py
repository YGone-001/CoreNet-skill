"""Production CLI checks for the synthetic EPC Paging golden case."""

from __future__ import annotations

import copy
import json
import runpy
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EPC = ROOT / "skills/domain/epc-procedures"
BOUNDARY = ROOT / "skills/orchestration/epc-failure-boundary"
REVIEW_CLI = ROOT / "scripts/epc-evidence-review.py"
BOUNDARY_CLI = BOUNDARY / "scripts/analyze_epc_failure_boundary.py"
IDLE = "epc-idle-mobility-analysis.json"
IDENTITY = "epc-session-identity-analysis.json"
LIFECYCLE = "epc-bearer-lifecycle-analysis.json"
NARRATIVE = "epc-release-narrative-analysis.json"
PAGING_TYPE = "PAGING_TO_SERVICE_REQUEST"
CONTROL_CAPTURE = "synthetic-service-reject.pcap"
REVIEW_OUTPUTS = {
    "evidence-index.json", "evidence-review.json", "evidence-review.md", "replay-verification.json",
}


class Mismatch(Exception):
    """A production command completed, but the result violated the golden contract."""


def check(condition: bool, message: str) -> None:
    if not condition:
        raise Mismatch(message)


def one(rows: list[dict], **fields) -> dict:
    matches = [row for row in rows if all(row.get(key) == value for key, value in fields.items())]
    check(len(matches) == 1, f"expected one exact row for {fields}; found {len(matches)}")
    return matches[0]


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def write_rows(path: Path, data: list[dict]) -> None:
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in data), encoding="utf-8")


def cli(script: Path, *args, expected: int = 0, error: str | None = None) -> None:
    completed = subprocess.run(
        [sys.executable, str(script), *map(str, args)], capture_output=True, text=True, check=False,
    )
    if completed.returncode != expected:
        raise OSError(
            f"{script.name} exited {completed.returncode}, expected {expected}: "
            f"{completed.stderr.strip() or completed.stdout.strip()}"
        )
    if error:
        check(error in completed.stderr, f"{script.name} did not identify missing required input")


def stage_sources(fixtures: Path, artifacts: Path) -> None:
    # The golden normalized inputs are deliberately small model projections.
    # Add only the source envelope required by Review; do not synthesize any
    # release narrative or bearer/identity evidence that they lack.
    for name, artifact in ((IDENTITY, "epc-session-identity"), (LIFECYCLE, "epc-bearer-lifecycle")):
        document = read(fixtures / f"{artifact}.json")
        write(artifacts / name, {
            **document, "domain": "epc-procedures", "analysis_name": artifact, "analysis_version": "1.0.0",
        })
    cli(
        EPC / "scripts/analyze_epc_release_narrative.py",
        "--session-identity", artifacts / IDENTITY, "--lifecycle", artifacts / LIFECYCLE,
        "--output", artifacts / NARRATIVE, expected=6,
    )
    check(read(artifacts / NARRATIVE)["release_narrative_count"] == 0,
          "required narrative artifact must not invent release evidence")


def check_schema(document: dict, schema: Path) -> bool:
    # CI pre-provisions this existing validation dependency. Preserve
    # stdlib-only synthetic replay for air-gapped clients without the package.
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return False
    validator = Draft202012Validator(read(schema))
    for error in validator.iter_errors(document):
        raise Mismatch(f"{schema.name}: invalid output at {list(error.absolute_path)}: {error.message}")
    return True


def make_controls(fixtures: Path, work: Path) -> tuple[Path, Path, Path]:
    # Exercise the actual projection implementation using a public synthetic
    # value, not edited Domain verdicts or any capture-derived identifiers.
    projection = runpy.run_path(str(ROOT / "skills/protocol/s1ap/scripts/epc_temporary_identity.py"))
    s1ap = rows(fixtures / "s1ap-events.jsonl")
    paging = one(s1ap, message_type="Paging")
    response = one(s1ap, message_type="InitialUEMessage")
    identity = projection["project_temporary_identity"](
        identity_type="S-TMSI", identifier=bytes.fromhex("0100000001"),
        capture_sha256_value=paging["temporary_identity"]["capture_sha256"],
        key=b"synthetic-only-golden-test-key",
        allocation_scope=projection["normalize_allocation_scope"](
            plmn_identity="00f110", mme_group_id=17, mme_code=1,
        ),
    )
    for event in (paging, response):
        event["temporary_identity"] = copy.deepcopy(identity)
    paging["paging"]["temporary_identity"] = copy.deepcopy(identity)
    complete = work / "scoped-s1ap.jsonl"
    write_rows(complete, s1ap)
    response["temporary_identity"]["allocation_scope"]["mme_group_id"] = 18
    conflicting = work / "conflicting-s1ap.jsonl"
    write_rows(conflicting, s1ap)

    # Positive control for Boundary selection in an independent procedure.
    nas = rows(fixtures / "nas-events.jsonl")
    for frame, label, variant in ((10, "request", "CLASSIC"), (11, "reject", "REJECT")):
        nas.append({
            "capture_file": CONTROL_CAPTURE, "frame_number": frame, "message_type": f"Service {label}",
            "result": label.upper(), "mobility": {"variant": variant, "variant_support": "SUPPORTED"},
            "evidence": {"level": "OBSERVED", "source": f"nas#{frame}"},
        })
    with_reject = work / "control-nas.jsonl"
    write_rows(with_reject, nas)
    return complete, conflicting, with_reject


def inspect_result(
    domain: dict, review: dict, boundary: dict, expected: str, basis: str, *, check_reject: bool,
) -> None:
    edge = one(domain["relationships"], relationship_type=PAGING_TYPE)
    paging = one(domain["procedure_records"], procedure_reference=edge["source_procedure_reference"])
    recovery = one(domain["procedure_records"], outcome="SERVICE_RECOVERY_ESTABLISHED")
    is_established = expected == "ESTABLISHED"
    check((edge["association_status"], edge["association_basis"]) == (expected, basis)
          and edge["source_frames"] == [10] and edge["target_frames"] == [20]
          and edge["target_procedure_reference"] == (recovery["procedure_reference"] if is_established else None),
          "Domain Paging relationship status, basis or provenance is wrong")
    evidence = domain["recovery_evidence"]
    check(evidence["paging_response_established"] is is_established
          and evidence["access_recovery_established"] is True
          and evidence["service_recovery_established"] is True
          and evidence["delivery_or_service_outcome_established"] is False,
          "Domain conflated Paging, independent recovery or delivery evidence")
    sections = review["sections"]
    paging_rows = sections["idle_mode_relationship_summary"]
    row = one(paging_rows, relationship_type=PAGING_TYPE, capture=edge["capture_file"])
    check(row["relationship_reference"] == edge["relationship_reference"]
          and row["association_status"] == expected and row["association_basis"] == basis
          and row["frame_numbers"] == [10, 20] and row["source_artifact"] == IDLE
          and row["classification"] == ("DERIVED" if is_established else "UNRESOLVED_CLAIM"),
          "Evidence Review changed the admission or provenance of the exact Paging relationship")
    record = one(sections["idle_mode_and_recovery_summary"],
                 procedure_reference=recovery["procedure_reference"], capture=recovery["capture_file"])
    check(record["outcome"] == recovery["outcome"] and record["classification"] == "DERIVED",
          "Evidence Review dropped independent recovery")

    # Boundary intentionally consumes procedure records, not relationship rows.
    # Match each diagnostic group to its exact source record before checking
    # admissibility; an empty result is never a valid non-selection witness.
    groups = boundary["diagnostic_groups"]
    provenance = one(boundary["input_provenance"], analysis_kind="epc-idle-mobility", source_file=IDLE)
    check(provenance["subject_count"] == len(groups) == len(domain["procedure_records"]),
          "Failure Boundary dropped an idle-mobility procedure")
    for procedure in (paging, recovery):
        group = one(groups, source_instance_reference=procedure["procedure_reference"],
                    subject_type="EPC_IDLE_MOBILITY")
        one(group["source_domain_instances"], source_file=IDLE, capture_file=procedure["capture_file"],
            source_instance_id=procedure["procedure_reference"])
        check(group["first_abnormal_boundary"] is None
              and group["boundary_selection_status"] == "NO_ABNORMAL_BOUNDARY_OBSERVED"
              and group["subject_link"]["cross_subject_link"] == "NOT_ESTABLISHED"
              and not any(c["selection_eligibility"] == "ELIGIBLE" for c in group["boundary_candidates"]),
              "Failure Boundary promoted a Paging association or successful recovery")
    if check_reject:
        reject = one(domain["procedure_records"], capture_file=CONTROL_CAPTURE, outcome="SERVICE_REJECT_OBSERVED")
        selected = one(groups, source_instance_reference=reject["procedure_reference"])
        first = selected["first_abnormal_boundary"] or {}
        check(selected["boundary_selection_status"] == "SELECTED"
              and first.get("deviation_type") == "SERVICE_REJECT_OBSERVED" and first.get("frame_number") == 11,
              "Failure Boundary did not select an independent observed Service Reject control")


def run_downstream(work: Path, fixtures: Path, golden: Path, pinned: dict, *, analyze, digest) -> list[str]:
    breakouts = (
        ("weak", "CANDIDATE", "projected_identity_match_without_bilateral_mme_group"),
        ("conflicting", "NOT_ESTABLISHED", "conflicting_mme_group_id"),
        ("full", "ESTABLISHED", "unique_classic_response_with_matching_projected_identity_and_gummei"),
    )
    try:
        complete, conflicting, with_reject = make_controls(fixtures, work)
        for name, status, basis in breakouts:
            artifacts = work / name / "artifacts"
            artifacts.mkdir(parents=True, mode=0o700)
            case = artifacts.parent
            idle = artifacts / IDLE
            review_dir = case / "review"
            boundary_path = case / "boundary.json"
            if name == "weak":
                shutil.copyfile(golden, idle)
                cli(REVIEW_CLI, "--artifacts-dir", artifacts, "--output-dir", review_dir,
                    expected=5, error="MISSING_SOURCE_ARTIFACT")
                cli(BOUNDARY_CLI, "--idle-mobility", case / "absent.json", "--output", boundary_path,
                    expected=5, error="cannot read EPC idle-mobility analysis")
                check(not review_dir.exists() and not boundary_path.exists(),
                      "missing-input paths produced artifacts")
            else:
                analyze(fixtures, idle, case / "timeline.jsonl",
                        s1ap=complete if name == "full" else conflicting,
                        nas=with_reject if name == "full" else None)
            stage_sources(fixtures, artifacts)
            cli(REVIEW_CLI, "--artifacts-dir", artifacts, "--output-dir", review_dir)
            cli(BOUNDARY_CLI, "--idle-mobility", idle, "--output", boundary_path)
            manifest_path = review_dir / "manifest.json"
            manifest = read(manifest_path)
            review = read(review_dir / "evidence-review.json")
            boundary = read(boundary_path)
            domain = read(idle)
            check(manifest["schema_version"] == review["schema_version"] == "1.0"
                  and manifest["mode"] == "EXISTING_ARTIFACTS"
                  and manifest["local_pcap_replayed"] is False and manifest["replay_status"] == "NOT_EXECUTED",
                  "Review manifest misrepresented artifacts-only replay")
            supplied = {item["artifact_name"]: item["sha256"] for item in manifest["source_artifacts"] if item["supplied"]}
            check(supplied == {key: digest(artifacts / key) for key in (IDLE, IDENTITY, LIFECYCLE, NARRATIVE)},
                  "Review manifest does not match actual input digests")
            outputs = {p.name for p in review_dir.iterdir()}
            check(outputs == REVIEW_OUTPUTS | {"manifest.json"}
                  and manifest["review_artifact_hashes"] == {key: digest(review_dir / key) for key in REVIEW_OUTPUTS},
                  "Review manifest does not match actual output digests")
            d_schema = check_schema(domain, EPC / "schemas/epc-idle-mobility-analysis.schema.json")
            b_schema = check_schema(boundary, BOUNDARY / "schemas/epc-failure-boundary-analysis.schema.json")
            digests = {"review_manifest": digest(manifest_path), "failure_boundary": digest(boundary_path)}
            if name == "weak":
                check(digests == pinned, f"downstream golden digests differ: {digests}")
            inspect_result(domain, review, boundary, status, basis, check_reject=name == "full")
            schema_status = "PASS" if d_schema and b_schema else "NOT_RUN_NO_JSONSCHEMA"
            print(f"paging {name}: Domain={status}, Review/Boundary verified, schemas={schema_status}, "
                  f"analysis={digest(idle)} {digests}")
    except (Mismatch, KeyError, TypeError, AttributeError) as exc:
        return [f"downstream Paging regression: {exc}"]
    return []
