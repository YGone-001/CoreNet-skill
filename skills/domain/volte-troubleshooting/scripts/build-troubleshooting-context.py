#!/usr/bin/env python3
"""Build a bounded offline VoLTE troubleshooting context from accepted artifacts.

The builder consumes `analysis.json` and the retained IMS-EPC cross-layer
artifact. It never reads a capture, decodes a packet, re-correlates evidence or
generates a diagnosis through a remote service.

It works after default sensitive-intermediate cleanup because it depends only on
the final analysis report, the retained cross-layer artifact and optional review
artifacts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

ANALYSIS_NAME = "volte-troubleshooting-context"
ANALYSIS_VERSION = "0.1.0"
SCHEMA_VERSION = "1.0.0"
MAX_FINDINGS = 64
MAX_CHECKS = 32
MAX_REFERENCES = 32
MAX_TEXT = 320

EXIT_INPUT_ERROR = 2
EXIT_OUTPUT_ERROR = 3

BOUNDARY_SCENARIOS = {
    "IMS_SIGNALING": "SIP_CALL_SIGNALING",
    "MEDIA_NEGOTIATION": "SDP_MEDIA_NEGOTIATION",
    "RX_AUTHORIZATION": "RX_AUTHORIZATION",
    "PCC_POLICY": "GX_PCC_POLICY",
    "EPC_BEARER_PROCEDURE": "DEDICATED_BEARER",
    "ACCESS_BEARER": "ERAB_NAS",
    "USER_PLANE": "GTP_U_USER_PLANE",
    "MEDIA_OBSERVATION": "RTP_MEDIA",
}

NEGATIVE_CLASSIFICATIONS = {
    "MISSING_OBSERVATION": "MISSING",
    "OBSERVED_NEGATIVE_OUTCOME": "OBSERVED",
    "OBSERVED_UNRESOLVED_OUTCOME": "UNRESOLVED",
    "OBSERVED_REDIRECT_INDICATION": "OBSERVED",
    "OBSERVED_CHALLENGE_OUTCOME": "OBSERVED",
    "OBSERVED_UNKNOWN_RESULT_CODE": "UNRESOLVED",
    "OBSERVED_SUPPORTED_EVIDENCE": "OBSERVED",
    "NOT_OBSERVED": "MISSING",
}

SCENARIO_REFERENCES = {
    "IMS_REGISTRATION": [
        "references/registration-failures.md",
        "references/evidence-interpretation.md",
    ],
    "SIP_CALL_SIGNALING": [
        "references/sip-session-failures.md",
        "references/evidence-interpretation.md",
    ],
    "SDP_MEDIA_NEGOTIATION": [
        "references/sdp-media-failures.md",
        "references/gtpu-rtp-media-failures.md",
    ],
    "RX_AUTHORIZATION": [
        "references/rx-gx-policy-failures.md",
        "references/evidence-interpretation.md",
    ],
    "GX_PCC_POLICY": [
        "references/rx-gx-policy-failures.md",
        "references/dedicated-bearer-failures.md",
    ],
    "DEDICATED_BEARER": [
        "references/dedicated-bearer-failures.md",
        "references/evidence-interpretation.md",
    ],
    "ERAB_NAS": [
        "references/dedicated-bearer-failures.md",
        "references/volte-architecture.md",
    ],
    "GTP_U_USER_PLANE": [
        "references/gtpu-rtp-media-failures.md",
        "references/linux-diagnostic-playbook.md",
    ],
    "RTP_MEDIA": [
        "references/gtpu-rtp-media-failures.md",
        "references/sdp-media-failures.md",
    ],
    "IPV4_IPV6_MEDIA": [
        "references/gtpu-rtp-media-failures.md",
        "references/sdp-media-failures.md",
    ],
}

SCENARIO_CHECKS = {
    "IMS_REGISTRATION": [
        "Confirm whether a later authorized REGISTER follows the challenge with a compatible identity and increasing CSeq.",
        "Check whether the final response is bound to the request transaction.",
        "Check whether a Cx/Dx exchange is associated with the same registration identity.",
    ],
    "SIP_CALL_SIGNALING": [
        "Confirm the final response belongs to the INVITE transaction, not only to the Call-ID.",
        "Check for a matching CANCEL and its own final response.",
        "Check for ACK in the expected direction and the owning Dialog branch.",
    ],
    "SDP_MEDIA_NEGOTIATION": [
        "Compare offered and answered payload types, direction and media address family.",
        "Check whether a relay is expected to rewrite the media endpoint.",
        "Compare the negotiated endpoint with the observed RTP stream.",
    ],
    "RX_AUTHORIZATION": [
        "Confirm whether the result is a base Result-Code or a 3GPP Experimental-Result.",
        "Check for a subsequent dedicated bearer or policy transaction.",
        "Check whether the media flow is associated with a unique SDP media candidate.",
    ],
    "GX_PCC_POLICY": [
        "Keep transaction success separate from a rule-specific failure report.",
        "Check whether the rule is dynamic or a predefined reference.",
        "Compare QCI, ARP and TFT direction with the observed bearer and flow.",
    ],
    "DEDICATED_BEARER": [
        "Inspect the Create Bearer Request IEs and TFT packet filters in the accepted artifact.",
        "Confirm whether the Bearer Context EBI is valid and distinct from the Linked EBI.",
        "Check for an accepted response with an interface-1 F-TEID and a matching generation.",
    ],
    "ERAB_NAS": [
        "Check whether E-RAB setup and NAS bearer activation are observed, not only GTPv2-C.",
        "Do not join unrelated UE contexts using EBI alone.",
    ],
    "GTP_U_USER_PLANE": [
        "Confirm the directed tunnel identity from outer endpoints and TEID.",
        "Check whether a generation-scoped S1-U observation and a decoder-proven inner flow exist.",
        "Confirm the capture point sees the user-plane path.",
    ],
    "RTP_MEDIA": [
        "Confirm the capture point sees the media path; absence at one point is not a media failure.",
        "Compare SDP endpoints with observed RTP streams and check both directions.",
        "Check whether a relay rewrites the advertised endpoint.",
    ],
    "IPV4_IPV6_MEDIA": [
        "Check SDP address families and relay bridging.",
        "Check IPv4 and IPv6 routes and interface selection.",
        "Compare the observed inner and outer flows with the negotiated endpoint.",
    ],
}

DEFAULT_UNSUPPORTED = [
    "END_TO_END_CALL_SUCCESS",
    "ROOT_CAUSE_WITHOUT_CONNECTED_WITNESS",
    "RTP_DELIVERY",
    "TWO_WAY_AUDIO",
    "MOS",
    "PCC_RULE_ENFORCEMENT",
    "PCRF_INTERNAL_DECISION",
]


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned[:limit] if cleaned else None


def _int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise InputError(f"cannot read input artifact: {path.name}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise InputError(f"input artifact is not valid JSON: {path.name}: {exc}") from exc
    if not isinstance(payload, dict):
        raise InputError(f"input artifact is not a JSON object: {path.name}")
    return payload


class InputError(Exception):
    """A local input problem; never an online fallback."""


class OutputError(Exception):
    """A local output problem."""


def resolve_cross_layer_path(
    analysis: dict[str, Any], explicit: Path | None, analysis_path: Path
) -> Path | None:
    if explicit is not None:
        return explicit if explicit.is_file() else None
    candidate = _dict(analysis.get("ims_epc_correlation")).get("artifact_path")
    if not isinstance(candidate, str):
        return None
    path = Path(candidate)
    if path.is_file():
        return path
    relative = analysis_path.parent / candidate
    return relative if relative.is_file() else None


def capture_identity(analysis: dict[str, Any]) -> tuple[str | None, str | None]:
    capture = _dict(analysis.get("capture"))
    name = _text(capture.get("name"))
    sha = _text(capture.get("sha256"))
    if name and sha:
        return name, sha
    inventory = _dict(analysis.get("inventory"))
    name = _text(inventory.get("capture_file")) or name
    sha = _text(inventory.get("sha256")) or sha
    return name, sha


def scenario_candidates(
    analysis: dict[str, Any], cross_layer: dict[str, Any]
) -> list[dict[str, Any]]:
    observed: set[str] = set()
    for result in _list(analysis.get("domain_results")) or _list(analysis.get("results")):
        if not isinstance(result, dict):
            continue
        domain = _text(result.get("domain"))
        if domain:
            observed.add(domain)
        ims = _dict(result.get("ims_evidence"))
        if ims:
            observed.add("ims")
        if _dict(result.get("diameter_gx_evidence")):
            observed.add("gx")
    if _dict(analysis.get("diameter_gx")):
        observed.add("gx")
    if cross_layer:
        observed.add("cross_layer")
    candidates: list[dict[str, Any]] = []
    mapping = [
        ("IMS_REGISTRATION", "ims"),
        ("SIP_CALL_SIGNALING", "ims"),
        ("SDP_MEDIA_NEGOTIATION", "ims"),
        ("RX_AUTHORIZATION", "ims"),
        ("GX_PCC_POLICY", "gx"),
        ("DEDICATED_BEARER", "epc"),
        ("ERAB_NAS", "epc"),
        ("GTP_U_USER_PLANE", "epc"),
        ("RTP_MEDIA", "ims"),
    ]
    for scenario, domain in mapping:
        if domain in observed:
            candidates.append(
                {
                    "scenario_id": scenario,
                    "status": "CANDIDATE",
                    "selection_basis": [f"observed domain: {domain}"],
                    "local_references": SCENARIO_REFERENCES.get(scenario, []),
                }
            )
    return candidates


def boundary_findings(
    cross_layer: dict[str, Any],
    relationship_frames: dict[str, list[int]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for boundary in _list(cross_layer.get("boundaries")):
        if not isinstance(boundary, dict):
            continue
        classification = _text(boundary.get("classification")) or "NOT_OBSERVED"
        scenario = BOUNDARY_SCENARIOS.get(_text(boundary.get("boundary_name")) or "")
        if scenario is None:
            continue
        if classification == "NOT_OBSERVED":
            continue
        if classification == "OBSERVED_SUPPORTED_EVIDENCE" and not (
            _list(boundary.get("missing_proof"))
            or _list(boundary.get("negative_evidence"))
            or _list(boundary.get("unresolved_outcome"))
        ):
            continue
        reference = f"volte-finding:{len(findings) + 1:04d}"
        relationship_references = _list(boundary.get("relationship_references"))
        frames: set[int] = set()
        for frame in _list(boundary.get("source_frames")):
            number = _int(frame)
            if number is not None:
                frames.add(number)
        for relationship in relationship_references:
            frames.update(relationship_frames.get(str(relationship), []))
        findings.append(
            {
                "finding_reference": reference,
                "scenario": scenario,
                "boundary": _text(boundary.get("boundary_name")),
                "observation_status": NEGATIVE_CLASSIFICATIONS.get(
                    classification, "UNRESOLVED"
                ),
                "boundary_classification": classification,
                "stage_status": _text(boundary.get("stage_status")),
                "source_artifacts": ["ims-epc-correlation-analysis.json"],
                "source_frames": sorted(frames)[:MAX_FINDINGS],
                "relationship_scopes": [],
                "supporting_evidence": _list(boundary.get("observed_outcome")),
                "contradicting_evidence": _list(boundary.get("negative_evidence")),
                "missing_proof": _list(boundary.get("missing_proof"))
                + _list(boundary.get("unresolved_outcome")),
                "relationship_references": relationship_references,
                "next_checks": SCENARIO_CHECKS.get(scenario, [])[:MAX_CHECKS],
                "unsupported_conclusions": _list(
                    boundary.get("unsupported_conclusions")
                )
                + DEFAULT_UNSUPPORTED[:4],
            }
        )
        if len(findings) >= MAX_FINDINGS:
            break
    return findings


def chain_findings(
    cross_layer: dict[str, Any], relationship_frames: dict[str, list[int]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    claims: list[dict[str, Any]] = []
    relationships = {
        _text(item.get("relationship_reference")): item
        for item in _list(cross_layer.get("relationships"))
        if isinstance(item, dict)
    }
    for chain in _list(cross_layer.get("chains")):
        if not isinstance(chain, dict):
            continue
        status = _text(chain.get("claim_status"))
        scope = _text(chain.get("chain_scope"))
        if status == "PROVEN":
            claims.append(
                {
                    "claim_reference": _text(chain.get("chain_reference")),
                    "claim": _text(chain.get("claim")),
                    "scope": scope,
                    "witness_status": _text(chain.get("witness_status")),
                    "satisfied_families": _list(
                        chain.get("satisfied_relationship_families")
                    ),
                    "witness_relationship_references": _list(
                        chain.get("witness_relationship_references")
                    ),
                }
            )
            continue
        if scope != "CAPTURE_END_TO_END":
            continue
        witness = _list(chain.get("witness_relationship_references"))
        frames: set[int] = set()
        for reference in witness:
            frames.update(relationship_frames.get(str(reference), []))
            relationship = relationships.get(str(reference)) or {}
            for scope_name in ("source_frames", "target_frames"):
                for frame in _list(relationship.get(scope_name)):
                    number = _int(frame)
                    if number is not None:
                        frames.add(number)
        findings.append(
            {
                "finding_reference": f"volte-finding:{len(findings) + 1:04d}",
                "scenario": "END_TO_END_VOLTE_CHAIN",
                "boundary": "CROSS_LAYER_CLAIM",
                "observation_status": "UNRESOLVED"
                if status == "PARTIAL"
                else "MISSING",
                "boundary_classification": status or "INSUFFICIENT",
                "stage_status": _text(chain.get("witness_status")),
                "source_artifacts": ["ims-epc-correlation-analysis.json"],
                "source_frames": sorted(frames)[:MAX_FINDINGS],
                "relationship_scopes": sorted(
                    {
                        _text((relationships.get(str(reference)) or {}).get("relationship_scope"))
                        or ""
                        for reference in witness
                    }
                    - {""}
                ),
                "supporting_evidence": _list(
                    chain.get("satisfied_relationship_families")
                ),
                "contradicting_evidence": _list(chain.get("contradictory_evidence")),
                "missing_proof": _list(chain.get("missing_required_families")),
                "relationship_references": witness,
                "next_checks": [
                    "Identify which required relationship family has no established edge in the same connected witness.",
                    "Provide the missing accepted artifact or capture coverage for that boundary.",
                    "Do not join unrelated calls or captures to complete the chain.",
                ],
                "unsupported_conclusions": _list(
                    chain.get("unsupported_conclusions")
                )
                + DEFAULT_UNSUPPORTED[:4],
            }
        )
    return findings, claims


def relationship_frames_map(cross_layer: dict[str, Any]) -> dict[str, list[int]]:
    mapping: dict[str, list[int]] = {}
    for item in _list(cross_layer.get("relationships")):
        if not isinstance(item, dict):
            continue
        reference = _text(item.get("relationship_reference"))
        if not reference:
            continue
        frames = [
            number
            for number in (
                *(_int(value) for value in _list(item.get("source_frames"))),
                *(_int(value) for value in _list(item.get("target_frames"))),
            )
            if number is not None
        ]
        mapping[reference] = sorted(set(frames))
    return mapping


def build_context(
    analysis: dict[str, Any],
    analysis_path: Path,
    cross_layer: dict[str, Any] | None,
    cross_layer_path: Path | None,
) -> dict[str, Any]:
    capture_name, capture_sha = capture_identity(analysis)
    relationship_frames = (
        relationship_frames_map(cross_layer) if cross_layer else {}
    )
    candidates = scenario_candidates(analysis, cross_layer or {})
    findings: list[dict[str, Any]] = []
    claims: list[dict[str, Any]] = []
    if cross_layer:
        findings.extend(boundary_findings(cross_layer, relationship_frames))
        chain_items, claims = chain_findings(cross_layer, relationship_frames)
        findings.extend(chain_items)
    else:
        findings.append(
            {
                "finding_reference": "volte-finding:0001",
                "scenario": "EVIDENCE_AVAILABILITY",
                "boundary": "CROSS_LAYER_ARTIFACT",
                "observation_status": "MISSING",
                "boundary_classification": "NOT_AVAILABLE",
                "stage_status": "NOT_AVAILABLE",
                "source_artifacts": [analysis_path.name],
                "source_frames": [],
                "relationship_scopes": [],
                "supporting_evidence": [
                    f"Overall execution status: {_text(analysis.get('overall_execution_status'))}"
                ],
                "contradicting_evidence": [],
                "missing_proof": ["CROSS_LAYER_ARTIFACT_NOT_AVAILABLE"],
                "relationship_references": [],
                "next_checks": [
                    "Run the unified workflow with the required EPC and IMS artifacts to publish the cross-layer graph.",
                    "Use knowledge-only or evidence-assisted mode when no capture artifact is available.",
                ],
                "unsupported_conclusions": DEFAULT_UNSUPPORTED[:4],
            }
        )
    references = sorted(
        {
            f"skills/domain/volte-troubleshooting/{reference}"
            for candidate in candidates
            for reference in _list(candidate.get("local_references"))
        }
    )
    checks = sorted(
        {
            check
            for candidate in candidates
            for check in SCENARIO_CHECKS.get(
                str(candidate.get("scenario_id")), []
            )
        }
    )
    unsupported = sorted(
        set(DEFAULT_UNSUPPORTED)
        | {
            item
            for finding in findings
            for item in _list(finding.get("unsupported_conclusions"))
        }
    )
    boundaries = [
        {
            "boundary_name": _text(item.get("boundary_name")),
            "classification": _text(item.get("classification")),
            "negative_evidence": _list(item.get("negative_evidence")),
            "redirect_evidence": _list(item.get("redirect_evidence")),
            "challenge_evidence": _list(item.get("challenge_evidence")),
            "unknown_result_evidence": _list(item.get("unknown_result_evidence")),
            "unresolved_outcome": _list(item.get("unresolved_outcome")),
            "missing_proof": _list(item.get("missing_proof")),
        }
        for item in _list((cross_layer or {}).get("boundaries"))
        if isinstance(item, dict)
    ]
    return {
        "analysis_name": ANALYSIS_NAME,
        "analysis_version": ANALYSIS_VERSION,
        "schema_version": SCHEMA_VERSION,
        "mode_support": {
            "knowledge_only": "SUPPORTED_BY_LOCAL_REFERENCES",
            "evidence_assisted": "SUPPORTED_BY_ACCEPTED_ARTIFACTS_OR_USER_EVIDENCE",
            "local_pcap": "SUPPORTED_BY_UNIFIED_WORKFLOW_AND_THIS_BUILDER",
        },
        "source": {
            "analysis_basename": analysis_path.name,
            "analysis_sha256": _sha256(analysis_path),
            "capture_name": capture_name,
            "capture_sha256": capture_sha,
            "cross_layer_basename": cross_layer_path.name if cross_layer_path else None,
            "cross_layer_sha256": _sha256(cross_layer_path)
            if cross_layer_path
            else None,
            "cross_layer_schema_version": _text(
                _dict(cross_layer).get("schema_version")
            )
            if cross_layer
            else None,
            "overall_execution_status": _text(
                analysis.get("overall_execution_status")
            ),
        },
        "input_status": {
            "analysis": "READ",
            "cross_layer": "READ" if cross_layer else "NOT_AVAILABLE",
            "review_pack": "AVAILABLE"
            if _dict(analysis.get("review_pack")).get("generated") is True
            else "NOT_AVAILABLE",
            "sensitive_intermediates": _text(
                _dict(analysis.get("sensitive_intermediates")).get("retention")
            ),
        },
        "scenario_candidates": candidates[:MAX_FINDINGS],
        "findings": findings[:MAX_FINDINGS],
        "established_claims": claims[:MAX_FINDINGS],
        "boundaries": boundaries[:MAX_FINDINGS],
        "local_references": references[:MAX_REFERENCES],
        "diagnostic_checks": checks[:MAX_CHECKS],
        "unsupported_conclusions": unsupported[:MAX_CHECKS],
        "limitations": [
            "The builder consumes accepted artifacts and never decodes packets.",
            "A missing observation is not a network failure.",
            "A cross-layer claim requires a connected witness component.",
            "No MOS, audio quality, media delivery or call success is concluded.",
            "State-changing remediation requires explicit authorization.",
        ],
    }


def render_markdown(context: dict[str, Any]) -> str:
    source = _dict(context.get("source"))
    lines = ["# VoLTE Troubleshooting Review", ""]
    lines.append("## 1. Executive conclusion")
    lines.append("")
    findings = _list(context.get("findings"))
    claims = _list(context.get("established_claims"))
    if claims:
        lines.append(
            f"{len(claims)} scoped claim(s) are established; "
            f"{len(findings)} boundary finding(s) remain open or unresolved."
        )
    else:
        lines.append(
            f"No scoped end-to-end claim is established; {len(findings)} boundary "
            "finding(s) were published."
        )
    lines.append("")
    lines.append("## 2. Source and assumptions")
    lines.append("")
    lines.append(f"- Analysis: {source.get('analysis_basename')}")
    lines.append(f"- Capture: {source.get('capture_name')}")
    lines.append(f"- Capture SHA-256: {source.get('capture_sha256')}")
    lines.append(
        f"- Cross-layer schema: {source.get('cross_layer_schema_version')}"
    )
    lines.append(
        "- User-reported symptoms must be supplied separately; this builder does not invent them."
    )
    lines.append("")
    lines.append("## 3. Expected behavior")
    lines.append("")
    lines.append(
        "Use the scenario references listed below to state the expected procedure "
        "for each candidate scenario."
    )
    lines.append("")
    lines.append("## 4. Actual evidence")
    lines.append("")
    for claim in claims:
        lines.append(
            f"- Claim **{claim.get('claim_reference')}** ({claim.get('claim')}): "
            f"{claim.get('witness_status')}"
        )
    for finding in findings:
        lines.append(
            f"- **{finding.get('finding_reference')}** {finding.get('scenario')}: "
            f"{finding.get('boundary_classification')} "
            f"(frames: {', '.join(str(frame) for frame in finding.get('source_frames') or []) or 'none'})"
        )
        for missing in _list(finding.get("missing_proof")):
            lines.append(f"  - missing: {missing}")
        for negative in _list(finding.get("contradicting_evidence")):
            lines.append(f"  - observed negative: {negative}")
    if not findings and not claims:
        lines.append("- No boundary finding was published for this input.")
    lines.append("")
    lines.append("## 5. Hypotheses and discriminating checks")
    lines.append("")
    for check in _list(context.get("diagnostic_checks")):
        lines.append(f"- {check}")
    lines.append("")
    lines.append("## 6. Local diagnostic procedure")
    lines.append("")
    lines.append(
        "Default checks are read-only. Active capture, traffic generation or "
        "state-changing remediation requires explicit authorization."
    )
    lines.append("")
    lines.append("## 7. Conditional remediation")
    lines.append("")
    lines.append(
        "Remediation is conditional on the established boundary and a discriminating check."
    )
    lines.append("")
    lines.append("## 8. Verification")
    lines.append("")
    lines.append(
        "Verify with fresh signaling and media evidence, and confirm the previously "
        "missing relationship family becomes established."
    )
    lines.append("")
    lines.append("## 9. Evidence limitations")
    lines.append("")
    for item in _list(context.get("unsupported_conclusions")):
        lines.append(f"- {item}")
    for reference in _list(context.get("local_references")):
        lines.append(f"- reference: {reference}")
    return "\n".join(lines).rstrip() + "\n"


def write_outputs(
    output_dir: Path, context: dict[str, Any], force: bool
) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "volte-troubleshooting-context.json"
    md_path = output_dir / "volte-troubleshooting-review.md"
    if (json_path.exists() or md_path.exists()) and not force:
        raise OutputError(
            "output already exists; use --force to replace the context and review pair"
        )
    _atomic_write(
        json_path, json.dumps(context, indent=2, sort_keys=True) + "\n"
    )
    _atomic_write(md_path, render_markdown(context))
    return json_path, md_path


def _atomic_write(path: Path, text: str) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            delete=False,
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            newline="\n",
        ) as handle:
            temporary = handle.name
            handle.write(text)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary:
            Path(temporary).unlink(missing_ok=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis", type=Path, required=True)
    parser.add_argument("--cross-layer", type=Path)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--force", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        analysis = load_json(args.analysis)
        cross_layer_path = resolve_cross_layer_path(
            analysis, args.cross_layer, args.analysis
        )
        cross_layer = (
            load_json(cross_layer_path) if cross_layer_path is not None else None
        )
        context = build_context(
            analysis, args.analysis, cross_layer, cross_layer_path
        )
        json_path, md_path = write_outputs(args.output_dir, context, args.force)
    except InputError as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except (OutputError, OSError) as exc:
        print(f"output error: {exc}", file=sys.stderr)
        return EXIT_OUTPUT_ERROR
    print(f"wrote {json_path.name} and {md_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
