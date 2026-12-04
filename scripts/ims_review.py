#!/usr/bin/env python3
"""Build a deterministic offline IMS Evidence Review Pack.

The review consumes already-accepted analysis artifacts produced by one unified
`corenet-analyze.py` invocation and renders an operator-facing review package. It
never decodes packets, never re-parses SIP/SDP/RTP, and never changes a producer
conclusion. Every published conclusion resolves to an accepted producer reference
and, where the reference carries one, a capture frame number.

Outputs (written by :func:`write_review_pack`):

  index.md
  manifest.json
  evidence-index.json
  signaling-timeline.md
  registration-review.md
  call-review.md
  media-review.md
  unresolved-evidence.md

The pack is privacy-safe: it publishes capture basenames and SHA-256 values,
pseudonymous producer references and frame numbers. It never publishes raw SIP,
SDP or RTP content, subscriber identities, endpoint addresses or HMAC key
material.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

import ims_rx_correlation

REVIEW_SCHEMA_VERSION = "1.0"
REVIEW_NAME = "ims-evidence-review"
REVIEW_VERSION = "1.0"

MAX_EVIDENCE_ENTRIES = 2000
MAX_TIMELINE_EVENTS = 400
MAX_SUBJECTS = 64
MAX_REFS_PER_SUBJECT = 32
MAX_FILTER_FRAMES = 24
MAX_ATTEMPTS_PER_SUBJECT = 16
MAX_TEXT = 320

_STREAM_REFERENCE = re.compile(r"^(?P<kind>rtp-source-stream):(?P<capture>.+):(?P<index>[0-9]+):(?P<key>[0-9a-f]+)$")


class ReviewError(Exception):
    """Raised when a review input or output contract is violated."""

    def __init__(self, code: str, message: str, exit_code: int = 5) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    return value if isinstance(value, int) else None


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    text = re.sub(r"/(?:[A-Za-z0-9_.-]+/)+", "", text)
    text = re.sub(r"[A-Za-z]:\\[^\s]+", "", text)
    return text[:limit]


def safe_basename(value: Any) -> str | None:
    """Return a privacy-safe capture basename, rejecting paths and separators."""
    if not isinstance(value, str):
        return None
    name = value.strip()
    if not name or "/" in name or "\\" in name or name in {".", ".."}:
        return None
    if re.match(r"^[A-Za-z]:", name):
        return None
    return name


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _reference_parts(reference: Any) -> tuple[str, str, int, int] | None:
    if not isinstance(reference, str):
        return None
    tokens = reference.split(":")
    if len(tokens) < 3:
        return None
    kind = tokens[0]
    if not re.fullmatch(r"[a-z][a-z0-9-]*", kind):
        return None
    capture = tokens[1]
    if not capture:
        return None
    match = re.fullmatch(r"(\d+)\.(\d+)", tokens[-1])
    if not match:
        return None
    return (kind, capture, int(match.group(1)), int(match.group(2)))


def _reference_frame(reference: Any) -> int | None:
    parts = _reference_parts(reference)
    if parts is not None:
        return parts[2]
    if isinstance(reference, str) and reference.startswith("frame:"):
        try:
            return int(reference.split(":", 1)[1])
        except ValueError:
            return None
    return None


def _reference_capture(reference: Any) -> str | None:
    parts = _reference_parts(reference)
    return parts[1] if parts is not None else None


def _wireshark_filter(frames: list[int]) -> dict[str, Any]:
    """Build a bounded, frame-number-only display filter from accepted frames."""
    ordered = sorted({frame for frame in frames if isinstance(frame, int) and frame > 0})
    chosen = ordered[:MAX_FILTER_FRAMES]
    omitted = max(0, len(ordered) - len(chosen))
    if not chosen:
        return {"filter": None, "frame_count": 0, "omitted_frame_count": 0}
    return {
        "filter": " || ".join(f"frame.number == {frame}" for frame in chosen),
        "frame_count": len(chosen),
        "omitted_frame_count": omitted,
    }


# ---------------------------------------------------------------------------
# Source loading and validation
# ---------------------------------------------------------------------------

ARTIFACT_SPECS: tuple[tuple[str, str], ...] = (
    ("sip_events", "sip-events.jsonl"),
    ("sip_transactions", "sip-transactions.json"),
    ("sip_dialogs", "sip-dialogs.json"),
    ("registration", "ims-registration-analysis.json"),
    ("session", "ims-session-analysis.json"),
    ("rx_analysis", "diameter-ims-rx-analysis.json"),
    ("sdp_analysis", "media/sdp-analysis.json"),
    ("call_diagnostics", "media/ims-call-diagnostics.json"),
    ("rtp_stream", "media/rtp-stream-analysis.json"),
    ("transport_correlation", "media/sdp-rtp-transport.json"),
    ("media_signaling", "media/ims-media-signaling.json"),
    ("media_session", "media/ims-media-session.json"),
)


def _load_json(path: Path) -> dict[str, Any] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _load_jsonl(path: Path) -> list[dict[str, Any]] | None:
    events: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    return None
                if not isinstance(record, dict):
                    return None
                events.append(record)
    except OSError:
        return None
    return events


def load_sources(
    run_dir: Path,
    *,
    capture_name: str,
    capture_sha256: str,
    expected_artifact_hashes: dict[str, str] | None = None,
    extra_artifact_paths: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """Load accepted run-dir artifacts and validate capture identity.

    An absent optional artifact is recorded as absent, never fabricated. An
    artifact whose capture identity contradicts the review capture is rejected.
    When ``expected_artifact_hashes`` supplies a declared digest for an artifact
    type, a mismatch is rejected as ``HASH_MISMATCH`` and the artifact is not
    consumed.
    """
    if not isinstance(capture_name, str) or safe_basename(capture_name) != capture_name:
        raise ReviewError("UNSAFE_CAPTURE_NAME", "capture identity must be a safe basename", 5)
    if not isinstance(capture_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", capture_sha256):
        raise ReviewError("INVALID_CAPTURE_HASH", "a 64-character lowercase capture SHA-256 is required", 5)
    run_dir = Path(run_dir)
    artifacts: list[dict[str, Any]] = []
    documents: dict[str, Any] = {}
    specs: list[tuple[str, str | Path]] = list(ARTIFACT_SPECS)
    for kind, extra_path in (extra_artifact_paths or {}).items():
        specs.append((kind, Path(extra_path)))
    for kind, relative in specs:
        path = run_dir / relative if isinstance(relative, str) else relative
        entry = {
            "artifact_type": kind,
            "basename": safe_basename(path.name) or path.name,
            "present": False,
            "sha256": None,
            "analysis_version": None,
            "capture_match": None,
        }
        if not path.is_file():
            artifacts.append(entry)
            continue
        entry["present"] = True
        entry["sha256"] = sha256_file(path)
        expected_hash = (expected_artifact_hashes or {}).get(kind)
        if expected_hash is not None and expected_hash != entry["sha256"]:
            entry["status"] = "HASH_MISMATCH"
            entry["expected_sha256"] = expected_hash
            artifacts.append(entry)
            continue
        if path.suffix == ".jsonl":
            document = _load_jsonl(path)
            if document is None:
                entry["status"] = "UNREADABLE"
                artifacts.append(entry)
                continue
            documents[kind] = document
            comparison_capture = _jsonl_capture(document)
        else:
            document = _load_json(path)
            if document is None:
                entry["status"] = "UNREADABLE"
                artifacts.append(entry)
                continue
            documents[kind] = document
            entry["analysis_version"] = _text(document.get("analysis_version"))
            comparison_capture = _document_capture(kind, document)
        if comparison_capture is not None and comparison_capture != capture_name:
            entry["capture_match"] = False
            entry["status"] = "CROSS_CAPTURE_ARTIFACT"
            documents.pop(kind, None)
        else:
            entry["capture_match"] = True if comparison_capture is not None else None
            entry["status"] = "LOADED"
        artifacts.append(entry)
    return {
        "capture_name": capture_name,
        "capture_sha256": capture_sha256,
        "run_dir": run_dir,
        "artifacts": artifacts,
        "documents": documents,
    }


def _jsonl_capture(events: list[dict[str, Any]]) -> str | None:
    names = {
        event.get("capture_file")
        for event in events
        if isinstance(event.get("capture_file"), str)
    }
    if len(names) == 1:
        return next(iter(names))
    if len(names) > 1:
        return "__MIXED__"
    return None


def _document_capture(kind: str, document: dict[str, Any]) -> str | None:
    if kind == "registration":
        identities = {
            item.get("capture_identity")
            for item in _list(document.get("registration_procedures"))
            if isinstance(item.get("capture_identity"), str)
        }
        if len(identities) == 1:
            return next(iter(identities))
        if len(identities) > 1:
            return "__MIXED__"
        return None
    if kind == "session":
        names = {
            attempt.get("capture_file")
            for attempt in _list(document.get("session_attempts"))
            if isinstance(attempt.get("capture_file"), str)
        }
        if len(names) == 1:
            return next(iter(names))
        if len(names) > 1:
            return "__MIXED__"
        return None
    if kind in ("call_diagnostics", "ims_epc_correlation"):
        capture = _dict(document.get("capture"))
        name = capture.get("name") or capture.get("file")
        return name if isinstance(name, str) else None
    provenance = _dict(document.get("input_provenance"))
    files = provenance.get("capture_files") or provenance.get("capture_file") or []
    if isinstance(files, str):
        files = [files]
    files = [name for name in files if isinstance(name, str)]
    if len(files) == 1:
        return files[0]
    if len(files) > 1:
        return "__MIXED__"
    return None


# ---------------------------------------------------------------------------
# Evidence navigation
# ---------------------------------------------------------------------------


def build_navigation(sources: dict[str, Any]) -> dict[str, Any]:
    """Index accepted references and classify every resolvable target."""
    capture = sources["capture_name"]
    documents = sources["documents"]
    raw_events = _list(documents.get("sip_events"))
    events: dict[str, dict[str, Any]] = {}
    duplicate_event_references: list[str] = []
    for event in raw_events:
        reference = event.get("source_reference")
        if not isinstance(reference, str):
            continue
        if reference in events:
            if reference not in duplicate_event_references:
                duplicate_event_references.append(reference)
            continue
        events[reference] = event
    transactions = {
        transaction["transaction_reference"]: transaction
        for transaction in _list(_dict(documents.get("sip_transactions")).get("transactions"))
        if isinstance(transaction.get("transaction_reference"), str)
    }
    dialogs = {
        dialog["dialog_reference"]: dialog
        for dialog in _list(_dict(documents.get("sip_dialogs")).get("dialogs"))
        if isinstance(dialog.get("dialog_reference"), str)
    }
    registration = _dict(documents.get("registration"))
    procedures = {
        item["procedure_reference"]: item
        for item in _list(registration.get("registration_procedures"))
        if isinstance(item.get("procedure_reference"), str)
    }
    attempts = {
        item["attempt_reference"]: item
        for item in _list(registration.get("registration_attempts"))
        if isinstance(item.get("attempt_reference"), str)
    }
    session_attempts = {
        item["attempt_reference"]: item
        for item in _list(_dict(documents.get("session")).get("session_attempts"))
        if isinstance(item.get("attempt_reference"), str)
    }
    diagnostics = _dict(documents.get("call_diagnostics"))
    logical_calls = {
        item["logical_call_reference"]: item
        for item in _list(diagnostics.get("logical_calls"))
        if isinstance(item.get("logical_call_reference"), str)
    }
    streams = {
        item["source_stream_reference"]: item
        for item in _list(_dict(documents.get("rtp_stream")).get("source_streams"))
        if isinstance(item.get("source_stream_reference"), str)
    }
    rx_observations = {
        item["observation_reference"]: item
        for item in _list(_dict(documents.get("rx_analysis")).get("observations"))
        if isinstance(item.get("observation_reference"), str)
    }
    rx_flows = {
        item["flow_reference"]: item
        for item in _list(_dict(_dict(documents.get("rx_analysis")).get("flow_inventory")).get("flows"))
        if isinstance(item.get("flow_reference"), str)
    }
    gx = _dict(documents.get("gx_analysis"))
    gx_frames: dict[str, dict[str, Any]] = {}
    for observation in _list(gx.get("observations")):
        if not isinstance(observation, dict) or not isinstance(observation.get("observation_reference"), str):
            continue
        frame = _int(observation.get("request_frame")) or _int(observation.get("answer_frame"))
        gx_frames[observation["observation_reference"]] = {
            "frame_number": frame,
            "message_type": observation.get("request_message_name"),
        }
        for instruction in _list(observation.get("rule_instructions")):
            if isinstance(instruction, dict) and isinstance(instruction.get("instruction_reference"), str):
                gx_frames[instruction["instruction_reference"]] = {
                    "frame_number": _int(instruction.get("source_frame")),
                    "message_type": "GX_RULE_INSTRUCTION",
                }
        for report in _list(observation.get("rule_reports")):
            if isinstance(report, dict) and isinstance(report.get("report_reference"), str):
                gx_frames[report["report_reference"]] = {
                    "frame_number": _int(report.get("source_frame")),
                    "message_type": "GX_RULE_REPORT",
                }
        for qos in _list(observation.get("qos_observations")):
            if isinstance(qos, dict) and isinstance(qos.get("qos_reference"), str):
                gx_frames[qos["qos_reference"]] = {
                    "frame_number": _reference_frame(qos.get("source_event_reference")),
                    "message_type": "GX_QOS",
                }
    for flow in _list(_dict(gx.get("flow_inventory")).get("flows")):
        if isinstance(flow, dict) and isinstance(flow.get("flow_reference"), str):
            gx_frames[flow["flow_reference"]] = {
                "frame_number": _reference_frame(flow.get("source_event_reference")),
                "message_type": "GX_RULE_FLOW",
            }
    for session in _list(gx.get("sessions")):
        if isinstance(session, dict) and isinstance(session.get("session_reference"), str):
            gx_frames[session["session_reference"]] = {
                "frame_number": _int(session.get("first_frame")),
                "message_type": "GX_SESSION",
            }
    return {
        "capture": capture,
        "events": events,
        "transactions": transactions,
        "dialogs": dialogs,
        "procedures": procedures,
        "registration_attempts": attempts,
        "session_attempts": session_attempts,
        "logical_calls": logical_calls,
        "streams": streams,
        "rx_observations": rx_observations,
        "rx_flows": rx_flows,
        "gx_frames": gx_frames,
        "gx_analysis": gx,
        "raw_event_count": len(raw_events),
        "duplicate_event_references": duplicate_event_references,
    }


def resolve_reference(navigation: dict[str, Any], reference: Any) -> dict[str, Any]:
    """Resolve one producer reference to a frame and classification.

    Returns a classification of RESOLVED, UNRESOLVED, CROSS_CAPTURE,
    INCONSISTENT or AMBIGUOUS. A frame is published only when it comes from an
    accepted artifact, never invented from a reference alone.
    """
    if not isinstance(reference, str) or not reference:
        return {"status": "UNRESOLVED", "reference": reference, "frame_number": None}
    capture = navigation["capture"]
    reference_capture = _reference_capture(reference)
    if reference_capture is not None and reference_capture != capture:
        return {
            "status": "CROSS_CAPTURE",
            "reference": reference,
            "frame_number": None,
            "reason_code": "REFERENCE_FROM_ANOTHER_CAPTURE",
        }
    stream_match = _STREAM_REFERENCE.match(reference)
    if stream_match:
        if stream_match.group("capture") != capture:
            return {
                "status": "CROSS_CAPTURE",
                "reference": reference,
                "frame_number": None,
                "reason_code": "REFERENCE_FROM_ANOTHER_CAPTURE",
            }
        stream = navigation["streams"].get(reference)
        if stream is None:
            return {"status": "UNRESOLVED", "reference": reference, "frame_number": None}
        return {
            "status": "RESOLVED",
            "reference": reference,
            "frame_number": _int(stream.get("first_frame_number")),
            "last_frame_number": _int(stream.get("last_frame_number")),
            "protocol": "RTP",
            "message_type": "RTP_SOURCE_STREAM",
        }
    if reference.startswith("diameter-rx-flow:"):
        flow = navigation["rx_flows"].get(reference)
        if flow is None:
            return {"status": "UNRESOLVED", "reference": reference, "frame_number": None}
        return {
            "status": "RESOLVED",
            "reference": reference,
            "frame_number": _reference_frame(flow.get("source_event_reference")),
            "protocol": "Diameter",
            "message_type": "DIAMETER_RX_FLOW",
        }
    if reference.startswith("diameter-ims-rx:"):
        observation = navigation["rx_observations"].get(reference)
        if observation is None:
            return {"status": "UNRESOLVED", "reference": reference, "frame_number": None}
        return {
            "status": "RESOLVED",
            "reference": reference,
            "frame_number": _int(observation.get("request_frame")) or _int(observation.get("answer_frame")),
            "protocol": "Diameter",
            "message_type": observation.get("request_message_name"),
        }
    if reference.startswith(("diameter-gx:", "gx-session", "gx-rule-instruction:", "gx-rule-report:", "gx-qos:", "gx-rule-flow:")):
        target = navigation["gx_frames"].get(reference)
        if target is None:
            return {"status": "UNRESOLVED", "reference": reference, "frame_number": None}
        return {
            "status": "RESOLVED",
            "reference": reference,
            "frame_number": _int(target.get("frame_number")),
            "protocol": "Diameter",
            "message_type": target.get("message_type"),
        }
    event = navigation["events"].get(reference)
    if event is not None:
        frame = _int(event.get("frame_number"))
        parts = _reference_parts(reference)
        if parts is not None and frame is not None and parts[2] != frame:
            return {
                "status": "INCONSISTENT",
                "reference": reference,
                "frame_number": None,
                "reason_code": "REFERENCE_FRAME_DISAGREES_WITH_EVENT",
            }
        message_type = event.get("method") if event.get("method") else event.get("status_code")
        return {
            "status": "RESOLVED",
            "reference": reference,
            "frame_number": frame,
            "message_occurrence": _int(event.get("message_occurrence")),
            "protocol": "SIP",
            "message_type": _text(message_type),
        }
    for kind, collection, frame_keys, protocol, message_type in (
        ("transaction", navigation["transactions"], ("request_frame", "first_observed_frame"), "SIP", "SIP_TRANSACTION"),
        ("dialog", navigation["dialogs"], ("first_observed_frame",), "SIP", "SIP_DIALOG"),
        ("procedure", navigation["procedures"], (), "SIP", "SIP_REGISTRATION_PROCEDURE"),
        ("registration-attempt", navigation["registration_attempts"], (), "SIP", "SIP_REGISTRATION_ATTEMPT"),
        ("session-attempt", navigation["session_attempts"], ("first_observed_frame",), "SIP", "SIP_SESSION_ATTEMPT"),
        ("logical-call", navigation["logical_calls"], (), "SIP", "IMS_LOGICAL_CALL"),
    ):
        target = collection.get(reference)
        if target is None:
            continue
        frame = None
        for key in frame_keys:
            frame = _int(target.get(key))
            if frame is not None:
                break
        if frame is None:
            frame = _first_supported_frame(navigation, target)
        return {
            "status": "RESOLVED",
            "reference": reference,
            "frame_number": frame,
            "protocol": protocol,
            "message_type": message_type,
        }
    parts = _reference_parts(reference)
    if parts is not None:
        # A well-formed producer reference that no accepted artifact contains is
        # unresolved; the encoded frame is never promoted to observed evidence.
        return {"status": "UNRESOLVED", "reference": reference, "frame_number": None}
    return {"status": "UNRESOLVED", "reference": reference, "frame_number": None}


def _first_supported_frame(navigation: dict[str, Any], target: dict[str, Any]) -> int | None:
    candidates = []
    for key in (
        "member_sip_event_references",
        "request_event_references",
        "final_response_event_references",
        "challenge_event_references",
        "initial_invite_event_reference",
        "member_attempt_references",
    ):
        for reference in _list(target.get(key)):
            resolved = resolve_reference(navigation, reference)
            frame = resolved.get("frame_number")
            if isinstance(frame, int):
                candidates.append(frame)
    return min(candidates) if candidates else None


def resolve_many(navigation: dict[str, Any], references: list[Any]) -> list[dict[str, Any]]:
    return [resolve_reference(navigation, reference) for reference in references[:MAX_REFS_PER_SUBJECT]]


def frames_of(navigation: dict[str, Any], references: list[Any]) -> list[int]:
    frames = []
    for resolved in resolve_many(navigation, references):
        frame = resolved.get("frame_number")
        if isinstance(frame, int):
            frames.append(frame)
    return frames


# ---------------------------------------------------------------------------
# Evidence index
# ---------------------------------------------------------------------------


def _artifact_sha(sources: dict[str, Any], kind: str) -> str | None:
    for entry in sources["artifacts"]:
        if entry["artifact_type"] == kind and entry["present"]:
            return entry["sha256"]
    return None


def _evidence_entry(
    sources: dict[str, Any],
    navigation: dict[str, Any],
    *,
    artifact_type: str,
    reference: Any,
    subject_reference: Any,
    procedure_type: Any,
    evidence_status: Any,
    association_status: Any,
    reason_code: Any = None,
    missing_evidence: Any = None,
    conflict_evidence: Any = None,
) -> dict[str, Any]:
    resolved = resolve_reference(navigation, reference)
    return {
        "capture_sha256": sources["capture_sha256"],
        "source_artifact_type": artifact_type,
        "source_artifact_sha256": _artifact_sha(sources, artifact_type),
        "subject_reference": _text(subject_reference),
        "event_reference": _text(reference),
        "frame_number": resolved.get("frame_number"),
        "message_occurrence": resolved.get("message_occurrence"),
        "observed_protocol": resolved.get("protocol"),
        "bounded_message_or_procedure_type": _text(procedure_type),
        "evidence_status": _text(evidence_status),
        "association_status": _text(association_status),
        "navigation_status": resolved.get("status"),
        "reason_code": _text(reason_code),
        "missing_or_conflicting_evidence": [
            _text(item) for item in (_list(missing_evidence) + _list(conflict_evidence)) if _text(item)
        ][:MAX_REFS_PER_SUBJECT],
    }


def build_evidence_index(sources: dict[str, Any], navigation: dict[str, Any]) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    produced = 0

    def push(entry: dict[str, Any]) -> None:
        nonlocal produced
        produced += 1
        if len(entries) < MAX_EVIDENCE_ENTRIES:
            entries.append(entry)

    for reference, event in navigation["events"].items():
        push(
            _evidence_entry(
                sources,
                navigation,
                artifact_type="sip_events",
                reference=reference,
                subject_reference=_text(event.get("transaction_reference")),
                procedure_type=(
                    event.get("method") if event.get("method") else event.get("status_code")
                ),
                evidence_status=event.get("extraction_status"),
                association_status=(
                    "TRANSACTION_BOUND"
                    if event.get("transaction_reference")
                    else "UNBOUND"
                ),
                reason_code=(
                    None
                    if event.get("transaction_reference")
                    else "NO_TRANSACTION_REFERENCE"
                ),
                missing_evidence=event.get("integrity_findings"),
            )
        )
    for reference, transaction in navigation["transactions"].items():
        push(
            _evidence_entry(
                sources,
                navigation,
                artifact_type="sip_transactions",
                reference=reference,
                subject_reference=_text(transaction.get("transaction_reference")),
                procedure_type=transaction.get("transaction_method"),
                evidence_status=transaction.get("observed_evidence_status"),
                association_status=transaction.get("matching_status"),
                missing_evidence=transaction.get("missing_evidence"),
                conflict_evidence=transaction.get("conflict_findings"),
            )
        )
    for reference, dialog in navigation["dialogs"].items():
        push(
            _evidence_entry(
                sources,
                navigation,
                artifact_type="sip_dialogs",
                reference=reference,
                subject_reference=_text(dialog.get("dialog_reference")),
                procedure_type="SIP_DIALOG",
                evidence_status=dialog.get("observed_lifecycle_status"),
                association_status=dialog.get("identity_status"),
                missing_evidence=dialog.get("missing_evidence"),
                conflict_evidence=dialog.get("conflict_findings"),
            )
        )
    for reference, procedure in navigation["procedures"].items():
        push(
            _evidence_entry(
                sources,
                navigation,
                artifact_type="registration",
                reference=(
                    _list(procedure.get("final_response_event_references")) or [reference]
                )[0],
                subject_reference=reference,
                procedure_type=procedure.get("procedure_status"),
                evidence_status=procedure.get("sip_outcome"),
                association_status=procedure.get("retry_association_status"),
                missing_evidence=procedure.get("missing_evidence"),
                conflict_evidence=procedure.get("conflict_findings"),
            )
        )
    for reference, attempt in navigation["session_attempts"].items():
        push(
            _evidence_entry(
                sources,
                navigation,
                artifact_type="session",
                reference=attempt.get("initial_invite_event_reference") or reference,
                subject_reference=reference,
                procedure_type="IMS_SESSION_ATTEMPT",
                evidence_status=attempt.get("invite_outcome"),
                association_status=attempt.get("initial_invite_transaction_reference") and "TRANSACTION_BOUND" or "UNBOUND",
                missing_evidence=attempt.get("missing_evidence"),
                conflict_evidence=attempt.get("conflict_findings"),
            )
        )
    for reference, call in navigation["logical_calls"].items():
        push(
            _evidence_entry(
                sources,
                navigation,
                artifact_type="call_diagnostics",
                reference=reference,
                subject_reference=reference,
                procedure_type="IMS_LOGICAL_CALL",
                evidence_status=call.get("grouping_status"),
                association_status=call.get("ownership_status"),
                reason_code=_list(call.get("grouping_reason_codes"))[:1] or None,
                missing_evidence=call.get("missing_and_ambiguous_evidence"),
            )
        )
    for reference, stream in navigation["streams"].items():
        push(
            _evidence_entry(
                sources,
                navigation,
                artifact_type="rtp_stream",
                reference=reference,
                subject_reference=reference,
                procedure_type="RTP_SOURCE_STREAM",
                evidence_status=stream.get("sequence_validation_status"),
                association_status=stream.get("endpoint_evidence_status"),
                missing_evidence=stream.get("missing_evidence"),
                conflict_evidence=stream.get("conflict_findings"),
            )
        )
    for reference, observation in navigation["rx_observations"].items():
        push(
            _evidence_entry(
                sources,
                navigation,
                artifact_type="rx_analysis",
                reference=reference,
                subject_reference=_text(observation.get("transaction_reference")),
                procedure_type=observation.get("request_message_name"),
                evidence_status=observation.get("procedure_outcome"),
                association_status=observation.get("correlation_status"),
                reason_code=(
                    (observation.get("result") or {}).get("status")
                    if (observation.get("result") or {}).get("status") != "SINGLE_BASE"
                    else None
                ),
                missing_evidence=observation.get("missing_evidence"),
            )
        )
    for reference, flow in navigation["rx_flows"].items():
        push(
            _evidence_entry(
                sources,
                navigation,
                artifact_type="rx_analysis",
                reference=reference,
                subject_reference=_text(flow.get("flow_reference")),
                procedure_type="DIAMETER_RX_FLOW",
                evidence_status=flow.get("flow_description_status"),
                association_status=flow.get("endpoint_reference_status"),
                reason_code=(
                    None
                    if flow.get("endpoint_reference_status") == "ESTABLISHED"
                    else "FLOW_ENDPOINT_REFERENCE_UNAVAILABLE"
                ),
            )
        )

    unresolved = [entry for entry in entries if entry["navigation_status"] != "RESOLVED"]
    cross_capture = [entry for entry in entries if entry["navigation_status"] == "CROSS_CAPTURE"]
    duplicate_references = navigation.get("duplicate_event_references") or []
    return {
        "schema_version": REVIEW_SCHEMA_VERSION,
        "index_name": REVIEW_NAME,
        "capture": {"name": sources["capture_name"], "sha256": sources["capture_sha256"]},
        "entries": entries,
        "entry_count": len(entries),
        "produced_entry_count": produced,
        "omitted_entry_count": max(0, produced - len(entries)),
        "resolved_entry_count": len(entries) - len(unresolved),
        "unresolved_entry_count": len(unresolved),
        "cross_capture_entry_count": len(cross_capture),
        "duplicate_reference_count": len(duplicate_references),
        "duplicate_references": duplicate_references[:MAX_REFS_PER_SUBJECT],
        "unresolved_entries": unresolved[:MAX_REFS_PER_SUBJECT],
        "cross_capture_entries": cross_capture[:MAX_REFS_PER_SUBJECT],
        "navigation_status_counts": _counts(entry["navigation_status"] for entry in entries),
        "artifact_hashes": {
            entry["artifact_type"]: entry["sha256"]
            for entry in sources["artifacts"]
            if entry["present"]
        },
    }


def _counts(values: Any) -> dict[str, int]:
    result: dict[str, int] = {}
    for value in values:
        key = value if isinstance(value, str) and value else "UNSPECIFIED"
        result[key] = result.get(key, 0) + 1
    return dict(sorted(result.items()))


# ---------------------------------------------------------------------------
# Registration review
# ---------------------------------------------------------------------------


def _next_checks_from_codes(missing: list[Any], conflicts: list[Any]) -> list[str]:
    checks: list[str] = []
    codes = {str(item) for item in missing + conflicts if item}
    mapping = {
        "CHALLENGE_NOT_OBSERVED": "Capture the earlier side of the registration exchange to observe the authentication challenge.",
        "FINAL_RESPONSE_NOT_OBSERVED": "Capture the missing REGISTER final response from the registrar.",
        "AUTHORIZATION_NOT_OBSERVED": "Capture the authenticated REGISTER that should follow the challenge.",
        "AUTHORIZATION_PRECEDED_CHALLENGE": "Capture an independent view that orders the challenge before the authorized REGISTER.",
        "CSEQ_INCOMPATIBLE": "Capture a later REGISTER whose CSeq is strictly greater than the challenged request.",
        "MULTIPLE_RETRY_CANDIDATES": "Capture the hop set that resolves which later REGISTER is the single retry.",
        "WRONG_AUTHORIZATION_TYPE": "Capture the retry that carries the same authentication scheme as the observed challenge.",
        "CAPTURE_IDENTITY_MISMATCH": "Associate challenge and retry observations from the same capture.",
        "CHALLENGE_RESPONSE_NOT_BEFORE_RETRY": "Capture ordering evidence in which the challenge response precedes the retry request.",
        "CHALLENGE_RESPONSE_REFERENCE_UNVERIFIED": "Capture the challenge final response that the association reference names.",
        "CHALLENGE_RESPONSE_STATUS_MISMATCH": "Verify the challenge response status code in the capture.",
        "CHALLENGE_RESPONSE_NOT_AFTER_REQUEST": "Capture ordering evidence in which the challenge follows its request.",
        "DIALOG_ASSOCIATION_UNAVAILABLE": "Capture the matching in-dialog signaling to associate the transaction.",
    }
    for code in sorted(codes):
        checks.append(mapping.get(code, f"Provide additional capture evidence that resolves {code}."))
    return checks[:8]


def build_registration_review(sources: dict[str, Any], navigation: dict[str, Any]) -> dict[str, Any]:
    documents = sources["documents"]
    registration = _dict(documents.get("registration"))
    produced = _int(_dict(registration.get("completeness")).get("procedure_count"))
    if not registration:
        return {
            "status": "NOT_OBSERVED",
            "produced_procedure_count": 0,
            "published_procedure_count": 0,
            "omitted_procedure_count": 0,
            "procedures": [],
            "attempts": [],
            "summary": {
                "attempt_count": 0,
                "procedure_count": 0,
                "confirmed_retry_association_count": 0,
                "candidate_retry_group_count": 0,
            },
            "note": "No accepted IMS Registration artifact was produced for this capture.",
        }
    procedures_all = _list(registration.get("registration_procedures"))
    attempts_all = _list(registration.get("registration_attempts"))
    published: list[dict[str, Any]] = []
    for procedure in procedures_all[:MAX_SUBJECTS]:
        reference = procedure.get("procedure_reference")
        request_frames = frames_of(navigation, _list(procedure.get("request_event_references")))
        response_frames = frames_of(navigation, _list(procedure.get("response_event_references")))
        challenge_frames = frames_of(navigation, _list(procedure.get("challenge_event_references")))
        final_frames = frames_of(navigation, _list(procedure.get("final_response_event_references")))
        transaction_frames = frames_of(navigation, _list(procedure.get("member_transaction_references")))
        all_frames = request_frames + response_frames + transaction_frames
        last_supported = max(all_frames) if all_frames else None
        association = _dict(procedure.get("challenge_retry_association"))
        missing = _list(procedure.get("missing_evidence"))
        conflicts = _list(procedure.get("conflict_findings"))
        retry_status = procedure.get("retry_association_status")
        if retry_status is None:
            retry_status = association.get("status")
        established = procedure.get("retry_association_established")
        if established is None:
            established = association.get("status") == "ASSOCIATED"
        else:
            established = bool(established)
        candidate_group = procedure.get("procedure_status") == "CANDIDATE_RETRY_CHAIN"
        published.append(
            {
                "procedure_reference": _text(reference),
                "procedure_status": _text(procedure.get("procedure_status")),
                "retry_association_status": retry_status,
                "retry_association_established": established,
                "candidate_retry_group": candidate_group,
                "member_attempt_references": _list(procedure.get("member_attempt_references"))[:MAX_REFS_PER_SUBJECT],
                "member_transaction_references": _list(procedure.get("member_transaction_references"))[:MAX_REFS_PER_SUBJECT],
                "request_frames": sorted(set(request_frames)),
                "response_frames": sorted(set(response_frames)),
                "challenge_frames": sorted(set(challenge_frames)),
                "final_response_frames": sorted(set(final_frames)),
                "cseq_inventory": _list(procedure.get("cseq_values"))[:MAX_REFS_PER_SUBJECT],
                "via_hop_view_count": _int(procedure.get("via_branch_count")),
                "authorization_presence_references": _list(
                    procedure.get("authorized_request_event_references")
                )[:MAX_REFS_PER_SUBJECT],
                "challenge_responses": _list(procedure.get("challenge_event_references"))[:MAX_REFS_PER_SUBJECT],
                "retry_candidates": _list(association.get("candidate_transaction_references"))[:MAX_REFS_PER_SUBJECT],
                "established_challenge_retry_association": {
                    "status": association.get("status"),
                    "challenge_transaction_reference": association.get("challenge_transaction_reference"),
                    "challenge_response_event_reference": association.get("challenge_response_event_reference"),
                    "retry_transaction_reference": association.get("retry_transaction_reference"),
                    "retry_request_event_reference": association.get("retry_request_event_reference"),
                },
                "explicit_2xx_response_references": [
                    reference
                    for reference in _list(procedure.get("final_response_event_references"))
                    if _final_status(navigation, reference) is not None
                    and 200 <= _final_status(navigation, reference) < 300
                ][:MAX_REFS_PER_SUBJECT],
                "identity_ambiguity": procedure.get("procedure_status") == "UNDETERMINED_IDENTITY",
                "sip_outcome": _text(procedure.get("sip_outcome")),
                "authorization_present_before_challenge": bool(
                    procedure.get("authorization_present_before_challenge")
                ),
                "last_supported_frame": last_supported,
                "first_missing_or_conflicting_boundary": (sorted(set(missing + conflicts)) or None),
                "reason_codes": sorted(set(missing + conflicts))[:MAX_REFS_PER_SUBJECT],
                "next_evidence_required": _next_checks_from_codes(missing, conflicts),
                "wireshark_filter": _wireshark_filter(
                    request_frames + response_frames + transaction_frames
                ),
            }
        )
    attempts_published = []
    for attempt in attempts_all[:MAX_SUBJECTS]:
        attempts_published.append(
            {
                "attempt_reference": _text(attempt.get("attempt_reference")),
                "procedure_reference": _text(attempt.get("procedure_reference")),
                "registration_type": _text(attempt.get("registration_type")),
                "sip_outcome": _text(attempt.get("sip_outcome")),
                "authentication_evidence_status": _text(attempt.get("authentication_evidence_status")),
                "cseq_values": [
                    _int(observation.get("cseq_number"))
                    for observation in _list(attempt.get("cseq_observations"))
                    if isinstance(observation, dict) and _int(observation.get("cseq_number")) is not None
                ][:MAX_REFS_PER_SUBJECT],
                "multi_hop_candidate": bool(attempt.get("multi_hop_candidate")),
                "source_frame_references": _list(attempt.get("source_frame_references"))[:MAX_REFS_PER_SUBJECT],
                "missing_evidence": _list(attempt.get("missing_evidence"))[:MAX_REFS_PER_SUBJECT],
                "conflict_findings": _list(attempt.get("conflict_findings"))[:MAX_REFS_PER_SUBJECT],
            }
        )
    established_count = sum(1 for item in published if item["retry_association_established"])
    candidate_count = sum(1 for item in published if item["candidate_retry_group"])
    return {
        "status": "COMPLETED" if procedures_all else "INSUFFICIENT_EVIDENCE",
        "produced_procedure_count": produced if produced is not None else len(procedures_all),
        "published_procedure_count": len(published),
        "omitted_procedure_count": max(0, (produced if produced is not None else len(procedures_all)) - len(published)),
        "attempts": attempts_published,
        "procedures": published,
        "summary": {
            "attempt_count": len(attempts_all),
            "procedure_count": len(procedures_all),
            "confirmed_retry_association_count": established_count,
            "candidate_retry_group_count": candidate_count,
        },
        "interpretation": [
            "A registration procedure groups independent attempt and hop observations; it does not prove one end-to-end forwarding path.",
            "A challenge/retry association is established only when the accepted domain artifact accepts it; candidate grouping alone is never a confirmed retry.",
            "A SIP 2xx response is an observed registration response, not proof of persistent subscriber registration state.",
        ],
    }


def _final_status(navigation: dict[str, Any], reference: Any) -> int | None:
    event = navigation["events"].get(reference)
    if isinstance(event, dict):
        return _int(event.get("status_code"))
    return None


# ---------------------------------------------------------------------------
# Call review
# ---------------------------------------------------------------------------


def _session_attempts_by_reference(navigation: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return navigation["session_attempts"]


def build_call_review(sources: dict[str, Any], navigation: dict[str, Any]) -> dict[str, Any]:
    diagnostics = _dict(sources["documents"].get("call_diagnostics"))
    if not diagnostics:
        session_attempts = _list(_dict(sources["documents"].get("session")).get("session_attempts"))
        if session_attempts:
            return _build_session_only_call_review(sources, navigation, session_attempts)
        return {
            "status": "NOT_OBSERVED",
            "produced_logical_call_count": 0,
            "published_logical_call_count": 0,
            "omitted_logical_call_count": 0,
            "logical_calls": [],
            "note": "No accepted SIP session or per-call diagnostic artifact was produced for this capture.",
        }
    logical_calls = _list(diagnostics.get("logical_calls"))
    produced = _int(diagnostics.get("logical_call_count")) or len(logical_calls)
    session_by_reference = _session_attempts_by_reference(navigation)
    diag_attempts = {
        item["attempt_reference"]: item
        for item in _list(diagnostics.get("attempts"))
        if isinstance(item.get("attempt_reference"), str)
    }
    published: list[dict[str, Any]] = []
    cancelled_observations: list[dict[str, Any]] = []
    for call in logical_calls[:MAX_SUBJECTS]:
        review = _dict(call.get("diagnostic_review"))
        result = _dict(review.get("diagnostic_result"))
        member_attempts = _list(call.get("member_ims_attempt_references"))
        invite_observations = []
        provisional: list[str] = []
        positive: list[str] = []
        negative: list[str] = []
        cancel_review: list[dict[str, Any]] = []
        ack: list[str] = []
        release: list[str] = []
        branch_records: list[dict[str, Any]] = []
        call_has_cancelled = False
        call_cancelled_records: list[dict[str, Any]] = []
        for attempt_reference in member_attempts[:MAX_ATTEMPTS_PER_SUBJECT]:
            attempt = session_by_reference.get(attempt_reference) or {}
            stage = _dict(attempt.get("stage_evidence"))
            diag_attempt = diag_attempts.get(attempt_reference) or {}
            final_outcome = _dict(diag_attempt.get("sip_final_outcome"))
            classification = final_outcome.get("classification")
            invite_observations.append(
                {
                    "attempt_reference": _text(attempt_reference),
                    "initial_invite_event_reference": _text(attempt.get("initial_invite_event_reference")),
                    "initial_invite_transaction_reference": _text(attempt.get("initial_invite_transaction_reference")),
                    "invite_outcome": _text(attempt.get("invite_outcome")),
                    "sip_outcome_classification": _text(classification),
                    "cancel_relationship_established": bool(
                        final_outcome.get("cancel_relationship_established")
                    ),
                    "protocol_violation_findings": _list(
                        final_outcome.get("protocol_violation_findings")
                    )[:MAX_REFS_PER_SUBJECT],
                    "first_frame": _int(attempt.get("first_observed_frame")),
                    "last_frame": _int(attempt.get("last_observed_frame")),
                }
            )
            if classification == "SIP_CANCELLED_INVITE_OUTCOME_OBSERVED":
                call_has_cancelled = True
                cancel_requests = _list(final_outcome.get("cancel_request_event_references"))
                cancel_responses = _list(final_outcome.get("cancel_response_event_references"))
                invite_final_refs = _list(final_outcome.get("final_response_references"))
                cancelled_record = {
                    "attempt_reference": _text(attempt_reference),
                    "cancel_request_event_references": cancel_requests[:MAX_REFS_PER_SUBJECT],
                    "cancel_response_event_references": cancel_responses[:MAX_REFS_PER_SUBJECT],
                    "cancel_frames": sorted(set(frames_of(navigation, cancel_requests))),
                    "cancel_response_frames": sorted(set(frames_of(navigation, cancel_responses))),
                    "cancel_response_status_codes": _list(
                        final_outcome.get("cancel_response_status_codes")
                    )[:MAX_REFS_PER_SUBJECT],
                    "invite_final_response_references": invite_final_refs[:MAX_REFS_PER_SUBJECT],
                    "invite_final_frames": sorted(set(frames_of(navigation, invite_final_refs))),
                    "invite_final_status_codes": _list(
                        final_outcome.get("final_status_codes")
                    )[:MAX_REFS_PER_SUBJECT],
                    "cancel_relationship_established": bool(
                        final_outcome.get("cancel_relationship_established")
                    ),
                    "classification": _text(classification),
                    "protocol_violation_findings": _list(
                        final_outcome.get("protocol_violation_findings")
                    )[:MAX_REFS_PER_SUBJECT],
                }
                cancelled_observations.append(cancelled_record)
                call_cancelled_records.append(cancelled_record)
            provisional.extend(_list(stage.get("provisional_response_event_references")))
            positive.extend(_list(stage.get("accepted_2xx_event_references")))
            negative.extend(_list(stage.get("negative_final_event_references")))
            ack.extend(_list(_dict(attempt.get("ack_evidence")).get("ack_event_references")))
            cancel = _dict(attempt.get("cancel_evidence"))
            if cancel.get("outcome") not in (None, "NO_CANCEL_OBSERVED"):
                cancel_review.append(
                    {
                        "attempt_reference": _text(attempt_reference),
                        "outcome": _text(cancel.get("outcome")),
                        "association_status": _text(cancel.get("association_status")),
                        "cancel_request_event_references": _list(cancel.get("cancel_request_event_references"))[:MAX_REFS_PER_SUBJECT],
                        "cancel_final_response_event_references": _list(cancel.get("cancel_final_response_event_references"))[:MAX_REFS_PER_SUBJECT],
                        "invite_final_response_status": _int(cancel.get("invite_final_response_status")),
                        "invite_transaction_termination_established": bool(cancel.get("invite_transaction_termination_established")),
                    }
                )
            for branch in _list(attempt.get("branches"))[:MAX_ATTEMPTS_PER_SUBJECT]:
                if not isinstance(branch, dict):
                    continue
                branch_release = _dict(branch.get("release"))
                release.extend(
                    _unique(
                        [
                            observation.get("bye_transaction_reference")
                            for observation in _list(branch_release.get("observations"))
                            if isinstance(observation, dict)
                        ]
                    )
                )
                branch_records.append(
                    {
                        "branch_reference": _text(branch.get("branch_reference")),
                        "dialog_reference": _text(branch.get("dialog_reference")),
                        "fork_branch_reference": _text(branch.get("fork_branch_reference")),
                        "identity_status": _text(branch.get("identity_status")),
                        "observed_lifecycle_status": _text(branch.get("observed_lifecycle_status")),
                        "outcome": _text(branch.get("outcome")),
                        "response_status_codes": _list(branch.get("response_status_codes"))[:MAX_REFS_PER_SUBJECT],
                        "first_frame": _int(attempt.get("first_observed_frame")),
                    }
                )
        boundary = _dict(review.get("diagnostic_result"))
        first_unbound = _dict(result.get("first_response_ownership_boundary"))
        call_frames = (
            frames_of(navigation, member_attempts)
            + frames_of(navigation, provisional)
            + frames_of(navigation, positive)
            + frames_of(navigation, negative)
        )
        published.append(
            {
                "logical_call_reference": _text(call.get("logical_call_reference")),
                "grouping_status": _text(call.get("grouping_status")),
                "grouping_accepted": bool(call.get("grouping_accepted")),
                "grouping_reason_codes": _list(call.get("grouping_reason_codes"))[:MAX_REFS_PER_SUBJECT],
                "ownership_status": _text(call.get("ownership_status")),
                "member_ims_attempt_references": member_attempts[:MAX_REFS_PER_SUBJECT],
                "member_sip_transaction_references": _list(call.get("member_sip_transaction_references"))[:MAX_REFS_PER_SUBJECT],
                "dialog_branch_references": _list(call.get("dialog_branch_references"))[:MAX_REFS_PER_SUBJECT],
                "initial_invite_observations": invite_observations,
                "provisional_response_references": _unique(provisional)[:MAX_REFS_PER_SUBJECT],
                "positive_final_response_references": _unique(positive)[:MAX_REFS_PER_SUBJECT],
                "negative_final_response_references": _unique(negative)[:MAX_REFS_PER_SUBJECT],
                "cancel_association": cancel_review,
                "cancelled_outcome_observed": call_has_cancelled,
                "cancelled_sequences": call_cancelled_records[:MAX_REFS_PER_SUBJECT],
                "ack_observations": _unique(ack)[:MAX_REFS_PER_SUBJECT],
                "bye_release_signaling": _unique(release)[:MAX_REFS_PER_SUBJECT],
                "branch_outcomes": branch_records[:MAX_REFS_PER_SUBJECT],
                "observed_sip_outcome": _text(result.get("observed_sip_outcome")),
                "logical_call_outcome": _text(result.get("logical_call_outcome")),
                "boundary_classification": _text(result.get("boundary_classification")),
                "diagnostic_completeness_status": _text(result.get("diagnostic_completeness_status")),
                "first_supported_protocol_deviation": _text(result.get("first_supported_protocol_deviation")),
                "first_observed_procedure_contradiction": _text(result.get("first_observed_procedure_contradiction")),
                "identity_ambiguity_present": bool(result.get("identity_ambiguity_present")),
                "sip_response_ownership": {
                    "transaction_ownership_established": bool(
                        _dict(result.get("sip_response_ownership")).get("transaction_ownership_established")
                    ),
                    "bound_final_response_count": _int(_dict(result.get("sip_response_ownership")).get("bound_final_response_count")),
                    "unbound_final_response_count": _int(_dict(result.get("sip_response_ownership")).get("unbound_final_response_count")),
                    "unbound_response_event_references": _list(
                        _dict(result.get("sip_response_ownership")).get("unbound_response_event_references")
                    )[:MAX_REFS_PER_SUBJECT],
                    "unbound_response_status_codes": _list(
                        _dict(result.get("sip_response_ownership")).get("unbound_response_status_codes")
                    )[:MAX_REFS_PER_SUBJECT],
                },
                "first_response_ownership_boundary": {
                    "evidence_status": _text(first_unbound.get("evidence_status")),
                    "reason_code": _text(first_unbound.get("reason_code")),
                    "response_match_reason": _text(first_unbound.get("response_match_reason")),
                    "response_event_reference": _text(first_unbound.get("response_event_reference")),
                    "status_code": _int(first_unbound.get("status_code")),
                    "frame_number": _int(first_unbound.get("frame_number")),
                    "candidate_request_count": _int(first_unbound.get("candidate_request_count")),
                    "candidate_request_references": _list(first_unbound.get("candidate_request_references"))[:MAX_REFS_PER_SUBJECT],
                    "ambiguity_status": _text(first_unbound.get("ambiguity_status")),
                    "transaction_ownership_established": bool(
                        first_unbound.get("transaction_ownership_established")
                    ),
                },
                "excluded_interpretations": _list(result.get("excluded_interpretations"))[:8],
                "next_checks": _list(result.get("next_checks"))[:8],
                "last_supported_observation": call.get("last_supported_observation"),
                "first_supported_diagnostic_boundary": call.get("first_supported_diagnostic_boundary"),
                "wireshark_filter": _wireshark_filter(call_frames),
                "unbound_response_count": _int(
                    _dict(result.get("sip_response_ownership")).get("unbound_final_response_count")
                ) or 0,
                "boundary": _text(boundary.get("boundary_classification")),
            }
        )
    return {
        "status": "COMPLETED" if logical_calls else "INSUFFICIENT_EVIDENCE",
        "produced_logical_call_count": produced,
        "published_logical_call_count": len(published),
        "omitted_logical_call_count": max(0, produced - len(published)),
        "logical_calls": published,
        "cancelled_outcome_observations": cancelled_observations[:MAX_SUBJECTS],
        "summary": {
            "accepted_logical_call_count": _int(diagnostics.get("accepted_logical_call_count")) or 0,
            "logical_call_count": len(logical_calls),
            "unbound_final_response_count": sum(
                _int(item.get("unbound_response_count")) or 0 for item in published
            ),
        },
        "interpretation": [
            "A SIP final response is an observed procedure outcome, not a protocol violation and not a network-function root cause.",
            "A matching CANCEL transaction with its own 200 response and an INVITE 487 is normal INVITE termination processing.",
            "An unbound final response remains observable evidence without an established transaction owner; its frame is reported but branch ownership is not asserted.",
            "A logical call grouping requires accepted identity evidence; Call-ID equality alone never merges attempts.",
        ],
    }


def _unique(values: list[Any]) -> list[Any]:
    seen: list[Any] = []
    for value in values:
        if value not in seen:
            seen.append(value)
    return seen


def _build_session_only_call_review(
    sources: dict[str, Any],
    navigation: dict[str, Any],
    session_attempts: list[Any],
) -> dict[str, Any]:
    """Build a bounded call review from IMS Session evidence alone.

    Used when no per-call diagnostic artifact exists (for example a SIP-only
    capture analyzed without media processing). Each accepted session attempt is
    published as its own subject without merging, and unbound final responses are
    surfaced from the accepted SIP transaction artifact. No new diagnosis is
    invented.
    """
    transactions = _list(_dict(sources["documents"].get("sip_transactions")).get("transactions"))
    unbound = [
        item
        for item in transactions
        if isinstance(item, dict)
        and item.get("matching_status") == "RESPONSE_ONLY"
        and _list(item.get("final_response_event_references"))
    ]
    first_unbound = _dict(unbound[0]) if unbound else {}
    unbound_refs = [
        reference
        for item in unbound
        for reference in _list(item.get("final_response_event_references"))
    ]
    unbound_frames = frames_of(navigation, unbound_refs)
    boundary = {}
    if unbound:
        response_ref = (_list(first_unbound.get("final_response_event_references")) or [None])[0]
        boundary = {
            "evidence_status": "UNBOUND_SIP_RESPONSE_OBSERVED",
            "reason_code": "SIP_RESPONSE_TRANSACTION_OWNERSHIP_NOT_ESTABLISHED",
            "response_match_reason": None,
            "response_event_reference": _text(response_ref),
            "status_code": (_list(first_unbound.get("final_response_status_codes")) or [None])[0],
            "frame_number": _reference_frame(response_ref),
            "candidate_request_count": len(_list(first_unbound.get("candidate_transaction_references"))),
            "candidate_request_references": _list(first_unbound.get("candidate_transaction_references"))[:MAX_REFS_PER_SUBJECT],
            "ambiguity_status": None,
            "transaction_ownership_established": False,
        }
    published: list[dict[str, Any]] = []
    cancelled: list[dict[str, Any]] = []
    produced = len(session_attempts)
    for index, attempt in enumerate(session_attempts[:MAX_SUBJECTS]):
        if not isinstance(attempt, dict):
            continue
        stage = _dict(attempt.get("stage_evidence"))
        positive = _list(stage.get("accepted_2xx_event_references"))
        negative = _list(stage.get("negative_final_event_references"))
        provisional = _list(stage.get("provisional_response_event_references"))
        cancel = _dict(attempt.get("cancel_evidence"))
        if not positive and not negative and unbound:
            outcome = "SIP_UNBOUND_FINAL_RESPONSE_OBSERVED"
        elif positive:
            outcome = "SIP_POSITIVE_FINAL_OUTCOME_OBSERVED"
        elif negative:
            outcome = "SIP_NEGATIVE_FINAL_OUTCOME_OBSERVED"
        else:
            outcome = "SIP_FINAL_OUTCOME_NOT_OBSERVED"
        branches = []
        for branch in _list(attempt.get("branches"))[:MAX_ATTEMPTS_PER_SUBJECT]:
            if isinstance(branch, dict):
                branches.append(
                    {
                        "branch_reference": _text(branch.get("branch_reference")),
                        "dialog_reference": _text(branch.get("dialog_reference")),
                        "fork_branch_reference": _text(branch.get("fork_branch_reference")),
                        "identity_status": _text(branch.get("identity_status")),
                        "observed_lifecycle_status": _text(branch.get("observed_lifecycle_status")),
                        "outcome": _text(branch.get("outcome")),
                        "response_status_codes": _list(branch.get("response_status_codes"))[:MAX_REFS_PER_SUBJECT],
                        "first_frame": _int(attempt.get("first_observed_frame")),
                    }
                )
        cancel_records = []
        if cancel.get("outcome") not in (None, "NO_CANCEL_OBSERVED"):
            record = {
                "attempt_reference": _text(attempt.get("attempt_reference")),
                "outcome": _text(cancel.get("outcome")),
                "association_status": _text(cancel.get("association_status")),
                "cancel_request_event_references": _list(cancel.get("cancel_request_event_references"))[:MAX_REFS_PER_SUBJECT],
                "cancel_final_response_event_references": _list(cancel.get("cancel_final_response_event_references"))[:MAX_REFS_PER_SUBJECT],
                "invite_final_response_status": _int(cancel.get("invite_final_response_status")),
                "invite_transaction_termination_established": bool(
                    cancel.get("invite_transaction_termination_established")
                ),
            }
            cancel_records.append(record)
            if cancel.get("outcome") == "CANCEL_INVITE_SEQUENCE_OBSERVED":
                cancelled.append(
                    {
                        "attempt_reference": record["attempt_reference"],
                        "cancel_frames": sorted(set(frames_of(navigation, record["cancel_request_event_references"]))),
                        "cancel_response_frames": sorted(set(frames_of(navigation, record["cancel_final_response_event_references"]))),
                        "cancel_response_status_codes": _list(cancel.get("cancel_final_response_status_codes")),
                        "invite_final_frames": sorted(set(frames_of(navigation, negative))),
                        "invite_final_status_codes": _list(cancel.get("invite_final_response_status_codes")),
                        "cancel_relationship_established": cancel.get("association_status") == "ASSOCIATED",
                        "classification": "SIP_CANCELLED_INVITE_OUTCOME_OBSERVED",
                        "protocol_violation_findings": [],
                    }
                )
        call_frames = (
            frames_of(navigation, [attempt.get("initial_invite_event_reference")])
            + frames_of(navigation, provisional)
            + frames_of(navigation, positive)
            + frames_of(navigation, negative)
        )
        published.append(
            {
                "logical_call_reference": _text(attempt.get("attempt_reference")),
                "grouping_status": "SESSION_ATTEMPT_VIEW",
                "grouping_accepted": False,
                "grouping_reason_codes": ["DIAGNOSTICS_NOT_REQUESTED"],
                "ownership_status": "SIGNALING_ONLY",
                "member_ims_attempt_references": [_text(attempt.get("attempt_reference"))],
                "member_sip_transaction_references": _unique(
                    [_text(attempt.get("initial_invite_transaction_reference"))]
                )[:MAX_REFS_PER_SUBJECT],
                "dialog_branch_references": [],
                "initial_invite_observations": [
                    {
                        "attempt_reference": _text(attempt.get("attempt_reference")),
                        "initial_invite_event_reference": _text(attempt.get("initial_invite_event_reference")),
                        "initial_invite_transaction_reference": _text(attempt.get("initial_invite_transaction_reference")),
                        "invite_outcome": _text(attempt.get("invite_outcome")),
                        "sip_outcome_classification": _text(outcome),
                        "cancel_relationship_established": cancel.get("association_status") == "ASSOCIATED",
                        "protocol_violation_findings": [],
                        "first_frame": _int(attempt.get("first_observed_frame")),
                        "last_frame": _int(attempt.get("last_observed_frame")),
                    }
                ],
                "provisional_response_references": _unique(provisional)[:MAX_REFS_PER_SUBJECT],
                "positive_final_response_references": _unique(positive)[:MAX_REFS_PER_SUBJECT],
                "negative_final_response_references": _unique(negative)[:MAX_REFS_PER_SUBJECT],
                "cancel_association": cancel_records,
                "cancelled_outcome_observed": bool(cancel.get("outcome") == "CANCEL_INVITE_SEQUENCE_OBSERVED"),
                "cancelled_sequences": cancelled[-1:],
                "ack_observations": _list(_dict(attempt.get("ack_evidence")).get("ack_event_references"))[:MAX_REFS_PER_SUBJECT],
                "bye_release_signaling": [],
                "branch_outcomes": branches,
                "observed_sip_outcome": outcome,
                "logical_call_outcome": "NOT_EVALUATED_WITHOUT_DIAGNOSTICS",
                "boundary_classification": outcome,
                "diagnostic_completeness_status": "SIGNALING_ONLY",
                "first_supported_protocol_deviation": None,
                "first_observed_procedure_contradiction": None,
                "identity_ambiguity_present": False,
                "sip_response_ownership": {
                    "transaction_ownership_established": not bool(unbound),
                    "bound_final_response_count": len(positive) + len(negative),
                    "unbound_final_response_count": len(unbound_refs) if index == 0 else 0,
                    "unbound_response_event_references": unbound_refs[:MAX_REFS_PER_SUBJECT] if index == 0 else [],
                    "unbound_response_status_codes": [
                        _int(item.get("status_code")) for item in navigation["events"].values()
                        if item.get("source_reference") in unbound_refs
                    ][:MAX_REFS_PER_SUBJECT] if index == 0 else [],
                },
                "first_response_ownership_boundary": boundary if index == 0 else {},
                "excluded_interpretations": [
                    "A SIP non-2xx response does not by itself establish a network-function root cause",
                    "An observed SIP response does not establish transaction ownership",
                ],
                "next_checks": (
                    ["Capture the full request/response hop so the top Via branch and sent-by agree."]
                    if index == 0 and unbound
                    else []
                ),
                "last_supported_observation": (
                    {"frame_number": max(call_frames), "reference": f"frame:{max(call_frames)}"}
                    if call_frames
                    else None
                ),
                "first_supported_diagnostic_boundary": None,
                "wireshark_filter": _wireshark_filter(call_frames + (unbound_frames if index == 0 else [])),
                "unbound_response_count": len(unbound_refs) if index == 0 else 0,
                "boundary": outcome,
            }
        )
    return {
        "status": "COMPLETED" if published else "INSUFFICIENT_EVIDENCE",
        "produced_logical_call_count": produced,
        "published_logical_call_count": len(published),
        "omitted_logical_call_count": max(0, produced - len(published)),
        "logical_calls": published,
        "cancelled_outcome_observations": cancelled[:MAX_SUBJECTS],
        "summary": {
            "accepted_logical_call_count": 0,
            "logical_call_count": len(published),
            "unbound_final_response_count": len(unbound_refs),
            "source": "IMS_SESSION_ONLY",
        },
        "interpretation": [
            "Per-call diagnostics were not produced; this review uses accepted IMS Session evidence and each attempt is published separately without merging.",
            "A SIP final response is an observed procedure outcome, not a protocol violation and not a network-function root cause.",
            "An unbound final response remains observable evidence without an established transaction owner.",
        ],
    }


# ---------------------------------------------------------------------------
# Media review
# ---------------------------------------------------------------------------


def build_media_review(sources: dict[str, Any], navigation: dict[str, Any]) -> dict[str, Any]:
    documents = sources["documents"]
    diagnostics = _dict(documents.get("call_diagnostics"))
    rtp_stream = _dict(documents.get("rtp_stream"))
    media_requested = bool(diagnostics)
    if not media_requested:
        return {
            "status": "NOT_OBSERVED",
            "message": "No media artifact was produced. Media evidence is not observed or is insufficient; this is not a media-delivery failure.",
            "logical_calls": [],
            "produced_source_stream_count": 0,
            "published_source_stream_count": 0,
            "omitted_source_stream_count": 0,
        }
    streams = {
        item.get("source_stream_reference"): item
        for item in _list(rtp_stream.get("source_streams"))
        if isinstance(item.get("source_stream_reference"), str)
    }
    produced_streams = _int(rtp_stream.get("source_stream_count")) or len(streams)
    duplicate_investigation = _dict(diagnostics.get("duplicate_observation_investigation"))
    logical_calls = _list(diagnostics.get("logical_calls"))
    published: list[dict[str, Any]] = []
    published_streams: set[str] = set()
    for call in logical_calls[:MAX_SUBJECTS]:
        owned_streams = _list(call.get("source_stream_references"))
        shared_streams = _list(call.get("shared_source_stream_references"))
        stream_records = []
        for reference in (owned_streams + shared_streams)[:MAX_REFS_PER_SUBJECT]:
            stream = streams.get(reference)
            if not isinstance(stream, dict):
                continue
            published_streams.add(reference)
            stream_records.append(
                {
                    "source_stream_reference": _text(reference),
                    "shared": reference in shared_streams,
                    "packet_count": _int(stream.get("rtp_packet_count")),
                    "first_frame": _int(stream.get("first_frame_number")),
                    "last_frame": _int(stream.get("last_frame_number")),
                    "sequence_validation_status": _text(stream.get("sequence_validation_status")),
                    "observed_sequence_gap_count": _int(stream.get("observed_sequence_gap_count")),
                    "unobserved_sequence_number_slot_count": _int(
                        stream.get("unobserved_sequence_number_slot_count")
                    ),
                    "duplicate_sequence_observation_count": _int(
                        stream.get("duplicate_sequence_observation_count")
                    ),
                    "out_of_order_packet_count": _int(stream.get("out_of_order_packet_count")),
                    "sequence_wrap_count": _int(stream.get("sequence_wrap_count")),
                    "restart_pattern_count": _int(stream.get("restart_pattern_count")),
                    "missing_evidence": _list(stream.get("missing_evidence"))[:MAX_REFS_PER_SUBJECT],
                    "conflict_findings": _list(stream.get("conflict_findings"))[:MAX_REFS_PER_SUBJECT],
                    "wireshark_filter": _wireshark_filter(
                        [
                            frame
                            for frame in (
                                _int(stream.get("first_frame_number")),
                                _int(stream.get("last_frame_number")),
                            )
                            if isinstance(frame, int)
                        ]
                    ),
                }
            )
        rtcp = _dict(call.get("rtcp_evidence"))
        temporal_raw = call.get("temporal_constraints")
        temporal = (
            {"status": temporal_raw.get("status"), "member_attempt_statuses": _list(temporal_raw.get("member_attempt_statuses"))[:MAX_REFS_PER_SUBJECT]}
            if isinstance(temporal_raw, dict)
            else {"statuses": _list(temporal_raw)[:MAX_REFS_PER_SUBJECT]}
        )
        published.append(
            {
                "logical_call_reference": _text(call.get("logical_call_reference")),
                "ownership_status": _text(call.get("ownership_status")),
                "offer_answer_exchange_references": _list(call.get("offer_answer_exchange_references"))[:MAX_REFS_PER_SUBJECT],
                "accepted_media_sections": _list(call.get("accepted_media_sections"))[:MAX_REFS_PER_SUBJECT],
                "candidate_rtp_transport_references": _list(call.get("candidate_rtp_transport_references"))[:MAX_REFS_PER_SUBJECT],
                "source_streams": stream_records,
                "shared_source_stream_references": shared_streams[:MAX_REFS_PER_SUBJECT],
                "repeated_sdp_observation_references": _list(call.get("repeated_sdp_observation_references"))[:MAX_REFS_PER_SUBJECT],
                "unbound_sdp_message_references": _list(call.get("unbound_sdp_message_references"))[:MAX_REFS_PER_SUBJECT],
                "rtcp_evidence": {
                    "ownership_status": _text(rtcp.get("ownership_status")),
                    "association_count": _int(rtcp.get("association_count")),
                    "established_source_association_count": _int(rtcp.get("established_source_association_count")),
                    "ambiguous_association_count": _int(rtcp.get("ambiguous_association_count")),
                    "receiver_report_count": _int(rtcp.get("receiver_report_count")),
                    "measurement_origin": _text(rtcp.get("measurement_origin")),
                },
                "temporal_association": temporal,
                "media_status": _text(_dict(call.get("diagnostic_review")).get("diagnostic_result", {}).get("media_transport_ownership_outcome")),
                "missing_and_ambiguous_evidence": _list(call.get("missing_and_ambiguous_evidence"))[:MAX_REFS_PER_SUBJECT],
                "required_additional_evidence": _list(call.get("required_additional_evidence"))[:8],
                "excluded_conclusions": [
                    "No MOS estimate is produced.",
                    "No confirmed network packet loss is produced.",
                    "No successful two-way audio is claimed.",
                ],
            }
        )
    duplicate_summary = {
        "classification_counts": _dict(duplicate_investigation.get("classification_counts")),
        "cross_stream_collision_count": _int(duplicate_investigation.get("cross_stream_collision_count")),
    }
    media_session = _dict(documents.get("media_signaling"))
    media_session_transport = _dict(documents.get("media_session"))
    return {
        "status": "COMPLETED" if logical_calls else "INSUFFICIENT_EVIDENCE",
        "produced_source_stream_count": produced_streams,
        "published_source_stream_count": min(len(streams), produced_streams) if streams else 0,
        "owned_source_stream_count": len(published_streams),
        "omitted_source_stream_count": max(0, produced_streams - len(streams)),
        "unassigned_packet_count": _int(rtp_stream.get("unassigned_packet_count")),
        "rtcp_observation_status": _text(rtp_stream.get("rtcp_observation_status")),
        "duplicate_observation": duplicate_summary,
        "media_signaling_exchange_count": _int(media_session.get("exchange_count")),
        "media_session_transport_observation_count": _int(
            media_session_transport.get("transport_observation_count")
        ),
        "logical_calls": published,
        "interpretation": [
            "Offer and Answer are published only from accepted IMS Media Signaling exchanges; an Offer in one place and an Answer in another is never sufficient.",
            "RTP source streams are published only when uniquely owned; shared streams remain explicit ambiguity.",
            "An unobserved sequence number is not confirmed packet loss, and an RTCP receiver report is not a local measurement.",
            "Encrypted or inaccessible media is reported as unavailable, never as a media-delivery failure.",
        ],
    }


# ---------------------------------------------------------------------------
# Unresolved evidence
# ---------------------------------------------------------------------------


def _inventory_entries(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, dict):
        return [item for item in _list(value.get("entries")) if isinstance(item, dict)]
    return []


def build_unresolved_review(
    sources: dict[str, Any],
    navigation: dict[str, Any],
    registration_review: dict[str, Any],
    call_review: dict[str, Any],
    media_review: dict[str, Any],
    rx_review: dict[str, Any] | None = None,
) -> dict[str, Any]:
    diagnostics = _dict(sources["documents"].get("call_diagnostics"))
    unresolved: list[dict[str, Any]] = []

    for item in _inventory_entries(diagnostics.get("ambiguity_inventory"))[:MAX_SUBJECTS]:
        unresolved.append(
            {
                "category": "AMBIGUOUS_OWNERSHIP",
                "reference": _text(item.get("reference")),
                "reason_code": _text(item.get("reason_code")),
                "detail": _text(item.get("scope")),
                "next_check": _text(item.get("next_check"))
                or "Capture the independent association evidence that resolves the competing owners.",
            }
        )
    for item in _inventory_entries(diagnostics.get("missing_evidence_inventory"))[:MAX_SUBJECTS]:
        codes = _list(item.get("missing_evidence"))
        unresolved.append(
            {
                "category": "MISSING_OBSERVATION",
                "reference": _text(item.get("reference")),
                "reason_code": _text(", ".join(str(code) for code in codes)) if codes else None,
                "detail": _text(item.get("scope")),
                "next_check": _text(item.get("next_check"))
                or "Capture the missing observation or state explicitly that it is outside capture scope.",
            }
        )

    for call in call_review.get("logical_calls", []):
        if call.get("unbound_response_count"):
            boundary = call.get("first_response_ownership_boundary") or {}
            unresolved.append(
                {
                    "category": "UNBOUND_FINAL_RESPONSE",
                    "reference": call.get("logical_call_reference"),
                    "reason_code": boundary.get("reason_code"),
                    "detail": (
                        f"An observed final response at frame {boundary.get('frame_number')} "
                        f"has {boundary.get('candidate_request_count')} compatible request candidate(s) "
                        "and no accepted transaction owner."
                    ),
                    "frame_number": boundary.get("frame_number"),
                    "next_check": "Capture the full request/response hop so the top Via branch and sent-by agree.",
                }
            )
        for stream in call.get("source_streams", []):
            for finding in stream.get("conflict_findings") or []:
                unresolved.append(
                    {
                        "category": "MEDIA_CONFLICT",
                        "reference": stream.get("source_stream_reference"),
                        "reason_code": _text(finding),
                        "next_check": "Capture the media transport that resolves the conflicting endpoint or stream ownership.",
                    }
                )
    for procedure in registration_review.get("procedures", []):
        for code in procedure.get("reason_codes") or []:
            unresolved.append(
                {
                    "category": "REGISTRATION_BOUNDARY",
                    "reference": procedure.get("procedure_reference"),
                    "reason_code": _text(code),
                    "next_check": (
                        procedure.get("next_evidence_required") or [None]
                    )[0],
                }
            )
    # Unresolved navigation entries are surfaced explicitly, never dropped.
    for entry in _list(media_review.get("logical_calls")):
        if entry.get("unbound_sdp_message_references"):
            unresolved.append(
                {
                    "category": "UNBOUND_SDP",
                    "reference": entry.get("logical_call_reference"),
                    "reason_code": "UNBOUND_SDP_OBSERVATION",
                    "next_check": "Capture the SIP message that carries the matching SDP body for this call.",
                }
            )
    for flow in _list((rx_review or {}).get("flows")):
        status = flow.get("media_flow_association")
        if status == "MEDIA_FLOW_ASSOCIATION_ESTABLISHED":
            continue
        sdp_status = flow.get("sdp_association_status")
        if sdp_status == "MATCHED":
            category = "RX_FLOW_TO_RTP_NOT_OBSERVED"
            reason_code = flow.get("rtp_reason_code") or "NO_RTP_SOURCE_STREAM_FOR_MATCHED_SDP_MEDIA"
            next_check = (
                "Capture the RTP source stream for the matched SDP media, or confirm that "
                "the capture does not carry media."
            )
        elif sdp_status == "AMBIGUOUS":
            category = "RX_FLOW_TO_SDP_AMBIGUOUS"
            reason_code = flow.get("sdp_reason_code") or "MULTIPLE_SDP_MEDIA_CANDIDATES"
            next_check = "Capture branch or session evidence that selects one SDP media candidate."
        elif sdp_status == "CANDIDATE":
            category = "RX_FLOW_TO_SDP_CANDIDATE"
            reason_code = flow.get("sdp_reason_code") or "SDP_DIRECTION_REQUIRES_OWNER_EVIDENCE"
            next_check = "Capture SDP offer/answer owner evidence that resolves the media direction."
        elif sdp_status == "INSUFFICIENT_EVIDENCE":
            category = "RX_FLOW_ENDPOINT_REFERENCE_UNAVAILABLE"
            reason_code = flow.get("sdp_reason_code") or "FLOW_ENDPOINT_REFERENCE_UNAVAILABLE"
            next_check = "Provide the capture-scoped endpoint key used for SDP and Rx endpoint references."
        else:
            category = "RX_FLOW_TO_SDP_NOT_ESTABLISHED"
            reason_code = flow.get("sdp_reason_code") or "NO_SDP_MEDIA_ENDPOINT_MATCH"
            next_check = (
                "Capture the SDP media section for this Rx flow, or confirm that the flow "
                "has no SDP counterpart in this capture."
            )
        unresolved.append(
            {
                "category": category,
                "reference": flow.get("flow_reference") or (rx_review or {}).get("observation_count"),
                "reason_code": reason_code,
                "frame_number": flow.get("source_frame"),
                "next_check": next_check,
            }
        )
    if (rx_review or {}).get("status") == "COMPLETED" and not _list((rx_review or {}).get("flows")):
        unresolved.append(
            {
                "category": "RX_FLOW_STRUCTURE_NOT_DECODED",
                "reference": (rx_review or {}).get("observation_count"),
                "reason_code": "MEDIA_COMPONENT_DESCRIPTION_NOT_DECODED",
                "next_check": (
                    "Capture a decoder-proven Media-Component-Description to enable Rx-to-SDP and "
                    "Rx-to-RTP flow association."
                ),
            }
        )

    deduped: list[dict[str, Any]] = []
    seen: set[tuple[Any, Any, Any]] = set()
    for item in unresolved:
        key = (item.get("category"), item.get("reference"), item.get("reason_code"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    truncated = len(deduped[:MAX_SUBJECTS * 2])
    omitted = max(0, len(deduped) - truncated)
    return {
        "status": "COMPLETED",
        "produced_unresolved_count": len(deduped),
        "published_unresolved_count": truncated,
        "omitted_unresolved_count": omitted,
        "entries": deduped[:MAX_SUBJECTS * 2],
        "next_check_catalogue": sorted(
            {item["next_check"] for item in deduped if item.get("next_check")}
        )[:16],
        "interpretation": [
            "Unresolved evidence stays visible; it is never silently dropped or converted into a resolved target.",
            "A next check is selected from an actual missing-evidence or ambiguity reason code.",
            "No vendor-specific, topology or configuration fault is inferred from a missing observation.",
        ],
    }


# ---------------------------------------------------------------------------
# Manifest and text rendering
# ---------------------------------------------------------------------------


def build_rx_review(sources: dict[str, Any], navigation: dict[str, Any]) -> dict[str, Any]:
    documents = sources["documents"]
    rx = _dict(documents.get("rx_analysis"))
    if not rx:
        return {
            "status": "NOT_OBSERVED",
            "observation_count": 0,
            "observations": [],
            "flows": [],
            "association": {"status": "NOT_OBSERVED", "flows": [], "sdp_association_counts": {}},
            "note": "No accepted Diameter IMS Rx artifact was produced for this capture.",
        }
    observations = _list(rx.get("observations"))
    association = ims_rx_correlation.build_rx_association(
        rx,
        _dict(documents.get("sdp_analysis")) or None,
        _dict(documents.get("transport_correlation")) or None,
    )
    published: list[dict[str, Any]] = []
    for observation in observations[:MAX_SUBJECTS]:
        result = _dict(observation.get("result"))
        media = _dict(observation.get("media_authorization"))
        frames = [
            frame
            for frame in (
                _int(observation.get("request_frame")),
                _int(observation.get("answer_frame")),
            )
            if isinstance(frame, int)
        ]
        published.append(
            {
                "observation_reference": _text(observation.get("observation_reference")),
                "command_name": _text(observation.get("command_name")),
                "request_message_name": _text(observation.get("request_message_name")),
                "answer_message_name": _text(observation.get("answer_message_name")),
                "transaction_reference": _text(observation.get("transaction_reference")),
                "correlation_status": _text(observation.get("correlation_status")),
                "request_frame": _int(observation.get("request_frame")),
                "answer_frame": _int(observation.get("answer_frame")),
                "procedure_outcome": _text(observation.get("procedure_outcome")),
                "result_status": _text(result.get("status")),
                "base_result_codes": _list(result.get("base_result_codes"))[:MAX_REFS_PER_SUBJECT],
                "experimental_result_codes": _list(result.get("experimental_result_codes"))[:MAX_REFS_PER_SUBJECT],
                "media_component_count": _int(media.get("media_component_count")),
                "media_sub_component_count": _int(media.get("media_sub_component_count")),
                "flow_description_count": _int(media.get("flow_description_count")),
                "codec_data_present": bool(media.get("codec_data_present")),
                "specific_actions": _list(media.get("specific_actions"))[:MAX_REFS_PER_SUBJECT],
                "structure_proven": bool(media.get("structure_proven")),
                "undecoded_component_count": _int(media.get("undecoded_component_count")),
                "bearer_evidence_status": _text(observation.get("bearer_evidence_status")),
                "rtp_delivery_status": _text(observation.get("rtp_delivery_status")),
                "missing_evidence": _list(observation.get("missing_evidence"))[:MAX_REFS_PER_SUBJECT],
                "wireshark_filter": _wireshark_filter(frames),
            }
        )
    flow_association = _list(association.get("flows"))
    matched_sdp = sum(1 for item in flow_association if item.get("sdp_association_status") == "MATCHED")
    matched_rtp = sum(
        1 for item in flow_association if item.get("media_flow_association") == "MEDIA_FLOW_ASSOCIATION_ESTABLISHED"
    )
    rx_to_rtp_verified = matched_rtp > 0
    return {
        "status": "COMPLETED" if observations else "NO_RX_OBSERVATIONS",
        "observation_count": len(observations),
        "published_observation_count": len(published),
        "omitted_observation_count": max(0, len(observations) - len(published)),
        "application_id": _int(_dict(rx.get("capability")).get("application_id")),
        "command_inventory": _list(rx.get("command_inventory"))[:MAX_SUBJECTS],
        "endpoint_key_status": _text(_dict(rx.get("flow_inventory")).get("endpoint_key_status")),
        "flow_count": _int(_dict(rx.get("flow_inventory")).get("flow_count")),
        "observations": published,
        "flows": flow_association[:MAX_SUBJECTS],
        "association": {
            "status": association.get("status"),
            "sdp_association_counts": association.get("sdp_association_counts") or {},
            "flow_count": association.get("flow_count"),
            "rx_authorization_reported": association.get("rx_authorization_reported"),
            "rx_to_sdp_association": "VERIFIED" if matched_sdp else "NOT_ESTABLISHED",
            "rx_to_rtp_association": "VERIFIED" if rx_to_rtp_verified else "NOT_ESTABLISHED",
            "rx_authorization_reported_but_media_not_established": bool(observations) and not matched_rtp,
        },
        "interpretation": [
            "RX_AUTHORIZATION_REPORTED is an observed Diameter response, not BEARER_ESTABLISHMENT_SUCCESS or RTP_DELIVERY_SUCCESS.",
            "A flow association requires exact capture-scoped endpoint equality and a unique SDP media candidate.",
            "No association is made by timestamp proximity or by joining a Diameter Session-Id to a SIP Call-ID.",
        ],
    }


def render_rx_markdown(review: dict[str, Any]) -> str:
    lines = ["# Rx Media Authorization Review", ""]
    if review.get("status") == "NOT_OBSERVED":
        lines.append(f"Rx review is not observed: {_md_escape(review.get('note'))}")
        return "\n".join(lines).rstrip() + "\n"
    lines.append(
        f"Rx observations: {review.get('observation_count')} | flows: {review.get('flow_count')} | "
        f"Rx-to-SDP: {review['association'].get('rx_to_sdp_association')} | "
        f"Rx-to-RTP: {review['association'].get('rx_to_rtp_association')}"
    )
    lines.extend(
        [
            "",
            "An Rx 2xxx is an observed Diameter authorization response. It is not proof of "
            "bearer establishment, RTP delivery or two-way audio.",
            "",
            "## A. Rx transaction inventory",
            "",
            "| Observation | Command | Status | Request frame | Answer frame | Result | Outcome |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for observation in review.get("observations", []):
        lines.append(
            f"| {_md_escape(observation.get('observation_reference'))} | "
            f"{_md_escape(observation.get('request_message_name'))}/{_md_escape(observation.get('answer_message_name'))} | "
            f"{_md_escape(observation.get('correlation_status'))} | {_md_escape(observation.get('request_frame'))} | "
            f"{_md_escape(observation.get('answer_frame'))} | "
            f"{_md_escape(observation.get('base_result_codes') or observation.get('experimental_result_codes'))} | "
            f"{_md_escape(observation.get('procedure_outcome'))} |"
        )
    lines.extend(["", "## B. Media authorization inventory", ""])
    lines.extend(
        [
            "| Observation | Components | Sub-components | Flow descriptions | Codec-Data | Structure proven | Undecoded |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for observation in review.get("observations", []):
        lines.append(
            f"| {_md_escape(observation.get('observation_reference'))} | "
            f"{_md_escape(observation.get('media_component_count'))} | "
            f"{_md_escape(observation.get('media_sub_component_count'))} | "
            f"{_md_escape(observation.get('flow_description_count'))} | "
            f"{observation.get('codec_data_present')} | {observation.get('structure_proven')} | "
            f"{_md_escape(observation.get('undecoded_component_count'))} |"
        )
    lines.extend(["", "## C. Cross-layer media evidence", ""])
    if review.get("flows"):
        lines.extend(
            [
                "| Rx flow | Source frame | Direction | Rx-to-SDP | SDP media (frame/index) | Rx-to-RTP | RTP streams | Media flow |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for flow in review["flows"]:
            media = ", ".join(
                f"{candidate.get('frame_number')}/{candidate.get('media_index')}"
                for candidate in flow.get("sdp_candidates", [])
            ) or "none"
            lines.append(
                f"| {_md_escape(flow.get('flow_reference'))} | {_md_escape(flow.get('source_frame'))} | {_md_escape(flow.get('flow_direction'))} | "
                f"{_md_escape(flow.get('sdp_association_status'))} ({_md_escape(flow.get('sdp_reason_code'))}) | "
                f"{_md_escape(media)} | {_md_escape(flow.get('rtp_association_status'))} | "
                f"{_md_escape(flow.get('rtp_stream_references'))} | {_md_escape(flow.get('media_flow_association'))} |"
            )
    else:
        lines.append(
            "No decoded Rx flow was available for association. "
            f"Endpoint key status: {_md_escape(review.get('endpoint_key_status'))}. "
            "An undecoded Media-Component-Description cannot produce a proven flow association."
        )
    lines.append("")
    lines.append(f"Bearer evidence: every observation reports `BEARER_ESTABLISHMENT_NOT_PROVEN`.")
    lines.extend(["", "## D. Operator interpretation", ""])
    lines.append(f"- Observed evidence: {review.get('observation_count')} Rx observation(s).")
    lines.append(
        f"- Established relationships: Rx-to-SDP {review['association'].get('rx_to_sdp_association')}, "
        f"Rx-to-RTP {review['association'].get('rx_to_rtp_association')}."
    )
    lines.append(
        "- Interpretation boundary: " + " ".join(review.get("interpretation") or [])
    )
    missing = sorted(
        {
            code
            for observation in review.get("observations", [])
            for code in observation.get("missing_evidence") or []
        }
    )
    lines.append(
        "- First missing/conflicting evidence: "
        + (", ".join(missing) if missing else "none recorded; an undecoded grouped AVP limits flow association")
    )
    frames = sorted(
        {
            frame
            for observation in review.get("observations", [])
            for frame in (observation.get("request_frame"), observation.get("answer_frame"))
            if isinstance(frame, int)
        }
    )
    helper = _wireshark_filter(frames)
    if helper["filter"]:
        lines.append("- Exact source frames:")
        lines.append("")
        lines.append("```text")
        lines.append(helper["filter"])
        lines.append("```")
    lines.append(
        "- Next local checks: capture a decoder-proven Media-Component-Description/Flow-Description, "
        "and provide the matching SDP and RTP transport evidence for the same branch."
    )
    return "\n".join(lines).rstrip() + "\n"


def build_gx_review(sources: dict[str, Any], navigation: dict[str, Any]) -> dict[str, Any]:
    gx = _dict(sources["documents"].get("gx_analysis"))
    if not gx:
        return {
            "status": "NOT_OBSERVED",
            "note": "No accepted Diameter Gx artifact was produced for this capture.",
        }
    completeness = _dict(gx.get("completeness"))
    observations = _list(gx.get("observations"))
    published: list[dict[str, Any]] = []
    for observation in observations[:MAX_SUBJECTS]:
        cc = _dict(observation.get("cc_request"))
        result = _dict(observation.get("result"))
        instructions = []
        for instruction in _list(observation.get("rule_instructions"))[:MAX_REFS_PER_SUBJECT]:
            definition = _dict(instruction.get("definition"))
            instructions.append(
                {
                    "instruction_reference": _text(instruction.get("instruction_reference")),
                    "instruction_kind": _text(instruction.get("instruction_kind")),
                    "action": _text(instruction.get("action")),
                    "rule_reference": _text(instruction.get("rule_reference")),
                    "rule_reference_status": _text(instruction.get("rule_reference_status")),
                    "source_frame": _int(instruction.get("source_frame")),
                    "precedence": _int(definition.get("precedence")),
                    "flow_count": len(_list(definition.get("flows"))),
                    "qos": _dict(definition.get("qos")).get("qos_class_identifier"),
                }
            )
        reports = []
        for report in _list(observation.get("rule_reports"))[:MAX_REFS_PER_SUBJECT]:
            reports.append(
                {
                    "report_reference": _text(report.get("report_reference")),
                    "rule_reference": _text(report.get("rule_reference")),
                    "rule_reference_status": _text(report.get("rule_reference_status")),
                    "rule_ownership_status": _text(report.get("rule_ownership_status")),
                    "source_frame": _int(report.get("source_frame")),
                    "pcc_rule_status": _dict(report.get("pcc_rule_status")),
                    "failure_code": _dict(report.get("failure_code")),
                }
            )
        published.append(
            {
                "observation_reference": _text(observation.get("observation_reference")),
                "command_name": _text(observation.get("command_name")),
                "request_message_name": _text(observation.get("request_message_name")),
                "answer_message_name": _text(observation.get("answer_message_name")),
                "correlation_status": _text(observation.get("correlation_status")),
                "request_frame": _int(observation.get("request_frame")),
                "answer_frame": _int(observation.get("answer_frame")),
                "session_reference": _text(observation.get("session_reference")),
                "cc_request_type_name": _text(cc.get("cc_request_type_name")),
                "cc_request_number": _int(cc.get("cc_request_number")),
                "procedure_outcome": _text(observation.get("procedure_outcome")),
                "finding": _text(observation.get("finding")),
                "result_status": _text(result.get("status")),
                "base_result_codes": _list(result.get("base_result_codes"))[:MAX_REFS_PER_SUBJECT],
                "experimental_result_codes": _list(result.get("experimental_result_codes"))[:MAX_REFS_PER_SUBJECT],
                "missing_evidence": _list(observation.get("missing_evidence"))[:MAX_REFS_PER_SUBJECT],
                "instructions": instructions,
                "reports": reports,
                "wireshark_filter": _wireshark_filter(
                    [
                        frame
                        for frame in (
                            _int(observation.get("request_frame")),
                            _int(observation.get("answer_frame")),
                        )
                        if isinstance(frame, int)
                    ]
                ),
            }
        )
    sessions = []
    for session in _list(gx.get("sessions"))[:MAX_SUBJECTS]:
        sessions.append(
            {
                "session_reference": _text(session.get("session_reference")),
                "identity_status": _text(session.get("identity_status")),
                "lifecycle_status": _text(session.get("lifecycle_status")),
                "first_frame": _int(session.get("first_frame")),
                "last_frame": _int(session.get("last_frame")),
                "initial_request_observed": bool(session.get("initial_request_observed")),
                "update_request_observed": bool(session.get("update_request_observed")),
                "termination_request_observed": bool(session.get("termination_request_observed")),
                "re_auth_request_observed": bool(session.get("re_auth_request_observed")),
                "duplicate_request_number_count": _int(session.get("duplicate_request_number_count")) or 0,
                "conflicting_request_numbers": _list(session.get("conflicting_request_numbers")),
                "termination_answer_observed": bool(session.get("termination_answer_observed")),
            }
        )
    rules = _dict(gx.get("rule_inventory"))
    rule_summary = _dict(rules.get("summary"))
    qos_inventory = _dict(gx.get("qos_inventory"))
    flow_inventory = _dict(gx.get("flow_inventory"))
    return {
        "status": "COMPLETED" if observations else "NO_GX_OBSERVATIONS",
        "observation_count": _int(completeness.get("observation_count")) or len(observations),
        "published_observation_count": len(published),
        "omitted_observation_count": max(0, len(observations) - len(published)),
        "session_count": _int(completeness.get("session_count")) or len(_list(gx.get("sessions"))),
        "published_session_count": len(sessions),
        "rule_count": _int(completeness.get("rule_count")) or _int(rules.get("rule_count")) or 0,
        "rule_identity_status": _text(rules.get("rule_identity_status")),
        "rule_summary": rule_summary,
        "qos_observation_count": _int(completeness.get("qos_observation_count")) or 0,
        "flow_count": _int(completeness.get("flow_count")) or 0,
        "observations": published,
        "sessions": sessions,
        "rules": [
            {
                "rule_reference": _text(rule.get("rule_reference")),
                "rule_origin": _text(rule.get("rule_origin")),
                "install_instruction_count": _int(rule.get("install_instruction_count")) or 0,
                "remove_instruction_count": _int(rule.get("remove_instruction_count")) or 0,
                "definition_count": _int(rule.get("definition_count")) or 0,
                "report_count": _int(rule.get("report_count")) or 0,
                "definition_conflict": bool(rule.get("definition_conflict")),
                "report_without_observed_instruction": bool(rule.get("report_without_observed_instruction")),
                "removal_without_observed_instruction": bool(rule.get("removal_without_observed_instruction")),
                "predefined_definition_not_observed": bool(rule.get("predefined_definition_not_observed")),
                "failure_codes": _list(rule.get("failure_codes")),
            }
            for rule in _list(rules.get("rules"))[:MAX_SUBJECTS]
        ],
        "qos_count": _int(qos_inventory.get("qos_observation_count")) or 0,
        "flow_count_total": _int(flow_inventory.get("flow_count")) or 0,
        "interpretation": [
            "A Gx rule instruction is an observed policy instruction, not proof of PCC rule enforcement.",
            "A 2xxx transaction response is not proof of dedicated-bearer establishment, user-plane delivery or call success.",
            "A rule-specific failure report is preserved even when the transaction result is successful.",
            "Rule identities are capture-scoped HMAC references; no raw rule name is published.",
        ],
    }


def render_gx_markdown(review: dict[str, Any]) -> str:
    lines = ["# Diameter Gx Policy-Control Review", ""]
    if review.get("status") == "NOT_OBSERVED":
        lines.append(f"Gx review is not observed: {_md_escape(review.get('note'))}")
        return "\n".join(lines).rstrip() + "\n"
    summary = review.get("rule_summary") or {}
    lines.append(
        f"Gx observations: {review.get('observation_count')} | sessions: {review.get('session_count')} | "
        f"rule identities: {review.get('rule_count')} | QoS: {review.get('qos_observation_count')} | "
        f"flows: {review.get('flow_count')}"
    )
    lines.append(
        "A Gx rule instruction or 2xxx result is not proof of rule enforcement, dedicated-bearer "
        "establishment, user-plane delivery, two-way audio or call success."
    )
    lines.extend(
        [
            "",
            "## A. Application and transaction inventory",
            "",
            "| Observation | Command | CC request | Status | Request frame | Answer frame | Result | Finding |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for observation in review.get("observations", []):
        lines.append(
            f"| {_md_escape(observation.get('observation_reference'))} | "
            f"{_md_escape(observation.get('request_message_name'))}/{_md_escape(observation.get('answer_message_name'))} | "
            f"{_md_escape(observation.get('cc_request_type_name'))} #{_md_escape(observation.get('cc_request_number'))} | "
            f"{_md_escape(observation.get('correlation_status'))} | {_md_escape(observation.get('request_frame'))} | "
            f"{_md_escape(observation.get('answer_frame'))} | "
            f"{_md_escape(observation.get('base_result_codes') or observation.get('experimental_result_codes'))} | "
            f"{_md_escape(observation.get('finding'))} |"
        )
    lines.extend(["", "## B. Session evidence", ""])
    lines.extend(
        [
            "| Session | Identity | Lifecycle | First frame | Last frame | Initial | Update | Termination | Re-auth | Duplicate numbers | Conflicts |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for session in review.get("sessions", []):
        lines.append(
            f"| {_md_escape(session.get('session_reference'))} | {_md_escape(session.get('identity_status'))} | "
            f"{_md_escape(session.get('lifecycle_status'))} | {_md_escape(session.get('first_frame'))} | "
            f"{_md_escape(session.get('last_frame'))} | {session.get('initial_request_observed')} | "
            f"{session.get('update_request_observed')} | {session.get('termination_request_observed')} | "
            f"{session.get('re_auth_request_observed')} | {_md_escape(session.get('duplicate_request_number_count'))} | "
            f"{_md_escape(session.get('conflicting_request_numbers'))} |"
        )
    if not review.get("sessions"):
        lines.append("No Gx session observation was published.")
    lines.extend(["", "## C. PCC Rule inventory", ""])
    lines.append(
        f"Install instructions: {_md_escape(summary.get('install_instruction_count'))} | "
        f"Remove instructions: {_md_escape(summary.get('remove_instruction_count'))} | "
        f"Dynamic definitions: {_md_escape(summary.get('dynamic_definition_count'))} | "
        f"Rule reports: {_md_escape(summary.get('report_count'))} | "
        f"Failure reports: {_md_escape(summary.get('failure_report_count'))} | "
        f"Definition conflicts: {_md_escape(summary.get('conflicting_definition_count'))}"
    )
    lines.append(
        "Rule identity status: "
        f"{_md_escape(review.get('rule_identity_status'))}; "
        "raw rule names are never published."
    )
    lines.extend(
        [
            "",
            "| Rule identity | Origin | Installs | Removes | Definitions | Reports | Conflict | Report without install | Remove without install |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for rule in review.get("rules", []):
        lines.append(
            f"| {_md_escape(rule.get('rule_reference'))} | {_md_escape(rule.get('rule_origin'))} | "
            f"{rule.get('install_instruction_count')} | {rule.get('remove_instruction_count')} | "
            f"{rule.get('definition_count')} | {rule.get('report_count')} | "
            f"{rule.get('definition_conflict')} | {rule.get('report_without_observed_instruction')} | "
            f"{rule.get('removal_without_observed_instruction')} |"
        )
    if not review.get("rules"):
        lines.append("| none established | - | - | - | - | - | - | - | - |")
    lines.extend(["", "### Observation-level rule evidence", ""])
    lines.extend(
        [
            "| Observation | Action | Kind | Rule identity | Precedence | Flows | Report status | Failure code |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for observation in review.get("observations", []):
        for instruction in observation.get("instructions", []):
            lines.append(
                f"| {_md_escape(observation.get('observation_reference'))} | "
                f"{_md_escape(instruction.get('action'))} | {_md_escape(instruction.get('instruction_kind'))} | "
                f"{_md_escape(instruction.get('rule_reference'))} | {_md_escape(instruction.get('precedence'))} | "
                f"{_md_escape(instruction.get('flow_count'))} | - | - |"
            )
        for report in observation.get("reports", []):
            lines.append(
                f"| {_md_escape(observation.get('observation_reference'))} | REPORT | - | "
                f"{_md_escape(report.get('rule_reference'))} | - | - | "
                f"{_md_escape(_dict(report.get('pcc_rule_status')).get('name'))} | "
                f"{_md_escape(_dict(report.get('failure_code')).get('name'))} |"
            )
    lines.extend(["", "## D. Flow and QoS inventory", ""])
    lines.append(
        f"QoS observations: {review.get('qos_observation_count')} | "
        f"Flow observations: {review.get('flow_count')}. "
        "A Gx bandwidth value is not measured throughput and a flow definition is not RTP ownership."
    )
    lines.extend(["", "## E. Operator interpretation", ""])
    lines.append(f"- Observed evidence: {review.get('observation_count')} Gx observation(s).")
    lines.append(
        f"- Established relationships: {review.get('session_count')} capture-local session(s); "
        f"{review.get('rule_count')} capture-scoped rule identit(ies)."
    )
    missing = sorted(
        {
            code
            for observation in review.get("observations", [])
            for code in observation.get("missing_evidence") or []
        }
    )
    lines.append(
        "- First missing evidence: " + (", ".join(missing) if missing else "none recorded")
    )
    frames = sorted(
        {
            frame
            for observation in review.get("observations", [])
            for frame in (observation.get("request_frame"), observation.get("answer_frame"))
            if isinstance(frame, int)
        }
    )
    helper = _wireshark_filter(frames)
    if helper["filter"]:
        lines.extend(["- Exact source frames:", "", "```text", helper["filter"], "```"])
    lines.append(
        "- Unsupported conclusions: rule enforcement, dedicated-bearer establishment, E-RAB/NAS "
        "activation, user-plane delivery, two-way audio and call success."
    )
    lines.append(
        "- Next local checks: review corresponding Charging-Rule-Report evidence and available "
        "GTPv2-C / S1AP / NAS bearer evidence in the same capture."
    )
    lines.append(
        "- Interpretation boundary: " + " ".join(review.get("interpretation") or [])
    )
    return "\n".join(lines).rstrip() + "\n"


def _collection_conservation(
    produced: Any, published: Any, omitted: Any
) -> dict[str, Any]:
    produced_int = _int(produced) or 0
    published_int = _int(published) or 0
    omitted_int = _int(omitted) or 0
    return {
        "produced": produced_int,
        "published": published_int,
        "omitted": omitted_int,
        "conserved": produced_int == published_int + omitted_int,
    }


def build_manifest(
    sources: dict[str, Any],
    evidence_index: dict[str, Any],
    registration_review: dict[str, Any],
    call_review: dict[str, Any],
    media_review: dict[str, Any],
    unresolved_review: dict[str, Any],
    *,
    overall_execution_status: str | None,
    media_status: str | None,
    rx_review: dict[str, Any] | None = None,
    gx_review: dict[str, Any] | None = None,
    cross_layer_review: dict[str, Any] | None = None,
) -> dict[str, Any]:
    rx_review = rx_review or {}
    gx_review = gx_review or {}
    cross_layer_review = cross_layer_review or {}
    diagnostics = _dict(sources["documents"].get("call_diagnostics"))
    transactions = _dict(sources["documents"].get("sip_transactions"))
    dialogs = _dict(sources["documents"].get("sip_dialogs"))
    events = _list(sources["documents"].get("sip_events"))
    collections = {
        "sip_events": _collection_conservation(
            len(events),
            len([item for item in evidence_index.get("entries", []) if item.get("source_artifact_type") == "sip_events"]),
            max(
                0,
                len(events)
                - len([item for item in evidence_index.get("entries", []) if item.get("source_artifact_type") == "sip_events"]),
            ),
        ),
        "sip_transactions": _collection_conservation(
            _int(transactions.get("transaction_count")) or 0,
            len([item for item in evidence_index.get("entries", []) if item.get("source_artifact_type") == "sip_transactions"]),
            max(
                0,
                (_int(transactions.get("transaction_count")) or 0)
                - len([item for item in evidence_index.get("entries", []) if item.get("source_artifact_type") == "sip_transactions"]),
            ),
        ),
        "sip_dialogs": _collection_conservation(
            _int(dialogs.get("dialog_count")) or 0,
            len([item for item in evidence_index.get("entries", []) if item.get("source_artifact_type") == "sip_dialogs"]),
            max(
                0,
                (_int(dialogs.get("dialog_count")) or 0)
                - len([item for item in evidence_index.get("entries", []) if item.get("source_artifact_type") == "sip_dialogs"]),
            ),
        ),
        "registration_procedures": _collection_conservation(
            registration_review.get("produced_procedure_count"),
            registration_review.get("published_procedure_count"),
            registration_review.get("omitted_procedure_count"),
        ),
        "logical_calls": _collection_conservation(
            call_review.get("produced_logical_call_count"),
            call_review.get("published_logical_call_count"),
            call_review.get("omitted_logical_call_count"),
        ),
        "source_streams": _collection_conservation(
            media_review.get("produced_source_stream_count"),
            media_review.get("published_source_stream_count"),
            media_review.get("omitted_source_stream_count"),
        ),
        "evidence_entries": _collection_conservation(
            evidence_index.get("produced_entry_count"),
            evidence_index.get("entry_count"),
            evidence_index.get("omitted_entry_count"),
        ),
        "unresolved_entries": _collection_conservation(
            unresolved_review.get("produced_unresolved_count"),
            unresolved_review.get("published_unresolved_count"),
            unresolved_review.get("omitted_unresolved_count"),
        ),
        "rx_observations": _collection_conservation(
            rx_review.get("observation_count", 0),
            rx_review.get("published_observation_count", 0),
            rx_review.get("omitted_observation_count", 0),
        ),
        "gx_observations": _collection_conservation(
            gx_review.get("observation_count", 0),
            gx_review.get("published_observation_count", 0),
            gx_review.get("omitted_observation_count", 0),
        ),
        "cross_layer_relationships": _collection_conservation(
            cross_layer_review.get("relationship_count", 0),
            cross_layer_review.get("relationship_count", 0),
            0,
        ),
    }
    rejected_artifacts = [
        entry
        for entry in sources["artifacts"]
        if entry.get("status") in {"HASH_MISMATCH", "CROSS_CAPTURE_ARTIFACT", "UNREADABLE"}
    ]
    complete = (
        all(entry["conserved"] and entry["omitted"] == 0 for entry in collections.values())
        and evidence_index.get("cross_capture_entry_count") == 0
        and not rejected_artifacts
    )
    return {
        "schema_version": REVIEW_SCHEMA_VERSION,
        "review_name": REVIEW_NAME,
        "review_version": REVIEW_VERSION,
        "capture": {
            "name": sources["capture_name"],
            "sha256": sources["capture_sha256"],
        },
        "overall_execution_status": overall_execution_status,
        "media_status": media_status,
        "source_artifacts": sources["artifacts"],
        "collections": collections,
        "rx_evidence": {
            "status": rx_review.get("status"),
            "observation_count": rx_review.get("observation_count", 0),
            "flow_count": rx_review.get("flow_count", 0),
            "endpoint_key_status": rx_review.get("endpoint_key_status"),
            "association": rx_review.get("association") or {},
        },
        "gx_evidence": {
            "status": gx_review.get("status"),
            "observation_count": gx_review.get("observation_count", 0),
            "session_count": gx_review.get("session_count", 0),
            "rule_count": gx_review.get("rule_count", 0),
            "rule_identity_status": gx_review.get("rule_identity_status"),
            "flow_count": gx_review.get("flow_count", 0),
        },
        "cross_layer_evidence": {
            "status": cross_layer_review.get("status"),
            "identity_domain_status": cross_layer_review.get("identity_domain_status"),
            "relationship_count": cross_layer_review.get("relationship_count", 0),
            "established_relationship_count": cross_layer_review.get(
                "established_relationship_count", 0
            ),
            "candidate_relationship_count": cross_layer_review.get(
                "candidate_relationship_count", 0
            ),
            "ambiguous_relationship_count": cross_layer_review.get(
                "ambiguous_relationship_count", 0
            ),
            "conservation": cross_layer_review.get("conservation"),
        },
        "review_complete": complete,
        "coverage": {
            "complete": complete,
            "truncated": not complete,
            "cross_capture_reference_count": evidence_index.get("cross_capture_entry_count"),
            "rejected_artifact_count": len(rejected_artifacts),
            "unresolved_reference_count": evidence_index.get("unresolved_entry_count"),
        },
        "artifact_hashes": evidence_index.get("artifact_hashes"),
        "limitations": [
            "The review republishes accepted producer conclusions; it never recomputes a protocol or procedure outcome.",
            "A resolved frame number is a navigation aid; it does not itself establish a conclusion.",
            "An absent optional artifact is reported as not observed, not as a procedure or media failure.",
        ],
        "not_confirmed": [
            "No call success, two-way audio, packet loss, QoS, MOS or network-function root cause is established by this review.",
            "A registration 2xx response is not proof of persistent subscriber registration state.",
        ],
    }


def _md_escape(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _render_heading(lines: list[str], title: str) -> None:
    lines.append("")
    lines.append(f"## {title}")
    lines.append("")


def render_index_markdown(
    manifest: dict[str, Any],
    registration_review: dict[str, Any],
    call_review: dict[str, Any],
    media_review: dict[str, Any],
    unresolved_review: dict[str, Any],
    rx_review: dict[str, Any] | None = None,
    gx_review: dict[str, Any] | None = None,
    cross_layer_review: dict[str, Any] | None = None,
) -> str:
    lines = [
        f"# IMS Evidence Review — {_md_escape(manifest['capture']['name'])}",
        "",
        "This review package republishes accepted CoreNet-skill analysis conclusions with "
        "frame-level navigation. It is a navigation and explanation layer, not a new analyzer.",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Capture | `{_md_escape(manifest['capture']['name'])}` |",
        f"| Capture SHA-256 | `{manifest['capture']['sha256']}` |",
        f"| Overall analysis status | {_md_escape(manifest.get('overall_execution_status'))} |",
        f"| Media status | {_md_escape(manifest.get('media_status'))} |",
        f"| Review complete | {manifest.get('review_complete')} |",
    ]
    _render_heading(lines, "Review files")
    lines.extend(
        [
            "| File | Purpose |",
            "| --- | --- |",
            "| `signaling-timeline.md` | Ordered SIP observations at frame level |",
            "| `registration-review.md` | Registration procedures, CSeq and challenge/retry status |",
            "| `call-review.md` | Logical calls, transactions, branches and outcomes |",
            "| `media-review.md` | Offer/Answer, transport, RTP and RTCP evidence |",
            "| `rx-review.md` | Diameter Rx authorization and media-flow evidence |",
            *(
                ["| `gx-review.md` | Diameter Gx policy-control, PCC rule and QoS/flow evidence |"]
                if (gx_review or {}).get("status") not in (None, "NOT_OBSERVED")
                else []
            ),
            *(
                ["| `ims-epc-correlation-review.md` | IMS-EPC policy, bearer and media evidence graph |"]
                if (cross_layer_review or {}).get("status") not in (None, "NOT_OBSERVED")
                else []
            ),
            "| `unresolved-evidence.md` | Unbound, ambiguous and missing evidence with next checks |",
            "| `evidence-index.json` | Every accepted reference and its navigation status |",
            "| `manifest.json` | Machine-readable provenance and conservation counts |",
        ]
    )
    _render_heading(lines, "What this review can and cannot tell you")
    lines.extend(
        [
            "- It shows which registration procedures and calls were observed, which outcomes are established, and where evidence becomes missing or ambiguous.",
            "- It does not prove call success, two-way audio, packet loss, QoS, MOS or a network-function root cause.",
            "- Wireshark display filters are navigation aids only and contain frame numbers only.",
        ]
    )
    _render_heading(lines, "Summary")
    reg_summary = registration_review.get("summary") or {}
    call_summary = call_review.get("summary") or {}
    lines.extend(
        [
            f"- Registration: {reg_summary.get('procedure_count', 0)} procedure(s), "
            f"{reg_summary.get('attempt_count', 0)} attempt(s), "
            f"{reg_summary.get('confirmed_retry_association_count', 0)} confirmed retry association(s), "
            f"{reg_summary.get('candidate_retry_group_count', 0)} candidate retry group(s).",
            f"- Calls: {call_summary.get('logical_call_count', 0)} logical call(s), "
            f"{call_summary.get('accepted_logical_call_count', 0)} grouping-accepted.",
            f"- Media: {media_review.get('status')} with {media_review.get('published_source_stream_count', 0)} published source stream(s).",
            f"- Rx: {(rx_review or {}).get('status')} with {(rx_review or {}).get('observation_count', 0)} observation(s), "
            f"Rx-to-SDP {(((rx_review or {}).get('association') or {}).get('rx_to_sdp_association'))}, "
            f"Rx-to-RTP {(((rx_review or {}).get('association') or {}).get('rx_to_rtp_association'))}.",
            f"- Cross-layer: {(cross_layer_review or {}).get('status')} with "
            f"{(cross_layer_review or {}).get('established_relationship_count', 0)} established "
            f"and {(cross_layer_review or {}).get('rejected_relationship_count', 0)} unresolved relationship(s).",
            f"- Unresolved evidence items: {unresolved_review.get('published_unresolved_count', 0)} published.",
        ]
    )
    _render_heading(lines, "Next capture frames to inspect")
    frames: list[int] = []
    for procedure in registration_review.get("procedures", [])[:MAX_SUBJECTS]:
        frames.extend(
            frame
            for frame in (procedure.get("last_supported_frame"),)
            if isinstance(frame, int)
        )
    for call in call_review.get("logical_calls", [])[:MAX_SUBJECTS]:
        boundary = call.get("first_response_ownership_boundary") or {}
        if isinstance(boundary.get("frame_number"), int):
            frames.append(boundary["frame_number"])
    helper = _wireshark_filter(frames)
    if helper["filter"]:
        lines.append("```text")
        lines.append(helper["filter"])
        lines.append("```")
        if helper["omitted_frame_count"]:
            lines.append(f"({helper['omitted_frame_count']} additional frames omitted from this helper.)")
    else:
        lines.append("No frame-level next-check helper was generated for this capture.")
    return "\n".join(lines).rstrip() + "\n"


def render_timeline_markdown(sources: dict[str, Any], navigation: dict[str, Any]) -> str:
    events = sorted(
        navigation["events"].items(),
        key=lambda item: (
            _int(item[1].get("frame_number")) or 0,
            _int(item[1].get("message_occurrence")) or 0,
            item[0],
        ),
    )
    lines = [
        f"# Signaling Timeline — {_md_escape(sources['capture_name'])}",
        "",
        "Ordered SIP observations from the accepted SIP event artifact. A missing transaction "
        "reference means the message was observed but not bound to an accepted transaction.",
        "",
        "| Frame | Occurrence | Direction/method | Status | Transaction |",
        "| --- | --- | --- | --- | --- |",
    ]
    for reference, event in events[:MAX_TIMELINE_EVENTS]:
        method = event.get("method") or ""
        status = event.get("status_code") if event.get("status_code") is not None else ""
        transaction = event.get("transaction_reference") or "unbound"
        lines.append(
            f"| {_md_escape(_int(event.get('frame_number')))} | {_md_escape(_int(event.get('message_occurrence')))} | "
            f"{_md_escape(method)} | {_md_escape(status)} | {_md_escape(transaction)} |"
        )
    if len(events) > MAX_TIMELINE_EVENTS:
        lines.append("")
        lines.append(f"({len(events) - MAX_TIMELINE_EVENTS} additional event(s) omitted from this table.)")
    return "\n".join(lines).rstrip() + "\n"


def render_registration_markdown(review: dict[str, Any]) -> str:
    lines = ["# Registration Review", ""]
    if review.get("status") == "NOT_OBSERVED":
        lines.append(f"Registration review is not observed: {_md_escape(review.get('note'))}")
        return "\n".join(lines).rstrip() + "\n"
    lines.append(
        f"Procedures: {review['summary']['procedure_count']} | Attempts: {review['summary']['attempt_count']} | "
        f"Confirmed retry associations: {review['summary']['confirmed_retry_association_count']} | "
        f"Candidate retry groups: {review['summary']['candidate_retry_group_count']}"
    )
    for procedure in review.get("procedures", []):
        _render_heading(lines, f"Procedure {_md_escape(procedure.get('procedure_reference'))}")
        lines.extend(
            [
                "| Field | Value |",
                "| --- | --- |",
                f"| Status (candidate grouping) | {_md_escape(procedure.get('procedure_status'))} |",
                f"| Retry association established | {procedure.get('retry_association_established')} |",
                f"| Retry association status | {_md_escape(procedure.get('retry_association_status'))} |",
                f"| CSeq inventory | {_md_escape(procedure.get('cseq_inventory'))} |",
                f"| Via hop-view count | {_md_escape(procedure.get('via_hop_view_count'))} |",
                f"| SIP outcome | {_md_escape(procedure.get('sip_outcome'))} |",
                f"| Authorization before challenge | {procedure.get('authorization_present_before_challenge')} |",
                f"| Identity ambiguity | {procedure.get('identity_ambiguity')} |",
                f"| Last supported frame | {_md_escape(procedure.get('last_supported_frame'))} |",
            ]
        )
        lines.append("")
        lines.append(
            f"- Request frames: {_md_escape(procedure.get('request_frames'))}"
        )
        lines.append(
            f"- Response frames: {_md_escape(procedure.get('response_frames'))}"
        )
        lines.append(
            f"- Challenge frames: {_md_escape(procedure.get('challenge_frames'))}"
        )
        lines.append(
            f"- Member attempts: {_md_escape(procedure.get('member_attempt_references'))}"
        )
        lines.append(
            f"- Member transactions: {_md_escape(procedure.get('member_transaction_references'))}"
        )
        lines.append(
            f"- Explicit 2xx response references: {_md_escape(procedure.get('explicit_2xx_response_references'))}"
        )
        lines.append(
            f"- Retry candidates: {_md_escape(procedure.get('retry_candidates'))}"
        )
        association = procedure.get("established_challenge_retry_association") or {}
        lines.append(
            f"- Established challenge/retry: status={_md_escape(association.get('status'))}, "
            f"challenge={_md_escape(association.get('challenge_response_event_reference'))}, "
            f"retry={_md_escape(association.get('retry_request_event_reference'))}"
        )
        if procedure.get("candidate_retry_group") and not procedure.get("retry_association_established"):
            lines.append(
                "- This procedure is a **candidate** retry grouping only. The accepted challenge-to-retry "
                "association was not established, so no confirmed retry is published."
            )
        if procedure.get("reason_codes"):
            lines.append(f"- Missing/conflicting reason codes: {_md_escape(procedure.get('reason_codes'))}")
        if procedure.get("next_evidence_required"):
            lines.append("- Next evidence required:")
            for check in procedure["next_evidence_required"]:
                lines.append(f"  - {_md_escape(check)}")
        helper = procedure.get("wireshark_filter") or {}
        if helper.get("filter"):
            lines.append("")
            lines.append("Wireshark navigation filter (frame numbers only):")
            lines.append("")
            lines.append("```text")
            lines.append(helper["filter"])
            lines.append("```")
    return "\n".join(lines).rstrip() + "\n"


def render_call_markdown(review: dict[str, Any]) -> str:
    lines = ["# Call Review", ""]
    if review.get("status") == "NOT_OBSERVED":
        lines.append(f"Call review is not observed: {_md_escape(review.get('note'))}")
        return "\n".join(lines).rstrip() + "\n"
    lines.append(
        f"Logical calls: {review['summary'].get('logical_call_count', 0)} | "
        f"Grouping accepted: {review['summary'].get('accepted_logical_call_count', 0)} | "
        f"Unbound final responses: {review['summary'].get('unbound_final_response_count', 0)}"
    )
    for call in review.get("logical_calls", []):
        _render_heading(lines, f"Call {_md_escape(call.get('logical_call_reference'))}")
        lines.extend(
            [
                "| Field | Value |",
                "| --- | --- |",
                f"| Grouping status | {_md_escape(call.get('grouping_status'))} |",
                f"| Grouping accepted | {call.get('grouping_accepted')} |",
                f"| Ownership status | {_md_escape(call.get('ownership_status'))} |",
                f"| Observed SIP outcome | {_md_escape(call.get('observed_sip_outcome'))} |",
                f"| Logical call outcome | {_md_escape(call.get('logical_call_outcome'))} |",
                f"| Boundary classification | {_md_escape(call.get('boundary_classification'))} |",
                f"| Identity ambiguity | {call.get('identity_ambiguity_present')} |",
            ]
        )
        lines.append("")
        lines.append("Initial INVITE observations:")
        for observation in call.get("initial_invite_observations", []):
            lines.append(
                f"- attempt={_md_escape(observation.get('attempt_reference'))} "
                f"invite={_md_escape(observation.get('initial_invite_event_reference'))} "
                f"transaction={_md_escape(observation.get('initial_invite_transaction_reference'))} "
                f"outcome={_md_escape(observation.get('invite_outcome'))} "
                f"classification={_md_escape(observation.get('sip_outcome_classification'))} "
                f"frames={_md_escape(observation.get('first_frame'))}-{_md_escape(observation.get('last_frame'))}"
            )
        if call.get("cancelled_outcome_observed"):
            lines.append("")
            lines.append(
                "Cancellation evidence (normal INVITE termination processing, not a protocol violation):"
            )
            for observation in call.get("cancelled_sequences", []):
                lines.append(
                    f"- attempt={_md_escape(observation.get('attempt_reference'))} "
                    f"cancel_frames={_md_escape(observation.get('cancel_frames'))} "
                    f"cancel_response_frames={_md_escape(observation.get('cancel_response_frames'))} "
                    f"cancel_response_status={_md_escape(observation.get('cancel_response_status_codes'))} "
                    f"invite_final_frames={_md_escape(observation.get('invite_final_frames'))} "
                    f"invite_final_status={_md_escape(observation.get('invite_final_status_codes'))} "
                    f"association_established={observation.get('cancel_relationship_established')} "
                    f"protocol_violation_findings={_md_escape(observation.get('protocol_violation_findings'))}"
                )
        lines.append("")
        lines.append(f"- Provisional responses: {_md_escape(call.get('provisional_response_references'))}")
        lines.append(f"- Positive final responses: {_md_escape(call.get('positive_final_response_references'))}")
        lines.append(f"- Negative final responses: {_md_escape(call.get('negative_final_response_references'))}")
        lines.append(f"- ACK observations: {_md_escape(call.get('ack_observations'))}")
        lines.append(f"- BYE/release signaling: {_md_escape(call.get('bye_release_signaling'))}")
        for cancel in call.get("cancel_association", []):
            lines.append(
                f"- CANCEL: outcome={_md_escape(cancel.get('outcome'))} "
                f"association={_md_escape(cancel.get('association_status'))} "
                f"request={_md_escape(cancel.get('cancel_request_event_references'))} "
                f"final={_md_escape(cancel.get('cancel_final_response_event_references'))} "
                f"invite_status={_md_escape(cancel.get('invite_final_response_status'))} "
                f"termination_established={cancel.get('invite_transaction_termination_established')}"
            )
        if call.get("branch_outcomes"):
            lines.append("")
            lines.append("| Fork branch | Classification | Final statuses | Identity |")
            lines.append("| --- | --- | --- | --- |")
            for branch in call["branch_outcomes"]:
                lines.append(
                    f"| {_md_escape(branch.get('branch_reference'))} | {_md_escape(branch.get('outcome'))} | "
                    f"{_md_escape(branch.get('response_status_codes'))} | {_md_escape(branch.get('identity_status'))} |"
                )
        ownership = call.get("sip_response_ownership") or {}
        boundary = call.get("first_response_ownership_boundary") or {}
        lines.append("")
        lines.append(
            f"- SIP transaction ownership established: {ownership.get('transaction_ownership_established')} "
            f"(bound={ownership.get('bound_final_response_count')}, unbound={ownership.get('unbound_final_response_count')})"
        )
        if ownership.get("unbound_response_event_references"):
            lines.append(
                f"- Unbound final response references: {_md_escape(ownership.get('unbound_response_event_references'))}"
            )
        if boundary.get("reason_code"):
            lines.append(
                f"- First response-ownership boundary: status={_md_escape(boundary.get('evidence_status'))} "
                f"frame={_md_escape(boundary.get('frame_number'))} "
                f"status_code={_md_escape(boundary.get('status_code'))} "
                f"reason={_md_escape(boundary.get('reason_code'))} "
                f"match_reason={_md_escape(boundary.get('response_match_reason'))} "
                f"candidate_requests={_md_escape(boundary.get('candidate_request_count'))} "
                f"transaction_ownership_established={boundary.get('transaction_ownership_established')}"
            )
            if boundary.get("response_event_reference"):
                lines.append(
                    f"- Unbound response event: {_md_escape(boundary.get('response_event_reference'))}"
                )
            lines.append(
                "- What this means operationally: the final response was observed in the capture, but its "
                "transaction ownership is not established, so it is not published as an accepted INVITE "
                "transaction outcome. Capture the matching hop (or an unencrypted view) to bind the response."
            )
        if call.get("excluded_interpretations"):
            lines.append("- Excluded interpretations:")
            for item in call["excluded_interpretations"]:
                lines.append(f"  - {_md_escape(item)}")
        if call.get("next_checks"):
            lines.append("- Next checks:")
            for item in call["next_checks"]:
                lines.append(f"  - {_md_escape(item)}")
        helper = call.get("wireshark_filter") or {}
        if helper.get("filter"):
            lines.append("")
            lines.append("```text")
            lines.append(helper["filter"])
            lines.append("```")
    return "\n".join(lines).rstrip() + "\n"


def render_media_markdown(review: dict[str, Any], rx_review: dict[str, Any] | None = None) -> str:
    lines = ["# Media Review", ""]
    if review.get("status") == "NOT_OBSERVED":
        lines.append(f"Media review is not observed: {_md_escape(review.get('message'))}")
        return "\n".join(lines).rstrip() + "\n"
    lines.append(
        f"Media signing exchanges: {_md_escape(review.get('media_signaling_exchange_count'))} | "
        f"Transport observations: {_md_escape(review.get('media_session_transport_observation_count'))} | "
        f"Source streams published: {review.get('published_source_stream_count')}/{review.get('produced_source_stream_count')}"
    )
    for call in review.get("logical_calls", []):
        _render_heading(lines, f"Call {_md_escape(call.get('logical_call_reference'))}")
        lines.extend(
            [
                "| Field | Value |",
                "| --- | --- |",
                f"| Ownership status | {_md_escape(call.get('ownership_status'))} |",
                f"| Offer/Answer exchanges | {_md_escape(call.get('offer_answer_exchange_references'))} |",
                f"| Accepted media sections | {_md_escape(call.get('accepted_media_sections'))} |",
                f"| Candidate RTP transport | {_md_escape(call.get('candidate_rtp_transport_references'))} |",
                f"| Shared source streams | {_md_escape(call.get('shared_source_stream_references'))} |",
                f"| RTCP ownership | {_md_escape((call.get('rtcp_evidence') or {}).get('ownership_status'))} |",
                f"| Temporal association | {_md_escape(call.get('temporal_association'))} |",
            ]
        )
        if call.get("source_streams"):
            lines.append("")
            lines.append("| Source stream | Packets | Frames | Sequence status | Gaps | Unobserved slots | Duplicates |")
            lines.append("| --- | --- | --- | --- | --- | --- | --- |")
            for stream in call["source_streams"]:
                lines.append(
                    f"| {_md_escape(stream.get('source_stream_reference'))} | {_md_escape(stream.get('packet_count'))} | "
                    f"{_md_escape(stream.get('first_frame'))}-{_md_escape(stream.get('last_frame'))} | "
                    f"{_md_escape(stream.get('sequence_validation_status'))} | {_md_escape(stream.get('observed_sequence_gap_count'))} | "
                    f"{_md_escape(stream.get('unobserved_sequence_number_slot_count'))} | "
                    f"{_md_escape(stream.get('duplicate_sequence_observation_count'))} |"
                )
        if call.get("missing_and_ambiguous_evidence"):
            lines.append("")
            lines.append(f"- Missing/ambiguous: {_md_escape(call.get('missing_and_ambiguous_evidence'))}")
        if call.get("required_additional_evidence"):
            lines.append("- Additional evidence required:")
            for item in call["required_additional_evidence"]:
                lines.append(f"  - {_md_escape(item)}")
        if call.get("excluded_conclusions"):
            lines.append("- Explicitly excluded conclusions:")
            for item in call["excluded_conclusions"]:
                lines.append(f"  - {_md_escape(item)}")
    lines.append("")
    lines.append("Duplicate observation summary: " + _md_escape((review.get("duplicate_observation") or {}).get("classification_counts")))
    if rx_review and rx_review.get("status") not in (None, "NOT_OBSERVED"):
        association = rx_review.get("association") or {}
        lines.append("")
        lines.append("## Rx media authorization cross-layer")
        lines.append(
            f"- Rx observations: {rx_review.get('observation_count')} | flows: {rx_review.get('flow_count')} | "
            f"Rx-to-SDP: {association.get('rx_to_sdp_association')} | Rx-to-RTP: {association.get('rx_to_rtp_association')}"
        )
        lines.append(
            "- RX_AUTHORIZATION_REPORTED is not RTP_FLOW_OBSERVED and is not MEDIA_FLOW_ASSOCIATION_ESTABLISHED. "
            "See `rx-review.md` for per-flow evidence."
        )
    return "\n".join(lines).rstrip() + "\n"


def render_unresolved_markdown(review: dict[str, Any]) -> str:
    lines = ["# Unresolved Evidence", ""]
    lines.append(
        f"Published unresolved entries: {review.get('published_unresolved_count')} | "
        f"Omitted: {review.get('omitted_unresolved_count')}"
    )
    if not review.get("entries"):
        lines.append("")
        lines.append("No unresolved evidence was recorded within the analyzed scope.")
        return "\n".join(lines).rstrip() + "\n"
    lines.extend(
        [
            "",
            "| Category | Reference | Reason code | Frame | Next check |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for item in review.get("entries", []):
        lines.append(
            f"| {_md_escape(item.get('category'))} | {_md_escape(item.get('reference'))} | "
            f"{_md_escape(item.get('reason_code'))} | {_md_escape(item.get('frame_number'))} | "
            f"{_md_escape(item.get('next_check'))} |"
        )
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# IMS-EPC cross-layer evidence review
# ---------------------------------------------------------------------------


def _project_relationship(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "relationship_reference": _text(item.get("relationship_reference")),
        "relationship_type": _text(item.get("relationship_type")),
        "relationship_scope": _text(item.get("relationship_scope")),
        "source_entity_reference": _text(item.get("source_entity_reference")),
        "target_entity_reference": _text(item.get("target_entity_reference")),
        "status": _text(item.get("status")),
        "source_frames": [
            frame
            for frame in (_int(value) for value in _list(item.get("source_frames")))
            if frame is not None
        ],
        "target_frames": [
            frame
            for frame in (_int(value) for value in _list(item.get("target_frames")))
            if frame is not None
        ],
        "source_evidence_references": _list(item.get("source_evidence_references")),
        "target_evidence_references": _list(item.get("target_evidence_references")),
        "candidate_references": _list(item.get("candidate_references")),
        "proof_dimensions": _dict(item.get("proof_dimensions")),
        "proof_requirements": _list(item.get("proof_requirements")),
        "lifecycle_scope": _text(item.get("lifecycle_scope")),
        "observed_outcome": _text(item.get("observed_outcome")),
        "causal_attribution": _text(item.get("causal_attribution")),
        "rejection_reason": _text(item.get("rejection_reason")),
        "unsupported_conclusions": _list(item.get("unsupported_conclusions")),
    }


def build_cross_layer_review(sources: dict[str, Any]) -> dict[str, Any]:
    """Summarize the accepted cross-layer artifact without re-deriving evidence."""
    document = _dict(_dict(sources.get("documents")).get("ims_epc_correlation"))
    if not document:
        return {"status": "NOT_OBSERVED", "published_relationship_count": 0}
    relationships = [
        item for item in _list(document.get("relationships")) if isinstance(item, dict)
    ]
    established = [item for item in relationships if item.get("status") == "ESTABLISHED"]
    candidates = [item for item in relationships if item.get("status") == "CANDIDATE"]
    ambiguous = [item for item in relationships if item.get("status") == "AMBIGUOUS"]
    rejected = [
        item
        for item in relationships
        if item.get("status") in ("NOT_OBSERVED", "INSUFFICIENT_EVIDENCE", "INVALID_SOURCE")
    ]
    completeness = _dict(document.get("completeness"))
    return {
        "status": "COMPLETED",
        "capture_sha256": _dict(document.get("capture")).get("sha256"),
        "identity_domain_status": _dict(document.get("identity_domain")).get("status"),
        "relationship_count": completeness.get("relationship_published_count", len(relationships)),
        "established_relationship_count": len(established),
        "candidate_relationship_count": len(candidates),
        "ambiguous_relationship_count": len(ambiguous),
        "rejected_relationship_count": len(rejected),
        "conservation": completeness.get("conservation"),
        "family_counts": _dict(completeness.get("family_counts")),
        "chains": [
            item for item in _list(document.get("chains")) if isinstance(item, dict)
        ][:MAX_SUBJECTS],
        "schema_compatibility": _dict(document.get("schema_compatibility")),
        "established": [_project_relationship(item) for item in established[:MAX_EVIDENCE_ENTRIES]],
        "candidates": [
            _project_relationship(item)
            for item in (candidates + ambiguous)[:MAX_EVIDENCE_ENTRIES]
        ],
        "rejected": [_project_relationship(item) for item in rejected[:MAX_EVIDENCE_ENTRIES]],
        "boundaries": [
            item for item in _list(document.get("boundaries")) if isinstance(item, dict)
        ][:MAX_SUBJECTS],
        "not_confirmed": _list(document.get("not_confirmed")),
        "limitations": _list(document.get("limitations")),
    }


def render_cross_layer_markdown(review: dict[str, Any]) -> str:
    lines = ["# IMS-EPC Cross-Layer Evidence", ""]
    lines.append(
        f"Identity domain: {_md_escape(review.get('identity_domain_status'))} | "
        f"Relationships: {review.get('relationship_count')} | "
        f"Established: {review.get('established_relationship_count')} | "
        f"Candidate/ambiguous: {(review.get('candidate_relationship_count') or 0) + (review.get('ambiguous_relationship_count') or 0)} | "
        f"Unresolved: {review.get('rejected_relationship_count')}"
    )
    lines.append("")
    lines.append("## Coverage by relationship family")
    lines.append("")
    lines.append("| Family | Produced | Established | Candidate | Ambiguous | Rejected |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for family, counters in sorted(_dict(review.get("family_counts")).items()):
        counters = _dict(counters)
        lines.append(
            f"| {_md_escape(family)} | {_md_escape(counters.get('produced'))} | "
            f"{_md_escape(counters.get('established'))} | {_md_escape(counters.get('candidate'))} | "
            f"{_md_escape(counters.get('ambiguous'))} | {_md_escape(counters.get('rejected'))} |"
        )
    lines.append("")
    lines.append("## Established relationships")
    lines.append("")
    if not review.get("established"):
        lines.append("No cross-layer relationship was established within the analyzed scope.")
    else:
        lines.append(
            "| Reference | Type | Scope | Source | Target | Source frames | Target frames | Lifecycle |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for item in review.get("established", []):
            source_frames = ", ".join(
                str(frame) for frame in item.get("source_frames") or []
            )
            target_frames = ", ".join(
                str(frame) for frame in item.get("target_frames") or []
            )
            lines.append(
                f"| {_md_escape(item.get('relationship_reference'))} | "
                f"{_md_escape(item.get('relationship_type'))} | "
                f"{_md_escape(item.get('relationship_scope'))} | "
                f"{_md_escape(item.get('source_entity_reference'))} | "
                f"{_md_escape(item.get('target_entity_reference'))} | "
                f"{_md_escape(source_frames)} | {_md_escape(target_frames)} | "
                f"{_md_escape(item.get('lifecycle_scope'))} |"
            )
    lines.append("")
    lines.append("## Unresolved and candidate relationships")
    lines.append("")
    unresolved = list(review.get("candidates") or []) + list(review.get("rejected") or [])
    if not unresolved:
        lines.append("No candidate or unresolved cross-layer relationship was published.")
    else:
        lines.append("| Reference | Type | Status | Reason |")
        lines.append("| --- | --- | --- | --- |")
        for item in unresolved[:MAX_EVIDENCE_ENTRIES]:
            lines.append(
                f"| {_md_escape(item.get('relationship_reference'))} | "
                f"{_md_escape(item.get('relationship_type'))} | "
                f"{_md_escape(item.get('status'))} | "
                f"{_md_escape(item.get('rejection_reason'))} |"
            )
    lines.append("")
    lines.append("## Claim-aware chains")
    lines.append("")
    chains = list(review.get("chains") or [])
    if not chains:
        lines.append("No cross-layer chain was published.")
    else:
        lines.append(
            "| Chain | Claim | Scope | Claim status | Witness | Components | Completeness | Missing families |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for chain in chains:
            lines.append(
                f"| {_md_escape(chain.get('chain_reference'))} | "
                f"{_md_escape(chain.get('claim'))} | "
                f"{_md_escape(chain.get('chain_scope'))} | "
                f"{_md_escape(chain.get('claim_status'))} | "
                f"{_md_escape(chain.get('witness_status'))} | "
                f"{_md_escape(chain.get('component_count'))} | "
                f"{_md_escape(chain.get('evidence_completeness'))} | "
                f"{_md_escape(', '.join(_list(chain.get('missing_required_families'))))} |"
            )
    lines.append("")
    lines.append("## Failure, unresolved and missing-evidence boundaries")
    lines.append("")
    for boundary in review.get("boundaries", []):
        lines.append(
            f"- **{_md_escape(boundary.get('boundary_name'))}**: "
            f"{_md_escape(boundary.get('classification'))}"
        )
        for missing in _list(boundary.get("missing_proof")):
            lines.append(f"  - missing: {_md_escape(missing)}")
        for negative in _list(boundary.get("negative_evidence")):
            lines.append(f"  - negative: {_md_escape(negative)}")
        for redirect in _list(boundary.get("redirect_evidence")):
            lines.append(f"  - redirect: {_md_escape(redirect)}")
        for challenge in _list(boundary.get("challenge_evidence")):
            lines.append(f"  - challenge: {_md_escape(challenge)}")
        for unknown in _list(boundary.get("unknown_result_evidence")):
            lines.append(f"  - unknown result: {_md_escape(unknown)}")
        for unresolved in _list(boundary.get("unresolved_outcome")):
            lines.append(f"  - unresolved: {_md_escape(unresolved)}")
    lines.append("")
    lines.append("## Unsupported conclusions")
    lines.append("")
    for item in review.get("not_confirmed", []):
        lines.append(f"- {_md_escape(item)}")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# Pack assembly and atomic publication
# ---------------------------------------------------------------------------


def build_review_pack(
    sources: dict[str, Any],
    *,
    overall_execution_status: str | None = None,
    media_status: str | None = None,
) -> dict[str, str]:
    """Build every review-pack file as a filename -> text mapping."""
    navigation = build_navigation(sources)
    evidence_index = build_evidence_index(sources, navigation)
    registration_review = build_registration_review(sources, navigation)
    call_review = build_call_review(sources, navigation)
    media_review = build_media_review(sources, navigation)
    rx_review = build_rx_review(sources, navigation)
    gx_review = build_gx_review(sources, navigation)
    cross_layer_review = build_cross_layer_review(sources)
    unresolved_review = build_unresolved_review(
        sources, navigation, registration_review, call_review, media_review, rx_review
    )
    manifest = build_manifest(
        sources,
        evidence_index,
        registration_review,
        call_review,
        media_review,
        unresolved_review,
        overall_execution_status=overall_execution_status,
        media_status=media_status,
        rx_review=rx_review,
        gx_review=gx_review,
        cross_layer_review=cross_layer_review,
    )
    files = {
        "index.md": render_index_markdown(
            manifest,
            registration_review,
            call_review,
            media_review,
            unresolved_review,
            rx_review,
            gx_review,
            cross_layer_review,
        ),
        "manifest.json": json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        "evidence-index.json": json.dumps(evidence_index, indent=2, sort_keys=True) + "\n",
        "signaling-timeline.md": render_timeline_markdown(sources, navigation),
        "registration-review.md": render_registration_markdown(registration_review),
        "call-review.md": render_call_markdown(call_review),
        "media-review.md": render_media_markdown(media_review, rx_review),
        "rx-review.md": render_rx_markdown(rx_review),
        "unresolved-evidence.md": render_unresolved_markdown(unresolved_review),
    }
    if gx_review.get("status") != "NOT_OBSERVED":
        files["gx-review.md"] = render_gx_markdown(gx_review)
    if cross_layer_review.get("status") != "NOT_OBSERVED":
        files["ims-epc-correlation-review.md"] = render_cross_layer_markdown(
            cross_layer_review
        )
    return files


def review_pack_summary(files: dict[str, str]) -> dict[str, Any]:
    """Return the bounded review summary published inside analysis.json/report.txt."""
    manifest = json.loads(files["manifest.json"])
    evidence_index = json.loads(files["evidence-index.json"])
    return {
        "generated": True,
        "review_name": manifest["review_name"],
        "review_version": manifest["review_version"],
        "directory": "ims-review",
        "file_count": len(files),
        "review_complete": manifest["review_complete"],
        "capture_sha256": manifest["capture"]["sha256"],
        "collections": manifest["collections"],
        "entry_count": evidence_index["entry_count"],
        "resolved_entry_count": evidence_index["resolved_entry_count"],
        "unresolved_entry_count": evidence_index["unresolved_entry_count"],
        "cross_capture_entry_count": evidence_index["cross_capture_entry_count"],
        "artifact_hashes": manifest["artifact_hashes"],
        "rx_evidence": manifest.get("rx_evidence"),
        "gx_evidence": manifest.get("gx_evidence"),
        "cross_layer_evidence": manifest.get("cross_layer_evidence"),
    }


def write_review_pack(
    output_dir: Path,
    files: dict[str, str],
    *,
    force: bool = False,
) -> Path:
    """Publish the review pack atomically under ``output_dir``.

    The pack is staged in a sibling temporary directory and renamed into place.
    An existing destination is never replaced without ``force``.
    """
    output_dir = Path(output_dir)
    parent = output_dir.parent
    if not parent.is_dir():
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise ReviewError(
                "OUTPUT_PARENT_MISSING", "the output parent directory could not be created", 7
            ) from exc
    for name in files:
        if "/" in name or "\\" in name or name in {".", ".."}:
            raise ReviewError("UNSAFE_OUTPUT_NAME", "review filenames must be plain basenames", 7)
    if output_dir.exists() and not force:
        raise ReviewError(
            "OUTPUT_EXISTS",
            "the review pack destination already exists; pass --force to replace it",
            7,
        )
    staging = Path(tempfile.mkdtemp(prefix=".ims-review-", dir=str(parent)))
    try:
        for name, content in files.items():
            (staging / name).write_text(content, encoding="utf-8")
        if output_dir.exists():
            shutil.rmtree(output_dir)
        staging.replace(output_dir)
    except OSError as exc:
        shutil.rmtree(staging, ignore_errors=True)
        raise ReviewError("OUTPUT_ERROR", f"could not publish the review pack: {exc}", 7) from exc
    return output_dir