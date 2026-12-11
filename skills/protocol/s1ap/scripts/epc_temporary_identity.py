"""Capture-scoped keyed projection of EPC temporary identities.

A temporary identity such as S-TMSI or M-TMSI is a privacy-sensitive subscriber
pseudonym. This helper derives a deterministic, capture-scoped reference instead
of publishing the raw value:

* the keyed reference is an HMAC-SHA-256 over a canonical, domain-separated
  message;
* the message binds the identity type, the capture SHA-256, the allocation scope
  and fixed-width big-endian identity bytes, so different identity types and
  different captures never collide by concatenation;
* without a local key or without a capture identity no reference is produced;
  there is no unkeyed fallback.

The helper is duplicated on purpose so each Protocol Skill stays standalone when
the other Skills are not installed.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from pathlib import Path
from typing import Any

CANONICALIZATION = "corenet-epc-temporary-identity:v1"
DOMAIN_SEPARATOR = b"corenet-epc-temporary-identity:v1"
REFERENCE_PREFIX = "corenet-epc-tid:v1:"
KEY_DOMAIN = "capture_scoped_hmac_sha256"

STATUS_PROJECTED = "PROJECTED"
STATUS_PARTIAL = "PARTIAL_IDENTITY"
STATUS_NOT_OBSERVED = "NOT_OBSERVED"
STATUS_KEY_UNAVAILABLE = "KEY_UNAVAILABLE"
STATUS_UNSUPPORTED_FIELD = "UNSUPPORTED_FIELD"
STATUS_INVALID_ENCODING = "INVALID_ENCODING"
STATUS_CONFLICTING = "CONFLICTING_IDENTITY"
STATUS_SCOPE_UNRESOLVED = "ALLOCATION_SCOPE_UNRESOLVED"

COMPLETENESS_NONE = "NONE"
COMPLETENESS_PARTIAL = "PARTIAL"
COMPLETENESS_COMPLETE = "COMPLETE"

IDENTITY_WIDTHS = {"S-TMSI": 5, "M-TMSI": 4, "GUTI": 10}

_SHA256 = re.compile(r"[0-9a-f]{64}")
_PLMN = re.compile(r"[0-9a-fA-F]{5,6}")


class IdentityProjectionError(ValueError):
    """Raised when projection material itself is malformed."""


def load_identity_key(path: Path) -> bytes:
    """Load an owner-only 32-byte key, mirroring the endpoint-key policy."""
    try:
        file_stat = path.stat()
        key = path.read_bytes()
    except OSError:
        raise IdentityProjectionError("identity key file is missing or unreadable") from None
    if not path.is_file():
        raise IdentityProjectionError("identity key path is not a regular file")
    if os.name == "posix" and file_stat.st_mode & 0o077:
        raise IdentityProjectionError("identity key file must be owner-only (0600)")
    if len(key) != 32:
        raise IdentityProjectionError("identity key file must contain exactly 32 bytes")
    return key


def capture_sha256(path: Path) -> str:
    """SHA-256 of a capture container; used only as a projection scope."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _scope_component(value: Any, name: str, maximum: int | None = None) -> tuple[int | None, bool]:
    """Return (value, invalid) for an integer scope component."""
    if value is None:
        return None, False
    if isinstance(value, bool):
        return None, True
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None, True
    if parsed < 0 or (maximum is not None and parsed > maximum):
        return None, True
    return parsed, False


def normalize_allocation_scope(
    *,
    plmn_identity: Any = None,
    mme_group_id: Any = None,
    mme_code: Any = None,
) -> dict[str, Any]:
    """Normalize the allocation scope and report which components are missing."""
    scope: dict[str, Any] = {
        "plmn_identity": None,
        "mme_group_id": None,
        "mme_code": None,
        "scope_status": "UNRESOLVED",
        "missing_components": [],
        "invalid_components": [],
    }
    plmn = str(plmn_identity).strip() if plmn_identity is not None else ""
    if plmn:
        compact = plmn.replace(":", "").replace("-", "").lower()
        if _PLMN.fullmatch(compact):
            scope["plmn_identity"] = compact
        else:
            scope["invalid_components"].append("plmn_identity")
    group, group_invalid = _scope_component(mme_group_id, "mme_group_id", 65535)
    code, code_invalid = _scope_component(mme_code, "mme_code", 255)
    if group_invalid:
        scope["invalid_components"].append("mme_group_id")
    if code_invalid:
        scope["invalid_components"].append("mme_code")
    scope["mme_group_id"] = group
    scope["mme_code"] = code
    for name in ("plmn_identity", "mme_group_id", "mme_code"):
        if scope[name] is None and name not in scope["invalid_components"]:
            scope["missing_components"].append(name)
    if scope["invalid_components"]:
        scope["scope_status"] = "INVALID_COMPONENT"
    elif scope["plmn_identity"] and scope["mme_code"] is not None:
        scope["scope_status"] = "PLMN_AND_MME_CODE_OBSERVED"
    elif scope["mme_code"] is not None:
        scope["scope_status"] = "MME_CODE_ONLY"
    elif scope["plmn_identity"]:
        scope["scope_status"] = "PLMN_ONLY"
    return scope


def _scope_is_complete(identity_type: str, scope: dict[str, Any]) -> bool:
    if scope.get("scope_status") == "INVALID_COMPONENT":
        return False
    if identity_type == "GUTI":
        return bool(
            scope.get("plmn_identity")
            and scope.get("mme_group_id") is not None
            and scope.get("mme_code") is not None
        )
    return bool(scope.get("plmn_identity") and scope.get("mme_code") is not None)


def _scope_canonical(scope: dict[str, Any]) -> str:
    plmn = scope.get("plmn_identity") or "-"
    group = scope.get("mme_group_id")
    code = scope.get("mme_code")
    return f"{plmn}|g{group if group is not None else '-'}|m{code if code is not None else '-'}"


def project_temporary_identity(
    *,
    identity_type: str,
    identifier: bytes | None,
    capture_sha256_value: str | None,
    key: bytes | None,
    allocation_scope: dict[str, Any] | None = None,
    conflict: bool = False,
) -> dict[str, Any]:
    """Project one temporary identity into a bounded evidence object.

    The returned object never contains the raw identity value. ``identifier``
    must already be the canonical fixed-width big-endian byte string.
    """
    scope = allocation_scope or normalize_allocation_scope()
    status = STATUS_NOT_OBSERVED
    basis = "identity_not_observed"
    completeness = COMPLETENESS_NONE
    reference: str | None = None
    limitations: list[str] = []

    width = IDENTITY_WIDTHS.get(identity_type)
    capture_ok = isinstance(capture_sha256_value, str) and bool(_SHA256.fullmatch(capture_sha256_value))

    if conflict:
        status, basis = STATUS_CONFLICTING, "conflicting_identity_values_on_one_observation"
        limitations.append(
            "several incompatible temporary identity values were decoded for one observation; "
            "no reference is published"
        )
    elif width is None:
        status, basis = STATUS_UNSUPPORTED_FIELD, "unsupported_identity_type"
    elif identifier is None:
        status, basis = STATUS_NOT_OBSERVED, "identity_not_observed"
    elif not isinstance(identifier, (bytes, bytearray)) or len(identifier) != width:
        status, basis = STATUS_INVALID_ENCODING, "identity_width_mismatch"
    elif scope.get("scope_status") == "INVALID_COMPONENT":
        status, basis = STATUS_SCOPE_UNRESOLVED, "allocation_scope_component_invalid"
        limitations.append(
            "an allocation-scope component was present but invalid; the identity is not projected"
        )
    else:
        complete = _scope_is_complete(identity_type, scope)
        completeness = COMPLETENESS_COMPLETE if complete else COMPLETENESS_PARTIAL
        if not capture_ok:
            status, basis = STATUS_NOT_OBSERVED, "capture_identity_unavailable"
            limitations.append(
                "no capture SHA-256 was supplied, so the identity cannot be capture-scoped"
            )
        elif key is None:
            status, basis = STATUS_KEY_UNAVAILABLE, "identity_key_unavailable"
            limitations.append(
                "no local identity key was supplied; no unkeyed projection is produced"
            )
        elif not complete:
            status, basis = STATUS_PARTIAL, "allocation_scope_incomplete"
            missing = ", ".join(scope.get("missing_components") or []) or "unknown"
            limitations.append(
                f"the allocation scope is incomplete ({missing}); value equality would not establish "
                "subscriber identity"
            )
        else:
            reference = _reference(identity_type, bytes(identifier), capture_sha256_value, scope, key)
            status, basis = STATUS_PROJECTED, "keyed_capture_scoped_projection"

    if identity_type == "S-TMSI" and scope.get("mme_group_id") is None:
        limitations.append(
            "the MME group identity is not carried by the observed field; S-TMSI uniqueness across "
            "MME groups is not proven by this projection alone"
        )
    if identity_type == "M-TMSI":
        limitations.append(
            "an M-TMSI is scoped to one MME and is never a globally unique subscriber identity"
        )

    return {
        "identity_type": identity_type,
        "status": status,
        "status_basis": basis,
        "completeness": completeness,
        "reference": reference,
        "canonicalization": CANONICALIZATION,
        "key_domain": KEY_DOMAIN,
        "capture_sha256": capture_sha256_value if capture_ok else None,
        "allocation_scope": scope,
        "raw_identity_published": False,
        "limitations": limitations,
    }


def _reference(
    identity_type: str,
    identifier: bytes,
    capture_sha256_value: str,
    scope: dict[str, Any],
    key: bytes,
) -> str:
    message = b"\x00".join(
        (
            DOMAIN_SEPARATOR,
            identity_type.encode("ascii"),
            bytes.fromhex(capture_sha256_value),
            _scope_canonical(scope).encode("ascii"),
            identifier,
        )
    )
    digest = hmac.new(key, message, hashlib.sha256).hexdigest()
    return REFERENCE_PREFIX + digest[:32]
