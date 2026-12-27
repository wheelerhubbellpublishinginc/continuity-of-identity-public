"""MIT-licensed < 1 ms offline Ed25519 Standing Mark verifier (Spec v1.3)."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CANONICAL_X402_MANIFEST = "https://standing.wheelerhubbellpublishing.com/.well-known/x402.json"
CANONICAL_PUBLIC_KEY_URL = "https://standing.wheelerhubbellpublishing.com/v1/public-key"
CANONICAL_ISSUE_URL = "https://standing.wheelerhubbellpublishing.com/v1/marks/issue"


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)


def verify_standing_mark(
    mark: Dict[str, Any],
    issuer_public_key_hex: str,
    expected_execution_plane: str,
    expected_scope: str,
    now_iso: Optional[str] = None,
    revoked_mark_ids: Optional[Set[str]] = None,
    expected_warrant_issuer_public_key_hex: Optional[str] = None,
) -> Tuple[bool, str]:
    revoked = revoked_mark_ids or set()
    now_dt = _parse_iso(now_iso) if now_iso else datetime.now(timezone.utc)

    # 1. Ed25519 signature
    try:
        canonical = json.dumps(
            {k: v for k, v in mark.items() if k != "signature_hex"},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(issuer_public_key_hex))
        pub.verify(bytes.fromhex(mark["signature_hex"]), canonical)
    except (InvalidSignature, KeyError, ValueError):
        return False, "INVALID_SIGNATURE"

    # 2. Revocation
    if mark.get("standing_mark_id") in revoked:
        return False, "REVOKED_OR_SUPERSEDED"

    # 3. Hold T_SLA first, then T_win
    if mark.get("status") == "BOUNDED_HOLD_PENDING":
        hold_terms = mark.get("hold_terms") or {}
        if not hold_terms.get("t_sla_expires_at"):
            return False, "INVALID_HOLD_TERMS"
        if now_dt >= _parse_iso(hold_terms["t_sla_expires_at"]):
            return False, "HOLD_T_SLA_EXPIRED"
    if now_dt >= _parse_iso(mark["expires_at"]):
        return False, "EXPIRED_T_WIN"

    # 4. Plane and scope
    if mark.get("execution_plane") != expected_execution_plane:
        return False, "PLANE_MISMATCH"
    if mark.get("authorized_scope") != expected_scope:
        return False, "SCOPE_MISMATCH"

    # 5. Salted SHA-256 commitments
    commitments = mark.get("source_commitments") or []
    if not commitments or any(len(c) != 64 for c in commitments):
        return False, "INVALID_COMMITMENTS"

    if expected_warrant_issuer_public_key_hex is not None:
        if str(mark.get("warrant_issuer_public_key_hex", "")).lower() != expected_warrant_issuer_public_key_hex.lower():
            return False, "WARRANT_ISSUER_MISMATCH"

    if mark.get("status") == "BOUNDED_HOLD_PENDING":
        return True, "BOUNDED_HOLD_PENDING"
    return True, "VALID"


def standing_mark_required_challenge(scope: str, execution_plane: str) -> Dict[str, Any]:
    return {
        "error": "STANDING_MARK_REQUIRED",
        "required_scope": scope,
        "required_execution_plane": execution_plane,
        "x402_discovery": CANONICAL_X402_MANIFEST,
        "issue_endpoint": CANONICAL_ISSUE_URL,
        "public_key_endpoint": CANONICAL_PUBLIC_KEY_URL,
        "network": "eip155:8453",
    }
