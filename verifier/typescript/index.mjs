// MIT-licensed zero-dependency offline Ed25519 Standing Mark verifier (Spec v1.3)
import { createPublicKey, verify } from "node:crypto";

export const CANONICAL_X402_MANIFEST = "https://standing.wheelerhubbellpublishing.com/.well-known/x402.json";
export const CANONICAL_ISSUE_URL = "https://standing.wheelerhubbellpublishing.com/v1/marks/issue";
export const CANONICAL_PUBLIC_KEY_URL = "https://standing.wheelerhubbellpublishing.com/v1/public-key";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function sortDeep(value) {
  if (Array.isArray(value)) return value.map(sortDeep);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      out[key] = sortDeep(value[key]);
    }
    return out;
  }
  return value;
}

function canonicalPayloadBytes(mark) {
  const copy = {};
  for (const key of Object.keys(mark)) {
    if (key !== "signature_hex") copy[key] = mark[key];
  }
  return Buffer.from(JSON.stringify(sortDeep(copy)), "utf8");
}

export function verifyStandingMark(
  mark,
  issuerPublicKeyHex,
  expectedExecutionPlane,
  expectedScope,
  nowIso = new Date().toISOString(),
  revokedMarkIds = new Set(),
  expectedWarrantIssuerPublicKeyHex = null
) {
  const revoked = revokedMarkIds instanceof Set ? revokedMarkIds : new Set(revokedMarkIds || []);
  const nowMs = Date.parse(nowIso);

  // 1. Ed25519 signature verification (RFC 8032 / SPKI DER)
  try {
    const rawPub = Buffer.from(issuerPublicKeyHex, "hex");
    if (rawPub.length !== 32) return { valid: false, code: "INVALID_SIGNATURE" };
    const pubKey = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]),
      format: "der",
      type: "spki",
    });
    const sigBytes = Buffer.from(mark.signature_hex || "", "hex");
    if (sigBytes.length !== 64) return { valid: false, code: "INVALID_SIGNATURE" };
    const ok = verify(null, canonicalPayloadBytes(mark), pubKey, sigBytes);
    if (!ok) return { valid: false, code: "INVALID_SIGNATURE" };
  } catch {
    return { valid: false, code: "INVALID_SIGNATURE" };
  }

  // 2. Revocation check
  if (revoked.has(mark.standing_mark_id)) {
    return { valid: false, code: "REVOKED_OR_SUPERSEDED" };
  }

  // 3. Hold T_SLA first (if BOUNDED_HOLD_PENDING), then T_win
  if (mark.status === "BOUNDED_HOLD_PENDING") {
    const tSla = mark.hold_terms && mark.hold_terms.t_sla_expires_at;
    if (!tSla) return { valid: false, code: "INVALID_HOLD_TERMS" };
    if (nowMs >= Date.parse(tSla)) return { valid: false, code: "HOLD_T_SLA_EXPIRED" };
  }
  if (nowMs >= Date.parse(mark.expires_at)) {
    return { valid: false, code: "EXPIRED_T_WIN" };
  }

  // 4. Plane & scope
  if (mark.execution_plane !== expectedExecutionPlane) return { valid: false, code: "PLANE_MISMATCH" };
  if (mark.authorized_scope !== expectedScope) return { valid: false, code: "SCOPE_MISMATCH" };

  // 5. Salted SHA-256 commitments
  const commitments = mark.source_commitments || [];
  if (!commitments.length || commitments.some((c) => typeof c !== "string" || c.length !== 64)) {
    return { valid: false, code: "INVALID_COMMITMENTS" };
  }

  if (expectedWarrantIssuerPublicKeyHex != null && String(mark.warrant_issuer_public_key_hex || "").toLowerCase() !== String(expectedWarrantIssuerPublicKeyHex).toLowerCase()) {
    return { valid: false, code: "WARRANT_ISSUER_MISMATCH" };
  }

  if (mark.status === "BOUNDED_HOLD_PENDING") {
    return { valid: true, code: "BOUNDED_HOLD_PENDING" };
  }
  return { valid: true, code: "VALID" };
}

export function standingMarkRequiredChallenge(scope, executionPlane) {
  return {
    error: "STANDING_MARK_REQUIRED",
    required_scope: scope,
    required_execution_plane: executionPlane,
    x402_discovery: CANONICAL_X402_MANIFEST,
    issue_endpoint: CANONICAL_ISSUE_URL,
    public_key_endpoint: CANONICAL_PUBLIC_KEY_URL,
    network: "eip155:8453",
  };
}
