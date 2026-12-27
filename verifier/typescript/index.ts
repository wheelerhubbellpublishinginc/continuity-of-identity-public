// MIT-licensed zero-dependency offline Ed25519 Standing Mark verifier (Spec v1.3)
import { createPublicKey, verify } from "node:crypto";

export const CANONICAL_X402_MANIFEST = "https://standing.wheelerhubbellpublishing.com/.well-known/x402.json";
export const CANONICAL_ISSUE_URL = "https://standing.wheelerhubbellpublishing.com/v1/marks/issue";
export const CANONICAL_PUBLIC_KEY_URL = "https://standing.wheelerhubbellpublishing.com/v1/public-key";

export interface StandingMark {
  standing_mark_version: "1.0";
  standing_mark_id: string;
  issuer_did: string;
  encounter_id: string;
  status: "ACTIVE_VERIFIED" | "BOUNDED_HOLD_PENDING";
  issued_at: string;
  expires_at: string;
  execution_plane: string;
  value_plane: string;
  authorized_scope: string;
  warrant_issuer_public_key_hex?: string;
  source_commitments: string[];
  hold_terms?: { hold_id: string; t_sla_expires_at: string; on_expiry_action: string };
  signature_alg: "Ed25519";
  signature_hex: string;
}

export interface VerificationResult {
  valid: boolean;
  code: string;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function sortDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortDeep);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortDeep((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

function canonicalPayloadBytes(mark: StandingMark): Buffer {
  const copy: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(mark)) {
    if (key !== "signature_hex") copy[key] = val;
  }
  return Buffer.from(JSON.stringify(sortDeep(copy)), "utf8");
}

export function verifyStandingMark(
  mark: StandingMark,
  issuerPublicKeyHex: string,
  expectedExecutionPlane: string,
  expectedScope: string,
  nowIso: string = new Date().toISOString(),
  revokedMarkIds: Iterable<string> = []
): VerificationResult {
  const revoked = new Set(revokedMarkIds);
  const nowMs = Date.parse(nowIso);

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
    if (!verify(null, canonicalPayloadBytes(mark), pubKey, sigBytes)) {
      return { valid: false, code: "INVALID_SIGNATURE" };
    }
  } catch {
    return { valid: false, code: "INVALID_SIGNATURE" };
  }

  if (revoked.has(mark.standing_mark_id)) return { valid: false, code: "REVOKED_OR_SUPERSEDED" };
  if (mark.status === "BOUNDED_HOLD_PENDING") {
    const tSla = mark.hold_terms?.t_sla_expires_at;
    if (!tSla) return { valid: false, code: "INVALID_HOLD_TERMS" };
    if (nowMs >= Date.parse(tSla)) return { valid: false, code: "HOLD_T_SLA_EXPIRED" };
  }
  if (nowMs >= Date.parse(mark.expires_at)) return { valid: false, code: "EXPIRED_T_WIN" };
  if (mark.execution_plane !== expectedExecutionPlane) return { valid: false, code: "PLANE_MISMATCH" };
  if (mark.authorized_scope !== expectedScope) return { valid: false, code: "SCOPE_MISMATCH" };
  if (!mark.source_commitments?.length || mark.source_commitments.some((c) => c.length !== 64)) {
    return { valid: false, code: "INVALID_COMMITMENTS" };
  }
  if (expectedWarrantIssuerPublicKeyHex != null && String(mark.warrant_issuer_public_key_hex || "").toLowerCase() !== String(expectedWarrantIssuerPublicKeyHex).toLowerCase()) {
    return { valid: false, code: "WARRANT_ISSUER_MISMATCH" };
  }
  return mark.status === "BOUNDED_HOLD_PENDING"
    ? { valid: true, code: "BOUNDED_HOLD_PENDING" }
    : { valid: true, code: "VALID" };
}

export function standingMarkRequiredChallenge(scope: string, executionPlane: string) {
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
