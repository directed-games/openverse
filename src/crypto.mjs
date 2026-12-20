/**
 * Post-Quantum Cryptography Layer for OGFL v2.0.0 (Zero Elliptic Curves, Zero External Dependencies).
 *
 * Uses native Node.js (OpenSSL 3.5+) NIST standardized PQC signature schemes:
 *   - Default: `ml-dsa-65` (NIST FIPS 204 CRYSTALS-Dilithium, Security Level 3 ~ AES-192)
 *   - High-security lattice: `ml-dsa-87` (NIST FIPS 204, Security Level 5 ~ AES-256)
 *   - Compact lattice: `ml-dsa-44` (NIST FIPS 204, Security Level 2)
 *   - Pure hash-based (zero lattices, zero curves): `slh-dsa-sha2-128s`, `slh-dsa-sha2-128f`, `slh-dsa-shake-128f` (NIST FIPS 205 SPHINCS+)
 *
 * All elliptic-curve algorithms (Ed25519, ECDSA, secp256k1, P-256) are strictly rejected.
 *
 * Self-Certifying Compact PQC Identifiers (SHA3-256 fingerprint of SPKI DER public key):
 *   playerDid = "did:ogfl:pqc1:<alg>:<base64url(SHA3-256(spkiDer))>"
 *   serverId  = "srv:ogfl:pqc1:<alg>:<base64url(SHA3-256(spkiDer))>"
 */

import crypto from "node:crypto";

export const PROTOCOL_VERSION = "2.0.0-pqc";
export const PLAYER_DID_PREFIX = "did:ogfl:pqc1:";
export const SERVER_ID_PREFIX = "srv:ogfl:pqc1:";
export const DEFAULT_PQC_ALGORITHM = "ml-dsa-65";

export const ALLOWED_PQC_ALGORITHMS = new Set([
  "ml-dsa-44",
  "ml-dsa-65",
  "ml-dsa-87",
  "slh-dsa-sha2-128s",
  "slh-dsa-sha2-128f",
  "slh-dsa-shake-128f",
]);

export function toBase64Url(buf) {
  return Buffer.from(buf)
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function fromBase64Url(str) {
  if (typeof str !== "string" || str.length === 0) {
    throw new Error("Invalid base64url string");
  }
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  return Buffer.from(padded, "base64");
}

export function sha3_256Buf(input) {
  return crypto.createHash("sha3-256").update(input).digest();
}

export function sha3_256Hex(input) {
  return crypto.createHash("sha3-256").update(input, "utf8").digest("hex");
}

export function assertAllowedPqcAlgorithm(algorithm) {
  if (!ALLOWED_PQC_ALGORITHMS.has(algorithm)) {
    throw new Error(
      `Unsupported or forbidden algorithm '${algorithm}'. Elliptic-curve algorithms are disabled; use one of: ${[
        ...ALLOWED_PQC_ALGORITHMS,
      ].join(", ")}`
    );
  }
}

export function deriveIdentityId(prefix, algorithm, publicKeySpkiDer) {
  assertAllowedPqcAlgorithm(algorithm);
  const fp = toBase64Url(sha3_256Buf(publicKeySpkiDer));
  return `${prefix}${algorithm}:${fp}`;
}

/**
 * Parses a PQC self-certifying DID / Server ID:
 *   "did:ogfl:pqc1:<alg>:<43-char-sha3-256-b64url>"
 */
export function parsePqcIdentityId(identityId, expectedPrefix) {
  if (typeof identityId !== "string" || !identityId.startsWith(expectedPrefix)) {
    return null;
  }
  const rest = identityId.slice(expectedPrefix.length);
  const colonIdx = rest.indexOf(":");
  if (colonIdx <= 0) return null;
  const algorithm = rest.slice(0, colonIdx);
  const fingerprint = rest.slice(colonIdx + 1);
  if (!ALLOWED_PQC_ALGORITHMS.has(algorithm)) return null;
  if (!/^[A-Za-z0-9_-]{43}$/.test(fingerprint)) return null;
  return { prefix: expectedPrefix, algorithm, fingerprint };
}

/**
 * Generates a NIST Post-Quantum keypair (default: FIPS 204 ml-dsa-65).
 */
export function generatePqcKeypair(
  prefix = PLAYER_DID_PREFIX,
  algorithm = DEFAULT_PQC_ALGORITHM
) {
  assertAllowedPqcAlgorithm(algorithm);
  const { publicKey, privateKey } = crypto.generateKeyPairSync(algorithm);
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const id = deriveIdentityId(prefix, algorithm, spkiDer);

  return {
    id,
    algorithm,
    publicKeySpkiB64Url: toBase64Url(spkiDer),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
  };
}

/**
 * Verifies that a supplied SPKI public key matches the self-certifying PQC DID/ServerId
 * AND that its OpenSSL asymmetricKeyType is an allowed NIST PQC algorithm (zero ECC).
 */
export function verifyPublicKeyMatchesIdentity(identityId, expectedPrefix, publicKeySpkiB64Url) {
  const parsed = parsePqcIdentityId(identityId, expectedPrefix);
  if (!parsed) return null;
  if (typeof publicKeySpkiB64Url !== "string" || publicKeySpkiB64Url.length < 40) {
    return null;
  }
  try {
    const spkiDer = fromBase64Url(publicKeySpkiB64Url);
    const derivedId = deriveIdentityId(expectedPrefix, parsed.algorithm, spkiDer);
    if (derivedId !== identityId) {
      return null;
    }
    const pubKeyObj = crypto.createPublicKey({ key: spkiDer, format: "der", type: "spki" });
    if (pubKeyObj.asymmetricKeyType !== parsed.algorithm) {
      return null;
    }
    return pubKeyObj;
  } catch {
    return null;
  }
}

export function signPqcMessage(messageUtf8, privateKeyPem) {
  const sig = crypto.sign(null, Buffer.from(messageUtf8, "utf8"), privateKeyPem);
  return toBase64Url(sig);
}

export function verifyPqcSignature(
  identityId,
  expectedPrefix,
  publicKeySpkiB64Url,
  messageUtf8,
  signatureB64Url
) {
  if (typeof signatureB64Url !== "string" || signatureB64Url.length < 64) {
    return false;
  }
  const pubKeyObj = verifyPublicKeyMatchesIdentity(identityId, expectedPrefix, publicKeySpkiB64Url);
  if (!pubKeyObj) return false;
  try {
    const sigBuf = fromBase64Url(signatureB64Url);
    return crypto.verify(null, Buffer.from(messageUtf8, "utf8"), pubKeyObj, sigBuf);
  } catch {
    return false;
  }
}

/**
 * Deterministic canonical JSON serialization (recursively sorted object keys).
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((v) => canonicalJson(v)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (let i = 0; i < keys.length; i++) {
    const k = keys[i];
    if (value[k] === undefined) continue;
    pairs.push(JSON.stringify(k) + ":" + canonicalJson(value[k]));
  }
  return "{" + pairs.join(",") + "}";
}

export function computeEntryBody(entry) {
  return {
    playerDid: entry.playerDid,
    seq: entry.seq,
    prevHash: entry.prevHash,
    timestampMs: entry.timestampMs,
    entryType: entry.entryType,
    issuerServerId: entry.issuerServerId ?? null,
    payload: entry.payload,
  };
}

export function computeEntryId(entry) {
  return sha3_256Hex("OGFL_PQC_ENTRY_V2\n" + canonicalJson(computeEntryBody(entry)));
}

export function buildAuthChallengeMessage(gameId, challengeId, nonce, expiresAtMs) {
  return `OGFL_PQC_AUTH_V2\n${gameId}\n${challengeId}\n${nonce}\n${expiresAtMs}`;
}

export function buildEntrySigningMessage(entryId) {
  return `OGFL_PQC_SIGN_ENTRY_V2\n${entryId}`;
}

export function buildExportConsentMessage({
  playerDid,
  assetId,
  fromGameId,
  toGameId,
  lockNonce,
  expiresAtMs,
}) {
  return `OGFL_PQC_EXPORT_CONSENT_V2\n${playerDid}\n${assetId}\n${fromGameId}\n${toGameId}\n${lockNonce}\n${expiresAtMs}`;
}
