/**
 * Plug-and-Play Player Identity Client SDK (ogfl-pqc/client).
 *
 * Manages a player's self-owned NIST PQC keypair (default ml-dsa-65; optional slh-dsa-*),
 * signs challenge-response logins for ANY participating game (zero central login DB),
 * signs portable profile updates, and signs dual-signature asset export consents.
 */

import crypto from "node:crypto";
import {
  DEFAULT_PQC_ALGORITHM,
  PLAYER_DID_PREFIX,
  buildEntrySigningMessage,
  buildExportConsentMessage,
  computeEntryId,
  generatePqcKeypair,
  signPqcMessage,
} from "./crypto.mjs";

export class OgflPlayerClient {
  constructor(keypair) {
    this.id = keypair.id;
    this.algorithm = keypair.algorithm;
    this.publicKeySpkiB64Url = keypair.publicKeySpkiB64Url;
    this.publicKeyPem = keypair.publicKeyPem;
    this.privateKeyPem = keypair.privateKeyPem;
  }

  /**
   * Creates a brand-new player identity using NIST FIPS 204 ML-DSA or FIPS 205 SLH-DSA.
   * Zero elliptic curves, zero central registration required.
   */
  static create(algorithm = DEFAULT_PQC_ALGORITHM) {
    return new OgflPlayerClient(generatePqcKeypair(PLAYER_DID_PREFIX, algorithm));
  }

  /**
   * Restores a player identity from an encrypted/local serialized keypair JSON.
   */
  static fromJSON(json) {
    const obj = typeof json === "string" ? JSON.parse(json) : json;
    return new OgflPlayerClient(obj);
  }

  toJSON() {
    return {
      id: this.id,
      algorithm: this.algorithm,
      publicKeySpkiB64Url: this.publicKeySpkiB64Url,
      publicKeyPem: this.publicKeyPem,
      privateKeyPem: this.privateKeyPem,
    };
  }

  /**
   * Signs an auth challenge message returned by any game server.
   */
  signAuthChallenge(challenge) {
    const signature = signPqcMessage(challenge.messageToSign, this.privateKeyPem);
    return {
      playerDid: this.id,
      playerPublicKey: this.publicKeySpkiB64Url,
      challengeId: challenge.challengeId,
      signature,
    };
  }

  /**
   * Builds and PQC-signs a portable PROFILE_UPDATE entry (non-PII handle, avatar/cosmetic refs).
   */
  createSignedProfileUpdate({ seq, prevHash, payload, timestampMs = Date.now() }) {
    const draft = {
      playerDid: this.id,
      seq,
      prevHash,
      timestampMs,
      entryType: "PROFILE_UPDATE",
      issuerServerId: null,
      payload,
      playerPublicKey: this.publicKeySpkiB64Url,
    };
    const entryId = computeEntryId(draft);
    const playerSignature = signPqcMessage(buildEntrySigningMessage(entryId), this.privateKeyPem);
    return { entryId, ...draft, playerSignature };
  }

  /**
   * Produces a player-signed export consent proof authorizing `fromGameId` to lock `assetId`
   * exclusively for transfer to `toGameId`.
   */
  createAssetExportConsent({
    assetId,
    fromGameId,
    toGameId,
    ttlMs = 300_000,
    lockNonce = crypto.randomBytes(16).toString("hex"),
  }) {
    const expiresAtMs = Date.now() + ttlMs;
    const msg = buildExportConsentMessage({
      playerDid: this.id,
      assetId,
      fromGameId,
      toGameId,
      lockNonce,
      expiresAtMs,
    });
    const playerSignature = signPqcMessage(msg, this.privateKeyPem);
    return {
      playerDid: this.id,
      playerPublicKey: this.publicKeySpkiB64Url,
      assetId,
      fromGameId,
      toGameId,
      lockNonce,
      expiresAtMs,
      playerSignature,
    };
  }
}
