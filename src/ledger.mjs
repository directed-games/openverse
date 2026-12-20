/**
 * OGFL v2.0.0 Post-Quantum Per-Account Hash-Chained Ledger, Anti-Double-Spend Asset Engine,
 * Self-Certifying PQC Key Cache, Opt-In Web-of-Trust Policy & Durable Append-Only WAL Storage.
 */

import fs from "node:fs";
import path from "node:path";
import {
  PLAYER_DID_PREFIX,
  SERVER_ID_PREFIX,
  buildEntrySigningMessage,
  buildExportConsentMessage,
  computeEntryId,
  parsePqcIdentityId,
  signPqcMessage,
  verifyPqcSignature,
  verifyPublicKeyMatchesIdentity,
} from "./crypto.mjs";

export const VALID_ENTRY_TYPES = new Set([
  "PROFILE_UPDATE",
  "ACHIEVEMENT_ATTEST",
  "ASSET_MINT",
  "ASSET_LOCK_EXPORT",
  "ASSET_CLAIM_IMPORT",
  "ASSET_UNLOCK_CANCEL",
]);

export class LedgerError extends Error {
  constructor(code, message, statusCode = 400) {
    super(message);
    this.code = code;
    this.statusCode = statusCode;
  }
}

export class FederationLedger {
  constructor({
    serverId,
    serverPublicKeySpkiB64Url,
    serverPrivateKeyPem,
    gameId,
    walPath,
    trustPolicy = {},
  }) {
    if (!verifyPublicKeyMatchesIdentity(serverId, SERVER_ID_PREFIX, serverPublicKeySpkiB64Url)) {
      throw new Error("Node serverId does not cryptographically match serverPublicKeySpkiB64Url (PQC required).");
    }

    this.serverId = serverId;
    this.serverPublicKeySpkiB64Url = serverPublicKeySpkiB64Url;
    this.serverPrivateKeyPem = serverPrivateKeyPem;
    this.gameId = gameId;
    this.walPath = walPath || null;

    // Verified PQC public key cache (bound cryptographically via SHA3-256 fingerprint in DID/ServerId)
    this.knownPublicKeys = new Map();
    this.knownPublicKeys.set(serverId, serverPublicKeySpkiB64Url);

    // Opt-in web-of-trust allowlist
    this.trustPolicy = {
      trustedServers: { ...(trustPolicy.trustedServers || {}) },
    };
    this.trustPolicy.trustedServers[serverId] = {
      gameId,
      displayName: "Self",
      allowAchievements: true,
      allowAssetImport: true,
      allowedAssetClasses: ["*"],
    };

    // Indexes
    this.entriesById = new Map();
    this.entryOrder = [];
    this.chainsByPlayer = new Map();
    this.assets = new Map();
    this.consumedLocks = new Set();
    this.locksById = new Map();
    this.forkAlerts = [];

    if (this.walPath) {
      this._loadWal();
    }
  }

  _loadWal() {
    fs.mkdirSync(path.dirname(this.walPath), { recursive: true });
    if (!fs.existsSync(this.walPath)) return;
    const raw = fs.readFileSync(this.walPath, "utf8");
    const lines = raw.split("\n").filter((l) => l.trim().length > 0);
    for (const line of lines) {
      const entry = JSON.parse(line);
      this.appendVerifiedEntry(entry, { persist: false });
    }
  }

  _persistEntry(entry) {
    if (!this.walPath) return;
    fs.appendFileSync(this.walPath, JSON.stringify(entry) + "\n", { encoding: "utf8", mode: 0o600 });
  }

  registerVerifiedPublicKey(identityId, expectedPrefix, publicKeySpkiB64Url) {
    const pubObj = verifyPublicKeyMatchesIdentity(identityId, expectedPrefix, publicKeySpkiB64Url);
    if (!pubObj) {
      throw new LedgerError(
        "ERR_INVALID_PQC_PUBLIC_KEY",
        "Public key SPKI does not match PQC identity fingerprint or uses a forbidden/ECC algorithm.",
        400
      );
    }
    this.knownPublicKeys.set(identityId, publicKeySpkiB64Url);
    return publicKeySpkiB64Url;
  }

  resolvePublicKey(identityId, expectedPrefix, inlinePublicKey) {
    if (inlinePublicKey) {
      return this.registerVerifiedPublicKey(identityId, expectedPrefix, inlinePublicKey);
    }
    const cached = this.knownPublicKeys.get(identityId);
    if (cached) return cached;
    return null;
  }

  setTrustedServer(partnerServerId, rule) {
    if (!parsePqcIdentityId(partnerServerId, SERVER_ID_PREFIX)) {
      throw new LedgerError(
        "ERR_INVALID_SERVER_ID",
        "Invalid PQC partner serverId format (expected srv:ogfl:pqc1:<alg>:<fp>)."
      );
    }
    if (rule.publicKeySpkiB64Url) {
      this.registerVerifiedPublicKey(partnerServerId, SERVER_ID_PREFIX, rule.publicKeySpkiB64Url);
    }
    this.trustPolicy.trustedServers[partnerServerId] = {
      gameId: String(rule.gameId || "unknown"),
      displayName: String(rule.displayName || partnerServerId.slice(0, 28)),
      allowAchievements: Boolean(rule.allowAchievements ?? true),
      allowAssetImport: Boolean(rule.allowAssetImport ?? false),
      allowedAssetClasses: Array.isArray(rule.allowedAssetClasses) ? rule.allowedAssetClasses : [],
    };
    return this.trustPolicy.trustedServers[partnerServerId];
  }

  isServerTrustedForAchievement(issuerServerId) {
    const rule = this.trustPolicy.trustedServers[issuerServerId];
    return Boolean(rule && rule.allowAchievements);
  }

  isServerTrustedForAssetImport(issuerServerId, assetClass) {
    const rule = this.trustPolicy.trustedServers[issuerServerId];
    if (!rule || !rule.allowAssetImport) return false;
    if (rule.allowedAssetClasses.includes("*")) return true;
    return rule.allowedAssetClasses.includes(assetClass);
  }

  getPlayerHead(playerDid) {
    const chain = this.chainsByPlayer.get(playerDid);
    if (!chain || chain.length === 0) {
      return { seq: 0, hash: "GENESIS" };
    }
    const last = chain[chain.length - 1];
    return { seq: last.seq, hash: last.entryId };
  }

  /**
   * Cryptographically verifies (SHA3-256 + NIST PQC ML-DSA/SLH-DSA) and appends a ledger entry.
   */
  appendVerifiedEntry(entry, { persist = true } = {}) {
    if (!entry || typeof entry !== "object") {
      throw new LedgerError("ERR_INVALID_ENTRY", "Entry must be an object.");
    }
    if (this.entriesById.has(entry.entryId)) {
      return { appended: false, duplicate: true, entry: this.entriesById.get(entry.entryId) };
    }
    if (!VALID_ENTRY_TYPES.has(entry.entryType)) {
      throw new LedgerError("ERR_INVALID_ENTRY_TYPE", `Unsupported entryType: ${entry.entryType}`);
    }
    if (!parsePqcIdentityId(entry.playerDid, PLAYER_DID_PREFIX)) {
      throw new LedgerError(
        "ERR_INVALID_PLAYER_DID",
        "Invalid PQC playerDid (expected did:ogfl:pqc1:<alg>:<fp>; elliptic-curve DIDs rejected)."
      );
    }
    if (!Number.isInteger(entry.seq) || entry.seq < 1) {
      throw new LedgerError("ERR_INVALID_SEQ", "Entry seq must be a positive integer.");
    }
    if (typeof entry.timestampMs !== "number" || !Number.isFinite(entry.timestampMs)) {
      throw new LedgerError("ERR_INVALID_TIMESTAMP", "Entry timestampMs must be finite.");
    }

    // 1. Recompute & verify SHA3-256 content address
    const expectedId = computeEntryId(entry);
    if (entry.entryId !== expectedId) {
      throw new LedgerError("ERR_HASH_MISMATCH", "Entry SHA3-256 entryId does not match canonical body.");
    }

    // 2. Verify chain linkage (prevHash & sequential seq) + fork detection
    const chain = this.chainsByPlayer.get(entry.playerDid) || [];
    if (entry.seq <= chain.length) {
      const existingAtSeq = chain[entry.seq - 1];
      if (existingAtSeq.entryId !== entry.entryId) {
        this.forkAlerts.push({
          detectedAtMs: Date.now(),
          playerDid: entry.playerDid,
          seq: entry.seq,
          existingEntryId: existingAtSeq.entryId,
          conflictingEntryId: entry.entryId,
        });
        throw new LedgerError(
          "ERR_CHAIN_FORK_DETECTED",
          `Equivocation detected for ${entry.playerDid} at seq ${entry.seq}.`,
          409
        );
      }
      return { appended: false, duplicate: true, entry: existingAtSeq };
    }

    if (entry.seq !== chain.length + 1) {
      throw new LedgerError(
        "ERR_MISSING_ANCESTOR",
        `Expected seq ${chain.length + 1} for ${entry.playerDid}, received ${entry.seq}.`,
        409
      );
    }

    const expectedPrev = chain.length === 0 ? "GENESIS" : chain[chain.length - 1].entryId;
    if (entry.prevHash !== expectedPrev) {
      throw new LedgerError("ERR_PREV_HASH_MISMATCH", "Entry prevHash does not match current account tip.", 409);
    }

    // 3. Verify NIST PQC signatures according to entryType rules
    const signMsg = buildEntrySigningMessage(entry.entryId);
    const requiresPlayerEntrySig = entry.entryType === "PROFILE_UPDATE";
    const requiresServerEntrySig = entry.entryType !== "PROFILE_UPDATE";

    if (requiresPlayerEntrySig) {
      const playerPub = this.resolvePublicKey(entry.playerDid, PLAYER_DID_PREFIX, entry.playerPublicKey);
      if (!playerPub) {
        throw new LedgerError("ERR_MISSING_PLAYER_PUBLIC_KEY", "playerPublicKey SPKI is required to verify PQC signature.", 400);
      }
      if (!verifyPqcSignature(entry.playerDid, PLAYER_DID_PREFIX, playerPub, signMsg, entry.playerSignature)) {
        throw new LedgerError("ERR_INVALID_PLAYER_SIGNATURE", "Invalid PQC playerSignature.", 401);
      }
    }

    if (requiresServerEntrySig) {
      if (!entry.issuerServerId || !parsePqcIdentityId(entry.issuerServerId, SERVER_ID_PREFIX)) {
        throw new LedgerError("ERR_INVALID_SERVER_ID", "Server-attested entry requires valid PQC issuerServerId.", 400);
      }
      const srvPub = this.resolvePublicKey(entry.issuerServerId, SERVER_ID_PREFIX, entry.serverPublicKey);
      if (!srvPub) {
        throw new LedgerError("ERR_MISSING_SERVER_PUBLIC_KEY", "serverPublicKey SPKI is required to verify PQC signature.", 400);
      }
      if (!verifyPqcSignature(entry.issuerServerId, SERVER_ID_PREFIX, srvPub, signMsg, entry.serverSignature)) {
        throw new LedgerError("ERR_INVALID_SERVER_SIGNATURE", "Invalid PQC serverSignature.", 401);
      }
    }

    // 4. Enforce Asset State Machine & Double-Spend Prevention invariants
    this._validateAndPreviewAssetTransition(entry);

    // 5. Commit atomically to memory indexes & append-only WAL
    chain.push(entry);
    this.chainsByPlayer.set(entry.playerDid, chain);
    this.entriesById.set(entry.entryId, entry);
    this.entryOrder.push(entry);
    this._applyAssetTransition(entry);

    if (persist) {
      this._persistEntry(entry);
    }

    return { appended: true, duplicate: false, entry };
  }

  _validateAndPreviewAssetTransition(entry) {
    const p = entry.payload || {};

    if (entry.entryType === "ASSET_MINT") {
      if (typeof p.assetId !== "string" || p.assetId.length < 4) {
        throw new LedgerError("ERR_INVALID_ASSET", "ASSET_MINT requires assetId.");
      }
      if (this.assets.has(p.assetId)) {
        throw new LedgerError("ERR_ASSET_ALREADY_EXISTS", `Asset ${p.assetId} already minted.`, 409);
      }
      if (typeof p.assetClass !== "string" || typeof p.originGameId !== "string") {
        throw new LedgerError("ERR_INVALID_ASSET", "ASSET_MINT requires assetClass and originGameId.");
      }
    }

    if (entry.entryType === "ASSET_LOCK_EXPORT") {
      const asset = this.assets.get(p.assetId);
      if (!asset) {
        throw new LedgerError("ERR_ASSET_NOT_FOUND", `Unknown assetId: ${p.assetId}`, 404);
      }
      if (asset.ownerDid !== entry.playerDid) {
        throw new LedgerError("ERR_NOT_ASSET_OWNER", "Player does not own this asset.", 403);
      }
      if (asset.status !== "active") {
        throw new LedgerError(
          "ERR_DOUBLE_SPEND_DETECTED",
          `Asset ${p.assetId} is already locked for transfer (lockEntryId=${asset.activeLockEntryId}).`,
          409
        );
      }
      if (asset.currentGameId !== p.fromGameId) {
        throw new LedgerError(
          "ERR_WRONG_SOURCE_GAME",
          `Asset ${p.assetId} currently resides in ${asset.currentGameId}, not ${p.fromGameId}.`,
          409
        );
      }
      if (asset.currentServerId !== entry.issuerServerId) {
        throw new LedgerError(
          "ERR_UNAUTHORIZED_CUSTODIAN",
          "Only the current custodian game server can lock this asset for export.",
          403
        );
      }
      const playerPub = this.resolvePublicKey(entry.playerDid, PLAYER_DID_PREFIX, entry.playerPublicKey);
      if (!playerPub) {
        throw new LedgerError("ERR_MISSING_PLAYER_PUBLIC_KEY", "playerPublicKey SPKI required for ASSET_LOCK_EXPORT.", 400);
      }
      const consentMsg = buildExportConsentMessage({
        playerDid: entry.playerDid,
        assetId: p.assetId,
        fromGameId: p.fromGameId,
        toGameId: p.toGameId,
        lockNonce: p.lockNonce,
        expiresAtMs: p.expiresAtMs,
      });
      if (!verifyPqcSignature(entry.playerDid, PLAYER_DID_PREFIX, playerPub, consentMsg, entry.playerSignature)) {
        throw new LedgerError(
          "ERR_INVALID_PLAYER_CONSENT",
          "Missing or invalid PQC player consent signature for ASSET_LOCK_EXPORT.",
          401
        );
      }
    }

    if (entry.entryType === "ASSET_CLAIM_IMPORT") {
      const lockId = p.lockEntryId;
      if (this.consumedLocks.has(lockId)) {
        throw new LedgerError(
          "ERR_DOUBLE_SPEND_DETECTED",
          `Transfer lock ${lockId} was already claimed or cancelled.`,
          409
        );
      }
      const lockEntry = this.locksById.get(lockId);
      if (!lockEntry) {
        throw new LedgerError("ERR_LOCK_NOT_FOUND", `Transfer lock ${lockId} not found on ledger.`, 404);
      }
      if (lockEntry.playerDid !== entry.playerDid) {
        throw new LedgerError("ERR_PLAYER_MISMATCH", "Claim playerDid does not match lock playerDid.", 403);
      }
      if (lockEntry.payload.toGameId !== p.targetGameId) {
        throw new LedgerError(
          "ERR_WRONG_TARGET_GAME",
          `Lock ${lockId} is bound to ${lockEntry.payload.toGameId}, not ${p.targetGameId}.`,
          403
        );
      }
      const asset = this.assets.get(lockEntry.payload.assetId);
      if (!asset || asset.status !== "locked" || asset.activeLockEntryId !== lockId) {
        throw new LedgerError("ERR_DOUBLE_SPEND_DETECTED", "Asset is not actively locked by this lockEntryId.", 409);
      }
    }

    if (entry.entryType === "ASSET_UNLOCK_CANCEL") {
      const lockId = p.lockEntryId;
      if (this.consumedLocks.has(lockId)) {
        throw new LedgerError("ERR_LOCK_ALREADY_FINALIZED", `Lock ${lockId} already finalized.`, 409);
      }
      const lockEntry = this.locksById.get(lockId);
      if (!lockEntry) {
        throw new LedgerError("ERR_LOCK_NOT_FOUND", `Transfer lock ${lockId} not found.`, 404);
      }
      if (lockEntry.issuerServerId !== entry.issuerServerId) {
        throw new LedgerError("ERR_UNAUTHORIZED_UNLOCK", "Only source server may cancel an expired lock.", 403);
      }
      if (entry.timestampMs < lockEntry.payload.expiresAtMs) {
        throw new LedgerError("ERR_LOCK_NOT_EXPIRED", "Cannot cancel transfer lock before expiresAtMs.", 409);
      }
    }
  }

  _applyAssetTransition(entry) {
    const p = entry.payload || {};
    if (entry.entryType === "ASSET_MINT") {
      this.assets.set(p.assetId, {
        assetId: p.assetId,
        assetClass: p.assetClass,
        originGameId: p.originGameId,
        originServerId: entry.issuerServerId,
        currentGameId: p.originGameId,
        currentServerId: entry.issuerServerId,
        ownerDid: entry.playerDid,
        metadataHash: p.metadataHash || null,
        metadata: p.metadata || {},
        status: "active",
        activeLockEntryId: null,
        history: [entry.entryId],
      });
    } else if (entry.entryType === "ASSET_LOCK_EXPORT") {
      const asset = this.assets.get(p.assetId);
      asset.status = "locked";
      asset.activeLockEntryId = entry.entryId;
      asset.pendingTargetGameId = p.toGameId;
      asset.lockExpiresAtMs = p.expiresAtMs;
      asset.history.push(entry.entryId);
      this.locksById.set(entry.entryId, entry);
    } else if (entry.entryType === "ASSET_CLAIM_IMPORT") {
      const lockEntry = this.locksById.get(p.lockEntryId);
      const asset = this.assets.get(lockEntry.payload.assetId);
      this.consumedLocks.add(p.lockEntryId);
      asset.status = "active";
      asset.activeLockEntryId = null;
      asset.pendingTargetGameId = null;
      asset.lockExpiresAtMs = null;
      asset.currentGameId = p.targetGameId;
      asset.currentServerId = entry.issuerServerId;
      asset.history.push(entry.entryId);
    } else if (entry.entryType === "ASSET_UNLOCK_CANCEL") {
      const lockEntry = this.locksById.get(p.lockEntryId);
      const asset = this.assets.get(lockEntry.payload.assetId);
      this.consumedLocks.add(p.lockEntryId);
      asset.status = "active";
      asset.activeLockEntryId = null;
      asset.pendingTargetGameId = null;
      asset.lockExpiresAtMs = null;
      asset.history.push(entry.entryId);
    }
  }

  createAndAppendServerEntry({
    playerDid,
    entryType,
    payload,
    playerSignature = undefined,
    playerPublicKey = undefined,
    timestampMs = Date.now(),
  }) {
    const head = this.getPlayerHead(playerDid);
    const draft = {
      playerDid,
      seq: head.seq + 1,
      prevHash: head.hash,
      timestampMs,
      entryType,
      issuerServerId: this.serverId,
      payload,
      playerSignature,
      playerPublicKey,
      serverPublicKey: this.serverPublicKeySpkiB64Url,
    };
    const entryId = computeEntryId(draft);
    const serverSignature = signPqcMessage(buildEntrySigningMessage(entryId), this.serverPrivateKeyPem);
    const fullEntry = { entryId, ...draft, serverSignature };
    return this.appendVerifiedEntry(fullEntry);
  }

  claimAssetImportWithTrustCheck({ playerDid, lockEntryId }) {
    const lockEntry = this.locksById.get(lockEntryId);
    if (!lockEntry) {
      throw new LedgerError("ERR_LOCK_NOT_FOUND", `Lock entry ${lockEntryId} not synced yet.`, 404);
    }
    const asset = this.assets.get(lockEntry.payload.assetId);
    if (!asset) {
      throw new LedgerError("ERR_ASSET_NOT_FOUND", "Asset origin missing.", 404);
    }
    if (!this.isServerTrustedForAssetImport(lockEntry.issuerServerId, asset.assetClass)) {
      throw new LedgerError(
        "ERR_UNTRUSTED_ISSUER",
        `Exporting server ${lockEntry.issuerServerId} is not trusted by ${this.gameId} for assetClass '${asset.assetClass}'.`,
        403
      );
    }
    if (!this.isServerTrustedForAssetImport(asset.originServerId, asset.assetClass)) {
      throw new LedgerError(
        "ERR_UNTRUSTED_ORIGIN",
        `Origin server ${asset.originServerId} is not trusted by ${this.gameId} for assetClass '${asset.assetClass}'.`,
        403
      );
    }
    return this.createAndAppendServerEntry({
      playerDid,
      entryType: "ASSET_CLAIM_IMPORT",
      payload: {
        lockEntryId,
        assetId: asset.assetId,
        targetGameId: this.gameId,
      },
    });
  }

  getAccountView(playerDid) {
    const chain = this.chainsByPlayer.get(playerDid) || [];
    let profile = null;
    const trustedAchievements = [];
    let untrustedAchievements = 0;

    for (const e of chain) {
      if (e.entryType === "PROFILE_UPDATE") {
        profile = {
          ...(profile || {}),
          ...e.payload,
          updatedAtMs: e.timestampMs,
          entryId: e.entryId,
        };
      } else if (e.entryType === "ACHIEVEMENT_ATTEST") {
        if (this.isServerTrustedForAchievement(e.issuerServerId)) {
          trustedAchievements.push({
            entryId: e.entryId,
            issuerServerId: e.issuerServerId,
            gameId: this.trustPolicy.trustedServers[e.issuerServerId]?.gameId || e.payload.gameId,
            achievementId: e.payload.achievementId,
            title: e.payload.title || null,
            earnedAtMs: e.timestampMs,
            metadata: e.payload.metadata || {},
          });
        } else {
          untrustedAchievements += 1;
        }
      }
    }

    const ownedAssets = [];
    for (const asset of this.assets.values()) {
      if (asset.ownerDid === playerDid) {
        ownedAssets.push({
          ...asset,
          trustedByThisNode:
            this.isServerTrustedForAssetImport(asset.originServerId, asset.assetClass) &&
            this.isServerTrustedForAssetImport(asset.currentServerId, asset.assetClass),
        });
      }
    }

    return {
      playerDid,
      chainHeight: chain.length,
      headHash: chain.length > 0 ? chain[chain.length - 1].entryId : "GENESIS",
      profile,
      achievements: trustedAchievements,
      filteredUntrustedAchievements: untrustedAchievements,
      assets: ownedAssets,
    };
  }
}
