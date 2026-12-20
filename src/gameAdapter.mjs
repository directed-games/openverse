/**
 * Backend-Agnostic Game Server Adapter (ogfl-pqc/adapter).
 *
 * Plug into ANY multiplayer game backend (Express, Fastify, Colyseus, Nakama bridge,
 * Socket.io, custom Node/Bun/Deno game server, etc.) in ~5 lines of code.
 */

export class OgflGameAdapter {
  constructor({ nodeUrl, adminToken, timeoutMs = 5000 }) {
    if (!nodeUrl) throw new Error("OgflGameAdapter requires nodeUrl");
    this.nodeUrl = nodeUrl.replace(/\/+$/, "");
    this.adminToken = adminToken || "";
    this.timeoutMs = timeoutMs;
  }

  async _request(method, path, body = null, useAdmin = false) {
    const headers = { "content-type": "application/json" };
    if (useAdmin && this.adminToken) {
      headers["authorization"] = `Bearer ${this.adminToken}`;
    }
    const res = await fetch(`${this.nodeUrl}${path}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const data = await res.json();
    if (!res.ok) {
      const code = data?.error?.code || `HTTP_${res.status}`;
      const msg = data?.error?.message || `OGFL node error (${res.status})`;
      const err = new Error(`${code}: ${msg}`);
      err.code = code;
      err.status = res.status;
      throw err;
    }
    return data;
  }

  getNodeInfo() {
    return this._request("GET", "/v1/node/info");
  }

  /** Step 1 of zero-central-login PQC auth */
  requestLoginChallenge(playerDid) {
    return this._request("POST", "/v1/auth/challenge", { playerDid });
  }

  /** Step 2 of zero-central-login PQC auth (verifies ML-DSA / SLH-DSA signature & burns nonce) */
  verifyLoginResponse({ playerDid, playerPublicKey, challengeId, signature }) {
    return this._request("POST", "/v1/auth/verify", {
      playerDid,
      playerPublicKey,
      challengeId,
      signature,
    });
  }

  /** Fetches portable profile, trusted cross-game achievements, and transferable assets */
  getAccountView(playerDid) {
    return this._request("GET", `/v1/accounts/${encodeURIComponent(playerDid)}`);
  }

  /** Submits a player-signed entry (e.g. PROFILE_UPDATE) and gossips it to peers */
  submitSignedEntry(entry) {
    return this._request("POST", "/v1/entries", { entry }, true);
  }

  /** Attests an achievement earned in this game (signed by this server's PQC key + gossiped) */
  attestAchievement({ playerDid, achievementId, title = null, metadata = {} }) {
    return this._request(
      "POST",
      "/v1/actions/attest-achievement",
      { playerDid, achievementId, title, metadata },
      true
    );
  }

  /** Mints provenance for a unique transferable asset originating in this game */
  mintTransferableAsset({ playerDid, assetId, assetClass, metadataHash = null, metadata = {} }) {
    return this._request(
      "POST",
      "/v1/actions/mint-asset",
      { playerDid, assetId, assetClass, metadataHash, metadata },
      true
    );
  }

  /** Locks a unique asset on this game for transfer to `toGameId` using player's PQC consent proof */
  lockAssetForExport(consent) {
    return this._request("POST", "/v1/actions/lock-export", consent, true);
  }

  /** Claims an incoming locked asset from a trusted partner game (enforces trust policy & double-spend guard) */
  claimImportedAsset({ playerDid, lockEntryId }) {
    return this._request("POST", "/v1/actions/claim-import", { playerDid, lockEntryId }, true);
  }

  /** Cancels an expired unclaimed export lock, returning custody to this source game */
  cancelExpiredExport({ playerDid, lockEntryId }) {
    return this._request("POST", "/v1/actions/unlock-cancel", { playerDid, lockEntryId }, true);
  }

  /** Opt-in Web-of-Trust: add/update a trusted partner game server and peer URL */
  trustPartnerServer({
    serverId,
    publicKeySpkiB64Url,
    gameId,
    displayName,
    allowAchievements = true,
    allowAssetImport = false,
    allowedAssetClasses = [],
    peerUrl,
  }) {
    return this._request(
      "POST",
      "/v1/trust",
      {
        serverId,
        publicKeySpkiB64Url,
        gameId,
        displayName,
        allowAchievements,
        allowAssetImport,
        allowedAssetClasses,
        peerUrl,
      },
      true
    );
  }

  getTrustPolicy() {
    return this._request("GET", "/v1/trust", null, true);
  }
}
