/**
 * Standalone Lightweight Opt-In OGFL v2.0.0 Post-Quantum Node HTTP Server.
 * Zero external dependencies — native Node.js http & NIST PQC crypto (FIPS 204 ML-DSA / FIPS 205 SLH-DSA).
 */

import crypto from "node:crypto";
import http from "node:http";
import {
  ALLOWED_PQC_ALGORITHMS,
  PLAYER_DID_PREFIX,
  PROTOCOL_VERSION,
  buildAuthChallengeMessage,
  parsePqcIdentityId,
  verifyPqcSignature,
} from "./crypto.mjs";
import { GossipMesh } from "./gossip.mjs";
import { FederationLedger, LedgerError } from "./ledger.mjs";

const MAX_BODY_BYTES = 256 * 1024; // Accommodates ML-DSA & SLH-DSA signatures/keys cleanly
const CHALLENGE_TTL_MS = 60_000;

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(new LedgerError("ERR_PAYLOAD_TOO_LARGE", "Request body exceeds 256KB.", 413));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new LedgerError("ERR_INVALID_JSON", "Malformed JSON request body.", 400));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
  });
  res.end(body);
}

export function createFederationNode(config) {
  const {
    gameId,
    displayName = gameId,
    host = "127.0.0.1",
    port = 0,
    serverId,
    serverPublicKeySpkiB64Url,
    serverPrivateKeyPem,
    adminToken,
    walPath = null,
    peers = [],
    trustPolicy = {},
    syncIntervalMs = 5000,
  } = config;

  if (!adminToken || adminToken.length < 16) {
    throw new Error("adminToken (>= 16 chars) is required to protect local game-server write endpoints.");
  }

  const parsedSrv = parsePqcIdentityId(serverId, "srv:ogfl:pqc1:");
  const ledger = new FederationLedger({
    serverId,
    serverPublicKeySpkiB64Url,
    serverPrivateKeyPem,
    gameId,
    walPath,
    trustPolicy,
  });

  const gossip = new GossipMesh({ ledger, peers, syncIntervalMs });
  const challenges = new Map();

  function requireAdmin(req) {
    const auth = req.headers["authorization"] || "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (!token || token.length !== adminToken.length) {
      throw new LedgerError("ERR_UNAUTHORIZED", "Valid Bearer admin token required.", 401);
    }
    const ok = crypto.timingSafeEqual(Buffer.from(token), Buffer.from(adminToken));
    if (!ok) {
      throw new LedgerError("ERR_UNAUTHORIZED", "Valid Bearer admin token required.", 401);
    }
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
      const method = req.method || "GET";
      const pathname = url.pathname;

      // 1. Public / Peer node discovery & PQC algorithm advertisement
      if (method === "GET" && (pathname === "/healthcheck" || pathname === "/v1/node/info")) {
        return sendJson(res, 200, {
          status: "ok",
          protocolVersion: PROTOCOL_VERSION,
          pqcOnly: true,
          algorithm: parsedSrv ? parsedSrv.algorithm : "unknown",
          allowedAlgorithms: [...ALLOWED_PQC_ALGORITHMS],
          serverId,
          serverPublicKeySpkiB64Url,
          gameId,
          displayName,
          totalEntries: ledger.entryOrder.length,
          totalPlayers: ledger.chainsByPlayer.size,
          totalAssets: ledger.assets.size,
          forkAlerts: ledger.forkAlerts.length,
          trustedPartners: Object.keys(ledger.trustPolicy.trustedServers).length,
          peers: gossip.getPeerStatus(),
          serverTimeMs: Date.now(),
        });
      }

      // 2. Zero-central-login Post-Quantum challenge-response auth
      if (method === "POST" && pathname === "/v1/auth/challenge") {
        const body = await readJsonBody(req);
        const parsed = parsePqcIdentityId(body.playerDid, PLAYER_DID_PREFIX);
        if (!parsed) {
          throw new LedgerError(
            "ERR_INVALID_PLAYER_DID",
            "Valid PQC playerDid (did:ogfl:pqc1:<alg>:<fp>) required. Elliptic-curve keys are rejected."
          );
        }
        const challengeId = crypto.randomUUID();
        const nonce = crypto.randomBytes(32).toString("hex");
        const expiresAtMs = Date.now() + CHALLENGE_TTL_MS;
        challenges.set(challengeId, { playerDid: body.playerDid, nonce, expiresAtMs });
        return sendJson(res, 200, {
          challengeId,
          nonce,
          gameId,
          algorithm: parsed.algorithm,
          expiresAtMs,
          messageToSign: buildAuthChallengeMessage(gameId, challengeId, nonce, expiresAtMs),
        });
      }

      if (method === "POST" && pathname === "/v1/auth/verify") {
        const body = await readJsonBody(req);
        const rec = challenges.get(body.challengeId);
        if (!rec) {
          throw new LedgerError("ERR_CHALLENGE_NOT_FOUND", "Unknown or already-used challengeId.", 401);
        }
        challenges.delete(body.challengeId);
        if (Date.now() > rec.expiresAtMs) {
          throw new LedgerError("ERR_CHALLENGE_EXPIRED", "Auth challenge expired.", 401);
        }
        if (rec.playerDid !== body.playerDid) {
          throw new LedgerError("ERR_PLAYER_MISMATCH", "Challenge playerDid mismatch.", 401);
        }
        const pubKey = ledger.resolvePublicKey(rec.playerDid, PLAYER_DID_PREFIX, body.playerPublicKey);
        if (!pubKey) {
          throw new LedgerError(
            "ERR_MISSING_PLAYER_PUBLIC_KEY",
            "playerPublicKey (SPKI base64url) is required on first PQC authentication.",
            400
          );
        }
        const msg = buildAuthChallengeMessage(gameId, body.challengeId, rec.nonce, rec.expiresAtMs);
        const valid = verifyPqcSignature(rec.playerDid, PLAYER_DID_PREFIX, pubKey, msg, body.signature);
        if (!valid) {
          throw new LedgerError("ERR_INVALID_SIGNATURE", "PQC challenge signature verification failed.", 401);
        }
        return sendJson(res, 200, {
          verified: true,
          playerDid: rec.playerDid,
          gameId,
          verifiedAtMs: Date.now(),
        });
      }

      // 3. Reconstructed portable account view
      if (method === "GET" && pathname.startsWith("/v1/accounts/")) {
        const playerDid = decodeURIComponent(pathname.slice("/v1/accounts/".length));
        if (!parsePqcIdentityId(playerDid, PLAYER_DID_PREFIX)) {
          throw new LedgerError("ERR_INVALID_PLAYER_DID", "Invalid PQC playerDid.");
        }
        return sendJson(res, 200, ledger.getAccountView(playerDid));
      }

      // 4. Append pre-signed entry (e.g. player-signed PROFILE_UPDATE)
      if (method === "POST" && pathname === "/v1/entries") {
        requireAdmin(req);
        const body = await readJsonBody(req);
        const result = ledger.appendVerifiedEntry(body.entry || body);
        if (result.appended) {
          await gossip.pushEntries([result.entry]);
        }
        return sendJson(res, result.appended ? 201 : 200, result);
      }

      // 5. Game-server-signed authoritative PQC actions
      if (method === "POST" && pathname === "/v1/actions/attest-achievement") {
        requireAdmin(req);
        const body = await readJsonBody(req);
        const result = ledger.createAndAppendServerEntry({
          playerDid: body.playerDid,
          entryType: "ACHIEVEMENT_ATTEST",
          payload: {
            gameId,
            achievementId: String(body.achievementId || ""),
            title: body.title || null,
            metadata: body.metadata || {},
          },
        });
        await gossip.pushEntries([result.entry]);
        return sendJson(res, 201, result);
      }

      if (method === "POST" && pathname === "/v1/actions/mint-asset") {
        requireAdmin(req);
        const body = await readJsonBody(req);
        const result = ledger.createAndAppendServerEntry({
          playerDid: body.playerDid,
          entryType: "ASSET_MINT",
          payload: {
            assetId: body.assetId || crypto.randomUUID(),
            assetClass: body.assetClass,
            originGameId: gameId,
            metadataHash: body.metadataHash || null,
            metadata: body.metadata || {},
          },
        });
        await gossip.pushEntries([result.entry]);
        return sendJson(res, 201, result);
      }

      if (method === "POST" && pathname === "/v1/actions/lock-export") {
        requireAdmin(req);
        const body = await readJsonBody(req);
        const result = ledger.createAndAppendServerEntry({
          playerDid: body.playerDid,
          entryType: "ASSET_LOCK_EXPORT",
          playerSignature: body.playerSignature,
          playerPublicKey: body.playerPublicKey,
          payload: {
            assetId: body.assetId,
            fromGameId: gameId,
            toGameId: body.toGameId,
            lockNonce: body.lockNonce,
            expiresAtMs: body.expiresAtMs,
          },
        });
        await gossip.pushEntries([result.entry]);
        return sendJson(res, 201, result);
      }

      if (method === "POST" && pathname === "/v1/actions/claim-import") {
        requireAdmin(req);
        const body = await readJsonBody(req);
        await gossip.pullFromAllPeers();
        const result = ledger.claimAssetImportWithTrustCheck({
          playerDid: body.playerDid,
          lockEntryId: body.lockEntryId,
        });
        await gossip.pushEntries([result.entry]);
        return sendJson(res, 201, result);
      }

      if (method === "POST" && pathname === "/v1/actions/unlock-cancel") {
        requireAdmin(req);
        const body = await readJsonBody(req);
        await gossip.pullFromAllPeers();
        const result = ledger.createAndAppendServerEntry({
          playerDid: body.playerDid,
          entryType: "ASSET_UNLOCK_CANCEL",
          payload: { lockEntryId: body.lockEntryId },
        });
        await gossip.pushEntries([result.entry]);
        return sendJson(res, 201, result);
      }

      // 6. Local opt-in trust policy & peer management
      if (method === "GET" && pathname === "/v1/trust") {
        requireAdmin(req);
        return sendJson(res, 200, ledger.trustPolicy);
      }

      if (method === "POST" && pathname === "/v1/trust") {
        requireAdmin(req);
        const body = await readJsonBody(req);
        const rule = ledger.setTrustedServer(body.serverId, body);
        if (body.peerUrl) gossip.addPeer(body.peerUrl);
        return sendJson(res, 200, { serverId: body.serverId, rule });
      }

      // 7. Peer-to-peer Gossip endpoints
      if (method === "POST" && pathname === "/v1/gossip/push") {
        const body = await readJsonBody(req);
        const incoming = Array.isArray(body.entries) ? body.entries : [];
        incoming.sort((a, b) => (a.seq || 0) - (b.seq || 0));
        let accepted = 0;
        let duplicates = 0;
        const rejected = [];
        for (const entry of incoming) {
          try {
            const r = ledger.appendVerifiedEntry(entry);
            if (r.appended) accepted += 1;
            else duplicates += 1;
          } catch (err) {
            rejected.push({ entryId: entry?.entryId, code: err.code || "ERR_INVALID", message: err.message });
          }
        }
        return sendJson(res, 200, { accepted, duplicates, rejected });
      }

      if (method === "GET" && pathname === "/v1/gossip/entries") {
        const since = Number(url.searchParams.get("since") || "0");
        const startIdx = Number.isFinite(since) && since > 0 ? Math.floor(since) : 0;
        return sendJson(res, 200, {
          serverId,
          gameId,
          total: ledger.entryOrder.length,
          entries: ledger.entryOrder.slice(startIdx, startIdx + 500),
        });
      }

      return sendJson(res, 404, { error: { code: "ERR_NOT_FOUND", message: `Unknown route ${method} ${pathname}` } });
    } catch (err) {
      const status = err instanceof LedgerError ? err.statusCode : 500;
      const code = err instanceof LedgerError ? err.code : "ERR_INTERNAL";
      return sendJson(res, status, { error: { code, message: err.message || "Internal error" } });
    }
  });

  return {
    ledger,
    gossip,
    server,
    start() {
      return new Promise((resolve) => {
        server.listen(port, host, () => {
          gossip.start();
          const addr = server.address();
          resolve({ host: addr.address, port: addr.port, url: `http://${addr.address}:${addr.port}` });
        });
      });
    },
    stop() {
      gossip.stop();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}
