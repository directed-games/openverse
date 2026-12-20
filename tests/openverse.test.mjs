/**
 * Comprehensive Automated Tests for OGFL-PQC v2.0.0 (Independent Plug-and-Play Package).
 *
 * Verifies:
 *   1. Strict rejection of ALL elliptic-curve algorithms (Ed25519, ECDSA)
 *   2. NIST FIPS 204 ML-DSA-65 (lattice PQC) via OgflPlayerClient + OgflGameAdapter across 2 independent games
 *   3. NIST FIPS 205 SLH-DSA-SHA2-128s (pure hash-based PQC — zero curves, zero lattices)
 *   4. Zero-central-login challenge-response & single-use nonce burn
 *   5. Portable profile & trusted achievement P2P gossip sync
 *   6. Unique asset transfer with dual-signature lock, double-spend rejection, rogue server rejection
 *   7. Expired unclaimed lock rollback & durable JSONL WAL reload across restarts
 */

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  OgflGameAdapter,
  OgflPlayerClient,
  PLAYER_DID_PREFIX,
  SERVER_ID_PREFIX,
  createFederationNode,
  generatePqcKeypair,
  parsePqcIdentityId,
  toBase64Url,
  verifyPublicKeyMatchesIdentity,
} from "../src/index.mjs";

test("Strict PQC enforcement: rejects Ed25519 and all elliptic-curve algorithms", () => {
  assert.throws(() => generatePqcKeypair(PLAYER_DID_PREFIX, "ed25519"));
  assert.throws(() => generatePqcKeypair(PLAYER_DID_PREFIX, "ec"));
  assert.throws(() => generatePqcKeypair(PLAYER_DID_PREFIX, "secp256k1"));

  // Even a syntactically formatted DID claiming ed25519 is rejected
  const ecKp = crypto.generateKeyPairSync("ed25519");
  const ecSpki = ecKp.publicKey.export({ type: "spki", format: "der" });
  const fakeDid = `${PLAYER_DID_PREFIX}ed25519:${toBase64Url(crypto.createHash("sha3-256").update(ecSpki).digest())}`;
  assert.equal(parsePqcIdentityId(fakeDid, PLAYER_DID_PREFIX), null);
  assert.equal(verifyPublicKeyMatchesIdentity(fakeDid, PLAYER_DID_PREFIX, toBase64Url(ecSpki)), null);
});

test("OGFL-PQC v2.0.0 plug-and-play SDK: ML-DSA-65 & SLH-DSA-SHA2-128s across Perseus, Bob's Game, and Rogue Server", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ogfl-pqc-test-"));
  // Perseus uses FIPS 204 ml-dsa-65; Bob's Game uses FIPS 204 ml-dsa-87 (cross-algorithm interop!)
  const perseusKey = generatePqcKeypair(SERVER_ID_PREFIX, "ml-dsa-65");
  const bobKey = generatePqcKeypair(SERVER_ID_PREFIX, "ml-dsa-87");
  const rogueKey = generatePqcKeypair(SERVER_ID_PREFIX, "ml-dsa-65");

  // Player 1 uses default FIPS 204 ml-dsa-65; Player 2 uses pure hash-based FIPS 205 slh-dsa-sha2-128s
  const playerMldsa = OgflPlayerClient.create("ml-dsa-65");
  const playerSlhdsa = OgflPlayerClient.create("slh-dsa-sha2-128s");

  const PERSEUS_ADMIN = "perseus-pqc-admin-token-001";
  const BOB_ADMIN = "bob-pqc-admin-token-0000002";
  const ROGUE_ADMIN = "rogue-pqc-admin-token-00003";

  const perseusWal = path.join(tmpDir, "perseus.pqc.wal.jsonl");
  const bobWal = path.join(tmpDir, "bob.pqc.wal.jsonl");

  const perseusNode = createFederationNode({
    gameId: "perseus",
    displayName: "Perseus PQC Node",
    port: 0,
    serverId: perseusKey.id,
    serverPublicKeySpkiB64Url: perseusKey.publicKeySpkiB64Url,
    serverPrivateKeyPem: perseusKey.privateKeyPem,
    adminToken: PERSEUS_ADMIN,
    walPath: perseusWal,
    syncIntervalMs: 60_000,
  });

  const bobNode = createFederationNode({
    gameId: "bobs_game",
    displayName: "Bob's Game PQC Node",
    port: 0,
    serverId: bobKey.id,
    serverPublicKeySpkiB64Url: bobKey.publicKeySpkiB64Url,
    serverPrivateKeyPem: bobKey.privateKeyPem,
    adminToken: BOB_ADMIN,
    walPath: bobWal,
    syncIntervalMs: 60_000,
  });

  const rogueNode = createFederationNode({
    gameId: "rogue_game",
    displayName: "Untrusted Rogue Node",
    port: 0,
    serverId: rogueKey.id,
    serverPublicKeySpkiB64Url: rogueKey.publicKeySpkiB64Url,
    serverPrivateKeyPem: rogueKey.privateKeyPem,
    adminToken: ROGUE_ADMIN,
    syncIntervalMs: 60_000,
  });

  const pAddr = await perseusNode.start();
  const bAddr = await bobNode.start();
  const rAddr = await rogueNode.start();

  const perseus = new OgflGameAdapter({ nodeUrl: pAddr.url, adminToken: PERSEUS_ADMIN });
  const bob = new OgflGameAdapter({ nodeUrl: bAddr.url, adminToken: BOB_ADMIN });
  const rogue = new OgflGameAdapter({ nodeUrl: rAddr.url, adminToken: ROGUE_ADMIN });

  try {
    // 1. Mutual opt-in Web-of-Trust between Perseus and Bob's Game via plug-and-play OgflGameAdapter
    await perseus.trustPartnerServer({
      serverId: bobKey.id,
      publicKeySpkiB64Url: bobKey.publicKeySpkiB64Url,
      gameId: "bobs_game",
      allowAchievements: true,
      allowAssetImport: true,
      allowedAssetClasses: ["relic_token", "cosmetic_badge"],
      peerUrl: bAddr.url,
    });

    await bob.trustPartnerServer({
      serverId: perseusKey.id,
      publicKeySpkiB64Url: perseusKey.publicKeySpkiB64Url,
      gameId: "perseus",
      allowAchievements: true,
      allowAssetImport: true,
      allowedAssetClasses: ["relic_token", "cosmetic_badge"],
      peerUrl: pAddr.url,
    });

    // 2. Zero-central-login PQC challenge-response on BOTH games with BOTH ML-DSA-65 and SLH-DSA-SHA2-128s!
    for (const player of [playerMldsa, playerSlhdsa]) {
      for (const [adapter, expectedGame] of [
        [perseus, "perseus"],
        [bob, "bobs_game"],
      ]) {
        const ch = await adapter.requestLoginChallenge(player.id);
        assert.equal(ch.algorithm, player.algorithm);
        const signed = player.signAuthChallenge(ch);
        const ver = await adapter.verifyLoginResponse(signed);
        assert.equal(ver.verified, true);
        assert.equal(ver.gameId, expectedGame);

        // Single-use nonce burn: replay MUST fail
        await assert.rejects(() => adapter.verifyLoginResponse(signed));
      }
    }

    // 3. Player-signed portable PROFILE_UPDATE (ML-DSA-65) gossips Perseus -> Bob's Game
    const profEntry = playerMldsa.createSignedProfileUpdate({
      seq: 1,
      prevHash: "GENESIS",
      payload: { handle: "Quantum_Kael", avatarRef: "rig_pqc_01" },
    });
    const profRes = await perseus.submitSignedEntry(profEntry);
    assert.equal(profRes.appended, true);

    const bobView1 = await bob.getAccountView(playerMldsa.id);
    assert.equal(bobView1.profile.handle, "Quantum_Kael");

    // 4. Achievement attested by Perseus (ml-dsa-65) is verified & trusted by Bob's Game (ml-dsa-87)
    await perseus.attestAchievement({
      playerDid: playerMldsa.id,
      achievementId: "khairos_pqc_pioneer",
      title: "Khairos PQC Pioneer",
    });
    const bobView2 = await bob.getAccountView(playerMldsa.id);
    assert.equal(bobView2.achievements.length, 1);
    assert.equal(bobView2.achievements[0].achievementId, "khairos_pqc_pioneer");

    // 5. Unique Asset Transfer (Perseus -> Bob's Game) + Double-Spend Prevention
    await perseus.mintTransferableAsset({
      playerDid: playerMldsa.id,
      assetId: "pqc-relic-001",
      assetClass: "relic_token",
      metadata: { label: "Quantum Star Compass" },
    });

    const consent = playerMldsa.createAssetExportConsent({
      assetId: "pqc-relic-001",
      fromGameId: "perseus",
      toGameId: "bobs_game",
    });
    const lockRes = await perseus.lockAssetForExport(consent);
    const lockEntryId = lockRes.entry.entryId;

    // Double-spend #1: Second concurrent lock MUST fail with ERR_DOUBLE_SPEND_DETECTED
    await assert.rejects(
      () =>
        perseus.lockAssetForExport(
          playerMldsa.createAssetExportConsent({
            assetId: "pqc-relic-001",
            fromGameId: "perseus",
            toGameId: "carols_game",
          })
        ),
      (err) => err.code === "ERR_DOUBLE_SPEND_DETECTED"
    );

    // Bob's Game claims the locked asset -> succeeds and gossips claim back to Perseus!
    const claim = await bob.claimImportedAsset({ playerDid: playerMldsa.id, lockEntryId });
    assert.equal(claim.appended, true);

    const pAfter = await perseus.getAccountView(playerMldsa.id);
    const bAfter = await bob.getAccountView(playerMldsa.id);
    assert.equal(pAfter.assets[0].currentGameId, "bobs_game");
    assert.equal(bAfter.assets[0].currentGameId, "bobs_game");

    // Double-spend #2: Replaying lockEntryId MUST fail with ERR_DOUBLE_SPEND_DETECTED
    await assert.rejects(
      () => bob.claimImportedAsset({ playerDid: playerMldsa.id, lockEntryId }),
      (err) => err.code === "ERR_DOUBLE_SPEND_DETECTED"
    );

    // 6. Web-of-Trust defense: Untrusted Rogue Server cannot inject assets into Bob's Game
    const roguePlayer = OgflPlayerClient.create("slh-dsa-sha2-128s");
    const rMint = await rogue.mintTransferableAsset({
      playerDid: roguePlayer.id,
      assetId: "rogue-cheat-blade",
      assetClass: "relic_token",
    });
    const rLock = await rogue.lockAssetForExport(
      roguePlayer.createAssetExportConsent({
        assetId: "rogue-cheat-blade",
        fromGameId: "rogue_game",
        toGameId: "bobs_game",
      })
    );
    await fetch(`${bAddr.url}/v1/gossip/push`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ entries: [rMint.entry, rLock.entry] }),
    });
    await assert.rejects(
      () => bob.claimImportedAsset({ playerDid: roguePlayer.id, lockEntryId: rLock.entry.entryId }),
      (err) => err.code === "ERR_UNTRUSTED_ISSUER"
    );

    // 7. Expired unclaimed export rollback (ASSET_UNLOCK_CANCEL)
    await bob.mintTransferableAsset({
      playerDid: playerMldsa.id,
      assetId: "bob-expired-badge",
      assetClass: "cosmetic_badge",
    });
    const expConsent = playerMldsa.createAssetExportConsent({
      assetId: "bob-expired-badge",
      fromGameId: "bobs_game",
      toGameId: "perseus",
      ttlMs: -1000, // already expired
    });
    const expLock = await bob.lockAssetForExport(expConsent);
    const unlock = await bob.cancelExpiredExport({
      playerDid: playerMldsa.id,
      lockEntryId: expLock.entry.entryId,
    });
    assert.equal(unlock.appended, true);
  } finally {
    await perseusNode.stop();
    await bobNode.stop();
    await rogueNode.stop();
  }

  // 8. Durable WAL Reload Check across node restart
  const bobReloaded = createFederationNode({
    gameId: "bobs_game",
    port: 0,
    serverId: bobKey.id,
    serverPublicKeySpkiB64Url: bobKey.publicKeySpkiB64Url,
    serverPrivateKeyPem: bobKey.privateKeyPem,
    adminToken: BOB_ADMIN,
    walPath: bobWal,
    trustPolicy: {
      trustedServers: {
        [perseusKey.id]: {
          gameId: "perseus",
          allowAchievements: true,
          allowAssetImport: true,
          allowedAssetClasses: ["relic_token", "cosmetic_badge"],
        },
      },
    },
  });
  const b2Addr = await bobReloaded.start();
  try {
    const bob2 = new OgflGameAdapter({ nodeUrl: b2Addr.url, adminToken: BOB_ADMIN });
    const view = await bob2.getAccountView(playerMldsa.id);
    assert.equal(view.profile.handle, "Quantum_Kael");
    assert.equal(view.achievements.length, 1);
    const relic = view.assets.find((a) => a.assetId === "pqc-relic-001");
    assert.equal(relic.currentGameId, "bobs_game");
    assert.equal(relic.status, "active");
  } finally {
    await bobReloaded.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
