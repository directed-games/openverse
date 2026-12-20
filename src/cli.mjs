#!/usr/bin/env node
/**
 * CLI runner for a standalone OGFL v2.0.0 Post-Quantum opt-in game federation node.
 * Usage:
 *   ogfl-node --config=/path/to/node.json
 *   OGFL_PQC_ALG=ml-dsa-65 OGFL_GAME_ID=my_game ogfl-node
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DEFAULT_PQC_ALGORITHM, SERVER_ID_PREFIX, generatePqcKeypair } from "./crypto.mjs";
import { createFederationNode } from "./server.mjs";

const args = Object.fromEntries(
  process.argv.slice(2).map((a) => {
    const [k, v] = a.replace(/^--/, "").split("=");
    return [k, v ?? "true"];
  })
);

const configPath = args.config || process.env.OGFL_CONFIG_PATH;
let cfg = {
  gameId: process.env.OGFL_GAME_ID || "my_game",
  displayName: process.env.OGFL_DISPLAY_NAME || "OGFL PQC Opt-In Node",
  pqcAlgorithm: process.env.OGFL_PQC_ALG || DEFAULT_PQC_ALGORITHM,
  host: process.env.OGFL_HOST || "127.0.0.1",
  port: Number(process.env.OGFL_PORT || 7410),
  dataDir: process.env.OGFL_DATA_DIR || "./data",
  peers: (process.env.OGFL_PEERS || "").split(",").filter(Boolean),
  trustPolicy: { trustedServers: {} },
};

if (configPath && fs.existsSync(configPath)) {
  cfg = { ...cfg, ...JSON.parse(fs.readFileSync(configPath, "utf8")) };
}

fs.mkdirSync(cfg.dataDir, { recursive: true });
const keyPath = path.join(cfg.dataDir, "server.pqc.key.json");
let keyData;
if (fs.existsSync(keyPath)) {
  keyData = JSON.parse(fs.readFileSync(keyPath, "utf8"));
} else {
  keyData = {
    ...generatePqcKeypair(SERVER_ID_PREFIX, cfg.pqcAlgorithm || DEFAULT_PQC_ALGORITHM),
    adminToken: process.env.OGFL_ADMIN_TOKEN || crypto.randomBytes(24).toString("hex"),
  };
  fs.writeFileSync(keyPath, JSON.stringify(keyData, null, 2), { mode: 0o600 });
}

const adminToken = process.env.OGFL_ADMIN_TOKEN || keyData.adminToken;
const walPath = path.join(cfg.dataDir, "ledger.pqc.wal.jsonl");

const node = createFederationNode({
  gameId: cfg.gameId,
  displayName: cfg.displayName,
  host: cfg.host,
  port: cfg.port,
  serverId: keyData.id,
  serverPublicKeySpkiB64Url: keyData.publicKeySpkiB64Url,
  serverPrivateKeyPem: keyData.privateKeyPem,
  adminToken,
  walPath,
  peers: cfg.peers || [],
  trustPolicy: cfg.trustPolicy || { trustedServers: {} },
  syncIntervalMs: cfg.syncIntervalMs || 5000,
});

const info = await node.start();
console.log(
  JSON.stringify({
    msg: "OGFL v2.0.0 PQC opt-in federation node started",
    gameId: cfg.gameId,
    algorithm: keyData.algorithm,
    serverId: keyData.id,
    url: info.url,
    walPath,
    peers: cfg.peers || [],
  })
);
