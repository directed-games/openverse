# Openverse Agent Integration Guide (`@directed-games/openverse` v2.0.0)

**Plug-and-play Post-Quantum (zero elliptic curves) cross-game account, achievement & unique-asset federation for ANY multiplayer game.**

Any autonomous coding agent or backend engineer can integrate **Openverse** into any multiplayer game (Nakama, Colyseus, Express/Socket.io, Fastify, Godot/Unreal/Unity HTTP backend, or custom server) in 3 steps — with **zero central login server** and **zero external runtime dependencies**.

---

## 1. Security Model at a Glance

- **Post-Quantum Only (Zero Elliptic Curves):**
  - Default algorithm: **NIST FIPS 204 `ml-dsa-65`** (lattice-based, NIST Level 3).
  - Supported alternatives: `ml-dsa-87` (Level 5), `ml-dsa-44` (Level 2), and **NIST FIPS 205 `slh-dsa-sha2-128s` / `slh-dsa-sha2-128f` / `slh-dsa-shake-128f`** (pure stateless hash-based signatures — zero elliptic curves AND zero lattices).
  - **All elliptic-curve keys (`Ed25519`, `ECDSA`, `secp256k1`, `P-256`) are strictly rejected.**
- **Self-Certifying Compact PQC IDs (SHA3-256):**
  - Player ID: `did:ogfl:pqc1:<alg>:<base64url(SHA3-256(spkiDer))>`
  - Server ID: `srv:ogfl:pqc1:<alg>:<base64url(SHA3-256(spkiDer))>`
- **Opt-In Web-of-Trust:** Your server chooses *which* partner game `serverId`s and `assetClass`es to honor. Untrusted servers cannot inject achievements or mint items into your game.
- **Double-Spend Protection:** Unique assets use a dual-signed `ASSET_LOCK_EXPORT` (player PQC consent + source server PQC signature) → P2P gossip → `ASSET_CLAIM_IMPORT` (target server PQC signature, consuming the lock permanently).

---

## 2. Step 1 — Run Your Game's Lightweight Opt-In Node

Requirements: Node.js `>= 24` (OpenSSL 3.5+ native PQC). No external database required (durable append-only JSONL WAL).

```bash
OGFL_GAME_ID=my_game \
OGFL_DISPLAY_NAME="My Game Openverse Node" \
OGFL_PQC_ALG=ml-dsa-65 \
OGFL_PORT=7411 \
OGFL_DATA_DIR=./openverse-data \
OGFL_PEERS="http://partner-game-node:7410" \
npx openverse-node
```

On first boot, the node auto-generates `server.pqc.key.json` (`chmod 0600`) with its NIST PQC keypair and local `adminToken`.

---

## 3. Step 2 — Plug `OgflGameAdapter` Into Any Multiplayer Backend

```ts
import { OgflGameAdapter } from "@directed-games/openverse/adapter";

const openverse = new OgflGameAdapter({
  nodeUrl: "http://127.0.0.1:7411",
  adminToken: process.env.OGFL_ADMIN_TOKEN, // loopback-only secret
});

// 1. Opt-in to a partner game server
await openverse.trustPartnerServer({
  serverId: partnerInfo.serverId,
  publicKeySpkiB64Url: partnerInfo.serverPublicKeySpkiB64Url,
  gameId: "partner_game",
  allowAchievements: true,
  allowAssetImport: true,
  allowedAssetClasses: ["relic_token", "cosmetic_badge"],
  peerUrl: "http://127.0.0.1:7410",
});

// 2. Zero-central-login PQC authentication (in your game's login endpoint)
const challenge = await openverse.requestLoginChallenge(playerDid);
// ... send `challenge` to client, receive `signedResponse` ...
const verified = await openverse.verifyLoginResponse(signedResponse);
// -> verified.verified === true! Issue your game's normal session token/JWT for verified.playerDid

// 3. Read synced portable profile + trusted cross-game achievements + assets
const account = await openverse.getAccountView(verified.playerDid);

// 4. Attest an achievement earned in your game (gossips to partners)
await openverse.attestAchievement({
  playerDid: verified.playerDid,
  achievementId: "boss_slayer",
  title: "Boss Slayer",
});

// 5. Claim a unique asset exported from a trusted partner game
const claim = await openverse.claimImportedAsset({
  playerDid: verified.playerDid,
  lockEntryId: incomingLockEntryId,
});
// -> Grant mapped item in your game's authoritative inventory!
// (Replaying the same lockEntryId automatically throws ERR_DOUBLE_SPEND_DETECTED.)
```

---

## 4. Step 3 — Plug `OgflPlayerClient` Into Any Game Client

```ts
import { OgflPlayerClient } from "@directed-games/openverse/client";

// Generate once on player's device (default: FIPS 204 ml-dsa-65; or "slh-dsa-sha2-128s" for pure hash-based)
const identity = OgflPlayerClient.create("ml-dsa-65");
// Persist identity.toJSON() in OS keychain / encrypted local vault (NEVER send privateKeyPem to any server!)

// Log into ANY game supporting Openverse:
const signedLogin = identity.signAuthChallenge(challengeFromGameServer);

// Update portable cross-game profile (non-PII handle & avatar refs):
const profileEntry = identity.createSignedProfileUpdate({
  seq: account.chainHeight + 1,
  prevHash: account.headHash,
  payload: { handle: "NovaPilot", avatarRef: "rig_01" },
});

// Authorize exporting a unique asset from Game A -> Game B:
const exportConsent = identity.createAssetExportConsent({
  assetId: "relic-001",
  fromGameId: "game_alpha",
  toGameId: "game_beta",
});
```

---

## 5. Non-Node Game Backends (Nakama, Unity/C#, Unreal/C++, Rust, Go, Python)

Because every Openverse node exposes a simple JSON HTTP API on localhost, non-Node backends integrate with standard HTTP requests (see [docs/OPENVERSE_SPEC.md](docs/OPENVERSE_SPEC.md)):
- `GET /v1/node/info`
- `POST /v1/auth/challenge` & `POST /v1/auth/verify`
- `GET /v1/accounts/:playerDid`
- `POST /v1/actions/attest-achievement`
- `POST /v1/actions/mint-asset`
- `POST /v1/actions/lock-export`
- `POST /v1/actions/claim-import`
- `POST /v1/actions/unlock-cancel`
- `POST /v1/trust`
