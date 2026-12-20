# Open Game Federation Ledger (OGFL v2.0.0-pqc) — Architecture & Protocol Specification

**Purpose:** Enable one portable, self-owned, **Post-Quantum** player account to carry **portable profiles, achievements, and unique transferable assets** across completely unrelated games (e.g., **Perseus** and **Bob's Game**) with **zero central login database** and **zero elliptic-curve cryptography**, using tiny opt-in P2P nodes operated by participating game servers.

---

## 1. Core Security & Privacy Principles

1. **Post-Quantum Only (Zero Elliptic Curves):**
   - Default signature scheme: **NIST FIPS 204 `ml-dsa-65`** (CRYSTALS-Dilithium, NIST Level 3).
   - Also supported: `ml-dsa-87` (Level 5), `ml-dsa-44` (Level 2), and **NIST FIPS 205 `slh-dsa-sha2-128s` / `slh-dsa-sha2-128f` / `slh-dsa-shake-128f`** (pure stateless hash-based signatures).
   - Hashing & content addressing: **NIST FIPS 202 `SHA3-256`**.
   - **All elliptic-curve keys (`Ed25519`, `ECDSA`, `secp256k1`, `P-256`) are strictly rejected.**
2. **Zero Central Login Database (Self-Certifying Compact PQC DIDs):** No central server stores passwords, emails, or credentials. Each player owns a PQC keypair whose compact global identity is bound via SHA3-256 of the SPKI DER public key:
   ```
   playerDid = "did:ogfl:pqc1:<alg>:" + base64url(SHA3-256(spkiDer))
   serverId  = "srv:ogfl:pqc1:<alg>:" + base64url(SHA3-256(spkiDer))
   ```
2. **Zero PII on the Replicated Ledger:** Passwords, emails, IP addresses, and personal data are **never** written to the ledger. Only public keys, opaque display handles, hashes, achievement tags, and asset lineage proofs are replicated.
3. **Opt-In Web-of-Trust (No Forced Global Authority):**
   - Every participating game server has its own Ed25519 identity (`serverId = "srv:ogfl:" + base64url(pubKey32)`).
   - Running a node is **100% opt-in**.
   - Each game maintains a local **`trustPolicy`** allowlist declaring *which* partner `serverId`s it honors and *which* capabilities/asset classes it accepts from each partner.
   - If an untrusted or compromised rogue server mints fake items, partner games reject its signatures automatically (`ERR_UNTRUSTED_ISSUER`).
4. **Dual-Signature Authorization:**
   - **Player signatures** (`playerSignature`) are required on profile updates and asset export locks — no game server can move a player's asset without the player's cryptographic consent.
   - **Game server signatures** (`serverSignature`) are required on achievements, asset mints, export locks, and import claims — no player can self-mint items or forge achievements.

---

## 2. Ledger Data Model (Per-Account Hash Chain / Block-Lattice)

Instead of slow global proof-of-work mining, OGFL uses a **per-account hash-chained ledger** (Block-Lattice style) gossiped across opt-in game server nodes:

```json
{
  "entryId": "<sha256 hex of canonical body>",
  "playerDid": "did:ogfl:<base64url-32B-pubkey>",
  "seq": 3,
  "prevHash": "<entryId of seq 2, or 'GENESIS' for seq 1>",
  "timestampMs": 1766188800000,
  "entryType": "ASSET_LOCK_EXPORT",
  "issuerServerId": "srv:ogfl:<base64url-32B-server-pubkey>",
  "payload": { "...": "entry-specific schema" },
  "playerSignature": "<base64url Ed25519 signature>",
  "serverSignature": "<base64url Ed25519 signature>"
}
```

### Supported Entry Types

| `entryType` | Required Signatures | Purpose |
|---|---|---|
| `PROFILE_UPDATE` | Player (`playerDid`) | Portable display handle, avatar/cosmetic refs, bio (non-PII). |
| `ACHIEVEMENT_ATTEST` | Server (`issuerServerId`) | Cross-game verified achievement, title, or stat milestone attested by a game server. |
| `ASSET_MINT` | Server (`issuerServerId`) | Origin provenance record for a unique transferable asset (`assetId`, `assetClass`, `originGameId`, `metadataHash`). |
| `ASSET_LOCK_EXPORT` | **Dual** (Player + Source Server) | Locks/escrows a unique `assetId` on the source game bound exclusively to `targetGameId` with `lockNonce` and `expiresAtMs`. |
| `ASSET_CLAIM_IMPORT` | Target Server (`issuerServerId`) | Finalizes transfer on `targetGameId`, referencing `lockEntryId`. Permanently consumes the lock proof. |
| `ASSET_UNLOCK_CANCEL` | Source Server (`issuerServerId`) | Reclaims a locked asset back to source game ONLY if `now > expiresAtMs` and no claim exists. |

---

## 3. Double-Spend Prevention Protocol (Unique Asset Transfers)

Transferring a unique asset from **Perseus** → **Bob's Game** follows a strict 4-step cryptographic state machine:

1. **Mint / Provenance (`ASSET_MINT`):** Perseus server records the asset's origin on the player's chain (`status = "active"`, `currentGameId = "perseus"`).
2. **Atomic Lock on Source (`ASSET_LOCK_EXPORT`):**
   - Player signs transfer intent (`assetId`, `fromGameId: "perseus"`, `toGameId: "bobs_game"`, `lockNonce`, `expiresAtMs`).
   - Perseus server locks/removes the item from local Nakama inventory FIRST, then counter-signs and appends `ASSET_LOCK_EXPORT`.
   - Every node updates `assetState[assetId].status = "locked"` and **rejects any second lock** while locked.
3. **P2P Gossip Sync:**
   - Perseus's opt-in node pushes the new entry to peer nodes (`POST /v1/gossip/push`) and peers reconcile periodically via pull anti-entropy (`GET /v1/gossip/entries?since=<cursor>`).
4. **Verified Claim on Target (`ASSET_CLAIM_IMPORT`):**
   - Player logs into **Bob's Game** using the same `playerDid` (Ed25519 challenge-response).
   - Bob's Game queries its local opt-in node to verify:
     1. `lockEntryId` exists, has valid hash chain, valid `playerSignature`, and valid `serverSignature`.
     2. `issuerServerId` is in Bob's `trustPolicy` with `allowAssetImport: true` and `assetClass` permitted.
     3. `toGameId === "bobs_game"` (prevents a third game from stealing a lock intended for Bob).
     4. `lockEntryId` has **never been claimed or cancelled** (prevents replay / double-spend).
   - Bob's node appends `ASSET_CLAIM_IMPORT`, marks `lockEntryId` permanently consumed, transfers `currentGameId = "bobs_game"`, gossips the claim back to Perseus and all peers, and Bob's game grants the mapped item.
   - Any replay attempt (same `lockEntryId` on Bob's Game or any third game) fails deterministically with `ERR_DOUBLE_SPEND_DETECTED`.

---

## 4. Challenge-Response Login (Zero Central Auth Server)

1. Client → Game Server: `POST /v1/auth/challenge { playerDid }`
2. Game Server → Client: `{ challengeId, nonce, gameId, expiresAtMs }` (single-use, 60s TTL, in-memory only)
3. Client signs canonical UTF-8 string:
   ```
   OGFL_AUTH_V1\n<gameId>\n<challengeId>\n<nonce>\n<expiresAtMs>
   ```
4. Client → Game Server: `POST /v1/auth/verify { playerDid, challengeId, signature }`
5. Game Server verifies Ed25519 signature against public key inside `playerDid`, burns `challengeId`, and issues its own local game session (e.g., Nakama JWT).

---

## 5. Opt-In Node HTTP API (`ogfl-node`)

Each game server runs one lightweight local sidecar node (Node.js built-ins only, **0 external npm dependencies**, ~30 MB RAM, append-only JSONL durable WAL):

| Endpoint | Visibility | Purpose |
|---|---|---|
| `GET /v1/node/info` | Public / Peer | Node `serverId`, `gameId`, `displayName`, chain entry count, peer list, protocol version. |
| `POST /v1/auth/challenge` | Local Game / Client | Issue single-use 60s Ed25519 auth challenge for `playerDid`. |
| `POST /v1/auth/verify` | Local Game | Verify player's Ed25519 signature against `playerDid` and consume challenge. |
| `GET /v1/accounts/:playerDid` | Local Game / Peer | Reconstructed portable account state (profile, trusted achievements, active/locked assets, raw chain). |
| `POST /v1/entries` | Local Game (Admin Token) | Append a newly verified signed entry (or server-signed helper) and push to peers. |
| `POST /v1/actions/attest-achievement` | Local Game (Admin Token) | Sign with this server's Ed25519 key & append `ACHIEVEMENT_ATTEST` + gossip. |
| `POST /v1/actions/mint-asset` | Local Game (Admin Token) | Sign & append `ASSET_MINT` for a unique transferable asset + gossip. |
| `POST /v1/actions/lock-export` | Local Game (Admin Token) | Verify player signature, counter-sign with server key, append `ASSET_LOCK_EXPORT` + gossip. |
| `POST /v1/actions/claim-import` | Local Game (Admin Token) | Validate trust policy + anti-double-spend, sign & append `ASSET_CLAIM_IMPORT` + gossip. |
| `POST /v1/actions/unlock-cancel` | Local Game (Admin Token) | Reclaim expired unclaimed lock via `ASSET_UNLOCK_CANCEL` + gossip. |
| `POST /v1/gossip/push` | Peer-to-Peer | Accept & cryptographically validate gossiped entries from peer nodes. |
| `GET /v1/gossip/entries` | Peer-to-Peer | Anti-entropy pull sync returning verified ledger entries ordered by arrival/height. |
| `GET /v1/trust` / `POST /v1/trust` | Local Game (Admin Token) | Inspect or update local opt-in partner trust allowlist. |

---

## 6. Nakama Bridge Integration (Perseus)

Perseus's Nakama backend connects to its local `ogfl-node` sidecar via `PERSEUS_FEDERATION_NODE_URL` + `PERSEUS_FEDERATION_ADMIN_TOKEN` (loopback-only):
- `perseus_fed_auth_challenge` — Request Ed25519 login/link challenge.
- `perseus_fed_link_identity` — Verify Ed25519 signature and bind `playerDid` to the Nakama user (`perseus_federation` authoritative storage).
- `perseus_fed_account_view` — View portable profile, trusted cross-game achievements, and transferable assets (filtered by Perseus's `trustPolicy`).
- `perseus_fed_asset_export` — Lock an item in Perseus storage and broadcast a dual-signed `ASSET_LOCK_EXPORT` to partner nodes.
- `perseus_fed_asset_import` — Claim an incoming asset from a trusted partner game (e.g., Bob's Game → Perseus) and persist it into authoritative `perseus_inventory`.
- `perseus_fed_node_status` — Inspect local node peering and sync status.
