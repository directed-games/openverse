# Openverse (`@directed-games/openverse`)

**Openverse** is a standalone, zero-dependency, **Post-Quantum** opt-in P2P federation ledger and SDK that lets players carry **one self-owned account, portable profile, cross-game achievements, and unique transferable assets** between completely unrelated multiplayer games — with **zero central login database** and **zero elliptic-curve cryptography**.

Each participating game server runs a lightweight opt-in sidecar node (`openverse-node`), gossiping cryptographically signed per-account hash chains with partner servers under its own local **opt-in Web-of-Trust allowlist**.

---

## Key Capabilities

- **Post-Quantum Only (Zero Elliptic Curves):**
  - Default: **NIST FIPS 204 `ml-dsa-65`** (CRYSTALS-Dilithium, NIST Security Level 3).
  - Also supports `ml-dsa-87` (Level 5), `ml-dsa-44` (Level 2), and **NIST FIPS 205 `slh-dsa-sha2-128s` / `slh-dsa-sha2-128f` / `slh-dsa-shake-128f`** (pure stateless hash-based SPHINCS+ — zero curves and zero lattices).
  - Content addressing & DID derivation via **NIST FIPS 202 `SHA3-256`**.
  - All elliptic-curve algorithms (`Ed25519`, `ECDSA`, `secp256k1`, `P-256`) are strictly rejected.
- **Zero Central Login Database:**
  - Players generate and hold their own PQC keypair (`did:ogfl:pqc1:<alg>:<sha3-256-fingerprint>`).
  - Any game authenticates the player via single-use 60-second challenge-response signatures. No passwords or PII are ever stored on the replicated ledger.
- **Opt-In Web-of-Trust:**
  - Every game server holds its own PQC identity (`srv:ogfl:pqc1:<alg>:<fp>`).
  - Each game explicitly chooses which partner server keys and `assetClass`es it honors. Untrusted or rogue servers cannot forge achievements or mint items into your game.
- **Double-Spend-Proof Unique Asset Transfers:**
  - Dual-signed `ASSET_LOCK_EXPORT` (player PQC consent + source server PQC signature) → P2P gossip → target server `ASSET_CLAIM_IMPORT` (permanently consuming the lock proof) + expired lock rollback (`ASSET_UNLOCK_CANCEL`).
- **Engine- & Backend-Agnostic:**
  - Zero external npm runtime dependencies (native Node.js `>= 24` OpenSSL 3.5+ `node:crypto`, `node:http`, append-only JSONL WAL).
  - Drop-in `OgflPlayerClient` (`@directed-games/openverse/client`), `OgflGameAdapter` (`@directed-games/openverse/adapter`), standalone CLI (`openverse-node`), and standard localhost HTTP API for non-Node game backends (Nakama, Unity/C#, Unreal/C++, Rust, Go, Python).

---

## What You Can Move Between Games

Openverse separates **what travels with the player everywhere** (replicated across trusted games) from **single-copy unique assets** (cryptographically locked on export and claimed once on import so they can never be duplicated):

| Category | Ledger Primitive | Examples of What Moves | How the Target Game Uses It |
| --- | --- | --- | --- |
| **Player Identity & Profile** | `PROFILE_UPDATE` | Display handle, non-PII bio, clan/faction tag, preferred avatar or `charbaby` rig reference hash | Instant zero-password login with the same identity and look across every participating game |
| **Achievements, Titles & Reputation** | `ACHIEVEMENT_ATTEST` | *"Boss Slayer"*, *"Season 1 Champion"*, *"Speedrun Sub-10"*, *"Alpha Founder"*, veteran ranks, story-milestone flags | Unlock honor badges, NPC dialogue callouts, secret areas, or sequel carryover perks without any central platform |
| **Unique Relics & Legendary Gear** | `ASSET_MINT` → `ASSET_LOCK_EXPORT` → `ASSET_CLAIM_IMPORT` (`assetClass: "relic_token"`, `"unique_gear"`) | One-of-a-kind earned weapons, artifacts, amulets, ship cores, or heirlooms with full origin & transfer provenance | Mapped into the target game's own art style and balance (or displayed as a trophy) with cryptographic proof only one copy exists |
| **Characters, Companions & Mounts** | `ASSET_*` (`assetClass: "character_rig"`, `"companion"`, `"vehicle"`) | Named pets, ships, mechs, or rigged characters (`charbaby` / GLB hash + earned history/traits) | Export a companion or ship from Game A into Game B—cannot be simultaneously active in both worlds |
| **Cosmetics, Badges & Trophies** | `ASSET_*` (`assetClass: "cosmetic_badge"`, `"trophy"`) | Limited-edition event cloaks, guild banners, tournament cups, seasonal emotes | Carry earned event cosmetics across a studio's catalog or partner indie lobbies |
| **Event Passes & Founder Keys** | `ASSET_*` (`assetClass: "event_pass"`, `"founder_key"`) | Tournament tickets, closed-beta passes, secret-realm keys | Unlock gated arenas, community playtests, or partner crossovers with zero email lists |
| **Crafting Blueprints & Lore Shards** | `ASSET_*` (`assetClass: "blueprint"`, `"lore_shard"`) | Rare crafting schematics, map halves, cross-game ARG puzzle pieces | Discover a blueprint in Game A and bring it to Game B to forge a cross-world item or unlock shared lore |
| **Scoped Studio / Guild Vouchers** | `ASSET_*` (`assetClass: "guild_voucher"`, `"tournament_chip"`) | Opt-in seasonal vouchers or tournament chips shared across a trusted trilogy or collective | Strictly allowlisted per partner `serverId` and `assetClass` so outside servers can never inflate your economy |

---

## Real-World Use Cases

1. **Sequels & Trilogies Without a Central Auth Server:** Carry a player's veteran titles, major story-choice attestations, and signature heirloom weapon from Episode 1 into Episode 2 & 3—like classic RPG save imports, but verifiable in multiplayer and resilient even if older servers retire.
2. **Indie Studio Collectives & Shared Universes:** Three independent studios building an open-world RPG, a co-op survival game, and a retro arcade shooter opt into each other's `trustPolicy`. Beating a boss in the arcade shooter unlocks a verified title and cosmetic cloak in the RPG—each studio keeps 100% control over its own art and gameplay balance.
3. **Cross-Game Tournaments & Live Events:** Run a weekend boss-rush or speedrun event across multiple participating games. Winners receive a cryptographically signed championship trophy (`trophy` asset class) that can be carried into any partner lobby that honors the tournament node.
4. **Zero-Signup-Wall Browser & Indie Games:** Players click Play on a new WebGPU game and authenticate via a 60-second PQC challenge using their existing self-owned identity—no 40th password, no platform lock-in, and zero gas fees or crypto wallets.
5. **Cross-Game ARGs & Multi-World Crafting:** Hide half of an ancient schematic (`blueprint` / `lore_shard`) in a dungeon crawler and let players move it into a city-builder or crafting sandbox to unlock a shared secret.

---

## Quick Start

```bash
# Run automated PQC, gossip, web-of-trust, double-spend & WAL tests
npm test

# Start an opt-in node for Game A
OGFL_GAME_ID=game_a OGFL_PORT=7410 OGFL_DATA_DIR=./data/game-a npm start

# Start a peered opt-in node for Game B
OGFL_GAME_ID=game_b OGFL_PORT=7411 OGFL_DATA_DIR=./data/game-b OGFL_PEERS=http://127.0.0.1:7410 npm start
```

---

## Documentation

- **Agent & Developer Plug-In Guide:** [AGENT_INTEGRATION_GUIDE.md](AGENT_INTEGRATION_GUIDE.md)
- **Protocol & Cryptographic Specification:** [docs/OPENVERSE_SPEC.md](docs/OPENVERSE_SPEC.md)
- **Directed AX Guidelines:** [AX.md](AX.md)
- **TypeScript Definitions:** [types/index.d.ts](types/index.d.ts)
