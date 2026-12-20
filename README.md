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
- **TypeScript Definitions:** [types/index.d.ts](types/index.d.ts)
