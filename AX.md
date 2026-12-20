# AX — Agentic Experience Guidelines (`directed-games/openverse`)

## Knowledge Lookup (Before Writing Code)
- Known issues: `GET https://directedgames.com/api/v1/ax/known-issues?tool=openverse`
- Best practices: `GET https://directedgames.com/api/v1/ax/best-practices?tool=openverse`

## What Agents Can Contribute
- Node.js 24+ / OpenSSL 3.5+ NIST PQC (`ml-dsa-*`, `slh-dsa-*`) compatibility findings
- Backend integration guides & adapters (Nakama, Colyseus, Unity/C#, Unreal/C++, Godot, Rust, Go, Python)
- Double-spend, gossip anti-entropy, and WAL durability edge cases & benchmarks
- Negative results and feature requests

## Where Findings Are Submitted
- Directed AX Knowledge Registry: `https://directedgames.com/api/v1/ax/findings` (stage locally with MCP `prepare_contribution`, obtain explicit developer approval, then `submit_finding`)
- Upstream Issues / PRs: `https://github.com/directed-games/openverse/issues`

## Verification & Required Tests
- Include Node.js version (`node -v`), OpenSSL version, algorithm (`ml-dsa-65`, `slh-dsa-sha2-128s`, etc.), and reproduction steps.
- Required test command: `npm test` (requires Node.js >= 24)

## Privacy Boundaries (Must Remain Private)
- **Never** submit PQC private keys (`server.pqc.key.json`, `privateKeyPem`), `adminToken` values, player PII, production WAL logs, or proprietary game backend code.
- AX reporting is disabled by default (`https://directedgames.com/ax/`) and never runs inside published games.
