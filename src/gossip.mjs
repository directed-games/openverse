/**
 * Lightweight P2P HTTP Gossip & Anti-Entropy Sync Engine (OGFL v1.0.0).
 * Keeps opt-in game server nodes synchronized with zero central coordinator.
 */

export class GossipMesh {
  constructor({ ledger, peers = [], syncIntervalMs = 5000 }) {
    this.ledger = ledger;
    this.peers = new Set(peers.map((u) => u.replace(/\/+$/, "")));
    this.syncIntervalMs = syncIntervalMs;
    this.peerHealth = new Map(); // peerUrl -> { ok, lastSyncMs, lastError, serverId, gameId }
    this.timer = null;
  }

  addPeer(peerUrl) {
    const clean = peerUrl.replace(/\/+$/, "");
    this.peers.add(clean);
  }

  /**
   * Pushes newly appended entries immediately to all opt-in peers (fire-and-forget with tracking).
   */
  async pushEntries(entries) {
    if (!entries || entries.length === 0 || this.peers.size === 0) return;
    const body = JSON.stringify({ entries });
    const tasks = [];
    for (const peerUrl of this.peers) {
      tasks.push(
        fetch(`${peerUrl}/v1/gossip/push`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body,
          signal: AbortSignal.timeout(3000),
        })
          .then((res) => {
            this.peerHealth.set(peerUrl, {
              ...(this.peerHealth.get(peerUrl) || {}),
              ok: res.ok,
              lastSyncMs: Date.now(),
              lastError: res.ok ? null : `HTTP ${res.status}`,
            });
          })
          .catch((err) => {
            this.peerHealth.set(peerUrl, {
              ...(this.peerHealth.get(peerUrl) || {}),
              ok: false,
              lastSyncMs: Date.now(),
              lastError: String(err.message || err),
            });
          })
      );
    }
    await Promise.allSettled(tasks);
  }

  /**
   * Anti-entropy pull from all peers: fetches entries and applies in topological seq order.
   */
  async pullFromAllPeers() {
    let totalImported = 0;
    for (const peerUrl of this.peers) {
      try {
        const res = await fetch(`${peerUrl}/v1/gossip/entries`, {
          signal: AbortSignal.timeout(3000),
        });
        if (!res.ok) continue;
        const data = await res.json();
        const incoming = Array.isArray(data.entries) ? data.entries : [];
        // Sort by (playerDid, seq) so ancestors always arrive before descendants
        incoming.sort((a, b) => (a.seq || 0) - (b.seq || 0));

        let imported = 0;
        for (const entry of incoming) {
          try {
            const r = this.ledger.appendVerifiedEntry(entry);
            if (r.appended) imported += 1;
          } catch {
            // Invalid/conflicting/out-of-order entries are safely ignored during gossip pull
          }
        }
        totalImported += imported;
        this.peerHealth.set(peerUrl, {
          ok: true,
          lastSyncMs: Date.now(),
          lastError: null,
          serverId: data.serverId || null,
          gameId: data.gameId || null,
        });
      } catch (err) {
        this.peerHealth.set(peerUrl, {
          ...(this.peerHealth.get(peerUrl) || {}),
          ok: false,
          lastSyncMs: Date.now(),
          lastError: String(err.message || err),
        });
      }
    }
    return totalImported;
  }

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => {
      this.pullFromAllPeers().catch(() => {});
    }, this.syncIntervalMs);
    this.timer.unref();
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  getPeerStatus() {
    const out = [];
    for (const url of this.peers) {
      out.push({ url, ...(this.peerHealth.get(url) || { ok: null, lastSyncMs: null, lastError: null }) });
    }
    return out;
  }
}
