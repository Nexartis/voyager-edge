// Auris Voyager Suite — Post-Quantum Fleet Discovery (WireGuard + Rosenpass ML-KEM)
// Service: mesh.voyager-api.link
// Authenticated rendezvous service for exchanging WireGuard endpoints and Rosenpass ML-KEM
// public key digests between an operator's Omarchy workstations.

const SERVICE_NAME = "voyager-mesh-rendezvous";
const REPLAY_WINDOW_SEC = 300;
const MAX_PEER_BODY_BYTES = 65536; // 64 KiB
const MAX_PEERS = 100;
const MIN_TTL_SEC = 60;
const DEFAULT_TTL_SEC = 600;
const MAX_TTL_SEC = 3600;
const MAX_ENDPOINTS = 16;
const MACHINE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const WG_PUBKEY_RE = /^[A-Za-z0-9+/]{42,44}={0,2}$/;
const SIG_HEADER_RE = /^sha256=[0-9a-fA-F]{64}$/;
const HSTS_HEADER = "max-age=63072000; includeSubDomains; preload";

async function hmacSha256Bytes(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}

function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualStrings(a, b) {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.byteLength !== bb.byteLength) {
    return false;
  }
  return crypto.subtle.timingSafeEqual(ab, bb);
}

function precheckHmacHeaders(request, env) {
  const secret = env.AURIS_API_SECRET;
  if (!secret) {
    return { ok: false, status: 503, error: "secret_not_configured" };
  }
  const ts = request.headers.get("X-Auris-Timestamp") || "";
  const sig = request.headers.get("X-Auris-Signature") || "";
  if (!/^\d+$/.test(ts) || !SIG_HEADER_RE.test(sig)) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  const tsNum = Number(ts);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > REPLAY_WINDOW_SEC) {
    return { ok: false, status: 401, error: "stale_timestamp" };
  }
  return { ok: true, secret, ts, sig };
}

async function readBodyWithLimit(request, maxBytes) {
  const clHeader = request.headers.get("Content-Length");
  if (clHeader !== null && clHeader !== "") {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      return { ok: false, status: 413, error: "payload_too_large", max_bytes: maxBytes };
    }
  }
  if (!request.body) {
    return { ok: true, text: "" };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        try {
          await reader.cancel();
        } catch (_err) {}
        return { ok: false, status: 413, error: "payload_too_large", max_bytes: maxBytes };
      }
      chunks.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch (_err) {}
  }
  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, text: new TextDecoder().decode(merged) };
}

async function verifyHmac(request, pathname, rawBody, env) {
  const pre = precheckHmacHeaders(request, env);
  if (!pre.ok) {
    return pre;
  }
  const canonical = `${pre.ts}.${request.method.toUpperCase()}.${pathname}.${rawBody}`;
  const expected = "sha256=" + toHex(await hmacSha256Bytes(pre.secret, canonical));
  if (!timingSafeEqualStrings(pre.sig, expected)) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  return { ok: true };
}

function isValidPort(portStr) {
  if (!/^[1-9]\d{0,4}$/.test(portStr)) return false;
  const n = Number(portStr);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

function isValidIpv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  return parts.every((p) => /^(?:0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255);
}

function isValidEndpoint(rawEp) {
  if (typeof rawEp !== "string") return false;
  const ep = rawEp.trim();
  if (ep.length === 0 || ep.length > 128 || /\s/.test(ep)) return false;

  // [ipv6]:port
  const v6 = ep.match(/^\[([0-9a-fA-F:]{2,45})\]:(\d{1,5})$/);
  if (v6) {
    const addr = v6[1];
    const portStr = v6[2];
    if (!isValidPort(portStr)) return false;
    if (!addr.includes(":") || addr.includes(":::")) return false;
    const doubleColonCount = (addr.match(/::/g) || []).length;
    if (doubleColonCount > 1) return false;
    const groups = addr.split(":").filter((g) => g.length > 0);
    if (groups.length === 0 || groups.length > 8) return false;
    return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
  }

  // host:port (IPv4 or DNS hostname)
  const v4OrHost = ep.match(/^([A-Za-z0-9.-]+):(\d{1,5})$/);
  if (!v4OrHost) return false;
  const host = v4OrHost[1].toLowerCase();
  const portStr = v4OrHost[2];
  if (!isValidPort(portStr) || host.length > 253) return false;
  if (/^\d+(?:\.\d+)*$/.test(host)) {
    return isValidIpv4(host);
  }
  return DOMAIN_RE.test(host);
}

function jsonNoStore(body, status = 200) {
  return Response.json(body, {
    status,
    headers: {
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Strict-Transport-Security": HSTS_HEADER,
    },
  });
}

function safeDecode(segment) {
  try {
    return decodeURIComponent(segment);
  } catch (_err) {
    return null;
  }
}

function resolveDefaultTtl(env) {
  const parsed = Number(env.AURIS_MESH_DEFAULT_TTL_SEC);
  if (!Number.isInteger(parsed)) {
    return DEFAULT_TTL_SEC;
  }
  return Math.max(MIN_TTL_SEC, Math.min(MAX_TTL_SEC, parsed));
}

const HEALTH_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
};

function getMeshStub(env) {
  if (!env.MESH_RENDEZVOUS_DO) return null;
  const doName = String(env.AURIS_OPERATOR_SLUG || env.AURIS_WORKER_NAME || "operator-mesh");
  const j = String(env.AURIS_DO_JURISDICTION || "default");
  const ns = (j === "eu" || j === "fedramp") && typeof env.MESH_RENDEZVOUS_DO.jurisdiction === "function"
    ? env.MESH_RENDEZVOUS_DO.jurisdiction(j)
    : env.MESH_RENDEZVOUS_DO;
  const id = ns.idFromName(doName);
  return ns.get(id);
}

/**
 * Operator-Dedicated SQLite-Backed Durable Object for PQC Mesh Discovery & Agent Pairing.
 */
export class MeshRendezvousDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx?.storage?.sql || null;
    this._mem = new Map();
    if (this.sql) {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS mesh_peers (
           machine_id TEXT PRIMARY KEY,
           record_json TEXT NOT NULL,
           expires_at INTEGER NOT NULL
         )`,
      );
      this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_mesh_expires ON mesh_peers (expires_at)`);
    }
  }

  async _scheduleNextAlarm() {
    if (!this.ctx?.storage?.setAlarm) return;
    let nextExp = null;
    if (this.sql) {
      const rows = [...this.sql.exec(`SELECT MIN(expires_at) AS min_exp FROM mesh_peers`)];
      if (rows.length > 0 && rows[0].min_exp) nextExp = Number(rows[0].min_exp) * 1000;
    } else {
      for (const rec of this._mem.values()) {
        if (nextExp === null || rec.expires_at * 1000 < nextExp) nextExp = rec.expires_at * 1000;
      }
    }
    if (nextExp !== null) {
      await this.ctx.storage.setAlarm(Math.max(Date.now() + 1000, nextExp));
    }
  }

  async alarm() {
    const nowSec = Math.floor(Date.now() / 1000);
    if (this.sql) {
      this.sql.exec(`DELETE FROM mesh_peers WHERE expires_at <= ?`, nowSec);
    } else {
      for (const [k, rec] of this._mem.entries()) {
        if (rec.expires_at <= nowSec) this._mem.delete(k);
      }
    }
    await this._scheduleNextAlarm();
  }

  async fetch(request) {
    const url = new URL(request.url);
    const nowSec = Math.floor(Date.now() / 1000);

    if (request.method === "GET" && url.pathname === "/peers") {
      let rows = [];
      if (this.sql) {
        rows = [...this.sql.exec(
          `SELECT record_json FROM mesh_peers WHERE expires_at > ? ORDER BY machine_id ASC LIMIT ?`,
          nowSec,
          MAX_PEERS,
        )];
      } else {
        rows = [...this._mem.values()]
          .filter((r) => r.expires_at > nowSec)
          .sort((a, b) => String(a.machine_id).localeCompare(String(b.machine_id)))
          .slice(0, MAX_PEERS);
      }
      const peers = rows.map((r) => JSON.parse(r.record_json));
      return jsonNoStore({ ok: true, storage: "durable_object_sqlite", count: peers.length, peers });
    }

    if (request.method === "POST" && url.pathname === "/peer") {
      const { record, ttlSec } = await request.json();
      const expiresAt = nowSec + Math.max(MIN_TTL_SEC, Math.min(MAX_TTL_SEC, Number(ttlSec || DEFAULT_TTL_SEC)));
      const recordJson = JSON.stringify(record);
      if (this.sql) {
        this.sql.exec(`DELETE FROM mesh_peers WHERE expires_at <= ?`, nowSec);
        const existing = [...this.sql.exec(`SELECT machine_id FROM mesh_peers WHERE machine_id = ?`, record.machine_id)];
        if (existing.length === 0) {
          const countRows = [...this.sql.exec(`SELECT COUNT(*) AS cnt FROM mesh_peers`)];
          if (Number(countRows[0]?.cnt || 0) >= MAX_PEERS) {
            return jsonNoStore({ error: "peer_limit_reached", max_peers: MAX_PEERS }, 429);
          }
        }
        this.sql.exec(
          `INSERT OR REPLACE INTO mesh_peers (machine_id, record_json, expires_at) VALUES (?, ?, ?)`,
          record.machine_id,
          recordJson,
          expiresAt,
        );
      } else {
        for (const [k, rec] of this._mem.entries()) {
          if (rec.expires_at <= nowSec) this._mem.delete(k);
        }
        if (!this._mem.has(record.machine_id) && this._mem.size >= MAX_PEERS) {
          return jsonNoStore({ error: "peer_limit_reached", max_peers: MAX_PEERS }, 429);
        }
        this._mem.set(record.machine_id, { machine_id: record.machine_id, record_json: recordJson, expires_at: expiresAt });
      }
      await this._scheduleNextAlarm();
      return jsonNoStore({ ok: true, storage: "durable_object_sqlite", peer: record }, 200);
    }

    if (request.method === "DELETE" && url.pathname.startsWith("/peer/")) {
      const machineId = decodeURIComponent(url.pathname.slice("/peer/".length));
      let existed = false;
      if (this.sql) {
        const found = [...this.sql.exec(`SELECT machine_id FROM mesh_peers WHERE machine_id = ?`, machineId)];
        existed = found.length > 0;
        this.sql.exec(`DELETE FROM mesh_peers WHERE machine_id = ?`, machineId);
      } else {
        existed = this._mem.has(machineId);
        this._mem.delete(machineId);
      }
      return jsonNoStore({ ok: true, storage: "durable_object_sqlite", machine_id: machineId, revoked: true, existed });
    }

    return jsonNoStore({ error: "not_found" }, 404);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const workerName = env.AURIS_WORKER_NAME || SERVICE_NAME;

    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/health") {
      if (request.method === "HEAD") {
        return new Response(null, { status: 200, headers: HEALTH_HEADERS });
      }
      return Response.json(
        {
          ok: true,
          service: SERVICE_NAME,
          worker: workerName,
          storage_backend: env.MESH_RENDEZVOUS_DO ? "durable_object_sqlite" : (env.AURIS_MESH_KV ? "kv" : "none"),
          kv_bound: Boolean(env.AURIS_MESH_KV),
          do_bound: Boolean(env.MESH_RENDEZVOUS_DO),
        },
        { headers: HEALTH_HEADERS },
      );
    }

    if (request.method === "GET" && url.pathname === "/.well-known/voyager-attestation.json") {
      return jsonNoStore({
        ok: true,
        role: "mesh-rendezvous",
        service: SERVICE_NAME,
        worker: workerName,
        operator_slug: env.AURIS_OPERATOR_SLUG || null,
        storage_backend: env.MESH_RENDEZVOUS_DO ? "durable_object_sqlite" : "kv",
        version_metadata: env.CF_VERSION_METADATA || null,
      });
    }

    // GET /peers — List live fleet peers (capped at MAX_PEERS)
    if (request.method === "GET" && url.pathname === "/peers") {
      if (!env.MESH_RENDEZVOUS_DO && !env.AURIS_MESH_KV) {
        return jsonNoStore({ error: "kv_not_configured" }, 503);
      }
      const auth = await verifyHmac(request, url.pathname, "", env);
      if (!auth.ok) {
        return jsonNoStore({ error: auth.error }, auth.status);
      }
      if (env.MESH_RENDEZVOUS_DO) {
        const stub = getMeshStub(env);
        return stub.fetch(new Request("https://mesh.internal/peers", { method: "GET" }));
      }

      const peers = [];
      let cursor = undefined;
      while (peers.length < MAX_PEERS) {
        const listed = await env.AURIS_MESH_KV.list({
          prefix: "peer:",
          limit: MAX_PEERS,
          cursor,
        });
        for (const k of listed.keys) {
          if (peers.length >= MAX_PEERS) {
            break;
          }
          const raw = await env.AURIS_MESH_KV.get(k.name);
          if (!raw) {
            continue;
          }
          try {
            peers.push(JSON.parse(raw));
          } catch (_err) {
            // Skip malformed records
          }
        }
        if (listed.list_complete || !listed.cursor) {
          break;
        }
        cursor = listed.cursor;
      }

      peers.sort((a, b) => String(a.machine_id).localeCompare(String(b.machine_id)));

      return jsonNoStore({
        ok: true,
        count: peers.length,
        peers,
      });
    }

    // POST /peers/:machineId and DELETE /peers/:machineId
    const peerMatch = url.pathname.match(/^\/peers\/([^/]+)$/);
    if (peerMatch) {
      if (!env.MESH_RENDEZVOUS_DO && !env.AURIS_MESH_KV) {
        return jsonNoStore({ error: "kv_not_configured" }, 503);
      }
      const machineId = safeDecode(peerMatch[1]);
      if (machineId === null) {
        return jsonNoStore({ error: "invalid_path_encoding" }, 400);
      }
      if (!MACHINE_ID_RE.test(machineId)) {
        return jsonNoStore({ error: "invalid_machine_id" }, 400);
      }

      if (request.method === "POST") {
        const preAuth = precheckHmacHeaders(request, env);
        if (!preAuth.ok) {
          return jsonNoStore({ error: preAuth.error }, preAuth.status);
        }
        const bodyRes = await readBodyWithLimit(request, MAX_PEER_BODY_BYTES);
        if (!bodyRes.ok) {
          return jsonNoStore({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
        }
        const rawBody = bodyRes.text;
        const auth = await verifyHmac(request, url.pathname, rawBody, env);
        if (!auth.ok) {
          return jsonNoStore({ error: auth.error }, auth.status);
        }

        let payload;
        try {
          payload = JSON.parse(rawBody);
        } catch (_err) {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }
        if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
          return jsonNoStore({ error: "invalid_payload" }, 400);
        }

        const domain = typeof payload.domain === "string" ? payload.domain.toLowerCase().trim() : "";
        if (!DOMAIN_RE.test(domain) || domain.length > 253) {
          return jsonNoStore({ error: "invalid_domain" }, 400);
        }
        if (typeof payload.wg_pubkey !== "string" || !WG_PUBKEY_RE.test(payload.wg_pubkey.trim())) {
          return jsonNoStore({ error: "invalid_wg_pubkey" }, 400);
        }
        if (
          typeof payload.rosenpass_kem_pk_sha256 !== "string" ||
          !SHA256_HEX_RE.test(payload.rosenpass_kem_pk_sha256.trim())
        ) {
          return jsonNoStore({ error: "invalid_rosenpass_kem_pk_sha256" }, 400);
        }
        if (
          !Array.isArray(payload.endpoints) ||
          payload.endpoints.length === 0 ||
          payload.endpoints.length > MAX_ENDPOINTS ||
          !payload.endpoints.every((ep) => isValidEndpoint(ep))
        ) {
          return jsonNoStore({ error: "invalid_endpoints" }, 400);
        }

        let ttlSec = resolveDefaultTtl(env);
        if (payload.ttl_sec !== undefined) {
          if (
            typeof payload.ttl_sec !== "number" ||
            !Number.isInteger(payload.ttl_sec) ||
            payload.ttl_sec < MIN_TTL_SEC ||
            payload.ttl_sec > MAX_TTL_SEC
          ) {
            return jsonNoStore(
              {
                error: "invalid_ttl_sec",
                min_ttl_sec: MIN_TTL_SEC,
                max_ttl_sec: MAX_TTL_SEC,
              },
              400,
            );
          }
          ttlSec = payload.ttl_sec;
        }

        const record = {
          machine_id: machineId,
          domain,
          wg_pubkey: payload.wg_pubkey.trim(),
          rosenpass_kem_pk_sha256: payload.rosenpass_kem_pk_sha256.trim().toLowerCase(),
          endpoints: payload.endpoints.map((ep) => ep.trim()),
          ttl_sec: ttlSec,
          updated_at: new Date().toISOString(),
        };

        if (env.MESH_RENDEZVOUS_DO) {
          const stub = getMeshStub(env);
          return stub.fetch(
            new Request("https://mesh.internal/peer", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ record, ttlSec }),
            }),
          );
        }

        await env.AURIS_MESH_KV.put(`peer:${machineId}`, JSON.stringify(record), {
          expirationTtl: ttlSec,
        });

        return jsonNoStore({ ok: true, peer: record }, 200);
      }

      if (request.method === "DELETE") {
        const auth = await verifyHmac(request, url.pathname, "", env);
        if (!auth.ok) {
          return jsonNoStore({ error: auth.error }, auth.status);
        }

        if (env.MESH_RENDEZVOUS_DO) {
          const stub = getMeshStub(env);
          return stub.fetch(new Request(`https://mesh.internal/peer/${encodeURIComponent(machineId)}`, { method: "DELETE" }));
        }

        const key = `peer:${machineId}`;
        const existing = await env.AURIS_MESH_KV.get(key);
        await env.AURIS_MESH_KV.delete(key);

        return jsonNoStore({
          ok: true,
          machine_id: machineId,
          revoked: true,
          existed: Boolean(existing),
        });
      }
    }

    return jsonNoStore({ error: "not_found" }, 404);
  },
};
