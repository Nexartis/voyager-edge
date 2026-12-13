// Auris Voyager Suite — Global Post-Quantum Key Directory & Zero-Knowledge Secure Read Links
// Service: keys.voyager-api.link
// Mirrors operator/machine did:web documents and hosts client-side AES-256-GCM Secure Read Links
// whose one-time decryption key stays strictly in the URL fragment (#k=...), never sent to Cloudflare.

const SERVICE_NAME = "voyager-key-directory";
const REPLAY_WINDOW_SEC = 300;
const MAX_DID_BODY_BYTES = 65536; // 64 KiB
const MAX_WEBVH_BODY_BYTES = 262144; // 256 KiB
const MAX_WEBVH_ENTRIES = 1000;
const MAX_WEBVH_UPDATE_KEYS = 16;
const MAX_PREKEY_BODY_BYTES = 262144; // 256 KiB
const MAX_OPKS_PER_BATCH = 200;
const MAX_OPKS_STORED = 500;
const DEFAULT_OPK_LOW_WATER = 10;
const MAX_OPK_LOW_WATER = 100;
const MAX_SECURE_READ_BODY_BYTES = 1572864; // 1.5 MiB
const MIN_CIPHERTEXT_BYTES = 16; // AES-GCM 128-bit auth tag minimum
const MAX_CIPHERTEXT_BYTES = 1024 * 1024; // 1 MiB
const MIN_SECURE_READ_TTL_SEC = 60;
const DEFAULT_SECURE_READ_TTL_SEC = 86400; // 24 hours
const MAX_SECURE_READ_TTL_SEC = 604800; // 7 days
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const LINK_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const SCID_RE = /^[A-Za-z0-9_-]{16,128}$/;
const DID_HASH_RE = /^[0-9a-fA-F]{64}$/;
const WEBVH_VERSION_ID_RE = /^([1-9]\d{0,9})-([0-9a-f]{64})$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const PREKEY_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const KEM_ALG_RE = /^[A-Za-z0-9_+.-]{3,64}$/;
const BASE64_RE = /^[A-Za-z0-9+/=_-]+$/;
const SIG_HEADER_RE = /^sha256=[0-9a-fA-F]{64}$/;
const HSTS_HEADER = "max-age=63072000; includeSubDomains; preload";
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Map([...BASE58_ALPHABET].map((ch, idx) => [ch, BigInt(idx)]));

const SECURE_READ_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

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

function toBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function generateSecureId() {
  const buf = new Uint8Array(18);
  crypto.getRandomValues(buf);
  return toBase64Url(buf);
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

function hasNestedPlaintextKey(value, depth = 0) {
  if (value === null || typeof value !== "object") {
    return false;
  }
  // Fail closed on overly deep objects to prevent nesting-depth bypasses
  if (depth > 32) {
    return true;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      if (hasNestedPlaintextKey(item, depth + 1)) {
        return true;
      }
    }
    return false;
  }
  for (const key of Object.keys(value)) {
    if (key.toLowerCase() === "plaintext") {
      return true;
    }
    if (hasNestedPlaintextKey(value[key], depth + 1)) {
      return true;
    }
  }
  return false;
}

function jsonNoStore(body, status = 200, extraHeaders = {}) {
  return Response.json(body, {
    status,
    headers: {
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Strict-Transport-Security": HSTS_HEADER,
      ...extraHeaders,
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

function decodeBase64ByteLength(input, maxBytes) {
  if (typeof input !== "string" || input.length === 0 || !BASE64_RE.test(input)) {
    return -1;
  }
  if (input.length > Math.ceil((maxBytes * 4) / 3) + 8) {
    return maxBytes + 1;
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  try {
    return atob(normalized + "=".repeat(padLen)).length;
  } catch (_err) {
    return -1;
  }
}

function renderSecureReadHtml() {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <title>Auris Voyager — Zero-Knowledge Secure Read</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0f14;
      --panel: #131a23;
      --border: #253244;
      --fg: #e7eef7;
      --muted: #8ea1b8;
      --accent: #56b6c2;
      --warn: #e5c07b;
      --err: #e06c75;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: var(--bg);
      color: var(--fg);
      font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
    }
    main {
      width: 100%;
      max-width: 720px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px;
    }
    h1 { margin: 0 0 8px; font-size: 1.25rem; }
    p.meta { margin: 0 0 18px; color: var(--muted); font-size: 0.9rem; line-height: 1.5; }
    .controls { display: flex; gap: 12px; align-items: center; margin-bottom: 16px; }
    button {
      background: var(--accent);
      color: #081018;
      border: 0;
      border-radius: 8px;
      padding: 10px 16px;
      font-weight: 600;
      cursor: pointer;
    }
    button:disabled { opacity: 0.5; cursor: not-allowed; }
    .status { font-size: 0.9rem; color: var(--muted); }
    .status.warn { color: var(--warn); }
    .status.err { color: var(--err); }
    pre.plaintext {
      display: none;
      margin: 16px 0 0;
      padding: 16px;
      background: #0a0e13;
      border: 1px solid var(--border);
      border-radius: 8px;
      white-space: pre-wrap;
      word-break: break-word;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.92rem;
      line-height: 1.55;
    }
  </style>
</head>
<body>
  <main>
    <h1>Zero-Knowledge Encrypted Message</h1>
    <p class="meta">
      Decryption happens locally in your browser using WebCrypto AES-256-GCM.
      The decryption key in the URL fragment (<code>#k=...</code>) is never transmitted to the server.
    </p>
    <div class="controls">
      <button id="decryptBtn" type="button">Decrypt Message</button>
      <span id="status" class="status">Ready to decrypt locally.</span>
    </div>
    <pre id="output" class="plaintext"></pre>
  </main>
  <script>
    (function () {
      const btn = document.getElementById("decryptBtn");
      const statusEl = document.getElementById("status");
      const outputEl = document.getElementById("output");

      function setStatus(msg, cls) {
        statusEl.textContent = msg;
        statusEl.className = cls ? "status " + cls : "status";
      }

      function fromBase64Any(input) {
        const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
        const pad = (4 - (normalized.length % 4)) % 4;
        const bin = atob(normalized + "=".repeat(pad));
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
      }

      const hash = window.location.hash ? window.location.hash.slice(1) : "";
      const params = new URLSearchParams(hash);
      const rawKey = params.get("k") || "";
      if (rawKey && window.history && window.history.replaceState) {
        window.history.replaceState(null, "", window.location.pathname);
      }

      const pathMatch = window.location.pathname.match(/^(?:\\/keys)?\\/r\\/([A-Za-z0-9_-]{8,64})$/);
      const linkId = pathMatch ? pathMatch[1] : "";
      const apiPrefix = window.location.pathname.startsWith("/keys/") ? "/keys" : "";

      if (!linkId) {
        btn.disabled = true;
        setStatus("Invalid secure read link.", "err");
        return;
      }
      if (!rawKey) {
        btn.disabled = true;
        setStatus("Missing #k= decryption key in URL fragment.", "err");
        return;
      }

      btn.addEventListener("click", async function () {
        btn.disabled = true;
        setStatus("Fetching ciphertext and decrypting locally...", "");
        try {
          const keyBytes = fromBase64Any(rawKey);
          if (keyBytes.length !== 32) {
            setStatus("Invalid AES-256-GCM key length in URL fragment.", "err");
            return;
          }
          const cryptoKey = await window.crypto.subtle.importKey(
            "raw",
            keyBytes,
            { name: "AES-GCM" },
            false,
            ["decrypt"],
          );
          const res = await fetch(apiPrefix + "/api/secure-read/" + encodeURIComponent(linkId), {
            method: "GET",
            credentials: "omit",
            cache: "no-store",
            referrerPolicy: "no-referrer",
          });
          if (!res.ok) {
            setStatus("Message unavailable, expired, or already burned.", "err");
            return;
          }
          const envelope = await res.json();
          const ivBytes = fromBase64Any(envelope.iv);
          const ctBytes = fromBase64Any(envelope.ciphertext);
          const plainBuf = await window.crypto.subtle.decrypt(
            { name: "AES-GCM", iv: ivBytes },
            cryptoKey,
            ctBytes,
          );
          outputEl.textContent = new TextDecoder().decode(plainBuf);
          outputEl.style.display = "block";
          if (envelope.burned) {
            setStatus("Decrypted locally. This message was burned on the server after reading.", "warn");
          } else {
            setStatus("Decrypted locally via WebCrypto AES-256-GCM.", "");
          }
        } catch (_err) {
          setStatus("Decryption failed. Verify the link and key fragment.", "err");
        }
      });
    })();
  </script>
</body>
</html>`;
}

const HEALTH_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
};

/**
 * Strongly-consistent SQLite Durable Object for atomic burn_after_read Secure Read Links.
 * Eliminates Cloudflare KV eventual-consistency multi-read races.
 */
export class SecureReadDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx?.storage?.sql || null;
    this._mem = new Map();
    if (this.sql) {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS secure_reads (
           id TEXT PRIMARY KEY,
           record_json TEXT NOT NULL,
           burn_after_read INTEGER NOT NULL DEFAULT 0,
           expires_at INTEGER NOT NULL
         )`,
      );
      this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_sr_expires ON secure_reads (expires_at)`);
    }
  }

  async alarm() {
    const nowSec = Math.floor(Date.now() / 1000);
    if (this.sql) {
      this.sql.exec(`DELETE FROM secure_reads WHERE expires_at <= ?`, nowSec);
    } else {
      for (const [k, v] of this._mem.entries()) {
        if (v.expires_at <= nowSec) this._mem.delete(k);
      }
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    const nowSec = Math.floor(Date.now() / 1000);

    if (request.method === "POST" && url.pathname === "/put") {
      const { id, record, ttlSec } = await request.json();
      const ttl = Math.max(MIN_SECURE_READ_TTL_SEC, Math.min(MAX_SECURE_READ_TTL_SEC, Number(ttlSec) || DEFAULT_SECURE_READ_TTL_SEC));
      const expiresAt = nowSec + ttl;
      const recordJson = JSON.stringify(record);
      const burn = record.burn_after_read ? 1 : 0;
      if (this.sql) {
        this.sql.exec(`DELETE FROM secure_reads WHERE expires_at <= ?`, nowSec);
        this.sql.exec(
          `INSERT OR REPLACE INTO secure_reads (id, record_json, burn_after_read, expires_at) VALUES (?, ?, ?, ?)`,
          id,
          recordJson,
          burn,
          expiresAt,
        );
      } else {
        this._mem.set(id, { id, record_json: recordJson, burn_after_read: burn, expires_at: expiresAt });
      }
      if (this.ctx?.storage?.setAlarm) {
        await this.ctx.storage.setAlarm(Date.now() + ttl * 1000);
      }
      return jsonNoStore({ ok: true, id }, 201);
    }

    const readMatch = url.pathname.match(/^\/read\/([^/]+)$/);
    if (request.method === "POST" && readMatch) {
      const id = readMatch[1];
      let row = null;
      if (this.sql) {
        const rows = [...this.sql.exec(
          `SELECT record_json, burn_after_read, expires_at FROM secure_reads WHERE id = ? LIMIT 1`,
          id,
        )];
        if (rows.length > 0 && Number(rows[0].expires_at) > nowSec) {
          row = rows[0];
          if (Number(row.burn_after_read) === 1) {
            this.sql.exec(`DELETE FROM secure_reads WHERE id = ?`, id);
          }
        } else if (rows.length > 0) {
          this.sql.exec(`DELETE FROM secure_reads WHERE id = ?`, id);
        }
      } else {
        const rec = this._mem.get(id);
        if (rec && rec.expires_at > nowSec) {
          row = rec;
          if (rec.burn_after_read === 1) {
            this._mem.delete(id);
          }
        } else if (rec) {
          this._mem.delete(id);
        }
      }
      if (!row) {
        return jsonNoStore({ error: "not_found_or_expired" }, 404, { "Referrer-Policy": "no-referrer" });
      }
      const record = JSON.parse(row.record_json);
      return jsonNoStore(
        {
          ok: true,
          id: record.id,
          alg: record.alg,
          iv: record.iv,
          ciphertext: record.ciphertext,
          burn_after_read: Boolean(record.burn_after_read),
          burned: Boolean(record.burn_after_read),
          created_at: record.created_at,
          expires_at: record.expires_at,
        },
        200,
        { "Referrer-Policy": "no-referrer" },
      );
    }

    return jsonNoStore({ error: "not_found" }, 404);
  }
}

function getSecureReadStub(env, linkId) {
  if (!env.SECURE_READ_DO) return null;
  const j = String(env.AURIS_DO_JURISDICTION || "default");
  const ns =
    (j === "eu" || j === "fedramp") && typeof env.SECURE_READ_DO.jurisdiction === "function"
      ? env.SECURE_READ_DO.jurisdiction(j)
      : env.SECURE_READ_DO;
  const id = ns.idFromName(linkId);
  return ns.get(id);
}

// ---------------------------------------------------------------------------
// v2 Cryptography Helpers: Canonical JSON, Base58BTC Multikey, Ed25519 Verify
// ---------------------------------------------------------------------------

export function canonicalJsonString(value, depth = 0) {
  if (depth > 32) {
    throw new Error("canonical_json_depth_exceeded");
  }
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonString(item, depth + 1)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    parts.push(`${JSON.stringify(k)}:${canonicalJsonString(value[k], depth + 1)}`);
  }
  return `{${parts.join(",")}}`;
}

async function sha256Hex(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return toHex(new Uint8Array(digest));
}

function decodeBase64AnyBytes(input, maxBytes = 4096) {
  if (typeof input !== "string" || input.length === 0 || !BASE64_RE.test(input)) {
    return null;
  }
  if (input.length > Math.ceil((maxBytes * 4) / 3) + 8) {
    return null;
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  try {
    const bin = atob(normalized + "=".repeat(padLen));
    if (bin.length > maxBytes) return null;
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch (_err) {
    return null;
  }
}

function decodeBase58Btc(str) {
  if (typeof str !== "string" || str.length === 0 || str.length > 256) {
    return null;
  }
  let acc = 0n;
  for (let i = 0; i < str.length; i++) {
    const val = BASE58_MAP.get(str[i]);
    if (val === undefined) return null;
    acc = acc * 58n + val;
  }
  const bytes = [];
  while (acc > 0n) {
    bytes.push(Number(acc & 0xffn));
    acc >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  while (leadingZeros < str.length && str[leadingZeros] === "1") {
    leadingZeros++;
  }
  const out = new Uint8Array(leadingZeros + bytes.length);
  out.set(bytes, leadingZeros);
  return out;
}

export function encodeEd25519Multibase(raw32Bytes) {
  if (!(raw32Bytes instanceof Uint8Array) || raw32Bytes.length !== 32) {
    throw new Error("Ed25519 public key must be 32 bytes");
  }
  const prefixed = new Uint8Array(34);
  prefixed[0] = 0xed;
  prefixed[1] = 0x01;
  prefixed.set(raw32Bytes, 2);
  let acc = 0n;
  for (const b of prefixed) {
    acc = (acc << 8n) | BigInt(b);
  }
  let encoded = "";
  while (acc > 0n) {
    const rem = Number(acc % 58n);
    encoded = BASE58_ALPHABET[rem] + encoded;
    acc /= 58n;
  }
  for (const b of prefixed) {
    if (b !== 0) break;
    encoded = "1" + encoded;
  }
  return `z${encoded}`;
}

function parseEd25519PublicKeyRaw(keySpec) {
  if (!keySpec) return null;
  if (typeof keySpec === "string") {
    const trimmed = keySpec.trim();
    if (trimmed.startsWith("z") && trimmed.length >= 44 && trimmed.length <= 64) {
      const decoded = decodeBase58Btc(trimmed.slice(1));
      if (decoded && decoded.length === 34 && decoded[0] === 0xed && decoded[1] === 0x01) {
        const raw = decoded.slice(2);
        return { raw, hex: toHex(raw), multibase: trimmed, normalized: trimmed };
      }
      return null;
    }
    const raw = decodeBase64AnyBytes(trimmed, 64);
    if (raw && raw.length === 32) {
      const multibase = encodeEd25519Multibase(raw);
      return { raw, hex: toHex(raw), multibase, normalized: multibase };
    }
    return null;
  }
  if (typeof keySpec === "object" && !Array.isArray(keySpec)) {
    if (keySpec.kty === "OKP" && keySpec.crv === "Ed25519" && typeof keySpec.x === "string") {
      const raw = decodeBase64AnyBytes(keySpec.x, 64);
      if (raw && raw.length === 32) {
        const multibase = encodeEd25519Multibase(raw);
        const canonicalJwk = { kty: "OKP", crv: "Ed25519", x: toBase64Url(raw) };
        return { raw, hex: toHex(raw), multibase, normalized: canonicalJwk };
      }
      return null;
    }
    if (typeof keySpec.publicKeyMultibase === "string") {
      return parseEd25519PublicKeyRaw(keySpec.publicKeyMultibase);
    }
    if (typeof keySpec.publicKeyBase64 === "string") {
      return parseEd25519PublicKeyRaw(keySpec.publicKeyBase64);
    }
    if (keySpec.publicKeyJwk && typeof keySpec.publicKeyJwk === "object") {
      return parseEd25519PublicKeyRaw(keySpec.publicKeyJwk);
    }
  }
  return null;
}

async function verifyEd25519Signature(rawPub32, sigBase64, messageBytes) {
  const sigBytes = decodeBase64AnyBytes(sigBase64, 128);
  if (!sigBytes || sigBytes.length !== 64) {
    return false;
  }
  try {
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      rawPub32,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify("Ed25519", cryptoKey, sigBytes, messageBytes);
  } catch (_err) {
    return false;
  }
}

export async function computeWebVhEntryHash({ versionNumber, previousVersionHash, versionTime, parameters, state }) {
  const canonical = canonicalJsonString({
    versionNumber,
    previousVersionHash: previousVersionHash ?? null,
    versionTime,
    parameters,
    state,
  });
  return sha256Hex(canonical);
}

function replaceScidWithPlaceholder(value, scid, depth = 0) {
  if (depth > 32) {
    throw new Error("canonical_json_depth_exceeded");
  }
  if (typeof value === "string") {
    return value.split(scid).join("{SCID}");
  }
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => replaceScidWithPlaceholder(item, scid, depth + 1));
  }
  const out = {};
  for (const key of Object.keys(value)) {
    out[key] = replaceScidWithPlaceholder(value[key], scid, depth + 1);
  }
  return out;
}

export async function computeWebVhGenesisScid({ versionTime, parameters, state, currentScid = "{SCID}" }) {
  const placeholderParams =
    currentScid === "{SCID}"
      ? { ...parameters, scid: "{SCID}" }
      : replaceScidWithPlaceholder({ ...parameters, scid: "{SCID}" }, currentScid);
  const placeholderState =
    currentScid === "{SCID}" ? state : replaceScidWithPlaceholder(state, currentScid);
  const canonical = canonicalJsonString({
    versionNumber: 1,
    previousVersionHash: null,
    versionTime,
    parameters: placeholderParams,
    state: placeholderState,
  });
  return sha256Hex(canonical);
}

async function isGenesisSelfCertified(scid, genesisEntry) {
  if (!genesisEntry || typeof genesisEntry !== "object" || Array.isArray(genesisEntry)) {
    return false;
  }
  if (!SHA256_HEX_RE.test(scid)) {
    return false;
  }
  if (
    typeof genesisEntry.versionTime !== "string" ||
    !genesisEntry.parameters ||
    typeof genesisEntry.parameters !== "object" ||
    !genesisEntry.state ||
    typeof genesisEntry.state !== "object"
  ) {
    return false;
  }
  try {
    const expectedScid = await computeWebVhGenesisScid({
      versionTime: genesisEntry.versionTime,
      parameters: genesisEntry.parameters,
      state: genesisEntry.state,
      currentScid: scid,
    });
    return timingSafeEqualStrings(scid, expectedScid);
  } catch (_err) {
    return false;
  }
}

function extractWebVhDidDomain(did) {
  if (typeof did !== "string" || !did.startsWith("did:webvh:")) {
    return null;
  }
  const parts = did.split(":");
  if (parts.length < 4 || !parts[3]) {
    return null;
  }
  const decodedHostPort = safeDecode(parts[3]);
  if (decodedHostPort === null) {
    return null;
  }
  const host = decodedHostPort.split(":")[0].toLowerCase().trim();
  if (!DOMAIN_RE.test(host) || host.length > 253) {
    return null;
  }
  return host;
}

function collectActiveWebVhEd25519KeyHexes(webvhRecord) {
  const hexes = new Set();
  if (!webvhRecord || typeof webvhRecord !== "object") {
    return hexes;
  }
  if (Array.isArray(webvhRecord.active_update_keys)) {
    for (const k of webvhRecord.active_update_keys) {
      const parsed = parseEd25519PublicKeyRaw(k);
      if (parsed) hexes.add(parsed.hex);
    }
  }
  const vms = webvhRecord.state?.verificationMethod;
  if (Array.isArray(vms)) {
    for (const vm of vms) {
      const parsed = parseEd25519PublicKeyRaw(vm);
      if (parsed) hexes.add(parsed.hex);
    }
  }
  return hexes;
}

function parseWebVhInputEntries(rawBody, contentType) {
  const trimmed = rawBody.trim();
  if (!trimmed) {
    return { ok: false, status: 400, error: "empty_body" };
  }
  const isExplicitJsonl =
    (contentType || "").toLowerCase().includes("jsonl") ||
    (contentType || "").toLowerCase().includes("ndjson");

  if (!isExplicitJsonl && trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        if (typeof parsed.did_jsonl === "string") {
          return parseWebVhInputEntries(parsed.did_jsonl, "application/jsonl");
        }
        if (Array.isArray(parsed.entries)) {
          if (parsed.entries.length === 0 || parsed.entries.length > MAX_WEBVH_ENTRIES) {
            return { ok: false, status: 400, error: "invalid_entries_count" };
          }
          return { ok: true, entries: parsed.entries };
        }
        if (typeof parsed.versionId === "string") {
          return { ok: true, entries: [parsed] };
        }
      }
    } catch (_err) {
      // Might be multi-line JSONL starting with "{" on line 1; fall through to JSONL parser.
    }
  }

  const lines = trimmed
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length === 0 || lines.length > MAX_WEBVH_ENTRIES) {
    return { ok: false, status: 400, error: "invalid_entries_count" };
  }
  const entries = [];
  for (let i = 0; i < lines.length; i++) {
    let entry;
    try {
      entry = JSON.parse(lines[i]);
    } catch (_err) {
      return { ok: false, status: 400, error: "invalid_jsonl_line", line: i + 1 };
    }
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      return { ok: false, status: 400, error: "invalid_jsonl_entry", line: i + 1 };
    }
    entries.push(entry);
  }
  return { ok: true, entries };
}

function parseUpdateKeysList(rawList, allowEmpty = false) {
  if (!Array.isArray(rawList)) return null;
  if ((!allowEmpty && rawList.length === 0) || rawList.length > MAX_WEBVH_UPDATE_KEYS) {
    return null;
  }
  const parsed = [];
  const seen = new Set();
  for (const item of rawList) {
    const pk = parseEd25519PublicKeyRaw(item);
    if (!pk) return null;
    if (!seen.has(pk.hex)) {
      seen.add(pk.hex);
      parsed.push(pk);
    }
  }
  return parsed;
}

async function verifyAndMergeWebVhChain(scid, incomingEntries, existingRecord, { primaryDomain = "" } = {}) {
  if (existingRecord && existingRecord.deactivated === true) {
    return {
      ok: false,
      status: 409,
      error: "did_deactivated",
      detail: "Deactivated/revoked did:webvh identity is permanently immutable",
    };
  }

  // P2 #6: Validate every incoming entry (including prefix entries) for structure and nested plaintext keys
  for (const rawEntry of incomingEntries) {
    if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) {
      return { ok: false, status: 400, error: "invalid_jsonl_entry" };
    }
    if (hasNestedPlaintextKey(rawEntry)) {
      return { ok: false, status: 400, error: "plaintext_rejected" };
    }
  }

  let entriesToValidate = incomingEntries;
  let baseEntries = [];
  let prevVersionNumber = 0;
  let prevEntryHash = null;
  let prevTimeMs = -Infinity;
  let activeUpdateKeys = null;
  let deactivated = false;
  let immutableDid = null;
  let selfCertified = false;

  if (existingRecord) {
    const firstMatch =
      typeof incomingEntries[0]?.versionId === "string"
        ? incomingEntries[0].versionId.match(WEBVH_VERSION_ID_RE)
        : null;
    if (!firstMatch) {
      return { ok: false, status: 400, error: "invalid_version_id" };
    }
    const firstVer = Number(firstMatch[1]);
    const storedLen = existingRecord.entries.length;
    if (firstVer === 1) {
      if (incomingEntries.length <= storedLen) {
        return { ok: false, status: 409, error: "version_not_monotonic" };
      }
      // Verify prefix matches stored entries identically (prevent history rewrite!)
      for (let i = 0; i < storedLen; i++) {
        let incomingCanon;
        let storedCanon;
        try {
          incomingCanon = canonicalJsonString(incomingEntries[i]);
          storedCanon = canonicalJsonString(existingRecord.entries[i]);
        } catch (_err) {
          return { ok: false, status: 400, error: "invalid_entry_structure" };
        }
        if (incomingCanon !== storedCanon) {
          return { ok: false, status: 409, error: "history_rewrite_rejected", version: i + 1 };
        }
      }
      baseEntries = existingRecord.entries.slice();
      entriesToValidate = incomingEntries.slice(storedLen);
    } else if (firstVer === existingRecord.latest_version_number + 1) {
      baseEntries = existingRecord.entries.slice();
      entriesToValidate = incomingEntries;
    } else {
      return {
        ok: false,
        status: 409,
        error: "version_not_monotonic",
        expected_next_version: existingRecord.latest_version_number + 1,
      };
    }
    prevVersionNumber = existingRecord.latest_version_number;
    prevEntryHash = existingRecord.latest_entry_hash;
    prevTimeMs = Date.parse(existingRecord.latest_version_time);
    activeUpdateKeys = existingRecord.active_update_keys.map((k) => parseEd25519PublicKeyRaw(k)).filter(Boolean);
    deactivated = Boolean(existingRecord.deactivated);
    immutableDid = existingRecord.did || null;
    selfCertified = Boolean(existingRecord.self_certified);
  }

  const totalCount = baseEntries.length + entriesToValidate.length;
  if (totalCount > MAX_WEBVH_ENTRIES) {
    return { ok: false, status: 400, error: "max_entries_exceeded", max: MAX_WEBVH_ENTRIES };
  }

  const enc = new TextEncoder();
  const validatedNew = [];

  for (const entry of entriesToValidate) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      return { ok: false, status: 400, error: "invalid_jsonl_entry" };
    }
    if (hasNestedPlaintextKey(entry)) {
      return { ok: false, status: 400, error: "plaintext_rejected" };
    }
    if (deactivated) {
      return {
        ok: false,
        status: 409,
        error: "did_deactivated",
        detail: "Cannot append entries after a deactivated/revoked did:webvh entry",
      };
    }

    if (typeof entry.versionId !== "string") {
      return { ok: false, status: 400, error: "invalid_version_id" };
    }
    const verMatch = entry.versionId.match(WEBVH_VERSION_ID_RE);
    if (!verMatch) {
      return { ok: false, status: 400, error: "invalid_version_id" };
    }
    const versionNumber = Number(verMatch[1]);
    const declaredHash = verMatch[2];
    if (versionNumber !== prevVersionNumber + 1) {
      return {
        ok: false,
        status: 400,
        error: "invalid_version_monotonicity",
        expected: prevVersionNumber + 1,
        got: versionNumber,
      };
    }

    if (typeof entry.versionTime !== "string") {
      return { ok: false, status: 400, error: "invalid_version_time" };
    }
    const timeMs = Date.parse(entry.versionTime);
    if (!Number.isFinite(timeMs) || timeMs < prevTimeMs) {
      return { ok: false, status: 400, error: "invalid_version_time" };
    }

    const params = entry.parameters;
    if (!params || typeof params !== "object" || Array.isArray(params)) {
      return { ok: false, status: 400, error: "invalid_parameters" };
    }
    if (params.deactivated !== undefined && typeof params.deactivated !== "boolean") {
      return { ok: false, status: 400, error: "invalid_deactivated_flag" };
    }

    const state = entry.state;
    if (!state || typeof state !== "object" || Array.isArray(state) || typeof state.id !== "string") {
      return { ok: false, status: 400, error: "invalid_did_state" };
    }
    const didPrefix = `did:webvh:${scid}`;
    if (state.id !== didPrefix && !state.id.startsWith(`${didPrefix}:`)) {
      return { ok: false, status: 400, error: "invalid_did_state_id", expected_prefix: didPrefix };
    }

    // P1 #2: Enforce immutable state.id across all updates once created
    if (immutableDid !== null && state.id !== immutableDid) {
      return {
        ok: false,
        status: 400,
        error: "did_state_id_immutable",
        detail: "state.id cannot change after did:webvh genesis",
      };
    }

    // P1 #3: Enforce AURIS_PRIMARY_DOMAIN scoping on state.id when configured
    if (primaryDomain) {
      const didDomain = extractWebVhDidDomain(state.id);
      if (!didDomain || (didDomain !== primaryDomain && !didDomain.endsWith("." + primaryDomain))) {
        return {
          ok: false,
          status: 403,
          error: "domain_not_authorized",
          detail: `This key-directory is scoped to '${primaryDomain}'`,
        };
      }
    }

    const entryDeactivated = params.deactivated === true || state.deactivated === true;

    let authorizedKeys;
    let nextActiveUpdateKeys;
    if (versionNumber === 1) {
      if (params.scid !== scid) {
        return { ok: false, status: 400, error: "scid_mismatch" };
      }
      if (
        entry.previousVersionHash !== undefined &&
        entry.previousVersionHash !== null &&
        entry.previousVersionHash !== scid
      ) {
        return { ok: false, status: 400, error: "broken_hash_chain" };
      }
      const genesisKeys = parseUpdateKeysList(params.updateKeys, false);
      if (!genesisKeys) {
        return { ok: false, status: 400, error: "invalid_update_keys" };
      }
      authorizedKeys = genesisKeys;
      nextActiveUpdateKeys = genesisKeys;
      selfCertified = await isGenesisSelfCertified(scid, entry);
    } else {
      if (params.scid !== undefined && params.scid !== scid) {
        return { ok: false, status: 400, error: "scid_mismatch" };
      }
      if (
        typeof entry.previousVersionHash !== "string" ||
        !SHA256_HEX_RE.test(entry.previousVersionHash) ||
        !timingSafeEqualStrings(entry.previousVersionHash, prevEntryHash)
      ) {
        return { ok: false, status: 400, error: "broken_hash_chain" };
      }
      if (!activeUpdateKeys || activeUpdateKeys.length === 0) {
        return { ok: false, status: 403, error: "no_authorized_update_keys" };
      }
      authorizedKeys = activeUpdateKeys;
      if (params.updateKeys !== undefined) {
        const rotatedKeys = parseUpdateKeysList(params.updateKeys, entryDeactivated);
        if (!rotatedKeys) {
          return { ok: false, status: 400, error: "invalid_update_keys" };
        }
        nextActiveUpdateKeys = rotatedKeys;
      } else {
        nextActiveUpdateKeys = activeUpdateKeys;
      }
    }

    // Verify self-certifying SHA-256 entry hash matches versionId suffix
    let computedHash;
    try {
      computedHash = await computeWebVhEntryHash({
        versionNumber,
        previousVersionHash: entry.previousVersionHash ?? null,
        versionTime: entry.versionTime,
        parameters: params,
        state,
      });
    } catch (_err) {
      return { ok: false, status: 400, error: "invalid_entry_structure" };
    }
    if (!timingSafeEqualStrings(declaredHash, computedHash)) {
      return { ok: false, status: 400, error: "version_hash_mismatch" };
    }

    // Verify Ed25519 aurisProof over canonical entry without aurisProof
    const proof = entry.aurisProof;
    if (!proof || typeof proof !== "object" || Array.isArray(proof)) {
      return { ok: false, status: 401, error: "missing_auris_proof" };
    }
    const sigB64 = typeof proof.signatureBase64 === "string" ? proof.signatureBase64.trim() : "";
    if (!sigB64) {
      return { ok: false, status: 401, error: "invalid_auris_proof" };
    }

    const unsignedEntry = { ...entry };
    delete unsignedEntry.aurisProof;
    let canonicalBytes;
    try {
      canonicalBytes = enc.encode(canonicalJsonString(unsignedEntry));
    } catch (_err) {
      return { ok: false, status: 400, error: "invalid_entry_structure" };
    }

    const explicitKeySpec =
      proof.publicKey !== undefined
        ? proof.publicKey
        : proof.publicKeyMultibase !== undefined
          ? proof.publicKeyMultibase
          : proof.publicKeyJwk !== undefined
            ? proof.publicKeyJwk
            : null;

    let candidateKeys = authorizedKeys;
    if (explicitKeySpec !== null) {
      const explicitParsed = parseEd25519PublicKeyRaw(explicitKeySpec);
      if (!explicitParsed) {
        return { ok: false, status: 401, error: "invalid_auris_proof_key" };
      }
      const match = authorizedKeys.find((k) => timingSafeEqualStrings(k.hex, explicitParsed.hex));
      if (!match) {
        return { ok: false, status: 401, error: "unauthorized_update_key" };
      }
      candidateKeys = [match];
    }

    let proofValid = false;
    for (const k of candidateKeys) {
      if (await verifyEd25519Signature(k.raw, sigB64, canonicalBytes)) {
        proofValid = true;
        break;
      }
    }
    if (!proofValid) {
      return { ok: false, status: 401, error: "invalid_auris_proof" };
    }

    validatedNew.push(entry);
    immutableDid = state.id;
    prevVersionNumber = versionNumber;
    prevEntryHash = computedHash;
    prevTimeMs = timeMs;
    activeUpdateKeys = nextActiveUpdateKeys;
    deactivated = entryDeactivated;
  }

  const allEntries = [...baseEntries, ...validatedNew];
  const latestEntry = allEntries[allEntries.length - 1];
  const didJsonl = allEntries.map((e) => JSON.stringify(e)).join("\n");
  const allStateDids = [...new Set(allEntries.map((e) => e?.state?.id).filter((id) => typeof id === "string"))];

  return {
    ok: true,
    allStateDids,
    record: {
      scid,
      did: latestEntry.state.id,
      self_certified: selfCertified,
      latest_version_number: prevVersionNumber,
      latest_version_id: latestEntry.versionId,
      latest_entry_hash: prevEntryHash,
      latest_version_time: latestEntry.versionTime,
      active_update_keys: (activeUpdateKeys || []).map((k) => k.multibase),
      deactivated,
      state: latestEntry.state,
      did_jsonl: didJsonl,
      entries: allEntries,
      updated_at: new Date().toISOString(),
    },
  };
}

/**
 * Strongly-consistent SQLite Durable Object for Atomic did:webvh Hash-Chain Registry.
 * Keyed by SCID with per-instance serialized write lock to eliminate concurrent read-verify-write races.
 */
export class WebVhRegistryDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx?.storage?.sql || null;
    this._records = new Map();
    this._writeLock = Promise.resolve();
    if (this.sql) {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS webvh_identities (
           scid TEXT PRIMARY KEY,
           did TEXT NOT NULL,
           record_json TEXT NOT NULL,
           deactivated INTEGER NOT NULL DEFAULT 0,
           updated_at INTEGER NOT NULL
         )`,
      );
    }
  }

  _serializeWrite(fn) {
    const next = this._writeLock.then(fn, fn);
    this._writeLock = next.catch(() => {});
    return next;
  }

  _getRecordSync(scid) {
    if (this.sql) {
      const rows = [...this.sql.exec(
        `SELECT record_json FROM webvh_identities WHERE scid = ? LIMIT 1`,
        scid,
      )];
      return rows.length > 0 ? JSON.parse(rows[0].record_json) : null;
    }
    return this._records.get(scid) || null;
  }

  _putRecordSync(record, nowSec) {
    const json = JSON.stringify(record);
    if (this.sql) {
      this.sql.exec(
        `INSERT OR REPLACE INTO webvh_identities (scid, did, record_json, deactivated, updated_at)
         VALUES (?, ?, ?, ?, ?)`,
        record.scid,
        record.did,
        json,
        record.deactivated ? 1 : 0,
        nowSec,
      );
    } else {
      this._records.set(record.scid, record);
    }
  }

  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/v2/webvh/get") {
      const scid = url.searchParams.get("scid") || "";
      const record = this._getRecordSync(scid);
      if (!record) {
        return jsonNoStore({ error: "did_webvh_not_found", scid }, 404);
      }
      return jsonNoStore({ ok: true, record }, 200);
    }

    if (request.method === "POST" && url.pathname === "/v2/webvh/put") {
      const { scid, incomingEntries, primaryDomain, hmacAuthenticated, hmacError, allowUnauthDev } = await request.json();
      return this._serializeWrite(async () => {
        const existingRecord = this._getRecordSync(scid);
        // P1 #3: Fail-closed auth gate inside serialized lock (prevents genesis squatting!)
        if (!hmacAuthenticated && !allowUnauthDev) {
          let selfCertAuthorized = false;
          if (existingRecord) {
            selfCertAuthorized = existingRecord.self_certified === true;
          } else if (Array.isArray(incomingEntries) && incomingEntries.length > 0) {
            selfCertAuthorized = await isGenesisSelfCertified(scid, incomingEntries[0]);
          }
          if (!selfCertAuthorized) {
            const status = hmacError?.status || 401;
            const error = hmacError?.error || "unauthorized";
            return jsonNoStore({ error }, status);
          }
        }

        const verified = await verifyAndMergeWebVhChain(scid, incomingEntries, existingRecord, {
          primaryDomain: primaryDomain || "",
        });
        if (!verified.ok) {
          const errBody = { error: verified.error };
          if (verified.detail) errBody.detail = verified.detail;
          if (verified.expected !== undefined) errBody.expected = verified.expected;
          if (verified.got !== undefined) errBody.got = verified.got;
          if (verified.expected_next_version !== undefined) {
            errBody.expected_next_version = verified.expected_next_version;
          }
          return jsonNoStore(errBody, verified.status);
        }

        const nowSec = Math.floor(Date.now() / 1000);
        this._putRecordSync(verified.record, nowSec);
        return jsonNoStore(
          {
            ok: true,
            scid: verified.record.scid,
            did: verified.record.did,
            versionId: verified.record.latest_version_id,
            versionNumber: verified.record.latest_version_number,
            entryHash: verified.record.latest_entry_hash,
            deactivated: Boolean(verified.record.deactivated),
            entries_count: verified.record.entries.length,
            all_state_dids: verified.allStateDids,
          },
          200,
        );
      });
    }

    return jsonNoStore({ error: "not_found" }, 404);
  }
}

function getWebVhRegistryStub(env, scid) {
  if (!env.WEBVH_REGISTRY_DO) return null;
  const j = String(env.AURIS_DO_JURISDICTION || "default");
  const ns =
    (j === "eu" || j === "fedramp") && typeof env.WEBVH_REGISTRY_DO.jurisdiction === "function"
      ? env.WEBVH_REGISTRY_DO.jurisdiction(j)
      : env.WEBVH_REGISTRY_DO;
  const id = ns.idFromName(scid);
  return ns.get(id);
}

async function lookupWebVhRecord(env, scid) {
  const stub = getWebVhRegistryStub(env, scid);
  if (stub) {
    const res = await stub.fetch(
      new Request(`https://webvh.internal/v2/webvh/get?scid=${encodeURIComponent(scid)}`, { method: "GET" }),
    );
    if (!res.ok) return null;
    const data = await res.json();
    return data.record || null;
  }
  if (env.AURIS_ALLOW_KV_FALLBACK === "true" && env.AURIS_KEYS_KV) {
    const raw = await env.AURIS_KEYS_KV.get(`webvh:${scid}`);
    return raw ? JSON.parse(raw) : null;
  }
  return null;
}

// ---------------------------------------------------------------------------
// v2 Atomic SPK/OPK Prekey Bundles (SQLite Durable Object + KV Fallback)
// ---------------------------------------------------------------------------

/**
 * Strongly-consistent SQLite Durable Object for Atomic Single-Consume OPK Prekey Bundles.
 * Single-threaded synchronous SQLite SELECT + DELETE guarantees two concurrent senders
 * can never claim the same One-Time Prekey (OPK).
 */
export class PrekeyBundleDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx?.storage?.sql || null;
    this._bundles = new Map();
    this._opks = new Map();
    this._consumed = new Map();
    this._revoked = new Set();
    this._seq = 0;
    if (this.sql) {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS prekey_bundles (
           did_hash TEXT PRIMARY KEY,
           did TEXT,
           identity_key_json TEXT NOT NULL,
           identity_key_hex TEXT NOT NULL,
           spk_json TEXT NOT NULL,
           low_water_threshold INTEGER NOT NULL,
           bundle_seq INTEGER NOT NULL DEFAULT 0,
           proof_created_ms INTEGER NOT NULL DEFAULT 0,
           updated_at INTEGER NOT NULL
         )`,
      );
      // Safe idempotent migration for legacy tables
      try {
        this.sql.exec(`ALTER TABLE prekey_bundles ADD COLUMN bundle_seq INTEGER NOT NULL DEFAULT 0`);
      } catch (_err) {}
      try {
        this.sql.exec(`ALTER TABLE prekey_bundles ADD COLUMN proof_created_ms INTEGER NOT NULL DEFAULT 0`);
      } catch (_err) {}
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS prekey_opks (
           seq INTEGER PRIMARY KEY AUTOINCREMENT,
           did_hash TEXT NOT NULL,
           opk_id TEXT NOT NULL,
           opk_json TEXT NOT NULL,
           created_at INTEGER NOT NULL,
           UNIQUE(did_hash, opk_id)
         )`,
      );
      this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_prekey_opks_did ON prekey_opks (did_hash, seq)`);
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS prekey_consumed_opks (
           did_hash TEXT NOT NULL,
           opk_id TEXT NOT NULL,
           consumed_at INTEGER NOT NULL,
           PRIMARY KEY (did_hash, opk_id)
         )`,
      );
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS prekey_revoked_dids (
           did_hash TEXT PRIMARY KEY,
           revoked_at INTEGER NOT NULL
         )`,
      );
    }
  }

  _isRevokedSync(didHash) {
    if (this.sql) {
      const rows = [...this.sql.exec(
        `SELECT 1 FROM prekey_revoked_dids WHERE did_hash = ? LIMIT 1`,
        didHash,
      )];
      return rows.length > 0;
    }
    return this._revoked.has(didHash);
  }

  _markRevokedSync(didHash, nowSec) {
    if (this.sql) {
      this.sql.exec(
        `INSERT OR IGNORE INTO prekey_revoked_dids (did_hash, revoked_at) VALUES (?, ?)`,
        didHash,
        nowSec,
      );
    } else {
      this._revoked.add(didHash);
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    const nowSec = Math.floor(Date.now() / 1000);

    if (request.method === "POST" && url.pathname === "/v2/prekeys/revoke") {
      const { didHash } = await request.json();
      this._markRevokedSync(didHash, nowSec);
      return jsonNoStore({ ok: true, did_hash: didHash, revoked: true }, 200);
    }

    if (request.method === "GET" && url.pathname === "/v2/prekeys/meta") {
      const didHash = url.searchParams.get("didHash") || "";
      const revoked = this._isRevokedSync(didHash);
      let existing = null;
      if (this.sql) {
        const rows = [...this.sql.exec(
          `SELECT did, identity_key_hex, bundle_seq, proof_created_ms FROM prekey_bundles WHERE did_hash = ? LIMIT 1`,
          didHash,
        )];
        if (rows.length > 0) existing = rows[0];
      } else {
        const b = this._bundles.get(didHash);
        if (b) {
          existing = {
            did: b.did,
            identity_key_hex: b.identity_key_hex,
            bundle_seq: b.bundle_seq,
            proof_created_ms: b.proof_created_ms,
          };
        }
      }
      return jsonNoStore({
        ok: true,
        revoked,
        exists: Boolean(existing),
        did: existing ? existing.did || null : null,
        identity_key_hex: existing ? existing.identity_key_hex : null,
      });
    }

    if (request.method === "POST" && url.pathname === "/v2/prekeys/put") {
      const {
        didHash,
        did,
        identityKey,
        identityKeyHex,
        spk,
        opks,
        lowWaterThreshold,
        bundleSeq = 0,
        proofCreatedMs = 0,
        allowKeyRotation = false,
      } = await request.json();

      if (this._isRevokedSync(didHash)) {
        return jsonNoStore({ error: "did_deactivated" }, 409);
      }

      // Pin existing bundle metadata (did, identity_key, seq/timestamp)
      let existing = null;
      if (this.sql) {
        const rows = [...this.sql.exec(
          `SELECT did, identity_key_hex, bundle_seq, proof_created_ms
           FROM prekey_bundles WHERE did_hash = ? LIMIT 1`,
          didHash,
        )];
        if (rows.length > 0) existing = rows[0];
      } else {
        existing = this._bundles.get(didHash) || null;
      }

      if (existing) {
        if (!allowKeyRotation && !timingSafeEqualStrings(existing.identity_key_hex, identityKeyHex)) {
          return jsonNoStore({ error: "identity_key_mismatch" }, 403);
        }
        // P1 #2: NEVER overwrite existing stored bundle.did with null or a different DID
        if (existing.did && did !== null && did !== undefined && did !== existing.did) {
          return jsonNoStore({ error: "did_mismatch" }, 400);
        }
        // P1 #4: Reject SPK rollback or replay (incoming seq/created MUST be strictly > stored)
        const storedSeq = Number(existing.bundle_seq || 0);
        const storedCreatedMs = Number(existing.proof_created_ms || 0);
        if (storedSeq > 0) {
          if (bundleSeq <= storedSeq) {
            return jsonNoStore({ error: "replay_or_rollback", stored_seq: storedSeq }, 409);
          }
        } else if (bundleSeq <= 0) {
          if (proofCreatedMs <= storedCreatedMs) {
            return jsonNoStore({ error: "replay_or_rollback" }, 409);
          }
        }
      }

      const finalDid = existing && existing.did ? existing.did : (did || null);
      const idKeyJson = JSON.stringify(identityKey);
      const spkJson = JSON.stringify(spk);
      let added = 0;
      let remaining = 0;

      if (this.sql) {
        this.sql.exec(
          `INSERT OR REPLACE INTO prekey_bundles
             (did_hash, did, identity_key_json, identity_key_hex, spk_json, low_water_threshold, bundle_seq, proof_created_ms, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          didHash,
          finalDid,
          idKeyJson,
          identityKeyHex,
          spkJson,
          lowWaterThreshold,
          bundleSeq,
          proofCreatedMs,
          nowSec,
        );
        const curCntRows = [...this.sql.exec(
          `SELECT COUNT(*) AS cnt FROM prekey_opks WHERE did_hash = ?`,
          didHash,
        )];
        let curCnt = Number(curCntRows[0]?.cnt || 0);
        for (const opk of opks) {
          if (curCnt >= MAX_OPKS_STORED) break;
          const cons = [...this.sql.exec(
            `SELECT 1 FROM prekey_consumed_opks WHERE did_hash = ? AND opk_id = ? LIMIT 1`,
            didHash,
            opk.opk_id,
          )];
          if (cons.length > 0) continue;
          const dup = [...this.sql.exec(
            `SELECT 1 FROM prekey_opks WHERE did_hash = ? AND opk_id = ? LIMIT 1`,
            didHash,
            opk.opk_id,
          )];
          if (dup.length > 0) continue;
          this.sql.exec(
            `INSERT INTO prekey_opks (did_hash, opk_id, opk_json, created_at) VALUES (?, ?, ?, ?)`,
            didHash,
            opk.opk_id,
            JSON.stringify(opk),
            nowSec,
          );
          added++;
          curCnt++;
        }
        remaining = curCnt;
      } else {
        this._bundles.set(didHash, {
          did_hash: didHash,
          did: finalDid,
          identity_key_json: idKeyJson,
          identity_key_hex: identityKeyHex,
          spk_json: spkJson,
          low_water_threshold: lowWaterThreshold,
          bundle_seq: bundleSeq,
          proof_created_ms: proofCreatedMs,
          updated_at: nowSec,
        });
        if (!this._opks.has(didHash)) this._opks.set(didHash, []);
        if (!this._consumed.has(didHash)) this._consumed.set(didHash, new Set());
        const list = this._opks.get(didHash);
        const cons = this._consumed.get(didHash);
        const existingIds = new Set(list.map((o) => o.opk_id));
        for (const opk of opks) {
          if (list.length >= MAX_OPKS_STORED) break;
          if (cons.has(opk.opk_id) || existingIds.has(opk.opk_id)) continue;
          this._seq += 1;
          list.push({ seq: this._seq, opk_id: opk.opk_id, opk_json: JSON.stringify(opk), created_at: nowSec });
          existingIds.add(opk.opk_id);
          added++;
        }
        remaining = list.length;
      }

      return jsonNoStore({
        ok: true,
        did_hash: didHash,
        did: finalDid,
        spk_id: spk.spk_id,
        seq: bundleSeq || null,
        opks_added: added,
        remaining_opk_count: remaining,
        low_water_threshold: lowWaterThreshold,
        low_water: remaining === 0 || remaining <= lowWaterThreshold,
      });
    }

    if (request.method === "POST" && url.pathname === "/v2/prekeys/claim") {
      const { didHash } = await request.json();
      if (this._isRevokedSync(didHash)) {
        return jsonNoStore({ error: "did_deactivated" }, 409);
      }
      let bundle = null;
      let poppedOpk = null;
      let remaining = 0;

      // Synchronous single-turn SELECT + DELETE (zero await -> strictly atomic!)
      if (this.sql) {
        const bRows = [...this.sql.exec(
          `SELECT did_hash, did, identity_key_json, spk_json, low_water_threshold
           FROM prekey_bundles WHERE did_hash = ? LIMIT 1`,
          didHash,
        )];
        if (bRows.length === 0) {
          return jsonNoStore({ error: "prekey_bundle_not_found" }, 404);
        }
        bundle = bRows[0];
        const opkRows = [...this.sql.exec(
          `SELECT seq, opk_id, opk_json FROM prekey_opks WHERE did_hash = ? ORDER BY seq ASC LIMIT 1`,
          didHash,
        )];
        if (opkRows.length > 0) {
          const row = opkRows[0];
          this.sql.exec(`DELETE FROM prekey_opks WHERE seq = ?`, row.seq);
          this.sql.exec(
            `INSERT OR IGNORE INTO prekey_consumed_opks (did_hash, opk_id, consumed_at) VALUES (?, ?, ?)`,
            didHash,
            row.opk_id,
            nowSec,
          );
          poppedOpk = JSON.parse(row.opk_json);
        }
        const remRows = [...this.sql.exec(
          `SELECT COUNT(*) AS cnt FROM prekey_opks WHERE did_hash = ?`,
          didHash,
        )];
        remaining = Number(remRows[0]?.cnt || 0);
      } else {
        bundle = this._bundles.get(didHash) || null;
        if (!bundle) {
          return jsonNoStore({ error: "prekey_bundle_not_found" }, 404);
        }
        const list = this._opks.get(didHash) || [];
        const cons = this._consumed.get(didHash) || new Set();
        this._consumed.set(didHash, cons);
        if (list.length > 0) {
          const first = list.shift();
          cons.add(first.opk_id);
          poppedOpk = JSON.parse(first.opk_json);
        }
        remaining = list.length;
      }

      const threshold = Number(bundle.low_water_threshold);
      return jsonNoStore({
        ok: true,
        did_hash: didHash,
        did: bundle.did || null,
        identity_key: JSON.parse(bundle.identity_key_json),
        spk: JSON.parse(bundle.spk_json),
        opk: poppedOpk,
        remaining_opk_count: remaining,
        low_water_threshold: threshold,
        low_water: remaining === 0 || remaining <= threshold,
      });
    }

    return jsonNoStore({ error: "not_found" }, 404);
  }
}

function getPrekeyBundleStub(env, didHash) {
  if (!env.PREKEY_BUNDLE_DO) return null;
  const j = String(env.AURIS_DO_JURISDICTION || "default");
  const ns =
    (j === "eu" || j === "fedramp") && typeof env.PREKEY_BUNDLE_DO.jurisdiction === "function"
      ? env.PREKEY_BUNDLE_DO.jurisdiction(j)
      : env.PREKEY_BUNDLE_DO;
  const id = ns.idFromName(didHash);
  return ns.get(id);
}

// Per-isolate serialization map for KV-only fallback mode
const kvPrekeyLocks = new Map();
function withKvPrekeyLock(didHash, fn) {
  const prev = kvPrekeyLocks.get(didHash) || Promise.resolve();
  const next = prev.then(fn, fn);
  const cleanup = next.finally(() => {
    if (kvPrekeyLocks.get(didHash) === cleanup) {
      kvPrekeyLocks.delete(didHash);
    }
  });
  kvPrekeyLocks.set(didHash, cleanup);
  return next;
}

async function validatePrekeyUploadPayload(didHash, rawBody) {
  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch (_err) {
    return { ok: false, status: 400, error: "invalid_json" };
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { ok: false, status: 400, error: "invalid_payload" };
  }
  if (hasNestedPlaintextKey(payload)) {
    return { ok: false, status: 400, error: "plaintext_rejected" };
  }

  let did = null;
  if (payload.did !== undefined && payload.did !== null) {
    if (typeof payload.did !== "string" || payload.did.length === 0 || payload.did.length > 512) {
      return { ok: false, status: 400, error: "invalid_did" };
    }
    const computedHash = await sha256Hex(payload.did);
    if (!timingSafeEqualStrings(computedHash, didHash)) {
      return { ok: false, status: 400, error: "did_hash_mismatch" };
    }
    did = payload.did;
  }

  const parsedIdKey = parseEd25519PublicKeyRaw(payload.identity_key);
  if (!parsedIdKey) {
    return { ok: false, status: 400, error: "invalid_identity_key" };
  }

  const proof = payload.aurisProof;
  if (!proof || typeof proof !== "object" || Array.isArray(proof)) {
    return { ok: false, status: 401, error: "missing_auris_proof" };
  }
  const proofSig = typeof proof.signatureBase64 === "string" ? proof.signatureBase64.trim() : "";
  if (!proofSig) {
    return { ok: false, status: 401, error: "invalid_auris_proof" };
  }

  // P1 #4: Require strictly monotonic seq OR cryptographically bound aurisProof.created within ±REPLAY_WINDOW_SEC
  let bundleSeq = 0;
  let proofCreatedMs = 0;
  if (payload.seq !== undefined) {
    if (typeof payload.seq !== "number" || !Number.isSafeInteger(payload.seq) || payload.seq < 1) {
      return { ok: false, status: 400, error: "invalid_prekey_seq" };
    }
    bundleSeq = payload.seq;
    if (proof.created !== undefined) {
      const parsedMs = typeof proof.created === "string" ? Date.parse(proof.created) : NaN;
      if (!Number.isFinite(parsedMs)) {
        return { ok: false, status: 400, error: "invalid_proof_created" };
      }
      proofCreatedMs = parsedMs;
    }
  } else {
    if (typeof proof.created !== "string") {
      return { ok: false, status: 400, error: "missing_seq_or_proof_created" };
    }
    const parsedMs = Date.parse(proof.created);
    if (!Number.isFinite(parsedMs)) {
      return { ok: false, status: 400, error: "invalid_proof_created" };
    }
    if (Math.abs(Date.now() - parsedMs) > REPLAY_WINDOW_SEC * 1000) {
      return { ok: false, status: 401, error: "stale_timestamp" };
    }
    proofCreatedMs = parsedMs;
  }

  const unsignedBundle = { ...payload };
  delete unsignedBundle.aurisProof;
  const proofMeta = { ...proof };
  delete proofMeta.signatureBase64;
  let boundCanonicalBytes;
  let legacyCanonicalBytes;
  try {
    boundCanonicalBytes = new TextEncoder().encode(
      canonicalJsonString({ ...unsignedBundle, aurisProof: proofMeta }),
    );
    legacyCanonicalBytes = new TextEncoder().encode(canonicalJsonString(unsignedBundle));
  } catch (_err) {
    return { ok: false, status: 400, error: "invalid_payload" };
  }
  let bundleProofOk = await verifyEd25519Signature(parsedIdKey.raw, proofSig, boundCanonicalBytes);
  // When seq is explicitly inside unsignedBundle, allow signing unsignedBundle directly (seq is cryptographically covered).
  if (!bundleProofOk && bundleSeq > 0) {
    bundleProofOk = await verifyEd25519Signature(parsedIdKey.raw, proofSig, legacyCanonicalBytes);
  }
  if (!bundleProofOk) {
    return { ok: false, status: 401, error: "invalid_auris_proof" };
  }

  // Validate SPK
  const spk = payload.spk;
  if (!spk || typeof spk !== "object" || Array.isArray(spk)) {
    return { ok: false, status: 400, error: "invalid_spk" };
  }
  if (typeof spk.spk_id !== "string" || !PREKEY_ID_RE.test(spk.spk_id)) {
    return { ok: false, status: 400, error: "invalid_spk_id" };
  }
  if (typeof spk.kem_alg !== "string" || !KEM_ALG_RE.test(spk.kem_alg)) {
    return { ok: false, status: 400, error: "invalid_spk_kem_alg" };
  }
  const spkPubBytes = decodeBase64ByteLength(spk.public_key_b64, 4096);
  if (spkPubBytes < 32 || spkPubBytes > 4096) {
    return { ok: false, status: 400, error: "invalid_spk_public_key" };
  }
  let spkExpiresAt = null;
  if (spk.expires_at !== undefined && spk.expires_at !== null) {
    if (typeof spk.expires_at !== "string") {
      return { ok: false, status: 400, error: "invalid_spk_expires_at" };
    }
    const expMs = Date.parse(spk.expires_at);
    if (!Number.isFinite(expMs)) {
      return { ok: false, status: 400, error: "invalid_spk_expires_at" };
    }
    if (expMs <= Date.now()) {
      return { ok: false, status: 400, error: "spk_expired" };
    }
    spkExpiresAt = spk.expires_at;
  }
  if (typeof spk.signature_b64 !== "string" || spk.signature_b64.trim().length === 0) {
    return { ok: false, status: 401, error: "missing_spk_signature" };
  }
  const spkSignObj = {
    did_hash: didHash,
    spk_id: spk.spk_id,
    kem_alg: spk.kem_alg,
    public_key_b64: spk.public_key_b64,
    ...(spkExpiresAt ? { expires_at: spkExpiresAt } : {}),
  };
  const spkSigOk = await verifyEd25519Signature(
    parsedIdKey.raw,
    spk.signature_b64.trim(),
    new TextEncoder().encode(canonicalJsonString(spkSignObj)),
  );
  if (!spkSigOk) {
    return { ok: false, status: 401, error: "invalid_spk_signature" };
  }

  const sanitizedSpk = {
    spk_id: spk.spk_id,
    kem_alg: spk.kem_alg,
    public_key_b64: spk.public_key_b64,
    signature_b64: spk.signature_b64.trim(),
    ...(spkExpiresAt ? { expires_at: spkExpiresAt } : {}),
  };

  // Validate OPKs batch
  const rawOpks = payload.opks === undefined ? [] : payload.opks;
  if (!Array.isArray(rawOpks) || rawOpks.length > MAX_OPKS_PER_BATCH) {
    return { ok: false, status: 400, error: "invalid_opks_batch", max_batch: MAX_OPKS_PER_BATCH };
  }
  const sanitizedOpks = [];
  const seenOpkIds = new Set();
  for (const opk of rawOpks) {
    if (!opk || typeof opk !== "object" || Array.isArray(opk)) {
      return { ok: false, status: 400, error: "invalid_opk_entry" };
    }
    if (typeof opk.opk_id !== "string" || !PREKEY_ID_RE.test(opk.opk_id)) {
      return { ok: false, status: 400, error: "invalid_opk_id" };
    }
    if (seenOpkIds.has(opk.opk_id)) {
      return { ok: false, status: 400, error: "duplicate_opk_id", opk_id: opk.opk_id };
    }
    seenOpkIds.add(opk.opk_id);
    if (typeof opk.kem_alg !== "string" || !KEM_ALG_RE.test(opk.kem_alg)) {
      return { ok: false, status: 400, error: "invalid_opk_kem_alg" };
    }
    const opkPubBytes = decodeBase64ByteLength(opk.public_key_b64, 4096);
    if (opkPubBytes < 32 || opkPubBytes > 4096) {
      return { ok: false, status: 400, error: "invalid_opk_public_key" };
    }
    sanitizedOpks.push({
      opk_id: opk.opk_id,
      kem_alg: opk.kem_alg,
      public_key_b64: opk.public_key_b64,
    });
  }

  let lowWaterThreshold = DEFAULT_OPK_LOW_WATER;
  if (payload.low_water_threshold !== undefined) {
    if (
      typeof payload.low_water_threshold !== "number" ||
      !Number.isInteger(payload.low_water_threshold) ||
      payload.low_water_threshold < 1 ||
      payload.low_water_threshold > MAX_OPK_LOW_WATER
    ) {
      return { ok: false, status: 400, error: "invalid_low_water_threshold" };
    }
    lowWaterThreshold = payload.low_water_threshold;
  }

  // P2 #9: Always return normalized public identity key (strips any extra JWK keys such as 'd')
  return {
    ok: true,
    did,
    identityKey: parsedIdKey.normalized,
    identityKeyHex: parsedIdKey.hex,
    spk: sanitizedSpk,
    opks: sanitizedOpks,
    lowWaterThreshold,
    bundleSeq,
    proofCreatedMs,
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const workerName = env.AURIS_WORKER_NAME || SERVICE_NAME;
    const primaryDomain = (env.AURIS_PRIMARY_DOMAIN || "").toLowerCase().trim();

    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/health") {
      if (request.method === "HEAD") {
        return new Response(null, { status: 200, headers: HEALTH_HEADERS });
      }
      return Response.json(
        {
          ok: true,
          service: SERVICE_NAME,
          worker: workerName,
          primary_domain: primaryDomain || "unconfigured",
          kv_bound: Boolean(env.AURIS_KEYS_KV),
          prekey_do_bound: Boolean(env.PREKEY_BUNDLE_DO),
          webvh_do_bound: Boolean(env.WEBVH_REGISTRY_DO),
          v2_webvh: true,
          v2_prekeys: true,
        },
        { headers: HEALTH_HEADERS },
      );
    }

    if (request.method === "GET" && url.pathname === "/.well-known/voyager-attestation.json") {
      return Response.json(
        {
          ok: true,
          role: "key-directory",
          service: SERVICE_NAME,
          worker: workerName,
          operator_slug: env.AURIS_OPERATOR_SLUG || null,
          primary_domain: primaryDomain || "unconfigured",
          do_jurisdiction: env.AURIS_DO_JURISDICTION || "default",
          do_bound: Boolean(env.SECURE_READ_DO),
          prekey_do_bound: Boolean(env.PREKEY_BUNDLE_DO),
          webvh_do_bound: Boolean(env.WEBVH_REGISTRY_DO),
          v2_webvh: true,
          v2_prekeys: true,
          version_metadata: env.CF_VERSION_METADATA || null,
        },
        { headers: HEALTH_HEADERS },
      );
    }

    // GET /.well-known/mta-sts.txt (RFC 8461)
    if (request.method === "GET" && url.pathname === "/.well-known/mta-sts.txt") {
      const mxHost = String(env.AURIS_MTA_STS_MX || `*.${primaryDomain || "voyager-api.link"}`).trim();
      const mode = String(env.AURIS_MTA_STS_MODE || "enforce").trim();
      const maxAge = Math.max(86400, Math.min(31557600, Number(env.AURIS_MTA_STS_MAX_AGE) || 604800));
      const policy = `version: STSv1\nmode: ${mode === "testing" ? "testing" : "enforce"}\nmx: ${mxHost}\nmax_age: ${maxAge}\n`;
      return new Response(policy, {
        status: 200,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "public, max-age=300",
          "X-Content-Type-Options": "nosniff",
          "Strict-Transport-Security": HSTS_HEADER,
        },
      });
    }

    // GET /.well-known/openpgpkey/hu/:zbase32 (WKD)
    const wkdMatch = url.pathname.match(/^\/\.well-known\/openpgpkey\/(?:[^/]+\/)?hu\/([a-z0-9]{32})$/);
    if (request.method === "GET" && wkdMatch) {
      if (!env.AURIS_KEYS_KV) {
        return jsonNoStore({ error: "kv_not_configured" }, 503);
      }
      const targetDomain = primaryDomain || url.hostname.toLowerCase();
      const keyData = await env.AURIS_KEYS_KV.get(`wkd:${targetDomain}:${wkdMatch[1]}`);
      if (!keyData) {
        return jsonNoStore({ error: "wkd_key_not_found" }, 404);
      }
      return new Response(keyData, {
        status: 200,
        headers: {
          "Content-Type": "application/octet-stream",
          "Cache-Control": "public, max-age=300",
          "X-Content-Type-Options": "nosniff",
          "Strict-Transport-Security": HSTS_HEADER,
        },
      });
    }

    // GET /.well-known/did.json
    if (request.method === "GET" && url.pathname === "/.well-known/did.json") {
      if (!env.AURIS_KEYS_KV) {
        return jsonNoStore({ error: "kv_not_configured" }, 503);
      }
      const targetDomain = primaryDomain || url.hostname.toLowerCase();
      const raw = await env.AURIS_KEYS_KV.get(`did:${targetDomain}`);
      if (!raw) {
        return jsonNoStore({ error: "did_not_found", domain: targetDomain }, 404);
      }
      return new Response(raw, {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=300",
          "X-Content-Type-Options": "nosniff",
          "Strict-Transport-Security": HSTS_HEADER,
        },
      });
    }

    // GET /did/:domain and PUT /did/:domain
    const didMatch = url.pathname.match(/^\/did\/([^/]+)$/);
    if (didMatch) {
      if (!env.AURIS_KEYS_KV) {
        return jsonNoStore({ error: "kv_not_configured" }, 503);
      }
      const decodedDomain = safeDecode(didMatch[1]);
      if (decodedDomain === null) {
        return jsonNoStore({ error: "invalid_path_encoding" }, 400);
      }
      const domain = decodedDomain.toLowerCase();
      if (!DOMAIN_RE.test(domain) || domain.length > 253) {
        return jsonNoStore({ error: "invalid_domain" }, 400);
      }

      if (request.method === "GET") {
        const raw = await env.AURIS_KEYS_KV.get(`did:${domain}`);
        if (!raw) {
          return jsonNoStore({ error: "did_not_found", domain }, 404);
        }
        return new Response(raw, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=300",
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": HSTS_HEADER,
          },
        });
      }

      if (request.method === "PUT") {
        const preAuth = precheckHmacHeaders(request, env);
        if (!preAuth.ok) {
          return jsonNoStore({ error: preAuth.error }, preAuth.status);
        }
        const bodyRes = await readBodyWithLimit(request, MAX_DID_BODY_BYTES);
        if (!bodyRes.ok) {
          return jsonNoStore({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
        }
        const rawBody = bodyRes.text;
        const auth = await verifyHmac(request, url.pathname, rawBody, env);
        if (!auth.ok) {
          return jsonNoStore({ error: auth.error }, auth.status);
        }

        let doc;
        try {
          doc = JSON.parse(rawBody);
        } catch (_err) {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }
        if (
          !doc ||
          typeof doc !== "object" ||
          Array.isArray(doc) ||
          typeof doc.id !== "string" ||
          !doc.id.startsWith("did:web:") ||
          doc.id.length <= "did:web:".length
        ) {
          return jsonNoStore(
            { error: "invalid_did_document", detail: "Document 'id' must start with 'did:web:'" },
            400,
          );
        }
        if (primaryDomain && domain !== primaryDomain && !domain.endsWith("." + primaryDomain)) {
          return jsonNoStore(
            { error: "domain_not_authorized", detail: `This key-directory is scoped to '${primaryDomain}'` },
            403,
          );
        }
        const expectedDidId = `did:web:${domain}`;
        if (doc.id !== expectedDidId) {
          return jsonNoStore(
            { error: "did_domain_mismatch", detail: `Document 'id' must exactly match '${expectedDidId}'` },
            400,
          );
        }

        await env.AURIS_KEYS_KV.put(`did:${domain}`, JSON.stringify(doc));
        return jsonNoStore({ ok: true, domain, id: doc.id }, 200);
      }
    }

    // POST /secure-read
    if (request.method === "POST" && url.pathname === "/secure-read") {
      if (!env.SECURE_READ_DO && !env.AURIS_KEYS_KV) {
        return jsonNoStore({ error: "kv_not_configured" }, 503);
      }
      const preAuth = precheckHmacHeaders(request, env);
      if (!preAuth.ok) {
        return jsonNoStore({ error: preAuth.error }, preAuth.status);
      }
      const bodyRes = await readBodyWithLimit(request, MAX_SECURE_READ_BODY_BYTES);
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
      if (hasNestedPlaintextKey(payload)) {
        return jsonNoStore({ error: "plaintext_rejected" }, 400);
      }

      const ivBytes = decodeBase64ByteLength(payload.iv, 64);
      if (ivBytes < 12 || ivBytes > 32) {
        return jsonNoStore({ error: "invalid_iv" }, 400);
      }
      const ctBytes = decodeBase64ByteLength(payload.ciphertext, MAX_CIPHERTEXT_BYTES);
      if (ctBytes < MIN_CIPHERTEXT_BYTES || ctBytes > MAX_CIPHERTEXT_BYTES) {
        return jsonNoStore({ error: "invalid_ciphertext" }, 400);
      }

      let ttlSec = DEFAULT_SECURE_READ_TTL_SEC;
      if (payload.ttl_sec !== undefined) {
        if (
          typeof payload.ttl_sec !== "number" ||
          !Number.isInteger(payload.ttl_sec) ||
          payload.ttl_sec < MIN_SECURE_READ_TTL_SEC ||
          payload.ttl_sec > MAX_SECURE_READ_TTL_SEC
        ) {
          return jsonNoStore(
            {
              error: "invalid_ttl_sec",
              min_ttl_sec: MIN_SECURE_READ_TTL_SEC,
              max_ttl_sec: MAX_SECURE_READ_TTL_SEC,
            },
            400,
          );
        }
        ttlSec = payload.ttl_sec;
      }

      let burnAfterRead = false;
      if (payload.burn_after_read !== undefined) {
        if (typeof payload.burn_after_read !== "boolean") {
          return jsonNoStore({ error: "invalid_burn_after_read" }, 400);
        }
        burnAfterRead = payload.burn_after_read;
      }

      const id = generateSecureId();
      const nowMs = Date.now();
      const record = {
        id,
        alg: "AES-256-GCM",
        iv: payload.iv,
        ciphertext: payload.ciphertext,
        burn_after_read: burnAfterRead,
        created_at: new Date(nowMs).toISOString(),
        expires_at: new Date(nowMs + ttlSec * 1000).toISOString(),
      };

      if (env.SECURE_READ_DO) {
        const stub = getSecureReadStub(env, id);
        await stub.fetch(
          new Request("https://sr.internal/put", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ id, record, ttlSec }),
          }),
        );
      } else {
        await env.AURIS_KEYS_KV.put(`sr:${id}`, JSON.stringify(record), { expirationTtl: ttlSec });
      }

      const origin = (env.AURIS_PUBLIC_ORIGIN || url.origin).replace(/\/+$/, "");
      return jsonNoStore(
        {
          ok: true,
          id,
          url: `${origin}/r/${id}`,
          ttl_sec: ttlSec,
          burn_after_read: burnAfterRead,
          expires_at: record.expires_at,
        },
        201,
      );
    }

    // GET /r/:id — Self-contained zero-knowledge WebCrypto decryption page
    const readPageMatch = url.pathname.match(/^\/r\/([^/]+)$/);
    if (request.method === "GET" && readPageMatch) {
      const id = safeDecode(readPageMatch[1]);
      if (id === null) {
        return jsonNoStore({ error: "invalid_path_encoding" }, 400);
      }
      if (!LINK_ID_RE.test(id)) {
        return jsonNoStore({ error: "invalid_link_id" }, 400);
      }
      return new Response(renderSecureReadHtml(), {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Content-Security-Policy": SECURE_READ_CSP,
          "Referrer-Policy": "no-referrer",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "X-Frame-Options": "DENY",
          "Strict-Transport-Security": HSTS_HEADER,
        },
      });
    }

    // GET /api/secure-read/:id — Returns ciphertext JSON and burns atomically (DO) or via KV fallback
    const readApiMatch = url.pathname.match(/^\/api\/secure-read\/([^/]+)$/);
    if (request.method === "GET" && readApiMatch) {
      if (!env.SECURE_READ_DO && !env.AURIS_KEYS_KV) {
        return jsonNoStore({ error: "kv_not_configured" }, 503);
      }
      const id = safeDecode(readApiMatch[1]);
      if (id === null) {
        return jsonNoStore({ error: "invalid_path_encoding" }, 400);
      }
      if (!LINK_ID_RE.test(id)) {
        return jsonNoStore({ error: "invalid_link_id" }, 400);
      }

      if (env.SECURE_READ_DO) {
        const stub = getSecureReadStub(env, id);
        return stub.fetch(new Request(`https://sr.internal/read/${encodeURIComponent(id)}`, { method: "POST" }));
      }

      const raw = await env.AURIS_KEYS_KV.get(`sr:${id}`);
      if (!raw) {
        return jsonNoStore({ error: "not_found_or_expired" }, 404, {
          "Referrer-Policy": "no-referrer",
        });
      }

      const record = JSON.parse(raw);
      const burned = record.burn_after_read === true;
      if (burned) {
        await env.AURIS_KEYS_KV.delete(`sr:${id}`);
      }

      return jsonNoStore(
        {
          ok: true,
          id: record.id,
          alg: record.alg,
          iv: record.iv,
          ciphertext: record.ciphertext,
          burn_after_read: Boolean(record.burn_after_read),
          burned,
          created_at: record.created_at,
          expires_at: record.expires_at,
        },
        200,
        {
          "Referrer-Policy": "no-referrer",
        },
      );
    }

    // -------------------------------------------------------------------------
    // v2 did:webvh Hash-Chain + Ed25519 aurisProof (/v2/identity/webvh/:scid)
    // -------------------------------------------------------------------------
    const webvhMatch = url.pathname.match(/^\/v2\/identity\/webvh\/([^/]+)$/);
    if (webvhMatch && (request.method === "GET" || request.method === "PUT")) {
      const hasWebVhDo = Boolean(env.WEBVH_REGISTRY_DO);
      if (!hasWebVhDo) {
        if (env.AURIS_ALLOW_KV_FALLBACK !== "true" || !env.AURIS_KEYS_KV) {
          return jsonNoStore(
            {
              error: "durable_object_required",
              detail: "v2 did:webvh registry requires WEBVH_REGISTRY_DO SQLite Durable Object",
            },
            503,
          );
        }
      }
      const scid = safeDecode(webvhMatch[1]);
      if (scid === null) {
        return jsonNoStore({ error: "invalid_path_encoding" }, 400);
      }
      if (!SCID_RE.test(scid)) {
        return jsonNoStore({ error: "invalid_scid" }, 400);
      }

      if (request.method === "GET") {
        const record = await lookupWebVhRecord(env, scid);
        if (!record) {
          return jsonNoStore({ error: "did_webvh_not_found", scid }, 404);
        }
        const wantsJsonl =
          url.searchParams.get("format") === "jsonl" ||
          (request.headers.get("Accept") || "").toLowerCase().includes("application/jsonl");
        if (wantsJsonl) {
          return new Response(record.did_jsonl, {
            status: 200,
            headers: {
              "Content-Type": "application/jsonl; charset=utf-8",
              "Cache-Control": "no-store",
              "X-Content-Type-Options": "nosniff",
              "Strict-Transport-Security": HSTS_HEADER,
            },
          });
        }
        return jsonNoStore({
          ok: true,
          scid: record.scid,
          did: record.did,
          versionId: record.latest_version_id,
          versionNumber: record.latest_version_number,
          entryHash: record.latest_entry_hash,
          deactivated: Boolean(record.deactivated),
          status: record.deactivated ? "deactivated" : "active",
          state: record.state,
          did_jsonl: record.did_jsonl,
          entries: record.entries,
          updated_at: record.updated_at,
        });
      }

      // PUT /v2/identity/webvh/:scid
      const hasHmacSigHeader = Boolean(request.headers.get("X-Auris-Signature"));
      if (hasHmacSigHeader) {
        const preAuth = precheckHmacHeaders(request, env);
        if (!preAuth.ok) {
          return jsonNoStore({ error: preAuth.error }, preAuth.status);
        }
      }
      const bodyRes = await readBodyWithLimit(request, MAX_WEBVH_BODY_BYTES);
      if (!bodyRes.ok) {
        return jsonNoStore({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
      }
      const rawBody = bodyRes.text;

      let hmacAuthenticated = false;
      let hmacError = null;
      if (hasHmacSigHeader) {
        const auth = await verifyHmac(request, url.pathname, rawBody, env);
        if (!auth.ok) {
          return jsonNoStore({ error: auth.error }, auth.status);
        }
        hmacAuthenticated = true;
      } else {
        hmacError = env.AURIS_API_SECRET
          ? { status: 401, error: "unauthorized" }
          : { status: 503, error: "secret_not_configured" };
      }

      const parsedEntries = parseWebVhInputEntries(rawBody, request.headers.get("Content-Type") || "");
      if (!parsedEntries.ok) {
        const errBody = { error: parsedEntries.error };
        if (parsedEntries.line !== undefined) errBody.line = parsedEntries.line;
        return jsonNoStore(errBody, parsedEntries.status);
      }

      const allowUnauthDev = env.AURIS_ALLOW_UNAUTH_WEBVH_DEV === "true";

      async function propagateRevocations(allStateDids) {
        const uniqueDids = [...new Set((allStateDids || []).filter((d) => typeof d === "string" && d.length > 0))];
        for (const revDid of uniqueDids) {
          const revDidHash = await sha256Hex(revDid);
          if (env.AURIS_KEYS_KV) {
            await env.AURIS_KEYS_KV.put(`webvh:revoked:${revDidHash}`, scid);
          }
          const pkStub = getPrekeyBundleStub(env, revDidHash);
          if (pkStub) {
            await pkStub.fetch(
              new Request("https://prekeys.internal/v2/prekeys/revoke", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ didHash: revDidHash }),
              }),
            );
          }
        }
      }

      const webvhStub = getWebVhRegistryStub(env, scid);
      if (webvhStub) {
        const doRes = await webvhStub.fetch(
          new Request("https://webvh.internal/v2/webvh/put", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              scid,
              incomingEntries: parsedEntries.entries,
              primaryDomain,
              hmacAuthenticated,
              hmacError,
              allowUnauthDev,
            }),
          }),
        );
        const doBody = await doRes.json();
        if (!doRes.ok) {
          return jsonNoStore(doBody, doRes.status);
        }
        if (doBody.deactivated) {
          await propagateRevocations(doBody.all_state_dids || (doBody.did ? [doBody.did] : []));
        }
        const { all_state_dids: _omit, ...publicResp } = doBody;
        return jsonNoStore(publicResp, 200);
      }

      // KV fallback (explicitly opted-in via AURIS_ALLOW_KV_FALLBACK=true)
      const kvKey = `webvh:${scid}`;
      const existingRaw = await env.AURIS_KEYS_KV.get(kvKey);
      const existingRecord = existingRaw ? JSON.parse(existingRaw) : null;

      if (!hmacAuthenticated && !allowUnauthDev) {
        let selfCertAuthorized = false;
        if (existingRecord) {
          selfCertAuthorized = existingRecord.self_certified === true;
        } else if (parsedEntries.entries.length > 0) {
          selfCertAuthorized = await isGenesisSelfCertified(scid, parsedEntries.entries[0]);
        }
        if (!selfCertAuthorized) {
          return jsonNoStore({ error: hmacError.error }, hmacError.status);
        }
      }

      const verified = await verifyAndMergeWebVhChain(scid, parsedEntries.entries, existingRecord, { primaryDomain });
      if (!verified.ok) {
        const errBody = { error: verified.error };
        if (verified.detail) errBody.detail = verified.detail;
        if (verified.expected !== undefined) errBody.expected = verified.expected;
        if (verified.got !== undefined) errBody.got = verified.got;
        if (verified.expected_next_version !== undefined) {
          errBody.expected_next_version = verified.expected_next_version;
        }
        return jsonNoStore(errBody, verified.status);
      }

      await env.AURIS_KEYS_KV.put(kvKey, JSON.stringify(verified.record));
      if (verified.record.deactivated) {
        await propagateRevocations(verified.allStateDids);
      }
      return jsonNoStore(
        {
          ok: true,
          scid: verified.record.scid,
          did: verified.record.did,
          versionId: verified.record.latest_version_id,
          versionNumber: verified.record.latest_version_number,
          entryHash: verified.record.latest_entry_hash,
          deactivated: Boolean(verified.record.deactivated),
          entries_count: verified.record.entries.length,
        },
        200,
      );
    }

    // -------------------------------------------------------------------------
    // v2 Atomic SPK/OPK Prekey Bundles (/v2/prekeys/:didHash & /claim)
    // -------------------------------------------------------------------------
    const prekeyPutMatch = url.pathname.match(/^\/v2\/prekeys\/([^/]+)$/);
    if (request.method === "PUT" && prekeyPutMatch) {
      const hasPrekeyDo = Boolean(env.PREKEY_BUNDLE_DO);
      if (!hasPrekeyDo) {
        if (env.AURIS_ALLOW_KV_FALLBACK !== "true" || !env.AURIS_KEYS_KV) {
          return jsonNoStore(
            {
              error: "durable_object_required",
              detail: "v2 prekeys require PREKEY_BUNDLE_DO SQLite Durable Object",
            },
            503,
          );
        }
      }
      const rawDidHash = safeDecode(prekeyPutMatch[1]);
      if (rawDidHash === null) {
        return jsonNoStore({ error: "invalid_path_encoding" }, 400);
      }
      if (!DID_HASH_RE.test(rawDidHash)) {
        return jsonNoStore({ error: "invalid_did_hash" }, 400);
      }
      const didHash = rawDidHash.toLowerCase();

      // P1 #2: Unconditionally check revocation marker BEFORE accepting updates
      if (env.AURIS_KEYS_KV && (await env.AURIS_KEYS_KV.get(`webvh:revoked:${didHash}`))) {
        return jsonNoStore({ error: "did_deactivated" }, 409);
      }

      const hasHmacSigHeader = Boolean(request.headers.get("X-Auris-Signature"));
      if (hasHmacSigHeader) {
        const preAuth = precheckHmacHeaders(request, env);
        if (!preAuth.ok) {
          return jsonNoStore({ error: preAuth.error }, preAuth.status);
        }
      }

      const bodyRes = await readBodyWithLimit(request, MAX_PREKEY_BODY_BYTES);
      if (!bodyRes.ok) {
        return jsonNoStore({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
      }
      const rawBody = bodyRes.text;

      let hmacAuthenticated = false;
      if (hasHmacSigHeader) {
        const auth = await verifyHmac(request, url.pathname, rawBody, env);
        if (!auth.ok) {
          return jsonNoStore({ error: auth.error }, auth.status);
        }
        hmacAuthenticated = true;
      }

      const validated = await validatePrekeyUploadPayload(didHash, rawBody);
      if (!validated.ok) {
        const errBody = { error: validated.error };
        if (validated.opk_id) errBody.opk_id = validated.opk_id;
        if (validated.max_batch) errBody.max_batch = validated.max_batch;
        return jsonNoStore(errBody, validated.status);
      }

      // Inspect existing stored bundle metadata (for revocation & existing DID preservation)
      const stub = getPrekeyBundleStub(env, didHash);
      let existingDid = null;
      if (stub) {
        const metaRes = await stub.fetch(
          new Request(`https://prekeys.internal/v2/prekeys/meta?didHash=${encodeURIComponent(didHash)}`),
        );
        if (metaRes.ok) {
          const meta = await metaRes.json();
          if (meta.revoked) {
            return jsonNoStore({ error: "did_deactivated" }, 409);
          }
          existingDid = meta.did || null;
        }
      } else if (env.AURIS_KEYS_KV) {
        const exRaw = await env.AURIS_KEYS_KV.get(`prekeys:${didHash}`);
        if (exRaw) {
          existingDid = JSON.parse(exRaw).did || null;
        }
      }

      if (existingDid && validated.did !== null && validated.did !== existingDid) {
        return jsonNoStore({ error: "did_mismatch" }, 400);
      }
      const effectiveDid = validated.did || existingDid;

      // P0 #1 & P1 #2: Bind did:webvh prekey uploads strictly to active did:webvh record & keys
      let hasVerifiedWebVhBinding = false;
      if (effectiveDid && effectiveDid.startsWith("did:webvh:")) {
        const parts = effectiveDid.split(":");
        const scidCandidate = parts[2] || "";
        if (!SCID_RE.test(scidCandidate)) {
          return jsonNoStore({ error: "invalid_did" }, 400);
        }
        const webvhRec = await lookupWebVhRecord(env, scidCandidate);
        if (webvhRec) {
          if (webvhRec.deactivated === true) {
            return jsonNoStore({ error: "did_deactivated" }, 409);
          }
          if (webvhRec.did !== effectiveDid) {
            return jsonNoStore({ error: "did_webvh_mismatch" }, 403);
          }
          const activeKeyHexes = collectActiveWebVhEd25519KeyHexes(webvhRec);
          let keyMatched = false;
          for (const h of activeKeyHexes) {
            if (timingSafeEqualStrings(h, validated.identityKeyHex)) {
              keyMatched = true;
              break;
            }
          }
          if (!keyMatched) {
            return jsonNoStore({ error: "unauthorized_identity_key" }, 403);
          }
          // Verified cryptographic binding ONLY when validated.did was explicitly supplied & matched webvhRec
          if (validated.did !== null) {
            hasVerifiedWebVhBinding = true;
          }
        }
      }

      // P0 #1: Require operator HMAC by default whenever there is NO verified did:webvh key binding!
      if (!hasVerifiedWebVhBinding && !hmacAuthenticated) {
        const auth = await verifyHmac(request, url.pathname, rawBody, env);
        if (!auth.ok) {
          return jsonNoStore({ error: auth.error }, auth.status);
        }
      }

      if (stub) {
        return stub.fetch(
          new Request("https://prekeys.internal/v2/prekeys/put", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              didHash,
              did: effectiveDid,
              identityKey: validated.identityKey,
              identityKeyHex: validated.identityKeyHex,
              spk: validated.spk,
              opks: validated.opks,
              lowWaterThreshold: validated.lowWaterThreshold,
              bundleSeq: validated.bundleSeq,
              proofCreatedMs: validated.proofCreatedMs,
              allowKeyRotation: hasVerifiedWebVhBinding,
            }),
          }),
        );
      }

      // KV fallback with per-didHash serialization lock (explicitly opted-in via AURIS_ALLOW_KV_FALLBACK=true)
      return withKvPrekeyLock(didHash, async () => {
        const kvKey = `prekeys:${didHash}`;
        const existingRaw = await env.AURIS_KEYS_KV.get(kvKey);
        const existing = existingRaw ? JSON.parse(existingRaw) : null;
        if (existing) {
          if (!hasVerifiedWebVhBinding && !timingSafeEqualStrings(existing.identity_key_hex, validated.identityKeyHex)) {
            return jsonNoStore({ error: "identity_key_mismatch" }, 403);
          }
          if (existing.did && validated.did !== null && validated.did !== existing.did) {
            return jsonNoStore({ error: "did_mismatch" }, 400);
          }
          const storedSeq = Number(existing.bundle_seq || 0);
          const storedCreatedMs = Number(existing.proof_created_ms || 0);
          if (storedSeq > 0) {
            if (validated.bundleSeq <= storedSeq) {
              return jsonNoStore({ error: "replay_or_rollback", stored_seq: storedSeq }, 409);
            }
          } else if (validated.bundleSeq <= 0) {
            if (validated.proofCreatedMs <= storedCreatedMs) {
              return jsonNoStore({ error: "replay_or_rollback" }, 409);
            }
          }
        }
        const finalDid = existing && existing.did ? existing.did : effectiveDid;
        const opkList = existing ? existing.opks.slice() : [];
        const consumedSet = new Set(existing ? existing.consumed_opk_ids || [] : []);
        const existingIds = new Set(opkList.map((o) => o.opk_id));
        let added = 0;
        for (const opk of validated.opks) {
          if (opkList.length >= MAX_OPKS_STORED) break;
          if (consumedSet.has(opk.opk_id) || existingIds.has(opk.opk_id)) continue;
          opkList.push(opk);
          existingIds.add(opk.opk_id);
          added++;
        }
        const stored = {
          did_hash: didHash,
          did: finalDid,
          identity_key: validated.identityKey,
          identity_key_hex: validated.identityKeyHex,
          spk: validated.spk,
          opks: opkList,
          consumed_opk_ids: [...consumedSet],
          low_water_threshold: validated.lowWaterThreshold,
          bundle_seq: validated.bundleSeq,
          proof_created_ms: validated.proofCreatedMs,
          updated_at: new Date().toISOString(),
        };
        await env.AURIS_KEYS_KV.put(kvKey, JSON.stringify(stored));
        return jsonNoStore({
          ok: true,
          did_hash: didHash,
          did: finalDid,
          spk_id: validated.spk.spk_id,
          seq: validated.bundleSeq || null,
          opks_added: added,
          remaining_opk_count: opkList.length,
          low_water_threshold: validated.lowWaterThreshold,
          low_water: opkList.length === 0 || opkList.length <= validated.lowWaterThreshold,
        });
      });
    }

    const prekeyClaimMatch = url.pathname.match(/^\/v2\/prekeys\/([^/]+)\/claim$/);
    if (request.method === "POST" && prekeyClaimMatch) {
      const hasPrekeyDo = Boolean(env.PREKEY_BUNDLE_DO);
      if (!hasPrekeyDo) {
        if (env.AURIS_ALLOW_KV_FALLBACK !== "true" || !env.AURIS_KEYS_KV) {
          return jsonNoStore(
            {
              error: "durable_object_required",
              detail: "v2 prekeys require PREKEY_BUNDLE_DO SQLite Durable Object",
            },
            503,
          );
        }
      }
      const rawDidHash = safeDecode(prekeyClaimMatch[1]);
      if (rawDidHash === null) {
        return jsonNoStore({ error: "invalid_path_encoding" }, 400);
      }
      if (!DID_HASH_RE.test(rawDidHash)) {
        return jsonNoStore({ error: "invalid_did_hash" }, 400);
      }
      const didHash = rawDidHash.toLowerCase();

      if (env.AURIS_KEYS_KV && (await env.AURIS_KEYS_KV.get(`webvh:revoked:${didHash}`))) {
        return jsonNoStore({ error: "did_deactivated" }, 409);
      }

      const stub = getPrekeyBundleStub(env, didHash);

      // P1 #2: Check live did:webvh deactivation status via stored bundle.did BEFORE popping any OPK!
      let storedBundleDid = null;
      if (stub) {
        const metaRes = await stub.fetch(
          new Request(`https://prekeys.internal/v2/prekeys/meta?didHash=${encodeURIComponent(didHash)}`),
        );
        if (metaRes.ok) {
          const meta = await metaRes.json();
          if (meta.revoked) {
            return jsonNoStore({ error: "did_deactivated" }, 409);
          }
          storedBundleDid = meta.did || null;
        }
      } else if (env.AURIS_KEYS_KV) {
        const peekRaw = await env.AURIS_KEYS_KV.get(`prekeys:${didHash}`);
        if (peekRaw) {
          storedBundleDid = JSON.parse(peekRaw).did || null;
        }
      }

      if (storedBundleDid && storedBundleDid.startsWith("did:webvh:")) {
        const scidCandidate = storedBundleDid.split(":")[2] || "";
        if (SCID_RE.test(scidCandidate)) {
          const webvhRec = await lookupWebVhRecord(env, scidCandidate);
          if (webvhRec && webvhRec.deactivated === true) {
            if (env.AURIS_KEYS_KV) {
              await env.AURIS_KEYS_KV.put(`webvh:revoked:${didHash}`, scidCandidate);
            }
            if (stub) {
              await stub.fetch(
                new Request("https://prekeys.internal/v2/prekeys/revoke", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify({ didHash }),
                }),
              );
            }
            return jsonNoStore({ error: "did_deactivated" }, 409);
          }
        }
      }

      if (stub) {
        return stub.fetch(
          new Request("https://prekeys.internal/v2/prekeys/claim", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ didHash }),
          }),
        );
      }

      // KV fallback with per-didHash serialization lock (explicitly opted-in via AURIS_ALLOW_KV_FALLBACK=true)
      return withKvPrekeyLock(didHash, async () => {
        const kvKey = `prekeys:${didHash}`;
        const raw = await env.AURIS_KEYS_KV.get(kvKey);
        if (!raw) {
          return jsonNoStore({ error: "prekey_bundle_not_found" }, 404);
        }
        const record = JSON.parse(raw);
        let poppedOpk = null;
        if (Array.isArray(record.opks) && record.opks.length > 0) {
          poppedOpk = record.opks.shift();
          record.consumed_opk_ids = Array.isArray(record.consumed_opk_ids) ? record.consumed_opk_ids : [];
          if (!record.consumed_opk_ids.includes(poppedOpk.opk_id)) {
            record.consumed_opk_ids.push(poppedOpk.opk_id);
          }
          await env.AURIS_KEYS_KV.put(kvKey, JSON.stringify(record));
        }
        const remaining = Array.isArray(record.opks) ? record.opks.length : 0;
        const threshold = Number(record.low_water_threshold || DEFAULT_OPK_LOW_WATER);
        return jsonNoStore({
          ok: true,
          did_hash: didHash,
          did: record.did || null,
          identity_key: record.identity_key,
          spk: record.spk,
          opk: poppedOpk,
          remaining_opk_count: remaining,
          low_water_threshold: threshold,
          low_water: remaining === 0 || remaining <= threshold,
        });
      });
    }

    return jsonNoStore({ error: "not_found" }, 404);
  },
};
