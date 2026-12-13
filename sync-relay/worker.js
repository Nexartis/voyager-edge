// Auris Voyager Suite — Zero-Knowledge Multi-Machine PKG & Social Graph Sync Relay
// Service: sync.voyager-api.link
// Relays strictly client-side encrypted (enc:v1 / ML-KEM-768 + AES-256-GCM) WAL deltas
// between an operator's Omarchy workstations. Plaintext is rejected at the edge.

const SERVICE_NAME = "voyager-sync-relay";
const REPLAY_WINDOW_SEC = 300;
const MAX_REQUEST_BODY_BYTES = 1572864; // 1.5 MiB
const MIN_CIPHERTEXT_BYTES = 16; // AES-GCM 128-bit authentication tag minimum
const MAX_CIPHERTEXT_BYTES = 1024 * 1024; // 1 MiB
const MAX_KEM_CT_CHARS = 4096;
const DEFAULT_TTL_SEC = 2592000; // 30 days
const MAX_TTL_SEC = 2592000;
const MIN_TTL_SEC = 60;
const MAX_SYNC_DELTAS = 2000;
const MAX_WS_CONNECTIONS = 16;
const MAILBOX_MAX_REGISTER_BODY_BYTES = 16384; // 16 KiB
const MAILBOX_MAX_ENVELOPE_BYTES = 131072; // 128 KiB per envelope
const MAILBOX_MAX_ENVELOPES_CAP = 256;
const MAILBOX_MAX_BYTES_CAP = 8 * 1024 * 1024; // 8 MiB per mailbox
const MAILBOX_MIN_BYTES_QUOTA = 1024;
const MAILBOX_MIN_TTL_SEC = 60;
const MAILBOX_MAX_TTL_SEC = 604800; // 7 days
const MAILBOX_NONCE_TTL_SEC = 600; // 2x REPLAY_WINDOW_SEC
const ALLOWED_ENCODINGS = new Set(["enc:v1"]);
const ALLOWED_KEMS = new Set(["ML-KEM-768", "ML-KEM-1024"]);
const DEVICE_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const EPOCH_RE = /^\d{1,16}$/;
const BASE64_RE = /^[A-Za-z0-9+/=_-]+$/;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const SIG_HEADER_RE = /^sha256=[0-9a-fA-F]{64}$/;
const MAILBOX_AUTH_HEADER_RE = /^(?:sha256=)?[0-9a-fA-F]{64}$/;
const MAILBOX_NONCE_RE = /^[A-Za-z0-9._-]{16,128}$/;
const MAILBOX_MSG_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
const MAILBOX_MAC_KEY_RE = /^[A-Za-z0-9+/=._:-]{32,256}$/;
const MAILBOX_KID_RE = /^[A-Za-z0-9._:#-]{1,128}$/;
const SEALED_BOX_SCHEMA_RE = /^[a-z0-9._-]+\/v\d+$/;
const SEALED_BOX_SUITE_RE = /^[A-Za-z0-9_+.-]{3,64}$/;
const WIRE_DIGEST_HEX_RE = /^[0-9a-f]{64}$/;

const RELAY_ENVELOPE_ALLOWED_KEYS = new Set(["schema", "v", "recipient_kid", "sealed_box", "wire_digest"]);
const RELAY_ENVELOPE_REQUIRED_KEYS = new Set(["schema", "v", "recipient_kid", "sealed_box"]);
const SEALED_BOX_ALLOWED_KEYS = new Set([
  "schema",
  "v",
  "suite",
  "recipient_kid",
  "kem_ct_b64",
  "nonce_b64",
  "ciphertext_b64",
  "tag_b64",
]);
const MAILBOX_REGISTER_ALLOWED_KEYS = new Set([
  "mailbox_id",
  "put_mac_key",
  "pop_mac_key",
  "max_envelopes",
  "max_bytes",
  "max_ttl_sec",
]);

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

async function sha256Hex(message) {
  const bytes = typeof message === "string" ? new TextEncoder().encode(message) : message;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return toHex(new Uint8Array(digest));
}

function generateOpaqueHexId(byteLen = 32) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return toHex(buf);
}

function generateMsgId() {
  const buf = new Uint8Array(18);
  crypto.getRandomValues(buf);
  return `msg_${toBase64Url(buf)}`;
}

function isValidMailboxId(id) {
  if (typeof id !== "string") {
    return false;
  }
  // Strict opaque 32-byte hex (64 hex chars)
  if (/^[0-9a-fA-F]{64}$/.test(id)) {
    return true;
  }
  // Or strict opaque 32-byte base64url (43 unpadded or 44 padded chars decoding to 32 bytes)
  if (/^[A-Za-z0-9_-]{43}=?$/.test(id)) {
    const normalized = id.replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (normalized.length % 4)) % 4;
    try {
      const decoded = atob(normalized + "=".repeat(padLen));
      return decoded.length === 32;
    } catch (_err) {
      return false;
    }
  }
  return false;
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

async function timingSafeEqualHashed(a, b) {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(String(a))),
    crypto.subtle.digest("SHA-256", enc.encode(String(b))),
  ]);
  return crypto.subtle.timingSafeEqual(new Uint8Array(da), new Uint8Array(db));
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

function decodeBase64ByteLength(input, maxBytes = MAX_CIPHERTEXT_BYTES) {
  if (typeof input !== "string" || input.length === 0) {
    return -1;
  }
  if (!BASE64_RE.test(input)) {
    return -1;
  }
  // Quick upper-bound guard before decoding (~1.37 MiB base64 for 1 MiB raw)
  if (input.length > Math.ceil((maxBytes * 4) / 3) + 8) {
    return maxBytes + 1;
  }
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  try {
    const bin = atob(normalized + "=".repeat(padLen));
    return bin.length;
  } catch (_err) {
    return -1;
  }
}

function safeDecode(segment) {
  try {
    return decodeURIComponent(segment);
  } catch (_err) {
    return null;
  }
}

function resolveTtlSec(env) {
  const parsed = Number(env.AURIS_SYNC_TTL_SEC);
  if (!Number.isFinite(parsed)) {
    return DEFAULT_TTL_SEC;
  }
  return Math.max(MIN_TTL_SEC, Math.min(MAX_TTL_SEC, Math.floor(parsed)));
}

const HEALTH_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
};

function getSyncVaultStub(env) {
  if (!env.SYNC_VAULT_DO) return null;
  const doName = String(env.AURIS_OPERATOR_SLUG || env.AURIS_WORKER_NAME || "operator-sync");
  const j = String(env.AURIS_DO_JURISDICTION || "default");
  const ns = (j === "eu" || j === "fedramp") && typeof env.SYNC_VAULT_DO.jurisdiction === "function"
    ? env.SYNC_VAULT_DO.jurisdiction(j)
    : env.SYNC_VAULT_DO;
  const id = ns.idFromName(doName);
  return ns.get(id);
}

function getMailboxStub(env, mailboxId) {
  if (env.MAILBOX_DO) {
    const j = String(env.AURIS_DO_JURISDICTION || "default");
    const ns = (j === "eu" || j === "fedramp") && typeof env.MAILBOX_DO.jurisdiction === "function"
      ? env.MAILBOX_DO.jurisdiction(j)
      : env.MAILBOX_DO;
    const id = ns.idFromName(mailboxId);
    return ns.get(id);
  }
  if (env.SYNC_VAULT_DO) {
    return getSyncVaultStub(env);
  }
  return null;
}

function getProvisioningSecret(env) {
  return env.AURIS_MAILBOX_PROVISIONING_SECRET || env.AURIS_API_SECRET || "";
}

async function precheckProvisioningAuth(request, env) {
  const secret = getProvisioningSecret(env);
  const staticToken = env.AURIS_MAILBOX_PROVISIONING_TOKEN || "";
  if (!secret && !staticToken) {
    return { ok: false, status: 503, error: "secret_not_configured" };
  }
  const authz = request.headers.get("Authorization") || "";
  if (authz.startsWith("Bearer ")) {
    const provided = authz.slice("Bearer ".length).trim();
    if (!provided) {
      return { ok: false, status: 401, error: "unauthorized" };
    }
    let matched = false;
    if (staticToken && (await timingSafeEqualHashed(provided, staticToken))) {
      matched = true;
    }
    if (secret) {
      const derived = toHex(await hmacSha256Bytes(secret, "omarchy.mailbox.provision/v2"));
      if (await timingSafeEqualHashed(provided.toLowerCase(), derived)) {
        matched = true;
      }
    }
    if (!matched) {
      return { ok: false, status: 401, error: "unauthorized" };
    }
    return { ok: true, mode: "bearer" };
  }

  if (!secret) {
    return { ok: false, status: 401, error: "unauthorized" };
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
  return { ok: true, mode: "hmac", secret, ts, sig };
}

async function finalizeProvisioningAuth(pre, request, pathname, rawBody) {
  if (pre.mode === "bearer") {
    return { ok: true };
  }
  const canonical = `${pre.ts}.${request.method.toUpperCase()}.${pathname}.${rawBody}`;
  const expected = "sha256=" + toHex(await hmacSha256Bytes(pre.secret, canonical));
  if (!timingSafeEqualStrings(pre.sig, expected)) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  return { ok: true };
}

function precheckMailboxAuthHeaders(request) {
  const authHeader = (request.headers.get("X-Omarchy-Mailbox-Auth") || "").trim();
  const ts = (request.headers.get("X-Omarchy-Timestamp") || "").trim();
  const nonce = (request.headers.get("X-Omarchy-Nonce") || "").trim();
  if (!authHeader || !ts || !nonce) {
    return { ok: false, status: 401, error: "missing_mailbox_auth" };
  }
  if (!/^\d+$/.test(ts)) {
    return { ok: false, status: 401, error: "invalid_timestamp" };
  }
  const tsNum = Number(ts);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > REPLAY_WINDOW_SEC) {
    return { ok: false, status: 401, error: "stale_timestamp" };
  }
  if (!MAILBOX_NONCE_RE.test(nonce)) {
    return { ok: false, status: 401, error: "invalid_nonce" };
  }
  if (!MAILBOX_AUTH_HEADER_RE.test(authHeader)) {
    return { ok: false, status: 401, error: "unauthorized" };
  }
  const providedHex = authHeader.replace(/^sha256=/i, "").toLowerCase();
  return { ok: true, ts, tsNum, nonce, providedHex };
}

async function verifyMailboxMacRole(meta, requiredRole, canonical, providedHex) {
  const requiredKey = requiredRole === "put" ? meta.put_mac_key : meta.pop_mac_key;
  const oppositeKey = requiredRole === "put" ? meta.pop_mac_key : meta.put_mac_key;
  const expectedRequired = toHex(await hmacSha256Bytes(requiredKey, canonical));
  const expectedOpposite = toHex(await hmacSha256Bytes(oppositeKey, canonical));
  const matchesRequired = timingSafeEqualStrings(providedHex, expectedRequired);
  const matchesOpposite = timingSafeEqualStrings(providedHex, expectedOpposite);
  if (matchesRequired) {
    return { ok: true };
  }
  if (matchesOpposite) {
    return {
      ok: false,
      status: 403,
      error: "forbidden_direction",
      detail: `Credential is bound to '${requiredRole === "put" ? "pop" : "put"}' direction and cannot perform '${requiredRole}' operations`,
    };
  }
  return { ok: false, status: 401, error: "unauthorized" };
}

function validateRelayEnvelopeV1(rawBody) {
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
  for (const key of Object.keys(payload)) {
    if (!RELAY_ENVELOPE_ALLOWED_KEYS.has(key)) {
      return { ok: false, status: 400, error: "disallowed_envelope_field", field: key };
    }
  }
  for (const reqKey of RELAY_ENVELOPE_REQUIRED_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(payload, reqKey)) {
      return { ok: false, status: 400, error: "missing_envelope_field", field: reqKey };
    }
  }
  if (payload.schema !== "omarchy.relay-envelope/v1") {
    return { ok: false, status: 400, error: "invalid_envelope_schema" };
  }
  if (payload.v !== 1) {
    return { ok: false, status: 400, error: "invalid_envelope_version" };
  }
  if (typeof payload.recipient_kid !== "string" || !MAILBOX_KID_RE.test(payload.recipient_kid)) {
    return { ok: false, status: 400, error: "invalid_recipient_kid" };
  }
  if (Object.prototype.hasOwnProperty.call(payload, "wire_digest")) {
    if (typeof payload.wire_digest !== "string" || !WIRE_DIGEST_HEX_RE.test(payload.wire_digest)) {
      return { ok: false, status: 400, error: "invalid_wire_digest" };
    }
  }

  const box = payload.sealed_box;
  if (!box || typeof box !== "object" || Array.isArray(box)) {
    return { ok: false, status: 400, error: "invalid_sealed_box" };
  }
  for (const key of Object.keys(box)) {
    if (!SEALED_BOX_ALLOWED_KEYS.has(key)) {
      return { ok: false, status: 400, error: "disallowed_sealed_box_field", field: key };
    }
  }
  for (const reqKey of SEALED_BOX_ALLOWED_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(box, reqKey)) {
      return { ok: false, status: 400, error: "missing_sealed_box_field", field: reqKey };
    }
  }
  if (typeof box.schema !== "string" || !SEALED_BOX_SCHEMA_RE.test(box.schema) || box.schema.length > 64) {
    return { ok: false, status: 400, error: "invalid_sealed_box_schema" };
  }
  if (box.v !== 1) {
    return { ok: false, status: 400, error: "invalid_sealed_box_version" };
  }
  if (typeof box.suite !== "string" || !SEALED_BOX_SUITE_RE.test(box.suite)) {
    return { ok: false, status: 400, error: "invalid_sealed_box_suite" };
  }
  if (typeof box.recipient_kid !== "string" || box.recipient_kid !== payload.recipient_kid) {
    return { ok: false, status: 400, error: "recipient_kid_mismatch" };
  }

  const kemBytes = decodeBase64ByteLength(box.kem_ct_b64, 4096);
  if (kemBytes < 32 || kemBytes > 4096) {
    return { ok: false, status: 400, error: "invalid_kem_ct_b64" };
  }
  const nonceBytes = decodeBase64ByteLength(box.nonce_b64, 64);
  if (nonceBytes < 12 || nonceBytes > 32) {
    return { ok: false, status: 400, error: "invalid_nonce_b64" };
  }
  const ctBytes = decodeBase64ByteLength(box.ciphertext_b64, MAILBOX_MAX_ENVELOPE_BYTES);
  if (ctBytes < 1 || ctBytes > MAILBOX_MAX_ENVELOPE_BYTES) {
    return { ok: false, status: 400, error: "invalid_ciphertext_b64" };
  }
  const tagBytes = decodeBase64ByteLength(box.tag_b64, 64);
  if (tagBytes < 16 || tagBytes > 32) {
    return { ok: false, status: 400, error: "invalid_tag_b64" };
  }

  const sanitized = {
    schema: "omarchy.relay-envelope/v1",
    v: 1,
    recipient_kid: payload.recipient_kid,
    sealed_box: {
      schema: box.schema,
      v: 1,
      suite: box.suite,
      recipient_kid: box.recipient_kid,
      kem_ct_b64: box.kem_ct_b64,
      nonce_b64: box.nonce_b64,
      ciphertext_b64: box.ciphertext_b64,
      tag_b64: box.tag_b64,
    },
  };
  if (Object.prototype.hasOwnProperty.call(payload, "wire_digest")) {
    sanitized.wire_digest = payload.wire_digest;
  }
  const envelopeJson = JSON.stringify(sanitized);
  const sizeBytes = new TextEncoder().encode(envelopeJson).byteLength;
  if (sizeBytes > MAILBOX_MAX_ENVELOPE_BYTES) {
    return { ok: false, status: 413, error: "payload_too_large", max_bytes: MAILBOX_MAX_ENVELOPE_BYTES };
  }
  return { ok: true, envelope: sanitized, envelopeJson, sizeBytes };
}

/**
 * Shared SQLite/in-memory store for v2 directed blind-relay mailboxes.
 * Used by both dedicated per-mailbox MailboxDO and SyncVaultDO.
 */
class MailboxStore {
  constructor(sql) {
    this.sql = sql || null;
    this._mailboxes = new Map();
    this._envelopes = new Map();
    this._nonces = new Map();
    this._seq = 0;
    if (this.sql) {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS v2_mailboxes (
           mailbox_id TEXT PRIMARY KEY,
           put_mac_key TEXT NOT NULL,
           pop_mac_key TEXT NOT NULL,
           put_mac_key_hash TEXT NOT NULL,
           pop_mac_key_hash TEXT NOT NULL,
           max_envelopes INTEGER NOT NULL,
           max_bytes INTEGER NOT NULL,
           max_ttl_sec INTEGER NOT NULL,
           created_at INTEGER NOT NULL
         )`,
      );
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS v2_mailbox_envelopes (
           msg_id TEXT PRIMARY KEY,
           mailbox_id TEXT NOT NULL,
           seq INTEGER NOT NULL,
           envelope_json TEXT NOT NULL,
           size_bytes INTEGER NOT NULL,
           created_at INTEGER NOT NULL,
           expires_at INTEGER NOT NULL
         )`,
      );
      this.sql.exec(
        `CREATE INDEX IF NOT EXISTS idx_v2_mbox_env ON v2_mailbox_envelopes (mailbox_id, seq)`,
      );
      this.sql.exec(
        `CREATE INDEX IF NOT EXISTS idx_v2_mbox_exp ON v2_mailbox_envelopes (expires_at)`,
      );
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS v2_mailbox_nonces (
           nonce_key TEXT PRIMARY KEY,
           expires_at INTEGER NOT NULL
         )`,
      );
      this.sql.exec(
        `CREATE INDEX IF NOT EXISTS idx_v2_mbox_nonce_exp ON v2_mailbox_nonces (expires_at)`,
      );
    }
  }

  purgeExpired(nowSec) {
    if (this.sql) {
      this.sql.exec(`DELETE FROM v2_mailbox_envelopes WHERE expires_at <= ?`, nowSec);
      this.sql.exec(`DELETE FROM v2_mailbox_nonces WHERE expires_at <= ?`, nowSec);
    } else {
      for (const [k, rec] of this._envelopes.entries()) {
        if (rec.expires_at <= nowSec) this._envelopes.delete(k);
      }
      for (const [k, exp] of this._nonces.entries()) {
        if (exp <= nowSec) this._nonces.delete(k);
      }
    }
  }

  minExpiryMs() {
    let minExp = null;
    if (this.sql) {
      for (const tbl of ["v2_mailbox_envelopes", "v2_mailbox_nonces"]) {
        const rows = [...this.sql.exec(`SELECT MIN(expires_at) AS min_exp FROM ${tbl}`)];
        if (rows.length > 0 && rows[0].min_exp) {
          const ms = Number(rows[0].min_exp) * 1000;
          if (minExp === null || ms < minExp) minExp = ms;
        }
      }
    } else {
      for (const rec of this._envelopes.values()) {
        const ms = rec.expires_at * 1000;
        if (minExp === null || ms < minExp) minExp = ms;
      }
      for (const exp of this._nonces.values()) {
        const ms = exp * 1000;
        if (minExp === null || ms < minExp) minExp = ms;
      }
    }
    return minExp;
  }

  getMailbox(mailboxId) {
    if (this.sql) {
      const rows = [...this.sql.exec(
        `SELECT mailbox_id, put_mac_key, pop_mac_key, put_mac_key_hash, pop_mac_key_hash,
                max_envelopes, max_bytes, max_ttl_sec, created_at
         FROM v2_mailboxes WHERE mailbox_id = ? LIMIT 1`,
        mailboxId,
      )];
      return rows.length > 0 ? rows[0] : null;
    }
    return this._mailboxes.get(mailboxId) || null;
  }

  registerMailbox(record) {
    if (this.getMailbox(record.mailbox_id)) {
      return { ok: false, status: 409, error: "mailbox_already_exists" };
    }
    if (this.sql) {
      this.sql.exec(
        `INSERT INTO v2_mailboxes
           (mailbox_id, put_mac_key, pop_mac_key, put_mac_key_hash, pop_mac_key_hash,
            max_envelopes, max_bytes, max_ttl_sec, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        record.mailbox_id,
        record.put_mac_key,
        record.pop_mac_key,
        record.put_mac_key_hash,
        record.pop_mac_key_hash,
        record.max_envelopes,
        record.max_bytes,
        record.max_ttl_sec,
        record.created_at,
      );
    } else {
      this._mailboxes.set(record.mailbox_id, { ...record });
    }
    return { ok: true };
  }

  consumeNonceSync(mailboxId, nonce, nowSec, tsNum = nowSec) {
    this.purgeExpired(nowSec);
    const nonceKey = `${mailboxId}:${nonce}`;
    const validTs = Number.isFinite(tsNum) ? tsNum : nowSec;
    const exp = Math.max(nowSec, validTs) + REPLAY_WINDOW_SEC + 5;
    if (this.sql) {
      const rows = [...this.sql.exec(
        `SELECT expires_at FROM v2_mailbox_nonces WHERE nonce_key = ? LIMIT 1`,
        nonceKey,
      )];
      if (rows.length > 0 && Number(rows[0].expires_at) > nowSec) {
        return false;
      }
      this.sql.exec(
        `INSERT OR REPLACE INTO v2_mailbox_nonces (nonce_key, expires_at) VALUES (?, ?)`,
        nonceKey,
        exp,
      );
      return true;
    }
    const existing = this._nonces.get(nonceKey);
    if (existing !== undefined && existing > nowSec) {
      return false;
    }
    this._nonces.set(nonceKey, exp);
    return true;
  }

  getUsage(mailboxId, nowSec) {
    this.purgeExpired(nowSec);
    if (this.sql) {
      const rows = [...this.sql.exec(
        `SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes
         FROM v2_mailbox_envelopes WHERE mailbox_id = ? AND expires_at > ?`,
        mailboxId,
        nowSec,
      )];
      return {
        queued_count: Number(rows[0]?.cnt || 0),
        queued_bytes: Number(rows[0]?.total_bytes || 0),
      };
    }
    let cnt = 0;
    let totalBytes = 0;
    for (const rec of this._envelopes.values()) {
      if (rec.mailbox_id === mailboxId && rec.expires_at > nowSec) {
        cnt++;
        totalBytes += rec.size_bytes;
      }
    }
    return { queued_count: cnt, queued_bytes: totalBytes };
  }

  enqueueEnvelopeSync(meta, envelopeJson, sizeBytes, ttlSec, nowSec) {
    const usage = this.getUsage(meta.mailbox_id, nowSec);
    if (usage.queued_count >= Number(meta.max_envelopes)) {
      return {
        ok: false,
        status: 429,
        error: "mailbox_quota_exceeded",
        quota: "envelope_count",
        max_envelopes: Number(meta.max_envelopes),
      };
    }
    if (usage.queued_bytes + sizeBytes > Number(meta.max_bytes)) {
      return {
        ok: false,
        status: 429,
        error: "mailbox_quota_exceeded",
        quota: "byte_limit",
        max_bytes: Number(meta.max_bytes),
      };
    }
    const msgId = generateMsgId();
    const expiresAt = nowSec + ttlSec;
    this._seq += 1;
    let seq = this._seq;
    if (this.sql) {
      const seqRows = [...this.sql.exec(
        `SELECT COALESCE(MAX(seq), 0) AS max_seq FROM v2_mailbox_envelopes WHERE mailbox_id = ?`,
        meta.mailbox_id,
      )];
      seq = Number(seqRows[0]?.max_seq || 0) + 1;
      this.sql.exec(
        `INSERT INTO v2_mailbox_envelopes
           (msg_id, mailbox_id, seq, envelope_json, size_bytes, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        msgId,
        meta.mailbox_id,
        seq,
        envelopeJson,
        sizeBytes,
        nowSec,
        expiresAt,
      );
    } else {
      this._envelopes.set(msgId, {
        msg_id: msgId,
        mailbox_id: meta.mailbox_id,
        seq,
        envelope_json: envelopeJson,
        size_bytes: sizeBytes,
        created_at: nowSec,
        expires_at: expiresAt,
      });
    }
    return {
      ok: true,
      msg_id: msgId,
      size_bytes: sizeBytes,
      queued_count: usage.queued_count + 1,
      queued_bytes: usage.queued_bytes + sizeBytes,
      created_at: new Date(nowSec * 1000).toISOString(),
      expires_at: new Date(expiresAt * 1000).toISOString(),
    };
  }

  listEnvelopesSync(mailboxId, limit, nowSec) {
    const usage = this.getUsage(mailboxId, nowSec);
    let rows = [];
    if (this.sql) {
      rows = [...this.sql.exec(
        `SELECT msg_id, envelope_json, size_bytes, created_at, expires_at
         FROM v2_mailbox_envelopes
         WHERE mailbox_id = ? AND expires_at > ?
         ORDER BY seq ASC LIMIT ?`,
        mailboxId,
        nowSec,
        limit,
      )];
    } else {
      rows = [...this._envelopes.values()]
        .filter((r) => r.mailbox_id === mailboxId && r.expires_at > nowSec)
        .sort((a, b) => a.seq - b.seq)
        .slice(0, limit);
    }
    return {
      ok: true,
      mailbox_id: mailboxId,
      count: rows.length,
      queued_count: usage.queued_count,
      queued_bytes: usage.queued_bytes,
      envelopes: rows.map((r) => ({
        msg_id: r.msg_id,
        received_at: new Date(Number(r.created_at) * 1000).toISOString(),
        expires_at: new Date(Number(r.expires_at) * 1000).toISOString(),
        size_bytes: Number(r.size_bytes),
        envelope: JSON.parse(r.envelope_json),
      })),
    };
  }

  deleteEnvelopeSync(mailboxId, msgId, nowSec) {
    this.purgeExpired(nowSec);
    let existed = false;
    if (this.sql) {
      const rows = [...this.sql.exec(
        `SELECT msg_id FROM v2_mailbox_envelopes WHERE mailbox_id = ? AND msg_id = ? LIMIT 1`,
        mailboxId,
        msgId,
      )];
      if (rows.length > 0) {
        existed = true;
        this.sql.exec(
          `DELETE FROM v2_mailbox_envelopes WHERE mailbox_id = ? AND msg_id = ?`,
          mailboxId,
          msgId,
        );
      }
    } else {
      const rec = this._envelopes.get(msgId);
      if (rec && rec.mailbox_id === mailboxId) {
        existed = true;
        this._envelopes.delete(msgId);
      }
    }
    const usage = this.getUsage(mailboxId, nowSec);
    return {
      ok: true,
      mailbox_id: mailboxId,
      msg_id: msgId,
      deleted: existed,
      queued_count: usage.queued_count,
      queued_bytes: usage.queued_bytes,
    };
  }

  async handleInternalRequest(request, scheduleAlarmFn) {
    const url = new URL(request.url);
    const nowSec = Math.floor(Date.now() / 1000);

    // DO-internal RPC invoked by handleV2MailboxRegister (never directly reachable externally)
    if (request.method === "POST" && url.pathname === "/v2/mailbox/register") {
      const record = await request.json();
      const res = this.registerMailbox(record);
      if (!res.ok) {
        return jsonResponse({ error: res.error }, res.status);
      }
      return jsonResponse(
        {
          ok: true,
          mailbox_id: record.mailbox_id,
          put_mac_key_hash: record.put_mac_key_hash,
          pop_mac_key_hash: record.pop_mac_key_hash,
          max_envelopes: record.max_envelopes,
          max_bytes: record.max_bytes,
          max_envelope_bytes: MAILBOX_MAX_ENVELOPE_BYTES,
          max_ttl_sec: record.max_ttl_sec,
        },
        201,
      );
    }

    if (request.method === "POST" && url.pathname === "/v2/mailbox/enqueue") {
      const { mailboxId, canonical, providedHex, nonce, tsNum, rawBody, ttlHeader } = await request.json();
      const meta = this.getMailbox(mailboxId);
      if (!meta) {
        return jsonResponse({ error: "mailbox_not_found" }, 404);
      }
      const auth = await verifyMailboxMacRole(meta, "put", canonical, providedHex);
      if (!auth.ok) {
        return jsonResponse(
          auth.detail ? { error: auth.error, detail: auth.detail } : { error: auth.error },
          auth.status,
        );
      }
      // Synchronous SQLite section (zero await): re-verify timestamp skew -> nonce check -> validate -> enqueue
      const freshNow = Math.floor(Date.now() / 1000);
      if (typeof tsNum !== "number" || !Number.isFinite(tsNum) || Math.abs(freshNow - tsNum) > REPLAY_WINDOW_SEC) {
        return jsonResponse({ error: "stale_timestamp" }, 401);
      }
      if (!this.consumeNonceSync(mailboxId, nonce, freshNow, tsNum)) {
        return jsonResponse({ error: "nonce_replayed" }, 401);
      }
      const validated = validateRelayEnvelopeV1(rawBody);
      if (!validated.ok) {
        await scheduleAlarmFn();
        const body = { error: validated.error };
        if (validated.field) body.field = validated.field;
        if (validated.max_bytes) body.max_bytes = validated.max_bytes;
        return jsonResponse(body, validated.status);
      }
      let ttlSec = Number(meta.max_ttl_sec);
      if (ttlHeader !== null && ttlHeader !== undefined && ttlHeader !== "") {
        const parsedTtl = Number(ttlHeader);
        if (
          !Number.isInteger(parsedTtl) ||
          parsedTtl < MAILBOX_MIN_TTL_SEC ||
          parsedTtl > Number(meta.max_ttl_sec)
        ) {
          await scheduleAlarmFn();
          return jsonResponse(
            { error: "invalid_ttl_sec", min_ttl_sec: MAILBOX_MIN_TTL_SEC, max_ttl_sec: Number(meta.max_ttl_sec) },
            400,
          );
        }
        ttlSec = parsedTtl;
      }
      const enq = this.enqueueEnvelopeSync(meta, validated.envelopeJson, validated.sizeBytes, ttlSec, freshNow);
      await scheduleAlarmFn();
      if (!enq.ok) {
        return jsonResponse(
          {
            error: enq.error,
            quota: enq.quota,
            ...(enq.max_envelopes !== undefined ? { max_envelopes: enq.max_envelopes } : {}),
            ...(enq.max_bytes !== undefined ? { max_bytes: enq.max_bytes } : {}),
          },
          enq.status,
        );
      }
      return jsonResponse({ ok: true, mailbox_id: mailboxId, ...enq }, 201);
    }

    if (request.method === "POST" && url.pathname === "/v2/mailbox/list") {
      const { mailboxId, canonical, providedHex, nonce, tsNum, limit } = await request.json();
      const meta = this.getMailbox(mailboxId);
      if (!meta) {
        return jsonResponse({ error: "mailbox_not_found" }, 404);
      }
      const auth = await verifyMailboxMacRole(meta, "pop", canonical, providedHex);
      if (!auth.ok) {
        return jsonResponse(
          auth.detail ? { error: auth.error, detail: auth.detail } : { error: auth.error },
          auth.status,
        );
      }
      const freshNow = Math.floor(Date.now() / 1000);
      if (typeof tsNum !== "number" || !Number.isFinite(tsNum) || Math.abs(freshNow - tsNum) > REPLAY_WINDOW_SEC) {
        return jsonResponse({ error: "stale_timestamp" }, 401);
      }
      if (!this.consumeNonceSync(mailboxId, nonce, freshNow, tsNum)) {
        return jsonResponse({ error: "nonce_replayed" }, 401);
      }
      const result = this.listEnvelopesSync(mailboxId, limit, freshNow);
      await scheduleAlarmFn();
      return jsonResponse(result, 200);
    }

    if (request.method === "POST" && url.pathname === "/v2/mailbox/delete") {
      const { mailboxId, msgId, canonical, providedHex, nonce, tsNum } = await request.json();
      const meta = this.getMailbox(mailboxId);
      if (!meta) {
        return jsonResponse({ error: "mailbox_not_found" }, 404);
      }
      const auth = await verifyMailboxMacRole(meta, "pop", canonical, providedHex);
      if (!auth.ok) {
        return jsonResponse(
          auth.detail ? { error: auth.error, detail: auth.detail } : { error: auth.error },
          auth.status,
        );
      }
      const freshNow = Math.floor(Date.now() / 1000);
      if (typeof tsNum !== "number" || !Number.isFinite(tsNum) || Math.abs(freshNow - tsNum) > REPLAY_WINDOW_SEC) {
        return jsonResponse({ error: "stale_timestamp" }, 401);
      }
      if (!this.consumeNonceSync(mailboxId, nonce, freshNow, tsNum)) {
        return jsonResponse({ error: "nonce_replayed" }, 401);
      }
      const result = this.deleteEnvelopeSync(mailboxId, msgId, freshNow);
      await scheduleAlarmFn();
      return jsonResponse(result, 200);
    }

    return null;
  }
}

/**
 * Per-Mailbox Isolated SQLite Durable Object for v2 Directed Pairwise Blind-Relay Mailboxes.
 */
export class MailboxDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.mailboxStore = new MailboxStore(ctx?.storage?.sql || null);
  }

  async _scheduleNextAlarm() {
    if (!this.ctx?.storage?.setAlarm) return;
    const nextExp = this.mailboxStore.minExpiryMs();
    if (nextExp !== null) {
      await this.ctx.storage.setAlarm(Math.max(Date.now() + 1000, nextExp));
    }
  }

  async alarm() {
    const nowSec = Math.floor(Date.now() / 1000);
    this.mailboxStore.purgeExpired(nowSec);
    await this._scheduleNextAlarm();
  }

  async fetch(request) {
    const res = await this.mailboxStore.handleInternalRequest(request, () => this._scheduleNextAlarm());
    if (res) return res;
    return jsonResponse({ error: "not_found" }, 404);
  }
}

/**
 * Operator-Dedicated SQLite-Backed Durable Object for Zero-Knowledge Sync Deltas.
 * Single-threaded serialized cursor + Hibernatable WebSocket fan-out across Operator
 * workstations/phones/Agents + DO Alarms for TTL expiry + 1-click Eject `/export`.
 */
export class SyncVaultDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.sql = ctx?.storage?.sql || null;
    this._mem = new Map();
    this.mailboxStore = new MailboxStore(this.sql);
    if (this.sql) {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS sync_deltas (
           key TEXT PRIMARY KEY,
           device_id TEXT NOT NULL,
           epoch INTEGER NOT NULL,
           record_json TEXT NOT NULL,
           expires_at INTEGER NOT NULL
         )`,
      );
      this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_sync_epoch ON sync_deltas (epoch, device_id)`);
      this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_sync_expires ON sync_deltas (expires_at)`);
    }
  }

  async _scheduleNextAlarm() {
    if (!this.ctx?.storage?.setAlarm) return;
    let nextExp = null;
    if (this.sql) {
      const rows = [...this.sql.exec(`SELECT MIN(expires_at) AS min_exp FROM sync_deltas`)];
      if (rows.length > 0 && rows[0].min_exp) nextExp = Number(rows[0].min_exp) * 1000;
    } else {
      for (const rec of this._mem.values()) {
        if (nextExp === null || rec.expires_at * 1000 < nextExp) nextExp = rec.expires_at * 1000;
      }
    }
    const mboxExp = this.mailboxStore.minExpiryMs();
    if (mboxExp !== null && (nextExp === null || mboxExp < nextExp)) {
      nextExp = mboxExp;
    }
    if (nextExp !== null) {
      await this.ctx.storage.setAlarm(Math.max(Date.now() + 1000, nextExp));
    }
  }

  _broadcastDelta(notice) {
    if (!this.ctx?.getWebSockets) return;
    const wire = JSON.stringify(notice);
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(wire);
      } catch (_err) {}
    }
  }

  async alarm() {
    const nowSec = Math.floor(Date.now() / 1000);
    if (this.sql) {
      this.sql.exec(`DELETE FROM sync_deltas WHERE expires_at <= ?`, nowSec);
    } else {
      for (const [k, rec] of this._mem.entries()) {
        if (rec.expires_at <= nowSec) this._mem.delete(k);
      }
    }
    this.mailboxStore.purgeExpired(nowSec);
    await this._scheduleNextAlarm();
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/v2/mailbox/")) {
      const mboxRes = await this.mailboxStore.handleInternalRequest(request, () => this._scheduleNextAlarm());
      if (mboxRes) return mboxRes;
    }
    const nowSec = Math.floor(Date.now() / 1000);

    if (request.method === "GET" && url.pathname === "/ws") {
      if (request.headers.get("Upgrade") !== "websocket" || typeof WebSocketPair === "undefined") {
        return jsonResponse({ error: "websocket_upgrade_required" }, 426);
      }
      if (this.ctx?.getWebSockets && this.ctx.getWebSockets().length >= MAX_WS_CONNECTIONS) {
        return jsonResponse({ error: "ws_connection_limit_reached", max: MAX_WS_CONNECTIONS }, 429);
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      if (this.ctx?.acceptWebSocket) {
        this.ctx.acceptWebSocket(server);
      } else {
        server.accept();
      }
      return new Response(null, { status: 101, webSocket: client });
    }

    if (request.method === "POST" && url.pathname === "/put") {
      const { key, record, ttlSec } = await request.json();
      const ttlRaw = Number(ttlSec ?? DEFAULT_TTL_SEC);
      const expiresAt = nowSec + Math.max(MIN_TTL_SEC, Math.min(MAX_TTL_SEC, Number.isFinite(ttlRaw) ? Math.floor(ttlRaw) : DEFAULT_TTL_SEC));
      const recordJson = JSON.stringify(record);
      if (this.sql) {
        this.sql.exec(`DELETE FROM sync_deltas WHERE expires_at <= ?`, nowSec);
        const cntRows = [...this.sql.exec(`SELECT COUNT(*) AS cnt FROM sync_deltas`)];
        const cnt = Number(cntRows[0]?.cnt || 0);
        if (cnt >= MAX_SYNC_DELTAS) {
          this.sql.exec(
            `DELETE FROM sync_deltas WHERE key IN (SELECT key FROM sync_deltas ORDER BY epoch ASC, key ASC LIMIT ?)`,
            cnt - MAX_SYNC_DELTAS + 1,
          );
        }
        this.sql.exec(
          `INSERT OR REPLACE INTO sync_deltas (key, device_id, epoch, record_json, expires_at) VALUES (?, ?, ?, ?, ?)`,
          key,
          record.device_id,
          record.epoch,
          recordJson,
          expiresAt,
        );
      } else {
        for (const [k, rec] of this._mem.entries()) {
          if (rec.expires_at <= nowSec) this._mem.delete(k);
        }
        while (this._mem.size >= MAX_SYNC_DELTAS) {
          const oldestKey = this._mem.keys().next().value;
          if (!oldestKey) break;
          this._mem.delete(oldestKey);
        }
        this._mem.set(key, {
          key,
          device_id: record.device_id,
          epoch: record.epoch,
          record_json: recordJson,
          expires_at: expiresAt,
        });
      }
      await this._scheduleNextAlarm();
      this._broadcastDelta({
        type: "sync.delta",
        key,
        device_id: record.device_id,
        epoch: record.epoch,
        ciphertext_bytes: record.ciphertext_bytes,
      });
      return jsonResponse({ ok: true, storage: "durable_object_sqlite", key }, 201);
    }

    if (request.method === "GET" && url.pathname === "/list") {
      const sinceRaw = Number(url.searchParams.get("since") ?? -1);
      const sinceEpoch = Number.isFinite(sinceRaw) ? Math.floor(sinceRaw) : -1;
      const excludeDevice = url.searchParams.get("exclude_device") || "";
      const limitRaw = Number(url.searchParams.get("limit") || 100);
      const limit = Math.max(1, Math.min(500, Number.isFinite(limitRaw) ? Math.floor(limitRaw) : 100));
      let rows = [];
      if (this.sql) {
        rows = [...this.sql.exec(
          `SELECT record_json FROM sync_deltas
           WHERE expires_at > ? AND epoch > ? AND (? = '' OR device_id != ?)
           ORDER BY epoch ASC, device_id ASC LIMIT ?`,
          nowSec,
          sinceEpoch,
          excludeDevice,
          excludeDevice,
          limit,
        )];
      } else {
        rows = [...this._mem.values()]
          .filter((r) => r.expires_at > nowSec && r.epoch > sinceEpoch && (!excludeDevice || r.device_id !== excludeDevice))
          .sort((a, b) => a.epoch - b.epoch || String(a.device_id).localeCompare(String(b.device_id)))
          .slice(0, limit);
      }
      const deltas = rows.map((r) => JSON.parse(r.record_json));
      return jsonResponse({
        ok: true,
        storage: "durable_object_sqlite",
        since: sinceEpoch >= 0 ? sinceEpoch : null,
        exclude_device: excludeDevice || null,
        count: deltas.length,
        deltas,
      });
    }

    if (request.method === "GET" && url.pathname === "/export") {
      const limitRaw = Number(url.searchParams.get("limit") || 50);
      const limit = Math.max(1, Math.min(100, Number.isFinite(limitRaw) ? Math.floor(limitRaw) : 50));
      const cursorParam = (url.searchParams.get("cursor") || "").trim();
      const cursorKey = cursorParam === "-1" || cursorParam === "0" ? "" : cursorParam;
      let rows = [];
      if (this.sql) {
        rows = [...this.sql.exec(
          `SELECT key, epoch, record_json, expires_at FROM sync_deltas WHERE expires_at > ? AND key > ? ORDER BY key ASC LIMIT ?`,
          nowSec,
          cursorKey,
          limit + 1,
        )];
      } else {
        rows = [...this._mem.values()]
          .filter((r) => r.expires_at > nowSec && r.key > cursorKey)
          .sort((a, b) => String(a.key).localeCompare(String(b.key)))
          .slice(0, limit + 1);
      }
      const hasMore = rows.length > limit;
      const pageRows = hasMore ? rows.slice(0, limit) : rows;
      return jsonResponse({
        ok: true,
        export_version: 1,
        storage: "durable_object_sqlite",
        exported_at: new Date().toISOString(),
        count: pageRows.length,
        has_more: hasMore,
        next_cursor: hasMore ? pageRows[pageRows.length - 1].key : null,
        deltas: pageRows.map((r) => JSON.parse(r.record_json)),
      });
    }

    return jsonResponse({ error: "not_found" }, 404);
  }

  webSocketMessage(ws, message) {
    if (String(message) === "ping") {
      try {
        ws.send("pong");
      } catch (_err) {}
    }
  }
}

function jsonResponse(body, status = 200) {
  return Response.json(body, {
    status,
    headers: {
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    },
  });
}

async function handleV2MailboxRegister(request, env, url) {
  const hasMailboxDo = Boolean(env.MAILBOX_DO || env.SYNC_VAULT_DO);
  if (!hasMailboxDo) {
    if (env.AURIS_ALLOW_KV_FALLBACK !== "true" || !env.AURIS_SYNC_KV) {
      return jsonResponse(
        {
          error: "durable_object_required",
          detail: "v2 mailboxes require MAILBOX_DO or SYNC_VAULT_DO SQLite Durable Object",
        },
        503,
      );
    }
  }
  const preAuth = await precheckProvisioningAuth(request, env);
  if (!preAuth.ok) {
    return jsonResponse({ error: preAuth.error }, preAuth.status);
  }
  const bodyRes = await readBodyWithLimit(request, MAILBOX_MAX_REGISTER_BODY_BYTES);
  if (!bodyRes.ok) {
    return jsonResponse({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
  }
  const rawBody = bodyRes.text;
  const finAuth = await finalizeProvisioningAuth(preAuth, request, url.pathname, rawBody);
  if (!finAuth.ok) {
    return jsonResponse({ error: finAuth.error }, finAuth.status);
  }

  let payload;
  try {
    payload = JSON.parse(rawBody);
  } catch (_err) {
    return jsonResponse({ error: "invalid_json" }, 400);
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return jsonResponse({ error: "invalid_payload" }, 400);
  }
  if (hasNestedPlaintextKey(payload)) {
    return jsonResponse({ error: "plaintext_rejected" }, 400);
  }
  for (const key of Object.keys(payload)) {
    if (!MAILBOX_REGISTER_ALLOWED_KEYS.has(key)) {
      return jsonResponse({ error: "disallowed_register_field", field: key }, 400);
    }
  }

  const mailboxId = payload.mailbox_id !== undefined ? payload.mailbox_id : generateOpaqueHexId(32);
  if (!isValidMailboxId(mailboxId)) {
    return jsonResponse({ error: "invalid_mailbox_id" }, 400);
  }
  if (typeof payload.put_mac_key !== "string" || !MAILBOX_MAC_KEY_RE.test(payload.put_mac_key)) {
    return jsonResponse({ error: "invalid_put_mac_key" }, 400);
  }
  if (typeof payload.pop_mac_key !== "string" || !MAILBOX_MAC_KEY_RE.test(payload.pop_mac_key)) {
    return jsonResponse({ error: "invalid_pop_mac_key" }, 400);
  }
  if (timingSafeEqualStrings(payload.put_mac_key, payload.pop_mac_key)) {
    return jsonResponse({ error: "keys_must_be_distinct" }, 400);
  }

  let maxEnvelopes = MAILBOX_MAX_ENVELOPES_CAP;
  if (payload.max_envelopes !== undefined) {
    if (
      typeof payload.max_envelopes !== "number" ||
      !Number.isInteger(payload.max_envelopes) ||
      payload.max_envelopes < 1 ||
      payload.max_envelopes > MAILBOX_MAX_ENVELOPES_CAP
    ) {
      return jsonResponse({ error: "invalid_max_envelopes", max: MAILBOX_MAX_ENVELOPES_CAP }, 400);
    }
    maxEnvelopes = payload.max_envelopes;
  }

  let maxBytes = MAILBOX_MAX_BYTES_CAP;
  if (payload.max_bytes !== undefined) {
    if (
      typeof payload.max_bytes !== "number" ||
      !Number.isInteger(payload.max_bytes) ||
      payload.max_bytes < MAILBOX_MIN_BYTES_QUOTA ||
      payload.max_bytes > MAILBOX_MAX_BYTES_CAP
    ) {
      return jsonResponse(
        { error: "invalid_max_bytes", min: MAILBOX_MIN_BYTES_QUOTA, max: MAILBOX_MAX_BYTES_CAP },
        400,
      );
    }
    maxBytes = payload.max_bytes;
  }

  let maxTtlSec = MAILBOX_MAX_TTL_SEC;
  if (payload.max_ttl_sec !== undefined) {
    if (
      typeof payload.max_ttl_sec !== "number" ||
      !Number.isInteger(payload.max_ttl_sec) ||
      payload.max_ttl_sec < MAILBOX_MIN_TTL_SEC ||
      payload.max_ttl_sec > MAILBOX_MAX_TTL_SEC
    ) {
      return jsonResponse(
        { error: "invalid_max_ttl_sec", min: MAILBOX_MIN_TTL_SEC, max: MAILBOX_MAX_TTL_SEC },
        400,
      );
    }
    maxTtlSec = payload.max_ttl_sec;
  }

  const record = {
    mailbox_id: mailboxId,
    put_mac_key: payload.put_mac_key,
    pop_mac_key: payload.pop_mac_key,
    put_mac_key_hash: await sha256Hex(payload.put_mac_key),
    pop_mac_key_hash: await sha256Hex(payload.pop_mac_key),
    max_envelopes: maxEnvelopes,
    max_bytes: maxBytes,
    max_ttl_sec: maxTtlSec,
    created_at: Math.floor(Date.now() / 1000),
  };

  const stub = getMailboxStub(env, mailboxId);
  if (stub) {
    return stub.fetch(
      new Request("https://sync.internal/v2/mailbox/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(record),
      }),
    );
  }

  const existing = await env.AURIS_SYNC_KV.get(`mbox:meta:${mailboxId}`);
  if (existing) {
    return jsonResponse({ error: "mailbox_already_exists" }, 409);
  }
  await env.AURIS_SYNC_KV.put(`mbox:meta:${mailboxId}`, JSON.stringify(record));
  return jsonResponse(
    {
      ok: true,
      mailbox_id: record.mailbox_id,
      put_mac_key_hash: record.put_mac_key_hash,
      pop_mac_key_hash: record.pop_mac_key_hash,
      max_envelopes: record.max_envelopes,
      max_bytes: record.max_bytes,
      max_envelope_bytes: MAILBOX_MAX_ENVELOPE_BYTES,
      max_ttl_sec: record.max_ttl_sec,
    },
    201,
  );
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
          storage_backend: env.MAILBOX_DO || env.SYNC_VAULT_DO ? "durable_object_sqlite" : (env.AURIS_SYNC_KV ? "kv" : "none"),
          kv_bound: Boolean(env.AURIS_SYNC_KV),
          do_bound: Boolean(env.SYNC_VAULT_DO),
          mailbox_do_bound: Boolean(env.MAILBOX_DO),
          v2_mailboxes: true,
        },
        { headers: HEALTH_HEADERS },
      );
    }

    if (request.method === "GET" && url.pathname === "/.well-known/voyager-attestation.json") {
      return jsonResponse({
        ok: true,
        role: "sync-relay",
        service: SERVICE_NAME,
        worker: workerName,
        operator_slug: env.AURIS_OPERATOR_SLUG || null,
        storage_backend: env.SYNC_VAULT_DO ? "durable_object_sqlite" : "kv",
        ws_hibernation: Boolean(env.SYNC_VAULT_DO),
        ciphertext_only: true,
        v2_mailboxes: true,
        version_metadata: env.CF_VERSION_METADATA || null,
      });
    }

    // Authenticated Hibernatable WebSocket push or 1-click Eject export via Operator's dedicated SyncVaultDO
    if (request.method === "GET" && (url.pathname === "/ws" || url.pathname === "/export") && env.SYNC_VAULT_DO) {
      const auth = await verifyHmac(request, url.pathname, "", env);
      if (!auth.ok) {
        return jsonResponse({ error: auth.error }, auth.status);
      }
      const stub = getSyncVaultStub(env);
      return stub.fetch(request);
    }

    // POST /deltas/:deviceId/:epoch
    const postMatch = url.pathname.match(/^\/deltas\/([^/]+)\/([^/]+)$/);
    if (request.method === "POST" && postMatch) {
      if (!env.SYNC_VAULT_DO && !env.AURIS_SYNC_KV) {
        return jsonResponse({ error: "kv_not_configured" }, 503);
      }
      const deviceId = safeDecode(postMatch[1]);
      const epochStr = safeDecode(postMatch[2]);
      if (deviceId === null || epochStr === null) {
        return jsonResponse({ error: "invalid_path_encoding" }, 400);
      }
      const preAuth = precheckHmacHeaders(request, env);
      if (!preAuth.ok) {
        return jsonResponse({ error: preAuth.error }, preAuth.status);
      }
      const bodyRes = await readBodyWithLimit(request, MAX_REQUEST_BODY_BYTES);
      if (!bodyRes.ok) {
        return jsonResponse({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
      }
      const rawBody = bodyRes.text;
      const auth = await verifyHmac(request, url.pathname, rawBody, env);
      if (!auth.ok) {
        return jsonResponse({ error: auth.error }, auth.status);
      }

      if (!DEVICE_ID_RE.test(deviceId)) {
        return jsonResponse({ error: "invalid_device_id" }, 400);
      }
      if (!EPOCH_RE.test(epochStr)) {
        return jsonResponse({ error: "invalid_epoch" }, 400);
      }
      const epochNum = Number(epochStr);
      if (!Number.isSafeInteger(epochNum) || epochNum < 0) {
        return jsonResponse({ error: "invalid_epoch" }, 400);
      }

      let payload;
      try {
        payload = JSON.parse(rawBody);
      } catch (_err) {
        return jsonResponse({ error: "invalid_json" }, 400);
      }
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        return jsonResponse({ error: "invalid_payload" }, 400);
      }

      // Strict zero-knowledge ciphertext-only enforcement (recursive)
      if (hasNestedPlaintextKey(payload)) {
        return jsonResponse({ error: "plaintext_rejected" }, 400);
      }
      const hasValidEnvelope =
        ALLOWED_ENCODINGS.has(payload.encoding) || ALLOWED_KEMS.has(payload.kem);
      if (!hasValidEnvelope) {
        return jsonResponse(
          {
            error: "encryption_envelope_required",
            detail: "Payload must declare encoding === 'enc:v1' or kem in ['ML-KEM-768', 'ML-KEM-1024']",
          },
          400,
        );
      }
      if (typeof payload.ciphertext !== "string" || payload.ciphertext.length === 0) {
        return jsonResponse({ error: "ciphertext_required" }, 400);
      }
      const ctBytes = decodeBase64ByteLength(payload.ciphertext, MAX_CIPHERTEXT_BYTES);
      if (ctBytes < 0) {
        return jsonResponse({ error: "invalid_ciphertext_base64" }, 400);
      }
      if (ctBytes < MIN_CIPHERTEXT_BYTES) {
        return jsonResponse(
          { error: "ciphertext_too_short", min_bytes: MIN_CIPHERTEXT_BYTES },
          400,
        );
      }
      if (ctBytes > MAX_CIPHERTEXT_BYTES) {
        return jsonResponse(
          { error: "ciphertext_too_large", max_bytes: MAX_CIPHERTEXT_BYTES },
          400,
        );
      }

      let normalizedIv = null;
      const rawIv = payload.iv !== undefined ? payload.iv : payload.nonce;
      if (rawIv !== undefined && rawIv !== null) {
        if (typeof rawIv !== "string") {
          return jsonResponse({ error: "invalid_iv" }, 400);
        }
        const ivBytes = decodeBase64ByteLength(rawIv, 64);
        if (ivBytes < 12 || ivBytes > 32) {
          return jsonResponse({ error: "invalid_iv" }, 400);
        }
        normalizedIv = rawIv;
      }

      let normalizedKemCt = null;
      if (payload.kem_ct !== undefined && payload.kem_ct !== null) {
        if (
          typeof payload.kem_ct !== "string" ||
          payload.kem_ct.length === 0 ||
          payload.kem_ct.length > MAX_KEM_CT_CHARS ||
          !BASE64_RE.test(payload.kem_ct)
        ) {
          return jsonResponse({ error: "invalid_kem_ct" }, 400);
        }
        normalizedKemCt = payload.kem_ct;
      }

      let normalizedAad = null;
      if (payload.aad_sha256 !== undefined && payload.aad_sha256 !== null) {
        if (typeof payload.aad_sha256 !== "string" || !SHA256_HEX_RE.test(payload.aad_sha256)) {
          return jsonResponse({ error: "invalid_aad_sha256" }, 400);
        }
        normalizedAad = payload.aad_sha256.toLowerCase();
      }

      const key = `delta:${String(epochNum).padStart(16, "0")}:${deviceId}`;
      const normalizedEncoding =
        typeof payload.encoding === "string" && ALLOWED_ENCODINGS.has(payload.encoding)
          ? payload.encoding
          : "enc:v1";
      const normalizedKem =
        typeof payload.kem === "string" && ALLOWED_KEMS.has(payload.kem) ? payload.kem : null;
      const record = {
        device_id: deviceId,
        epoch: epochNum,
        encoding: normalizedEncoding,
        kem: normalizedKem,
        kem_ct: normalizedKemCt,
        iv: normalizedIv,
        aad_sha256: normalizedAad,
        ciphertext: payload.ciphertext,
        ciphertext_bytes: ctBytes,
        stored_at: new Date().toISOString(),
      };

      const ttlSec = resolveTtlSec(env);
      if (env.SYNC_VAULT_DO) {
        const stub = getSyncVaultStub(env);
        await stub.fetch(
          new Request("https://sync.internal/put", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ key, record, ttlSec }),
          }),
        );
      } else {
        await env.AURIS_SYNC_KV.put(key, JSON.stringify(record), { expirationTtl: ttlSec });
      }

      return jsonResponse(
        {
          ok: true,
          key,
          device_id: deviceId,
          epoch: epochNum,
          ciphertext_bytes: ctBytes,
          storage: env.SYNC_VAULT_DO ? "durable_object_sqlite" : "kv",
        },
        201,
      );
    }

    // GET /deltas?since=<epoch>&exclude_device=<deviceId>
    if (request.method === "GET" && url.pathname === "/deltas") {
      if (!env.SYNC_VAULT_DO && !env.AURIS_SYNC_KV) {
        return jsonResponse({ error: "kv_not_configured" }, 503);
      }
      const auth = await verifyHmac(request, url.pathname, "", env);
      if (!auth.ok) {
        return jsonResponse({ error: auth.error }, auth.status);
      }

      const sinceParam = url.searchParams.get("since");
      let sinceEpoch = -1;
      if (sinceParam !== null && sinceParam !== "") {
        if (!EPOCH_RE.test(sinceParam)) {
          return jsonResponse({ error: "invalid_since_epoch" }, 400);
        }
        sinceEpoch = Number(sinceParam);
      }

      const excludeDevice = url.searchParams.get("exclude_device") || "";
      if (excludeDevice && !DEVICE_ID_RE.test(excludeDevice)) {
        return jsonResponse({ error: "invalid_exclude_device" }, 400);
      }

      const limitParam = url.searchParams.get("limit");
      let limit = 100;
      if (limitParam !== null && limitParam !== "") {
        const parsedLimit = Number(limitParam);
        if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 500) {
          return jsonResponse({ error: "invalid_limit" }, 400);
        }
        limit = parsedLimit;
      }

      if (env.SYNC_VAULT_DO) {
        const stub = getSyncVaultStub(env);
        const q = new URLSearchParams();
        if (sinceEpoch >= 0) q.set("since", String(sinceEpoch));
        if (excludeDevice) q.set("exclude_device", excludeDevice);
        q.set("limit", String(limit));
        return stub.fetch(new Request(`https://sync.internal/list?${q.toString()}`, { method: "GET" }));
      }

      const deltas = [];
      let cursor = undefined;
      while (deltas.length < limit) {
        const listed = await env.AURIS_SYNC_KV.list({
          prefix: "delta:",
          limit: 100,
          cursor,
        });
        for (const k of listed.keys) {
          if (deltas.length >= limit) {
            break;
          }
          // Parse key fast path: delta:<16-digit-epoch>:<deviceId>
          const parts = k.name.split(":");
          if (parts.length >= 3) {
            const keyEpoch = Number(parts[1]);
            const keyDevice = parts.slice(2).join(":");
            if (sinceEpoch >= 0 && keyEpoch <= sinceEpoch) {
              continue;
            }
            if (excludeDevice && keyDevice === excludeDevice) {
              continue;
            }
          }
          const raw = await env.AURIS_SYNC_KV.get(k.name);
          if (!raw) {
            continue;
          }
          try {
            const entry = JSON.parse(raw);
            if (sinceEpoch >= 0 && entry.epoch <= sinceEpoch) {
              continue;
            }
            if (excludeDevice && entry.device_id === excludeDevice) {
              continue;
            }
            deltas.push(entry);
          } catch (_err) {
            // Skip malformed records
          }
        }
        if (listed.list_complete || !listed.cursor) {
          break;
        }
        cursor = listed.cursor;
      }

      deltas.sort((a, b) => a.epoch - b.epoch || String(a.device_id).localeCompare(String(b.device_id)));

      return jsonResponse({
        ok: true,
        since: sinceEpoch >= 0 ? sinceEpoch : null,
        exclude_device: excludeDevice || null,
        count: deltas.length,
        deltas,
      });
    }

    // -------------------------------------------------------------------------
    // v2 Directed Pairwise Blind-Relay Mailboxes (/v2/mailboxes/...)
    // -------------------------------------------------------------------------

    // POST /v2/mailbox/register (canonical) & /v2/mailboxes/register (compat alias) — Authenticated mailbox provisioning
    if (
      request.method === "POST" &&
      (url.pathname === "/v2/mailbox/register" || url.pathname === "/v2/mailboxes/register")
    ) {
      return handleV2MailboxRegister(request, env, url);
    }

    // POST /v2/mailboxes/:id/envelopes & GET /v2/mailboxes/:id/envelopes
    const mboxEnvMatch = url.pathname.match(/^\/v2\/mailboxes\/([^/]+)\/envelopes$/);
    if (mboxEnvMatch && (request.method === "POST" || request.method === "GET")) {
      const hasMailboxDo = Boolean(env.MAILBOX_DO || env.SYNC_VAULT_DO);
      if (!hasMailboxDo) {
        if (env.AURIS_ALLOW_KV_FALLBACK !== "true" || !env.AURIS_SYNC_KV) {
          return jsonResponse(
            {
              error: "durable_object_required",
              detail: "v2 mailboxes require MAILBOX_DO or SYNC_VAULT_DO SQLite Durable Object",
            },
            503,
          );
        }
      }
      const mailboxId = safeDecode(mboxEnvMatch[1]);
      if (mailboxId === null) {
        return jsonResponse({ error: "invalid_path_encoding" }, 400);
      }
      if (!isValidMailboxId(mailboxId)) {
        return jsonResponse({ error: "invalid_mailbox_id" }, 400);
      }
      const preAuth = precheckMailboxAuthHeaders(request);
      if (!preAuth.ok) {
        return jsonResponse({ error: preAuth.error }, preAuth.status);
      }

      if (request.method === "POST") {
        const bodyRes = await readBodyWithLimit(request, MAILBOX_MAX_ENVELOPE_BYTES);
        if (!bodyRes.ok) {
          return jsonResponse({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
        }
        const rawBody = bodyRes.text;
        const bodyHash = await sha256Hex(rawBody);
        const canonical = `POST\n${url.pathname}\n${preAuth.ts}\n${preAuth.nonce}\n${bodyHash}`;
        const ttlHeader = request.headers.get("X-Omarchy-TTL-Sec");

        const stub = getMailboxStub(env, mailboxId);
        if (stub) {
          return stub.fetch(
            new Request("https://sync.internal/v2/mailbox/enqueue", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                mailboxId,
                canonical,
                providedHex: preAuth.providedHex,
                nonce: preAuth.nonce,
                tsNum: preAuth.tsNum,
                rawBody,
                ttlHeader,
              }),
            }),
          );
        }

        // KV fallback (explicitly opted-in via AURIS_ALLOW_KV_FALLBACK=true)
        const metaRaw = await env.AURIS_SYNC_KV.get(`mbox:meta:${mailboxId}`);
        if (!metaRaw) {
          return jsonResponse({ error: "mailbox_not_found" }, 404);
        }
        const meta = JSON.parse(metaRaw);
        const auth = await verifyMailboxMacRole(meta, "put", canonical, preAuth.providedHex);
        if (!auth.ok) {
          return jsonResponse(
            auth.detail ? { error: auth.error, detail: auth.detail } : { error: auth.error },
            auth.status,
          );
        }
        const freshNow = Math.floor(Date.now() / 1000);
        if (Math.abs(freshNow - preAuth.tsNum) > REPLAY_WINDOW_SEC) {
          return jsonResponse({ error: "stale_timestamp" }, 401);
        }
        const nonceKey = `mbox:nonce:${mailboxId}:${preAuth.nonce}`;
        if (await env.AURIS_SYNC_KV.get(nonceKey)) {
          return jsonResponse({ error: "nonce_replayed" }, 401);
        }
        const nonceTtlSec = Math.max(60, Math.max(freshNow, preAuth.tsNum) + REPLAY_WINDOW_SEC + 5 - freshNow);
        await env.AURIS_SYNC_KV.put(nonceKey, "1", { expirationTtl: nonceTtlSec });

        const validated = validateRelayEnvelopeV1(rawBody);
        if (!validated.ok) {
          const body = { error: validated.error };
          if (validated.field) body.field = validated.field;
          if (validated.max_bytes) body.max_bytes = validated.max_bytes;
          return jsonResponse(body, validated.status);
        }

        let ttlSec = Number(meta.max_ttl_sec);
        if (ttlHeader !== null && ttlHeader !== "") {
          const parsedTtl = Number(ttlHeader);
          if (
            !Number.isInteger(parsedTtl) ||
            parsedTtl < MAILBOX_MIN_TTL_SEC ||
            parsedTtl > Number(meta.max_ttl_sec)
          ) {
            return jsonResponse(
              { error: "invalid_ttl_sec", min_ttl_sec: MAILBOX_MIN_TTL_SEC, max_ttl_sec: Number(meta.max_ttl_sec) },
              400,
            );
          }
          ttlSec = parsedTtl;
        }

        const envPrefix = `mbox:env:${mailboxId}:`;
        let queuedCount = 0;
        let queuedBytes = 0;
        let cursor = undefined;
        while (true) {
          const listed = await env.AURIS_SYNC_KV.list({ prefix: envPrefix, limit: 1000, cursor });
          for (const k of listed.keys) {
            const rawRec = await env.AURIS_SYNC_KV.get(k.name);
            if (!rawRec) continue;
            try {
              const parsed = JSON.parse(rawRec);
              queuedCount += 1;
              queuedBytes += Number(parsed.size_bytes || 0);
            } catch (_err) {}
          }
          if (listed.list_complete || !listed.cursor) break;
          cursor = listed.cursor;
        }
        if (queuedCount >= Number(meta.max_envelopes)) {
          return jsonResponse(
            {
              error: "mailbox_quota_exceeded",
              quota: "envelope_count",
              max_envelopes: Number(meta.max_envelopes),
            },
            429,
          );
        }
        if (queuedBytes + validated.sizeBytes > Number(meta.max_bytes)) {
          return jsonResponse(
            {
              error: "mailbox_quota_exceeded",
              quota: "byte_limit",
              max_bytes: Number(meta.max_bytes),
            },
            429,
          );
        }

        const msgId = generateMsgId();
        const nowMs = Date.now();
        const stored = {
          msg_id: msgId,
          created_ms: nowMs,
          received_at: new Date(nowMs).toISOString(),
          expires_at: new Date(nowMs + ttlSec * 1000).toISOString(),
          size_bytes: validated.sizeBytes,
          envelope: validated.envelope,
        };
        await env.AURIS_SYNC_KV.put(`${envPrefix}${msgId}`, JSON.stringify(stored), { expirationTtl: ttlSec });
        return jsonResponse(
          {
            ok: true,
            mailbox_id: mailboxId,
            msg_id: msgId,
            size_bytes: validated.sizeBytes,
            queued_count: queuedCount + 1,
            queued_bytes: queuedBytes + validated.sizeBytes,
            created_at: stored.received_at,
            expires_at: stored.expires_at,
          },
          201,
        );
      }

      // GET /v2/mailboxes/:id/envelopes
      const limitParam = url.searchParams.get("limit");
      let limit = 50;
      if (limitParam !== null && limitParam !== "") {
        const parsedLimit = Number(limitParam);
        if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 100) {
          return jsonResponse({ error: "invalid_limit" }, 400);
        }
        limit = parsedLimit;
      }
      const emptyHash = await sha256Hex("");
      const canonical = `GET\n${url.pathname}\n${preAuth.ts}\n${preAuth.nonce}\n${emptyHash}`;

      const stub = getMailboxStub(env, mailboxId);
      if (stub) {
        return stub.fetch(
          new Request("https://sync.internal/v2/mailbox/list", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              mailboxId,
              canonical,
              providedHex: preAuth.providedHex,
              nonce: preAuth.nonce,
              tsNum: preAuth.tsNum,
              limit,
            }),
          }),
        );
      }

      // KV fallback (explicitly opted-in via AURIS_ALLOW_KV_FALLBACK=true)
      const metaRaw = await env.AURIS_SYNC_KV.get(`mbox:meta:${mailboxId}`);
      if (!metaRaw) {
        return jsonResponse({ error: "mailbox_not_found" }, 404);
      }
      const meta = JSON.parse(metaRaw);
      const auth = await verifyMailboxMacRole(meta, "pop", canonical, preAuth.providedHex);
      if (!auth.ok) {
        return jsonResponse(
          auth.detail ? { error: auth.error, detail: auth.detail } : { error: auth.error },
          auth.status,
        );
      }
      const freshNow = Math.floor(Date.now() / 1000);
      if (Math.abs(freshNow - preAuth.tsNum) > REPLAY_WINDOW_SEC) {
        return jsonResponse({ error: "stale_timestamp" }, 401);
      }
      const nonceKey = `mbox:nonce:${mailboxId}:${preAuth.nonce}`;
      if (await env.AURIS_SYNC_KV.get(nonceKey)) {
        return jsonResponse({ error: "nonce_replayed" }, 401);
      }
      const nonceTtlSec = Math.max(60, Math.max(freshNow, preAuth.tsNum) + REPLAY_WINDOW_SEC + 5 - freshNow);
      await env.AURIS_SYNC_KV.put(nonceKey, "1", { expirationTtl: nonceTtlSec });

      const envPrefix = `mbox:env:${mailboxId}:`;
      const all = [];
      let queuedBytes = 0;
      let cursor = undefined;
      while (true) {
        const listed = await env.AURIS_SYNC_KV.list({ prefix: envPrefix, limit: 1000, cursor });
        for (const k of listed.keys) {
          const rawRec = await env.AURIS_SYNC_KV.get(k.name);
          if (!rawRec) continue;
          try {
            const parsed = JSON.parse(rawRec);
            queuedBytes += Number(parsed.size_bytes || 0);
            all.push(parsed);
          } catch (_err) {}
        }
        if (listed.list_complete || !listed.cursor) break;
        cursor = listed.cursor;
      }
      all.sort((a, b) => (a.created_ms || 0) - (b.created_ms || 0) || String(a.msg_id).localeCompare(String(b.msg_id)));
      const page = all.slice(0, limit).map((r) => ({
        msg_id: r.msg_id,
        received_at: r.received_at,
        expires_at: r.expires_at,
        size_bytes: r.size_bytes,
        envelope: r.envelope,
      }));
      return jsonResponse({
        ok: true,
        mailbox_id: mailboxId,
        count: page.length,
        queued_count: all.length,
        queued_bytes: queuedBytes,
        envelopes: page,
      });
    }

    // DELETE /v2/mailboxes/:id/envelopes/:msgId — Atomic ACK Purge
    const mboxDelMatch = url.pathname.match(/^\/v2\/mailboxes\/([^/]+)\/envelopes\/([^/]+)$/);
    if (request.method === "DELETE" && mboxDelMatch) {
      const hasMailboxDo = Boolean(env.MAILBOX_DO || env.SYNC_VAULT_DO);
      if (!hasMailboxDo) {
        if (env.AURIS_ALLOW_KV_FALLBACK !== "true" || !env.AURIS_SYNC_KV) {
          return jsonResponse(
            {
              error: "durable_object_required",
              detail: "v2 mailboxes require MAILBOX_DO or SYNC_VAULT_DO SQLite Durable Object",
            },
            503,
          );
        }
      }
      const mailboxId = safeDecode(mboxDelMatch[1]);
      const msgId = safeDecode(mboxDelMatch[2]);
      if (mailboxId === null || msgId === null) {
        return jsonResponse({ error: "invalid_path_encoding" }, 400);
      }
      if (!isValidMailboxId(mailboxId)) {
        return jsonResponse({ error: "invalid_mailbox_id" }, 400);
      }
      if (!MAILBOX_MSG_ID_RE.test(msgId)) {
        return jsonResponse({ error: "invalid_msg_id" }, 400);
      }
      const preAuth = precheckMailboxAuthHeaders(request);
      if (!preAuth.ok) {
        return jsonResponse({ error: preAuth.error }, preAuth.status);
      }
      const emptyHash = await sha256Hex("");
      const canonical = `DELETE\n${url.pathname}\n${preAuth.ts}\n${preAuth.nonce}\n${emptyHash}`;

      const stub = getMailboxStub(env, mailboxId);
      if (stub) {
        return stub.fetch(
          new Request("https://sync.internal/v2/mailbox/delete", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              mailboxId,
              msgId,
              canonical,
              providedHex: preAuth.providedHex,
              nonce: preAuth.nonce,
              tsNum: preAuth.tsNum,
            }),
          }),
        );
      }

      // KV fallback (explicitly opted-in via AURIS_ALLOW_KV_FALLBACK=true)
      const metaRaw = await env.AURIS_SYNC_KV.get(`mbox:meta:${mailboxId}`);
      if (!metaRaw) {
        return jsonResponse({ error: "mailbox_not_found" }, 404);
      }
      const meta = JSON.parse(metaRaw);
      const auth = await verifyMailboxMacRole(meta, "pop", canonical, preAuth.providedHex);
      if (!auth.ok) {
        return jsonResponse(
          auth.detail ? { error: auth.error, detail: auth.detail } : { error: auth.error },
          auth.status,
        );
      }
      const freshNow = Math.floor(Date.now() / 1000);
      if (Math.abs(freshNow - preAuth.tsNum) > REPLAY_WINDOW_SEC) {
        return jsonResponse({ error: "stale_timestamp" }, 401);
      }
      const nonceKey = `mbox:nonce:${mailboxId}:${preAuth.nonce}`;
      if (await env.AURIS_SYNC_KV.get(nonceKey)) {
        return jsonResponse({ error: "nonce_replayed" }, 401);
      }
      const nonceTtlSec = Math.max(60, Math.max(freshNow, preAuth.tsNum) + REPLAY_WINDOW_SEC + 5 - freshNow);
      await env.AURIS_SYNC_KV.put(nonceKey, "1", { expirationTtl: nonceTtlSec });

      const envKey = `mbox:env:${mailboxId}:${msgId}`;
      const existed = Boolean(await env.AURIS_SYNC_KV.get(envKey));
      if (existed) {
        await env.AURIS_SYNC_KV.delete(envKey);
      }
      let queuedCount = 0;
      let queuedBytes = 0;
      let cursor = undefined;
      while (true) {
        const listed = await env.AURIS_SYNC_KV.list({ prefix: `mbox:env:${mailboxId}:`, limit: 1000, cursor });
        for (const k of listed.keys) {
          const rawRec = await env.AURIS_SYNC_KV.get(k.name);
          if (!rawRec) continue;
          try {
            const parsed = JSON.parse(rawRec);
            queuedCount += 1;
            queuedBytes += Number(parsed.size_bytes || 0);
          } catch (_err) {}
        }
        if (listed.list_complete || !listed.cursor) break;
        cursor = listed.cursor;
      }
      return jsonResponse({
        ok: true,
        mailbox_id: mailboxId,
        msg_id: msgId,
        deleted: existed,
        queued_count: queuedCount,
        queued_bytes: queuedBytes,
      });
    }

    return jsonResponse({ error: "not_found" }, 404);
  },
};
