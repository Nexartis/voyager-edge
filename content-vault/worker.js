// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nexartis, LLC
//
// Auris Voyager Suite — Sovereign Verifiable Content Vault (BlobObjectV2)
// Service: vault.<operator>.op.voyager-api.link (Managed WfP or Zero-Custody BYO-CF)
//
// Single canonical Nexartis encrypted blob & catalog plane:
//   - Per-chunk R2 objects (<prefix><bundle_id>/chunks/<idx_8hex>) — zero R2 5 MiB multipart limits
//   - Server-verified binary SHA-256 Merkle tree (merkle_leaves BLOB) + O(log N) /merkle-proof
//   - Authorization: VaultGrant <token> (rejects ?grant= query tokens, 0s DO revocation lag)
//   - Spec-compliant HTTP 206 Partial Content (exact Content-Range + Content-Length)
//   - Immutable tenant prefix confinement (AURIS_VAULT_R2_PREFIX), quota accounting, 24h orphan GC
//   - Monotonic server sync_seq padded encrypted catalog deltas with sticky tombstones

const SERVICE_NAME = "voyager-content-vault";
const REPLAY_WINDOW_SEC = 300;
const NONCE_TTL_SEC = 600;
const MAX_JSON_BODY_BYTES = 131072; // 128 KiB
const MIN_CHUNK_SIZE_BYTES = 65536; // 64 KiB
const DEFAULT_CHUNK_SIZE_BYTES = 524288; // 512 KiB
const MAX_CHUNK_SIZE_BYTES = 16777216; // 16 MiB
const AEAD_TAG_BYTES = 16;
const MAX_TOTAL_CHUNKS = 65536;
const DEFAULT_QUOTA_BYTES = 10 * 1024 * 1024 * 1024; // 10 GiB
const MAX_GRANT_TTL_SEC = 300;
const DEFAULT_GRANT_TTL_SEC = 180;
const ORPHAN_UPLOAD_TTL_SEC = 86400; // 24h
const ALLOWED_CATALOG_PAD_BUCKETS = new Set([1024, 4096]);
const ALLOWED_CIPHER_SUITES = new Set([
  "hkdf-sha256+aes-256-gcm-512k",
  "hkdf-sha256+aes-256-gcm-4m",
]);

const BUNDLE_ID_RE = /^[a-z0-9][a-z0-9_-]{7,95}$/;
const ITEM_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
const VAULT_SCOPE_RE = /^(?:op|org|dom):[A-Za-z0-9._-]{1,96}$/;
const DEVICE_KID_RE = /^[A-Za-z0-9._:#-]{1,128}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const NONCE_RE = /^[A-Za-z0-9._-]{16,128}$/;
const BASE64_RE = /^[A-Za-z0-9+/=_-]+$/;
const SIG_HEADER_RE = /^sha256=[0-9a-fA-F]{64}$/;
const SAFE_PREFIX_RE = /^(?:[A-Za-z0-9._-]+\/){0,4}$/;
const HSTS_HEADER = "max-age=63072000; includeSubDomains; preload";

const CATALOG_ENVELOPE_ALLOWED_KEYS = new Set([
  "schema",
  "v",
  "key_epoch",
  "nonce_b64",
  "ciphertext_b64",
  "tag_b64",
  "deleted",
]);

const FORBIDDEN_PLAINTEXT_KEYS = new Set([
  "title",
  "filename",
  "file_path",
  "local_path",
  "body",
  "subject",
  "plaintext",
  "tags",
  "summary_label",
  "notes",
]);

const HEALTH_HEADERS = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Strict-Transport-Security": HSTS_HEADER,
};

function jsonNoStore(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Strict-Transport-Security": HSTS_HEADER,
      ...extraHeaders,
    },
  });
}

function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function fromHex(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function decodeBase64Any(str) {
  if (typeof str !== "string" || str.length === 0 || !BASE64_RE.test(str)) {
    return null;
  }
  const norm = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (norm.length % 4)) % 4;
  try {
    const bin = atob(norm + "=".repeat(pad));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function encodeBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function sha256Bytes(data) {
  const input = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input));
}

async function sha256Hex(data) {
  return toHex(await sha256Bytes(data));
}

async function hmacSha256Bytes(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    typeof secret === "string" ? enc.encode(secret) : secret,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(
    await crypto.subtle.sign("HMAC", key, typeof message === "string" ? enc.encode(message) : message),
  );
}

function timingSafeEqualStrings(a, b) {
  const enc = new TextEncoder();
  const ab = enc.encode(String(a));
  const bb = enc.encode(String(b));
  if (ab.byteLength !== bb.byteLength) {
    return false;
  }
  return crypto.subtle.timingSafeEqual(ab, bb);
}

function safeDecode(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return null;
  }
}

async function verifyEd25519Signature(rawPubKey32, messageBytes, sigBytes64) {
  if (!(rawPubKey32 instanceof Uint8Array) || rawPubKey32.byteLength !== 32) {
    return false;
  }
  if (!(sigBytes64 instanceof Uint8Array) || sigBytes64.byteLength !== 64) {
    return false;
  }
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      rawPubKey32,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify({ name: "Ed25519" }, key, sigBytes64, messageBytes);
  } catch {
    return false;
  }
}

/**
 * Domain-separated binary SHA-256 Merkle tree matching OmarchyKit::Crypto & @nexartis/vault-wire:
 *   - Leaf: SHA-256(0x00 || le64(chunkIdx) || ciphertext_with_tag)
 *   - Node: SHA-256(0x01 || left32 || right32) (odd trailing node duplicated per level)
 *   - Single leaf: root === leaf hash
 */
export async function computeChunkLeafHashBytes(chunkIndex, chunkBytes) {
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0) {
    throw new Error("merkle_invalid_chunk_index");
  }
  const buf = new Uint8Array(1 + 8 + chunkBytes.byteLength);
  buf[0] = 0x00;
  const dv = new DataView(buf.buffer, buf.byteOffset + 1, 8);
  dv.setBigUint64(0, BigInt(chunkIndex), true);
  buf.set(chunkBytes, 9);
  return sha256Bytes(buf);
}

export async function computeMerkleRootBytes(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error("merkle_empty_leaves");
  }
  let level = leaves.map((leaf) => {
    if (!(leaf instanceof Uint8Array) || leaf.byteLength !== 32) {
      throw new Error("merkle_invalid_leaf");
    }
    return leaf;
  });
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      const combined = new Uint8Array(65);
      combined[0] = 0x01;
      combined.set(left, 1);
      combined.set(right, 33);
      next.push(await sha256Bytes(combined));
    }
    level = next;
  }
  return level[0];
}

export async function buildMerkleProof(packedLeaves, totalChunks, targetIndex) {
  if (!Number.isInteger(targetIndex) || targetIndex < 0 || targetIndex >= totalChunks) {
    throw new Error("invalid_chunk_index");
  }
  if (!(packedLeaves instanceof Uint8Array) || packedLeaves.byteLength !== totalChunks * 32) {
    throw new Error("corrupt_merkle_leaves");
  }
  let level = [];
  for (let i = 0; i < totalChunks; i++) {
    level.push(packedLeaves.subarray(i * 32, (i + 1) * 32));
  }
  const leafSha256 = toHex(level[targetIndex]);
  const siblings = [];
  let idx = targetIndex;
  while (level.length > 1) {
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1 < level.length ? idx + 1 : idx;
    siblings.push({
      position: isRight ? "left" : "right",
      sha256: toHex(level[siblingIdx]),
    });
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      const combined = new Uint8Array(65);
      combined[0] = 0x01;
      combined.set(left, 1);
      combined.set(right, 33);
      next.push(await sha256Bytes(combined));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }
  return {
    chunk_index: targetIndex,
    total_chunks: totalChunks,
    leaf_sha256: leafSha256,
    root_sha256: toHex(level[0]),
    siblings,
  };
}

export async function verifyMerkleProof(proof) {
  if (
    !proof ||
    typeof proof !== "object" ||
    !SHA256_HEX_RE.test(proof.leaf_sha256 || "") ||
    !SHA256_HEX_RE.test(proof.root_sha256 || "") ||
    !Array.isArray(proof.siblings) ||
    !Number.isInteger(proof.chunk_index) ||
    !Number.isInteger(proof.total_chunks) ||
    proof.total_chunks < 1 ||
    proof.chunk_index < 0 ||
    proof.chunk_index >= proof.total_chunks
  ) {
    return false;
  }
  let expectedDepth = 0;
  let width = proof.total_chunks;
  while (width > 1) {
    expectedDepth++;
    width = Math.ceil(width / 2);
  }
  if (proof.siblings.length !== expectedDepth) {
    return false;
  }
  let cur = fromHex(proof.leaf_sha256);
  if (!cur) return false;
  let idx = proof.chunk_index;
  let levelWidth = proof.total_chunks;
  for (const step of proof.siblings) {
    const sib = fromHex(step?.sha256 || "");
    if (!sib || sib.byteLength !== 32) return false;
    const expectedPos = idx % 2 === 1 ? "left" : "right";
    if (step.position !== expectedPos) return false;
    if (idx % 2 === 0 && idx === levelWidth - 1) {
      let same = true;
      for (let i = 0; i < 32; i++) {
        if (sib[i] !== cur[i]) {
          same = false;
          break;
        }
      }
      if (!same) return false;
    }
    const combined = new Uint8Array(65);
    combined[0] = 0x01;
    if (step.position === "left") {
      combined.set(sib, 1);
      combined.set(cur, 33);
    } else {
      combined.set(cur, 1);
      combined.set(sib, 33);
    }
    cur = await sha256Bytes(combined);
    idx = Math.floor(idx / 2);
    levelWidth = Math.ceil(levelWidth / 2);
  }
  return toHex(cur) === proof.root_sha256;
}

export function normalizeVaultPrefix(rawPrefix) {
  const trimmed = String(rawPrefix || "").trim();
  if (!trimmed) return "";
  const withSlash = trimmed.endsWith("/") ? trimmed : `${trimmed}/`;
  if (!SAFE_PREFIX_RE.test(withSlash) || withSlash.includes("..")) {
    throw new Error("invalid_vault_r2_prefix");
  }
  return withSlash;
}

export function buildScopedChunkR2Key(prefix, bundleId, chunkIndex) {
  if (!BUNDLE_ID_RE.test(bundleId)) {
    throw new Error("invalid_bundle_id");
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= MAX_TOTAL_CHUNKS) {
    throw new Error("invalid_chunk_index");
  }
  const safePrefix = normalizeVaultPrefix(prefix);
  const idxHex = chunkIndex.toString(16).padStart(8, "0");
  const key = `${safePrefix}${bundleId}/chunks/${idxHex}`;
  if (key.includes("..") || key.startsWith("/") || (safePrefix && !key.startsWith(safePrefix))) {
    throw new Error("r2_prefix_escape");
  }
  return key;
}

function parseSingleByteRange(rangeHeader, totalSize) {
  if (!rangeHeader) return { kind: "full" };
  const m = /^bytes=(\d*)-(\d*)$/.exec(String(rangeHeader).trim());
  if (!m) return { kind: "invalid" };
  const [, rawStart, rawEnd] = m;
  if (rawStart === "" && rawEnd === "") return { kind: "invalid" };
  if (totalSize <= 0) return { kind: "unsatisfiable" };
  let start;
  let end;
  if (rawStart === "") {
    const suffixLen = Number(rawEnd);
    if (!Number.isSafeInteger(suffixLen) || suffixLen <= 0) return { kind: "unsatisfiable" };
    start = Math.max(0, totalSize - suffixLen);
    end = totalSize - 1;
  } else {
    start = Number(rawStart);
    end = rawEnd === "" ? totalSize - 1 : Math.min(totalSize - 1, Number(rawEnd));
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || start >= totalSize || end < start) {
      return { kind: "unsatisfiable" };
    }
  }
  return { kind: "partial", start, end, length: end - start + 1 };
}

function hasForbiddenPlaintextKey(value, depth = 0) {
  if (value === null || typeof value !== "object") return false;
  if (depth > 16) return true;
  if (Array.isArray(value)) {
    return value.some((v) => hasForbiddenPlaintextKey(v, depth + 1));
  }
  for (const [k, v] of Object.entries(value)) {
    if (FORBIDDEN_PLAINTEXT_KEYS.has(k.toLowerCase())) return true;
    if (hasForbiddenPlaintextKey(v, depth + 1)) return true;
  }
  return false;
}

async function readBodyBytesWithLimit(request, maxBytes) {
  const clHeader = request.headers.get("Content-Length");
  if (clHeader !== null && clHeader !== "") {
    const cl = Number(clHeader);
    if (Number.isFinite(cl) && cl > maxBytes) {
      return { ok: false, status: 413, error: "payload_too_large", max_bytes: maxBytes };
    }
  }
  if (!request.body) {
    return { ok: true, bytes: new Uint8Array(0) };
  }
  const reader = request.body.getReader();
  const parts = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {}
        return { ok: false, status: 413, error: "payload_too_large", max_bytes: maxBytes };
      }
      parts.push(value);
    }
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    merged.set(p, off);
    off += p.byteLength;
  }
  return { ok: true, bytes: merged };
}

function getGrantSecret(env) {
  const secret = (env.AURIS_VAULT_GRANT_SECRET || env.AURIS_API_SECRET || "").trim();
  return secret.length >= 16 ? secret : "";
}

async function mintVaultGrantToken(secret, payload) {
  const bodyB64 = encodeBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const mac = await hmacSha256Bytes(secret, `omarchy.vault-grant/v1.${bodyB64}`);
  return `${bodyB64}.${encodeBase64Url(mac)}`;
}

async function verifyVaultGrantToken(secret, token) {
  if (typeof token !== "string" || !token.includes(".")) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [bodyB64, sigB64] = parts;
  const expectedMac = await hmacSha256Bytes(secret, `omarchy.vault-grant/v1.${bodyB64}`);
  if (!timingSafeEqualStrings(sigB64, encodeBase64Url(expectedMac))) {
    return null;
  }
  const rawBytes = decodeBase64Any(bodyB64);
  if (!rawBytes) return null;
  try {
    const parsed = JSON.parse(new TextDecoder().decode(rawBytes));
    if (!parsed || typeof parsed !== "object") return null;
    if (typeof parsed.exp !== "number" || Math.floor(Date.now() / 1000) > parsed.exp) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export class ContentVaultDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.sql = state.storage.sql;
    this._schemaReady = false;
  }

  _ensureSchema() {
    if (this._schemaReady) return;
    const statements = [
      `CREATE TABLE IF NOT EXISTS vault_devices (
        device_kid TEXT PRIMARY KEY,
        ed25519_pk_b64 TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'device',
        created_at INTEGER NOT NULL,
        revoked_at INTEGER
      )`,
      `CREATE TABLE IF NOT EXISTS replay_nonces (
        nonce_key TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS vault_bundles (
        bundle_id TEXT PRIMARY KEY,
        vault_scope TEXT NOT NULL,
        cipher_suite TEXT NOT NULL,
        chunk_size_bytes INTEGER NOT NULL,
        total_chunks INTEGER NOT NULL,
        total_ciphertext_bytes INTEGER NOT NULL,
        ciphertext_merkle_sha256 TEXT NOT NULL,
        manifest_sha256 TEXT NOT NULL,
        merkle_leaves BLOB,
        status TEXT NOT NULL DEFAULT 'uploading',
        owner_kid TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        completed_at INTEGER
      )`,
      `CREATE TABLE IF NOT EXISTS vault_chunks (
        bundle_id TEXT NOT NULL,
        chunk_index INTEGER NOT NULL,
        r2_key TEXT NOT NULL,
        byte_length INTEGER NOT NULL,
        sha256_hex TEXT NOT NULL,
        uploaded_at INTEGER NOT NULL,
        PRIMARY KEY (bundle_id, chunk_index)
      )`,
      `CREATE TABLE IF NOT EXISTS vault_bundle_acls (
        bundle_id TEXT NOT NULL,
        device_kid TEXT NOT NULL,
        granted_at INTEGER NOT NULL,
        PRIMARY KEY (bundle_id, device_kid)
      )`,
      `CREATE TABLE IF NOT EXISTS vault_catalog_items (
        item_id TEXT PRIMARY KEY,
        sync_seq INTEGER NOT NULL UNIQUE,
        key_epoch INTEGER NOT NULL,
        envelope_json TEXT NOT NULL,
        deleted_at INTEGER,
        updated_at INTEGER NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS vault_meta (
        meta_key TEXT PRIMARY KEY,
        meta_val TEXT NOT NULL
      )`,
    ];
    for (const stmt of statements) {
      this.sql.exec(stmt);
    }
    this._schemaReady = true;
  }

  _getQuotaBytes() {
    const raw = Number(this.env.AURIS_VAULT_QUOTA_BYTES);
    return Number.isFinite(raw) && raw >= MIN_CHUNK_SIZE_BYTES ? Math.floor(raw) : DEFAULT_QUOTA_BYTES;
  }

  _getUsedBytes() {
    const readyRow = this.sql
      .exec(
        "SELECT COALESCE(SUM(c.byte_length), 0) AS total FROM vault_chunks c JOIN vault_bundles b ON b.bundle_id = c.bundle_id WHERE b.status = 'ready'",
      )
      .toArray()[0];
    const uploadingRow = this.sql
      .exec(
        "SELECT COALESCE(SUM(total_ciphertext_bytes), 0) AS total FROM vault_bundles WHERE status = 'uploading'",
      )
      .toArray()[0];
    return Number(readyRow?.total || 0) + Number(uploadingRow?.total || 0);
  }

  _nextSyncSeq() {
    const row = this.sql
      .exec("SELECT COALESCE(MAX(sync_seq), 0) AS max_seq FROM vault_catalog_items")
      .toArray()[0];
    return Number(row?.max_seq || 0) + 1;
  }

  _consumeReplayNonce(nonceKey, nowSec, tsNum = nowSec) {
    this.sql.exec("DELETE FROM replay_nonces WHERE expires_at <= ?", nowSec);
    const existing = this.sql
      .exec("SELECT 1 AS hit FROM replay_nonces WHERE nonce_key = ? LIMIT 1", nonceKey)
      .toArray();
    if (existing.length > 0) return false;
    const expiresAt = Math.max(nowSec, tsNum) + REPLAY_WINDOW_SEC + 60;
    this.sql.exec(
      "INSERT INTO replay_nonces (nonce_key, expires_at) VALUES (?, ?)",
      nonceKey,
      expiresAt,
    );
    return true;
  }

  async _scheduleGcAlarm(targetSec) {
    try {
      if (this.state?.storage?.setAlarm) {
        const cur = this.state.storage.getAlarm ? await this.state.storage.getAlarm() : null;
        const targetMs = targetSec * 1000;
        if (!cur || targetMs < cur) {
          await this.state.storage.setAlarm(targetMs);
        }
      }
    } catch {}
  }

  async alarm() {
    this._ensureSchema();
    const nowSec = Math.floor(Date.now() / 1000);
    this.sql.exec("DELETE FROM replay_nonces WHERE expires_at <= ?", nowSec);
    const cutoff = nowSec - ORPHAN_UPLOAD_TTL_SEC;
    const staleBundles = this.sql
      .exec(
        "SELECT bundle_id FROM vault_bundles WHERE status = 'uploading' AND created_at <= ?",
        cutoff,
      )
      .toArray();
    for (const row of staleBundles) {
      await this._purgeBundleChunksAndRows(row.bundle_id);
    }
    // Reschedule follow-up alarm if any uploading bundles or replay nonces remain
    const nextUpload = this.sql
      .exec("SELECT MIN(created_at) AS min_ts FROM vault_bundles WHERE status = 'uploading'")
      .toArray()[0];
    const nextNonce = this.sql
      .exec("SELECT MIN(expires_at) AS min_exp FROM replay_nonces")
      .toArray()[0];
    const candidates = [];
    if (nextUpload?.min_ts) candidates.push(Math.max(nowSec + 60, Number(nextUpload.min_ts) + ORPHAN_UPLOAD_TTL_SEC));
    if (nextNonce?.min_exp) candidates.push(Math.max(nowSec + 60, Number(nextNonce.min_exp)));
    if (candidates.length > 0 && this.state?.storage?.setAlarm) {
      await this.state.storage.setAlarm(Math.min(...candidates) * 1000);
    }
  }

  async _purgeBundleChunksAndRows(bundleId) {
    const chunks = this.sql
      .exec("SELECT chunk_index, r2_key FROM vault_chunks WHERE bundle_id = ?", bundleId)
      .toArray();
    let failedDeletes = 0;
    for (const ch of chunks) {
      if (this.env.CONTENT_VAULT_R2) {
        try {
          await this.env.CONTENT_VAULT_R2.delete(ch.r2_key);
        } catch {
          failedDeletes++;
          continue;
        }
      }
      this.sql.exec(
        "DELETE FROM vault_chunks WHERE bundle_id = ? AND chunk_index = ?",
        bundleId,
        ch.chunk_index,
      );
    }
    if (failedDeletes === 0) {
      this.sql.exec("DELETE FROM vault_bundle_acls WHERE bundle_id = ?", bundleId);
      this.sql.exec("DELETE FROM vault_bundles WHERE bundle_id = ?", bundleId);
    }
  }

  async _authenticateRequest(request, url, bodyBytes, requireAdmin = false) {
    const nowSec = Math.floor(Date.now() / 1000);
    const bodyHash = await sha256Hex(bodyBytes);

    // Path 1: Per-device or MKA Ed25519 PoP v2
    const deviceKid = request.headers.get("X-Omarchy-Device-Kid") || "";
    const tsHeader = request.headers.get("X-Omarchy-Timestamp") || "";
    const nonceHeader = request.headers.get("X-Omarchy-Nonce") || "";
    const sigB64 = request.headers.get("X-Omarchy-Signature") || "";

    if (deviceKid || nonceHeader || sigB64) {
      if (
        !DEVICE_KID_RE.test(deviceKid) ||
        !/^\d{1,12}$/.test(tsHeader) ||
        !NONCE_RE.test(nonceHeader) ||
        !BASE64_RE.test(sigB64)
      ) {
        return { ok: false, status: 401, error: "invalid_pop_headers" };
      }
      const tsNum = Number(tsHeader);
      if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > REPLAY_WINDOW_SEC) {
        return { ok: false, status: 401, error: "stale_timestamp" };
      }
      let pubKeyBytes = null;
      let isAdmin = false;
      if (deviceKid === "mka-root" && this.env.AURIS_MKA_ROOT_PK) {
        pubKeyBytes = decodeBase64Any(this.env.AURIS_MKA_ROOT_PK.trim());
        isAdmin = true;
      } else {
        const rows = this.sql
          .exec(
            "SELECT ed25519_pk_b64, role, revoked_at FROM vault_devices WHERE device_kid = ? LIMIT 1",
            deviceKid,
          )
          .toArray();
        if (rows.length === 0) {
          return { ok: false, status: 401, error: "unknown_device" };
        }
        if (rows[0].revoked_at !== null && rows[0].revoked_at !== undefined) {
          return { ok: false, status: 403, error: "device_revoked" };
        }
        pubKeyBytes = decodeBase64Any(rows[0].ed25519_pk_b64);
        isAdmin = rows[0].role === "admin";
      }
      if (requireAdmin && !isAdmin) {
        return { ok: false, status: 403, error: "admin_required" };
      }
      const sigBytes = decodeBase64Any(sigB64);
      const canonical = `${tsHeader}.${nonceHeader}.${request.method.toUpperCase()}.${url.host}${url.pathname}${url.search}.${bodyHash}`;
      const valid = await verifyEd25519Signature(
        pubKeyBytes,
        new TextEncoder().encode(canonical),
        sigBytes,
      );
      if (!valid) {
        return { ok: false, status: 401, error: "invalid_pop_signature" };
      }
      if (!this._consumeReplayNonce(`pop:${deviceKid}:${nonceHeader}`, nowSec, tsNum)) {
        return { ok: false, status: 409, error: "replay_detected" };
      }
      return { ok: true, actorKid: deviceKid, isAdmin };
    }

    // Path 2: Operator HMAC fallback (requires X-Auris-Nonce + host/query binding + replay guard)
    const secret = (this.env.AURIS_API_SECRET || "").trim();
    const hTs = request.headers.get("X-Auris-Timestamp") || "";
    const hNonce = request.headers.get("X-Auris-Nonce") || "";
    const hSig = request.headers.get("X-Auris-Signature") || "";
    if (secret && /^\d{1,12}$/.test(hTs) && NONCE_RE.test(hNonce) && SIG_HEADER_RE.test(hSig)) {
      const tsNum = Number(hTs);
      if (!Number.isFinite(tsNum) || Math.abs(nowSec - tsNum) > REPLAY_WINDOW_SEC) {
        return { ok: false, status: 401, error: "stale_timestamp" };
      }
      const canonical = `${hTs}.${hNonce}.${request.method.toUpperCase()}.${url.host}${url.pathname}${url.search}.${bodyHash}`;
      const expected = "sha256=" + toHex(await hmacSha256Bytes(secret, canonical));
      if (!timingSafeEqualStrings(hSig.toLowerCase(), expected.toLowerCase())) {
        return { ok: false, status: 401, error: "unauthorized" };
      }
      if (!this._consumeReplayNonce(`hmac:${hNonce}`, nowSec, tsNum)) {
        return { ok: false, status: 409, error: "replay_detected" };
      }
      return { ok: true, actorKid: "operator-hmac", isAdmin: true };
    }

    return { ok: false, status: 401, error: "unauthorized" };
  }

  async fetch(request) {
    this._ensureSchema();
    const url = new URL(request.url);
    const nowSec = Math.floor(Date.now() / 1000);

    // -------------------------------------------------------------------------
    // Chunk Read via Authorization: VaultGrant <token> (No PoP needed; live DO revoke check)
    // -------------------------------------------------------------------------
    const chunkMatch = url.pathname.match(/^\/v1\/vault\/bundles\/([^/]+)\/chunks\/(\d+)$/);
    if (request.method === "GET" && chunkMatch) {
      if (url.searchParams.has("grant") || url.searchParams.has("token")) {
        return jsonNoStore(
          { error: "query_grant_forbidden", detail: "Pass Authorization: VaultGrant <token>" },
          400,
        );
      }
      const bundleId = safeDecode(chunkMatch[1]);
      const chunkIndex = Number(chunkMatch[2]);
      if (!bundleId || !BUNDLE_ID_RE.test(bundleId) || !Number.isInteger(chunkIndex) || chunkIndex < 0) {
        return jsonNoStore({ error: "invalid_chunk_target" }, 400);
      }
      const authz = request.headers.get("Authorization") || "";
      if (!authz.startsWith("VaultGrant ")) {
        return jsonNoStore({ error: "missing_vault_grant" }, 401);
      }
      const grantSecret = getGrantSecret(this.env);
      if (!grantSecret) {
        return jsonNoStore({ error: "grant_secret_not_configured" }, 503);
      }
      const grant = await verifyVaultGrantToken(grantSecret, authz.slice("VaultGrant ".length).trim());
      if (!grant || grant.bundle_id !== bundleId || !DEVICE_KID_RE.test(grant.device_kid || "")) {
        return jsonNoStore({ error: "invalid_or_expired_grant" }, 401);
      }
      // 0s revocation lag check: verify device not revoked AND still in ACL (unless operator/mka admin)
      if (grant.device_kid !== "operator-hmac" && grant.device_kid !== "mka-root") {
        const dev = this.sql
          .exec("SELECT revoked_at FROM vault_devices WHERE device_kid = ? LIMIT 1", grant.device_kid)
          .toArray();
        if (dev.length === 0 || dev[0].revoked_at !== null) {
          return jsonNoStore({ error: "device_revoked" }, 403);
        }
        const acl = this.sql
          .exec(
            "SELECT 1 AS ok FROM vault_bundle_acls WHERE bundle_id = ? AND device_kid = ? LIMIT 1",
            bundleId,
            grant.device_kid,
          )
          .toArray();
        if (acl.length === 0) {
          return jsonNoStore({ error: "acl_revoked" }, 403);
        }
      }
      const bundleRows = this.sql
        .exec("SELECT status, total_chunks FROM vault_bundles WHERE bundle_id = ? LIMIT 1", bundleId)
        .toArray();
      if (bundleRows.length === 0 || bundleRows[0].status !== "ready") {
        return jsonNoStore({ error: "bundle_not_ready" }, 404);
      }
      if (chunkIndex >= bundleRows[0].total_chunks) {
        return jsonNoStore({ error: "chunk_out_of_range" }, 404);
      }
      const chRows = this.sql
        .exec(
          "SELECT r2_key, byte_length, sha256_hex FROM vault_chunks WHERE bundle_id = ? AND chunk_index = ? LIMIT 1",
          bundleId,
          chunkIndex,
        )
        .toArray();
      if (chRows.length === 0 || !this.env.CONTENT_VAULT_R2) {
        return jsonNoStore({ error: "chunk_not_found" }, 404);
      }
      const { r2_key: r2Key, byte_length: totalLen, sha256_hex: leafSha } = chRows[0];
      const prefix = normalizeVaultPrefix(this.env.AURIS_VAULT_R2_PREFIX);
      if (prefix && !r2Key.startsWith(prefix)) {
        return jsonNoStore({ error: "r2_prefix_violation" }, 500);
      }
      const rangeReq = parseSingleByteRange(request.headers.get("Range"), totalLen);
      if (rangeReq.kind === "invalid") {
        return jsonNoStore({ error: "invalid_range_header" }, 400);
      }
      if (rangeReq.kind === "unsatisfiable") {
        return new Response(null, {
          status: 416,
          headers: {
            "Content-Range": `bytes */${totalLen}`,
            "Cache-Control": "no-store",
            "Strict-Transport-Security": HSTS_HEADER,
          },
        });
      }
      const r2Obj =
        rangeReq.kind === "partial"
          ? await this.env.CONTENT_VAULT_R2.get(r2Key, {
              range: { offset: rangeReq.start, length: rangeReq.length },
            })
          : await this.env.CONTENT_VAULT_R2.get(r2Key);
      if (!r2Obj) {
        return jsonNoStore({ error: "chunk_missing_in_r2" }, 404);
      }
      const rawBuf = new Uint8Array(await r2Obj.arrayBuffer());
      const outBytes =
        rangeReq.kind === "partial" && rawBuf.byteLength === totalLen
          ? rawBuf.subarray(rangeReq.start, rangeReq.end + 1)
          : rawBuf;
      const expectedLen = rangeReq.kind === "partial" ? rangeReq.length : totalLen;
      if (outBytes.byteLength !== expectedLen) {
        return jsonNoStore({ error: "r2_short_read" }, 500);
      }
      const respHeaders = {
        "Content-Type": "application/octet-stream",
        "Accept-Ranges": "bytes",
        "Content-Length": String(outBytes.byteLength),
        "X-Omarchy-Chunk-Sha256": leafSha,
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Strict-Transport-Security": HSTS_HEADER,
      };
      if (rangeReq.kind === "partial") {
        respHeaders["Content-Range"] = `bytes ${rangeReq.start}-${rangeReq.end}/${totalLen}`;
        return new Response(outBytes, { status: 206, headers: respHeaders });
      }
      return new Response(outBytes, { status: 200, headers: respHeaders });
    }

    // -------------------------------------------------------------------------
    // Chunk Upload: PUT /v1/vault/bundles/:bundleId/chunks/:chunkIndex
    // -------------------------------------------------------------------------
    if (request.method === "PUT" && chunkMatch) {
      const bundleId = safeDecode(chunkMatch[1]);
      const chunkIndex = Number(chunkMatch[2]);
      if (!bundleId || !BUNDLE_ID_RE.test(bundleId) || !Number.isInteger(chunkIndex) || chunkIndex < 0) {
        return jsonNoStore({ error: "invalid_chunk_target" }, 400);
      }
      // Pre-auth header & bundle precondition check BEFORE buffering up to 16 MiB
      const hasAuthHeader =
        Boolean(request.headers.get("X-Omarchy-Signature")) ||
        Boolean(request.headers.get("X-Auris-Signature"));
      if (!hasAuthHeader) {
        return jsonNoStore({ error: "unauthorized" }, 401);
      }
      const preBundle = this.sql
        .exec(
          "SELECT status, chunk_size_bytes, total_chunks, owner_kid FROM vault_bundles WHERE bundle_id = ? LIMIT 1",
          bundleId,
        )
        .toArray();
      if (preBundle.length === 0) {
        return jsonNoStore({ error: "bundle_not_found" }, 404);
      }
      if (preBundle[0].status !== "uploading") {
        return jsonNoStore({ error: "bundle_immutable" }, 409);
      }
      if (chunkIndex >= preBundle[0].total_chunks) {
        return jsonNoStore({ error: "chunk_index_out_of_bounds" }, 400);
      }
      const bodyRes = await readBodyBytesWithLimit(request, preBundle[0].chunk_size_bytes + AEAD_TAG_BYTES);
      if (!bodyRes.ok) {
        return jsonNoStore({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
      }
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) {
        return jsonNoStore({ error: auth.error }, auth.status);
      }
      if (!this.env.CONTENT_VAULT_R2) {
        return jsonNoStore({ error: "r2_not_configured" }, 503);
      }
      if (!auth.isAdmin && preBundle[0].owner_kid !== auth.actorKid) {
        return jsonNoStore({ error: "forbidden" }, 403);
      }
      const maxAllowed = preBundle[0].chunk_size_bytes + AEAD_TAG_BYTES;
      if (bodyRes.bytes.byteLength < AEAD_TAG_BYTES || bodyRes.bytes.byteLength > maxAllowed) {
        return jsonNoStore({ error: "invalid_chunk_length", max_bytes: maxAllowed }, 400);
      }
      const r2Key = buildScopedChunkR2Key(this.env.AURIS_VAULT_R2_PREFIX, bundleId, chunkIndex);
      const leafSha = toHex(await computeChunkLeafHashBytes(chunkIndex, bodyRes.bytes));
      await this.env.CONTENT_VAULT_R2.put(r2Key, bodyRes.bytes, {
        httpMetadata: { contentType: "application/octet-stream" },
        customMetadata: { bundle_id: bundleId, chunk_index: String(chunkIndex), sha256: leafSha },
      });
      // Post-await TOCTOU guard: verify bundle was not deleted or completed concurrently
      const postBundle = this.sql
        .exec("SELECT status FROM vault_bundles WHERE bundle_id = ? LIMIT 1", bundleId)
        .toArray();
      if (postBundle.length === 0 || postBundle[0].status !== "uploading") {
        try {
          await this.env.CONTENT_VAULT_R2.delete(r2Key);
        } catch {}
        return jsonNoStore({ error: "bundle_state_changed" }, 409);
      }
      this.sql.exec(
        `INSERT INTO vault_chunks (bundle_id, chunk_index, r2_key, byte_length, sha256_hex, uploaded_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(bundle_id, chunk_index) DO UPDATE SET
           r2_key = excluded.r2_key,
           byte_length = excluded.byte_length,
           sha256_hex = excluded.sha256_hex,
           uploaded_at = excluded.uploaded_at`,
        bundleId,
        chunkIndex,
        r2Key,
        bodyRes.bytes.byteLength,
        leafSha,
        nowSec,
      );
      return jsonNoStore({
        ok: true,
        bundle_id: bundleId,
        chunk_index: chunkIndex,
        byte_length: bodyRes.bytes.byteLength,
        sha256: leafSha,
      });
    }

    // -------------------------------------------------------------------------
    // All remaining JSON / GET control routes
    // -------------------------------------------------------------------------
    const bodyRes = await readBodyBytesWithLimit(request, MAX_JSON_BODY_BYTES);
    if (!bodyRes.ok) {
      return jsonNoStore({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
    }

    // Device Registration & Revocation (Admin / MKA required)
    if (request.method === "POST" && url.pathname === "/v1/vault/devices/register") {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, true);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      let payload;
      try {
        payload = JSON.parse(new TextDecoder().decode(bodyRes.bytes));
      } catch {
        return jsonNoStore({ error: "invalid_json" }, 400);
      }
      const kid = String(payload?.device_kid || "").trim();
      const pkB64 = String(payload?.ed25519_pk_b64 || "").trim();
      const role = payload?.role === "admin" ? "admin" : "device";
      const pkBytes = decodeBase64Any(pkB64);
      if (!DEVICE_KID_RE.test(kid) || kid === "mka-root" || !pkBytes || pkBytes.byteLength !== 32) {
        return jsonNoStore({ error: "invalid_device_registration" }, 400);
      }
      const existing = this.sql
        .exec("SELECT ed25519_pk_b64, revoked_at FROM vault_devices WHERE device_kid = ? LIMIT 1", kid)
        .toArray();
      if (existing.length > 0 && (existing[0].ed25519_pk_b64 !== pkB64 || existing[0].revoked_at !== null)) {
        return jsonNoStore({ error: "device_kid_conflict" }, 409);
      }
      this.sql.exec(
        "INSERT OR IGNORE INTO vault_devices (device_kid, ed25519_pk_b64, role, created_at, revoked_at) VALUES (?, ?, ?, ?, NULL)",
        kid,
        pkB64,
        role,
        nowSec,
      );
      return jsonNoStore({ ok: true, device_kid: kid, role }, 201);
    }

    const devRevokeMatch = url.pathname.match(/^\/v1\/vault\/devices\/([^/]+)\/revoke$/);
    if (request.method === "POST" && devRevokeMatch) {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, true);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const kid = safeDecode(devRevokeMatch[1]);
      if (!kid || !DEVICE_KID_RE.test(kid)) {
        return jsonNoStore({ error: "invalid_device_kid" }, 400);
      }
      this.sql.exec("UPDATE vault_devices SET revoked_at = ? WHERE device_kid = ?", nowSec, kid);
      this.sql.exec("DELETE FROM vault_bundle_acls WHERE device_kid = ?", kid);
      return jsonNoStore({ ok: true, device_kid: kid, revoked_at: nowSec });
    }

    if (request.method === "GET" && url.pathname === "/v1/vault/devices") {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const rows = this.sql
        .exec("SELECT device_kid, ed25519_pk_b64, role, created_at, revoked_at FROM vault_devices ORDER BY created_at ASC")
        .toArray();
      return jsonNoStore({ ok: true, devices: rows });
    }

    // Bundle Init
    if (request.method === "POST" && url.pathname === "/v1/vault/bundles/init") {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      let payload;
      try {
        payload = JSON.parse(new TextDecoder().decode(bodyRes.bytes));
      } catch {
        return jsonNoStore({ error: "invalid_json" }, 400);
      }
      const bundleId = String(payload?.bundle_id || "").trim();
      const vaultScope = String(payload?.vault_scope || "").trim();
      const cipherSuite = String(payload?.cipher_suite || "hkdf-sha256+aes-256-gcm-512k").trim();
      const chunkSize = Number(payload?.chunk_size_bytes ?? DEFAULT_CHUNK_SIZE_BYTES);
      const totalChunks = Number(payload?.total_chunks);
      const totalCipherBytes = Number(payload?.total_ciphertext_bytes);
      const merkleRoot = String(payload?.ciphertext_merkle_sha256 || "").trim().toLowerCase();
      const manifestSha = String(payload?.manifest_sha256 || "").trim().toLowerCase();
      const aclKids = Array.isArray(payload?.acl_device_kids) ? payload.acl_device_kids : [];

      if (
        !BUNDLE_ID_RE.test(bundleId) ||
        !VAULT_SCOPE_RE.test(vaultScope) ||
        !ALLOWED_CIPHER_SUITES.has(cipherSuite) ||
        !Number.isInteger(chunkSize) ||
        chunkSize < MIN_CHUNK_SIZE_BYTES ||
        chunkSize > MAX_CHUNK_SIZE_BYTES ||
        !Number.isInteger(totalChunks) ||
        totalChunks < 1 ||
        totalChunks > MAX_TOTAL_CHUNKS ||
        !Number.isSafeInteger(totalCipherBytes) ||
        totalCipherBytes < AEAD_TAG_BYTES ||
        !SHA256_HEX_RE.test(merkleRoot) ||
        !SHA256_HEX_RE.test(manifestSha)
      ) {
        return jsonNoStore({ error: "invalid_bundle_init" }, 400);
      }
      const quota = this._getQuotaBytes();
      if (this._getUsedBytes() + totalCipherBytes > quota) {
        return jsonNoStore({ error: "quota_exceeded", quota_bytes: quota }, 507);
      }
      const exists = this.sql
        .exec("SELECT 1 AS hit FROM vault_bundles WHERE bundle_id = ? LIMIT 1", bundleId)
        .toArray();
      if (exists.length > 0) {
        return jsonNoStore({ error: "bundle_already_exists" }, 409);
      }
      this.sql.exec(
        `INSERT INTO vault_bundles (
           bundle_id, vault_scope, cipher_suite, chunk_size_bytes, total_chunks,
           total_ciphertext_bytes, ciphertext_merkle_sha256, manifest_sha256,
           merkle_leaves, status, owner_kid, created_at, completed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 'uploading', ?, ?, NULL)`,
        bundleId,
        vaultScope,
        cipherSuite,
        chunkSize,
        totalChunks,
        totalCipherBytes,
        merkleRoot,
        manifestSha,
        auth.actorKid,
        nowSec,
      );
      const grantedSet = new Set([auth.actorKid]);
      for (const kid of aclKids) {
        if (typeof kid === "string" && DEVICE_KID_RE.test(kid)) {
          grantedSet.add(kid);
        }
      }
      for (const kid of grantedSet) {
        this.sql.exec(
          "INSERT OR IGNORE INTO vault_bundle_acls (bundle_id, device_kid, granted_at) VALUES (?, ?, ?)",
          bundleId,
          kid,
          nowSec,
        );
      }
      await this._scheduleGcAlarm(nowSec + ORPHAN_UPLOAD_TTL_SEC);
      return jsonNoStore(
        {
          ok: true,
          bundle_id: bundleId,
          vault_scope: vaultScope,
          status: "uploading",
          chunk_size_bytes: chunkSize,
          total_chunks: totalChunks,
        },
        201,
      );
    }

    // Bundle Complete (Server-side Merkle tree verification + packed merkle_leaves BLOB)
    const completeMatch = url.pathname.match(/^\/v1\/vault\/bundles\/([^/]+)\/complete$/);
    if (request.method === "POST" && completeMatch) {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const bundleId = safeDecode(completeMatch[1]);
      if (!bundleId || !BUNDLE_ID_RE.test(bundleId)) {
        return jsonNoStore({ error: "invalid_bundle_id" }, 400);
      }
      const bRows = this.sql
        .exec(
          "SELECT status, total_chunks, total_ciphertext_bytes, ciphertext_merkle_sha256, owner_kid FROM vault_bundles WHERE bundle_id = ? LIMIT 1",
          bundleId,
        )
        .toArray();
      if (bRows.length === 0) return jsonNoStore({ error: "bundle_not_found" }, 404);
      const bundle = bRows[0];
      if (!auth.isAdmin && bundle.owner_kid !== auth.actorKid) {
        return jsonNoStore({ error: "forbidden" }, 403);
      }
      if (bundle.status === "ready") {
        return jsonNoStore({
          ok: true,
          bundle_id: bundleId,
          status: "ready",
          ciphertext_merkle_sha256: bundle.ciphertext_merkle_sha256,
          total_chunks: bundle.total_chunks,
        });
      }
      const chunks = this.sql
        .exec(
          "SELECT chunk_index, byte_length, sha256_hex FROM vault_chunks WHERE bundle_id = ? ORDER BY chunk_index ASC",
          bundleId,
        )
        .toArray();
      if (chunks.length !== bundle.total_chunks) {
        return jsonNoStore(
          { error: "incomplete_chunks", uploaded: chunks.length, expected: bundle.total_chunks },
          409,
        );
      }
      const leaves = [];
      const packed = new Uint8Array(bundle.total_chunks * 32);
      let summedBytes = 0;
      for (let i = 0; i < bundle.total_chunks; i++) {
        if (chunks[i].chunk_index !== i) {
          return jsonNoStore({ error: "missing_chunk_index", missing: i }, 409);
        }
        const leafBytes = fromHex(chunks[i].sha256_hex);
        if (!leafBytes || leafBytes.byteLength !== 32) {
          return jsonNoStore({ error: "corrupt_chunk_hash" }, 500);
        }
        leaves.push(leafBytes);
        packed.set(leafBytes, i * 32);
        summedBytes += Number(chunks[i].byte_length);
      }
      if (summedBytes !== bundle.total_ciphertext_bytes) {
        return jsonNoStore(
          {
            error: "ciphertext_size_mismatch",
            actual: summedBytes,
            declared: bundle.total_ciphertext_bytes,
          },
          422,
        );
      }
      const computedRoot = toHex(await computeMerkleRootBytes(leaves));
      if (computedRoot !== bundle.ciphertext_merkle_sha256) {
        return jsonNoStore(
          {
            error: "merkle_root_mismatch",
            computed: computedRoot,
            declared: bundle.ciphertext_merkle_sha256,
          },
          422,
        );
      }
      this.sql.exec(
        "UPDATE vault_bundles SET status = 'ready', merkle_leaves = ?, completed_at = ? WHERE bundle_id = ?",
        packed,
        nowSec,
        bundleId,
      );
      return jsonNoStore({
        ok: true,
        bundle_id: bundleId,
        status: "ready",
        ciphertext_merkle_sha256: computedRoot,
        total_chunks: bundle.total_chunks,
      });
    }

    // Merkle Inclusion Proof: GET /v1/vault/bundles/:bundleId/merkle-proof?chunk=k
    const proofMatch = url.pathname.match(/^\/v1\/vault\/bundles\/([^/]+)\/merkle-proof$/);
    if (request.method === "GET" && proofMatch) {
      if (url.searchParams.has("grant") || url.searchParams.has("token")) {
        return jsonNoStore(
          { error: "query_grant_forbidden", detail: "Pass Authorization: VaultGrant <token>" },
          400,
        );
      }
      const bundleId = safeDecode(proofMatch[1]);
      if (!bundleId || !BUNDLE_ID_RE.test(bundleId)) {
        return jsonNoStore({ error: "invalid_bundle_id" }, 400);
      }
      // Allow either authenticated device PoP OR valid Authorization: VaultGrant
      const authz = request.headers.get("Authorization") || "";
      let authorized = false;
      if (authz.startsWith("VaultGrant ")) {
        const grantSecret = getGrantSecret(this.env);
        const grant = grantSecret
          ? await verifyVaultGrantToken(grantSecret, authz.slice("VaultGrant ".length).trim())
          : null;
        if (grant && grant.bundle_id === bundleId) {
          if (grant.device_kid === "operator-hmac" || grant.device_kid === "mka-root") {
            authorized = true;
          } else {
            const dev = this.sql
              .exec("SELECT revoked_at FROM vault_devices WHERE device_kid = ? LIMIT 1", grant.device_kid)
              .toArray();
            const acl = this.sql
              .exec(
                "SELECT 1 AS ok FROM vault_bundle_acls WHERE bundle_id = ? AND device_kid = ? LIMIT 1",
                bundleId,
                grant.device_kid,
              )
              .toArray();
            authorized = dev.length > 0 && dev[0].revoked_at === null && acl.length > 0;
          }
        }
      } else {
        const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
        if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
        if (auth.isAdmin) {
          authorized = true;
        } else {
          const acl = this.sql
            .exec(
              "SELECT 1 AS ok FROM vault_bundle_acls WHERE bundle_id = ? AND device_kid = ? LIMIT 1",
              bundleId,
              auth.actorKid,
            )
            .toArray();
          authorized = acl.length > 0;
        }
      }
      if (!authorized) return jsonNoStore({ error: "forbidden" }, 403);

      const chunkParam = url.searchParams.get("chunk");
      const chunkIdx = Number(chunkParam);
      if (chunkParam === null || !Number.isInteger(chunkIdx) || chunkIdx < 0) {
        return jsonNoStore({ error: "invalid_chunk_param" }, 400);
      }
      const bRows = this.sql
        .exec(
          "SELECT status, total_chunks, merkle_leaves FROM vault_bundles WHERE bundle_id = ? LIMIT 1",
          bundleId,
        )
        .toArray();
      if (bRows.length === 0 || bRows[0].status !== "ready" || !bRows[0].merkle_leaves) {
        return jsonNoStore({ error: "bundle_not_ready" }, 404);
      }
      if (chunkIdx >= bRows[0].total_chunks) {
        return jsonNoStore({ error: "chunk_out_of_range" }, 404);
      }
      const rawLeaves = bRows[0].merkle_leaves;
      const packed = rawLeaves instanceof Uint8Array ? rawLeaves : new Uint8Array(rawLeaves);
      const proof = await buildMerkleProof(packed, bRows[0].total_chunks, chunkIdx);
      return jsonNoStore({ ok: true, bundle_id: bundleId, ...proof });
    }

    // Mint Authorization: VaultGrant <token>
    const grantMatch = url.pathname.match(/^\/v1\/vault\/bundles\/([^/]+)\/grants$/);
    if (request.method === "POST" && grantMatch) {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const bundleId = safeDecode(grantMatch[1]);
      if (!bundleId || !BUNDLE_ID_RE.test(bundleId)) {
        return jsonNoStore({ error: "invalid_bundle_id" }, 400);
      }
      const grantSecret = getGrantSecret(this.env);
      if (!grantSecret) return jsonNoStore({ error: "grant_secret_not_configured" }, 503);
      const bRows = this.sql
        .exec(
          "SELECT status, vault_scope, total_chunks, chunk_size_bytes, total_ciphertext_bytes, ciphertext_merkle_sha256 FROM vault_bundles WHERE bundle_id = ? LIMIT 1",
          bundleId,
        )
        .toArray();
      if (bRows.length === 0 || bRows[0].status !== "ready") {
        return jsonNoStore({ error: "bundle_not_ready" }, 404);
      }
      if (!auth.isAdmin) {
        const acl = this.sql
          .exec(
            "SELECT 1 AS ok FROM vault_bundle_acls WHERE bundle_id = ? AND device_kid = ? LIMIT 1",
            bundleId,
            auth.actorKid,
          )
          .toArray();
        if (acl.length === 0) return jsonNoStore({ error: "forbidden" }, 403);
      }
      let payload = {};
      if (bodyRes.bytes.byteLength > 0) {
        try {
          payload = JSON.parse(new TextDecoder().decode(bodyRes.bytes));
        } catch {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }
      }
      const ttl = Math.max(
        30,
        Math.min(MAX_GRANT_TTL_SEC, Number(payload?.ttl_sec) || DEFAULT_GRANT_TTL_SEC),
      );
      const exp = nowSec + ttl;
      const token = await mintVaultGrantToken(grantSecret, {
        bundle_id: bundleId,
        device_kid: auth.actorKid,
        vault_scope: bRows[0].vault_scope,
        exp,
      });
      return jsonNoStore({
        ok: true,
        bundle_id: bundleId,
        auth_scheme: "VaultGrant",
        grant_token: token,
        expires_at: exp,
        total_chunks: bRows[0].total_chunks,
        chunk_size_bytes: bRows[0].chunk_size_bytes,
        total_ciphertext_bytes: bRows[0].total_ciphertext_bytes,
        ciphertext_merkle_sha256: bRows[0].ciphertext_merkle_sha256,
        chunk_path_template: `/v1/vault/bundles/${bundleId}/chunks/{chunk_index}`,
        merkle_proof_path: `/v1/vault/bundles/${bundleId}/merkle-proof`,
      });
    }

    // Bundle ACL Grant / Revoke (0s lag for LinkedPlaylist E -> E+1)
    const aclMatch = url.pathname.match(/^\/v1\/vault\/bundles\/([^/]+)\/acl\/(grant|revoke)$/);
    if (request.method === "POST" && aclMatch) {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const bundleId = safeDecode(aclMatch[1]);
      const action = aclMatch[2];
      if (!bundleId || !BUNDLE_ID_RE.test(bundleId)) {
        return jsonNoStore({ error: "invalid_bundle_id" }, 400);
      }
      const bRows = this.sql
        .exec("SELECT owner_kid FROM vault_bundles WHERE bundle_id = ? LIMIT 1", bundleId)
        .toArray();
      if (bRows.length === 0) return jsonNoStore({ error: "bundle_not_found" }, 404);
      if (!auth.isAdmin && bRows[0].owner_kid !== auth.actorKid) {
        return jsonNoStore({ error: "forbidden" }, 403);
      }
      let payload;
      try {
        payload = JSON.parse(new TextDecoder().decode(bodyRes.bytes));
      } catch {
        return jsonNoStore({ error: "invalid_json" }, 400);
      }
      const kids = Array.isArray(payload?.device_kids) ? payload.device_kids : [];
      const applied = [];
      for (const kid of kids) {
        if (typeof kid !== "string" || !DEVICE_KID_RE.test(kid)) continue;
        if (action === "grant") {
          this.sql.exec(
            "INSERT OR IGNORE INTO vault_bundle_acls (bundle_id, device_kid, granted_at) VALUES (?, ?, ?)",
            bundleId,
            kid,
            nowSec,
          );
        } else {
          this.sql.exec(
            "DELETE FROM vault_bundle_acls WHERE bundle_id = ? AND device_kid = ?",
            bundleId,
            kid,
          );
        }
        applied.push(kid);
      }
      return jsonNoStore({ ok: true, bundle_id: bundleId, action, device_kids: applied });
    }

    // Get Bundle Metadata / Delete Bundle
    const bundleMatch = url.pathname.match(/^\/v1\/vault\/bundles\/([^/]+)$/);
    if (request.method === "GET" && bundleMatch) {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const bundleId = safeDecode(bundleMatch[1]);
      if (!bundleId || !BUNDLE_ID_RE.test(bundleId)) {
        return jsonNoStore({ error: "invalid_bundle_id" }, 400);
      }
      const bRows = this.sql
        .exec(
          `SELECT bundle_id, vault_scope, cipher_suite, chunk_size_bytes, total_chunks,
                  total_ciphertext_bytes, ciphertext_merkle_sha256, manifest_sha256,
                  status, owner_kid, created_at, completed_at
           FROM vault_bundles WHERE bundle_id = ? LIMIT 1`,
          bundleId,
        )
        .toArray();
      if (bRows.length === 0) return jsonNoStore({ error: "bundle_not_found" }, 404);
      if (!auth.isAdmin && bRows[0].owner_kid !== auth.actorKid) {
        const acl = this.sql
          .exec(
            "SELECT 1 AS ok FROM vault_bundle_acls WHERE bundle_id = ? AND device_kid = ? LIMIT 1",
            bundleId,
            auth.actorKid,
          )
          .toArray();
        if (acl.length === 0) return jsonNoStore({ error: "forbidden" }, 403);
      }
      return jsonNoStore({ ok: true, bundle: bRows[0] });
    }
    if (request.method === "DELETE" && bundleMatch) {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const bundleId = safeDecode(bundleMatch[1]);
      if (!bundleId || !BUNDLE_ID_RE.test(bundleId)) {
        return jsonNoStore({ error: "invalid_bundle_id" }, 400);
      }
      const bRows = this.sql
        .exec("SELECT owner_kid FROM vault_bundles WHERE bundle_id = ? LIMIT 1", bundleId)
        .toArray();
      if (bRows.length === 0) return jsonNoStore({ error: "bundle_not_found" }, 404);
      if (!auth.isAdmin && bRows[0].owner_kid !== auth.actorKid) {
        return jsonNoStore({ error: "forbidden" }, 403);
      }
      await this._purgeBundleChunksAndRows(bundleId);
      return jsonNoStore({ ok: true, bundle_id: bundleId, deleted: true });
    }

    // Encrypted Padded Catalog Put: PUT /v1/vault/catalog/items/:itemId
    const catMatch = url.pathname.match(/^\/v1\/vault\/catalog\/items\/([^/]+)$/);
    if (request.method === "PUT" && catMatch) {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const itemId = safeDecode(catMatch[1]);
      if (!itemId || !ITEM_ID_RE.test(itemId)) {
        return jsonNoStore({ error: "invalid_item_id" }, 400);
      }
      let payload;
      try {
        payload = JSON.parse(new TextDecoder().decode(bodyRes.bytes));
      } catch {
        return jsonNoStore({ error: "invalid_json" }, 400);
      }
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        return jsonNoStore({ error: "invalid_catalog_envelope" }, 400);
      }
      for (const k of Object.keys(payload)) {
        if (!CATALOG_ENVELOPE_ALLOWED_KEYS.has(k)) {
          return jsonNoStore({ error: "unexpected_envelope_field", field: k }, 400);
        }
      }
      if (hasForbiddenPlaintextKey(payload)) {
        return jsonNoStore({ error: "plaintext_forbidden" }, 400);
      }
      if (
        payload.schema !== "omarchy.vault-catalog-envelope/v1" ||
        payload.v !== 1 ||
        !Number.isInteger(payload.key_epoch) ||
        payload.key_epoch < 1
      ) {
        return jsonNoStore({ error: "invalid_catalog_schema" }, 400);
      }
      const nonceBytes = decodeBase64Any(payload.nonce_b64);
      const ctBytes = decodeBase64Any(payload.ciphertext_b64);
      const tagBytes = decodeBase64Any(payload.tag_b64);
      if (
        !nonceBytes ||
        nonceBytes.byteLength !== 12 ||
        !tagBytes ||
        tagBytes.byteLength !== 16 ||
        !ctBytes ||
        !ALLOWED_CATALOG_PAD_BUCKETS.has(ctBytes.byteLength)
      ) {
        return jsonNoStore({ error: "invalid_padded_ciphertext" }, 400);
      }
      const deleted = Boolean(payload.deleted);
      const prev = this.sql
        .exec("SELECT deleted_at FROM vault_catalog_items WHERE item_id = ? LIMIT 1", itemId)
        .toArray();
      // Sticky tombstones: once deleted, item cannot be silently resurrected by stale clients
      if (prev.length > 0 && prev[0].deleted_at !== null && !deleted) {
        return jsonNoStore({ error: "tombstone_sticky" }, 409);
      }
      const syncSeq = this._nextSyncSeq();
      const deletedAt = deleted ? (prev[0]?.deleted_at ?? nowSec) : null;
      const canonicalEnv = JSON.stringify({
        schema: payload.schema,
        v: 1,
        key_epoch: payload.key_epoch,
        nonce_b64: payload.nonce_b64,
        ciphertext_b64: payload.ciphertext_b64,
        tag_b64: payload.tag_b64,
        deleted,
      });
      this.sql.exec(
        `INSERT INTO vault_catalog_items (item_id, sync_seq, key_epoch, envelope_json, deleted_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(item_id) DO UPDATE SET
           sync_seq = excluded.sync_seq,
           key_epoch = excluded.key_epoch,
           envelope_json = excluded.envelope_json,
           deleted_at = excluded.deleted_at,
           updated_at = excluded.updated_at`,
        itemId,
        syncSeq,
        payload.key_epoch,
        canonicalEnv,
        deletedAt,
        nowSec,
      );
      return jsonNoStore({ ok: true, item_id: itemId, sync_seq: syncSeq, deleted_at: deletedAt });
    }

    // Encrypted Padded Catalog Deltas: GET /v1/vault/catalog/deltas?since_seq=N&limit=M
    if (request.method === "GET" && url.pathname === "/v1/vault/catalog/deltas") {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, false);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const sinceSeq = Math.max(0, Number(url.searchParams.get("since_seq") || "0") || 0);
      const limit = Math.max(1, Math.min(200, Number(url.searchParams.get("limit") || "100") || 100));
      const rows = this.sql
        .exec(
          `SELECT item_id, sync_seq, key_epoch, envelope_json, deleted_at, updated_at
           FROM vault_catalog_items
           WHERE sync_seq > ?
           ORDER BY sync_seq ASC
           LIMIT ?`,
          sinceSeq,
          limit + 1,
        )
        .toArray();
      const hasMore = rows.length > limit;
      const slice = hasMore ? rows.slice(0, limit) : rows;
      const maxRow = this.sql
        .exec("SELECT COALESCE(MAX(sync_seq), 0) AS max_seq FROM vault_catalog_items")
        .toArray()[0];
      return jsonNoStore({
        ok: true,
        current_seq: Number(maxRow?.max_seq || 0),
        has_more: hasMore,
        items: slice.map((r) => ({
          item_id: r.item_id,
          sync_seq: r.sync_seq,
          key_epoch: r.key_epoch,
          envelope: JSON.parse(r.envelope_json),
          deleted_at: r.deleted_at,
          updated_at: r.updated_at,
        })),
      });
    }

    // Lossless 1-Click Eject Export
    if (request.method === "GET" && url.pathname === "/v1/vault/export") {
      const auth = await this._authenticateRequest(request, url, bodyRes.bytes, true);
      if (!auth.ok) return jsonNoStore({ error: auth.error }, auth.status);
      const devices = this.sql
        .exec("SELECT device_kid, ed25519_pk_b64, role, created_at, revoked_at FROM vault_devices")
        .toArray();
      const bundles = this.sql
        .exec(
          `SELECT bundle_id, vault_scope, cipher_suite, chunk_size_bytes, total_chunks,
                  total_ciphertext_bytes, ciphertext_merkle_sha256, manifest_sha256,
                  status, owner_kid, created_at, completed_at
           FROM vault_bundles`,
        )
        .toArray();
      const catalog = this.sql
        .exec("SELECT item_id, sync_seq, key_epoch, envelope_json, deleted_at, updated_at FROM vault_catalog_items ORDER BY sync_seq ASC")
        .toArray();
      return jsonNoStore({
        ok: true,
        schema: "omarchy.content-vault-export/v1",
        exported_at: nowSec,
        used_bytes: this._getUsedBytes(),
        quota_bytes: this._getQuotaBytes(),
        devices,
        bundles,
        catalog: catalog.map((r) => ({
          ...r,
          envelope: JSON.parse(r.envelope_json),
        })),
      });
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
          do_bound: Boolean(env.CONTENT_VAULT_DO),
          r2_bound: Boolean(env.CONTENT_VAULT_R2),
          prefix_isolated: Boolean((env.AURIS_VAULT_R2_PREFIX || "").trim()),
          mka_bound: Boolean((env.AURIS_MKA_ROOT_PK || "").trim()),
        },
        { headers: HEALTH_HEADERS },
      );
    }

    if (request.method === "GET" && url.pathname === "/.well-known/voyager-attestation.json") {
      return Response.json(
        {
          ok: true,
          role: "content-vault",
          service: SERVICE_NAME,
          worker: workerName,
          operator_slug: env.AURIS_OPERATOR_SLUG || null,
          do_jurisdiction: env.AURIS_DO_JURISDICTION || "default",
          do_bound: Boolean(env.CONTENT_VAULT_DO),
          r2_bound: Boolean(env.CONTENT_VAULT_R2),
          prefix_isolated: Boolean((env.AURIS_VAULT_R2_PREFIX || "").trim()),
          mka_bound: Boolean((env.AURIS_MKA_ROOT_PK || "").trim()),
          version_metadata: env.CF_VERSION_METADATA || null,
        },
        { headers: HEALTH_HEADERS },
      );
    }

    try {
      decodeURIComponent(url.pathname);
    } catch {
      return jsonNoStore({ error: "invalid_path_encoding" }, 400);
    }

    if (!env.CONTENT_VAULT_DO) {
      return jsonNoStore(
        { error: "durable_object_required", detail: "CONTENT_VAULT_DO SQLite binding required" },
        503,
      );
    }

    const doName = `vault:${(env.AURIS_OPERATOR_SLUG || "default").trim().toLowerCase()}`;
    const j = String(env.AURIS_DO_JURISDICTION || "default");
    const ns =
      (j === "eu" || j === "fedramp") && typeof env.CONTENT_VAULT_DO.jurisdiction === "function"
        ? env.CONTENT_VAULT_DO.jurisdiction(j)
        : env.CONTENT_VAULT_DO;
    const id = ns.idFromName(doName);
    const stub = ns.get(id);
    return stub.fetch(request);
  },
};
