#!/usr/bin/env node
// Auris Voyager Suite — Zero-Dependency Open Edge Workers Test Suite
// Tests the 6 MIT trust-boundary Workers (email-ingress, sync-relay, key-directory, mesh-rendezvous, releases-hub, content-vault)
// against in-memory KV/R2/SQLite Durable Object mocks and the WebCrypto runtime.

import assert from "node:assert/strict";
import nodeCrypto from "node:crypto";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { pathToFileURL } from "node:url";

// Polyfill Cloudflare Workers' crypto.subtle.timingSafeEqual on Node.js
if (typeof globalThis.crypto.subtle.timingSafeEqual !== "function") {
  Object.defineProperty(globalThis.crypto.subtle, "timingSafeEqual", {
    configurable: true,
    value(a, b) {
      const viewA = ArrayBuffer.isView(a)
        ? new Uint8Array(a.buffer, a.byteOffset, a.byteLength)
        : new Uint8Array(a);
      const viewB = ArrayBuffer.isView(b)
        ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength)
        : new Uint8Array(b);
      if (viewA.byteLength !== viewB.byteLength) {
        throw new TypeError("Input buffers must have the same byte length");
      }
      return nodeCrypto.timingSafeEqual(viewA, viewB);
    },
  });
}

import emailIngress, {
  IngressSpoolDO,
  parseMlKem768PublicKey,
  parseX25519PublicKey,
  mlKem768EncapsulatePureJs,
  sealIngressPayload,
  putSealedToColdR2,
} from "./email-ingress/worker.js";
import syncRelay, { SyncVaultDO, MailboxDO } from "./sync-relay/worker.js";
import keyDirectory, {
  PrekeyBundleDO,
  WebVhRegistryDO,
  canonicalJsonString,
  encodeEd25519Multibase,
  computeWebVhEntryHash,
  computeWebVhGenesisScid,
} from "./key-directory/worker.js";
import meshRendezvous, { MeshRendezvousDO } from "./mesh-rendezvous/worker.js";
import releasesHub from "./releases-hub/worker.js";
import contentVault, {
  ContentVaultDO,
  buildMerkleProof,
  computeChunkLeafHashBytes,
  computeMerkleRootBytes,
  verifyMerkleProof,
  buildScopedChunkR2Key,
} from "./content-vault/worker.js";

class MockKVNamespace {
  constructor() {
    this.store = new Map();
  }

  _isExpired(entry) {
    return entry.expiresAt !== null && Date.now() >= entry.expiresAt;
  }

  async put(key, value, options = {}) {
    const expiresAt =
      typeof options.expirationTtl === "number"
        ? Date.now() + options.expirationTtl * 1000
        : null;
    this.store.set(String(key), { value: String(value), expiresAt });
  }

  async get(key, type = "text") {
    const entry = this.store.get(String(key));
    if (!entry) {
      return null;
    }
    if (this._isExpired(entry)) {
      this.store.delete(String(key));
      return null;
    }
    if (type === "json") {
      return JSON.parse(entry.value);
    }
    return entry.value;
  }

  async delete(key) {
    this.store.delete(String(key));
  }

  async list({ prefix = "", limit = 1000, cursor } = {}) {
    const matching = [];
    for (const [k, entry] of this.store.entries()) {
      if (this._isExpired(entry)) {
        this.store.delete(k);
        continue;
      }
      if (k.startsWith(prefix)) {
        matching.push(k);
      }
    }
    matching.sort();
    const startIdx = cursor ? Number(cursor) : 0;
    const slice = matching.slice(startIdx, startIdx + limit);
    const nextIdx = startIdx + slice.length;
    const list_complete = nextIdx >= matching.length;
    return {
      keys: slice.map((name) => ({ name })),
      list_complete,
      cursor: list_complete ? undefined : String(nextIdx),
    };
  }
}

async function hmacHex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
  return [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function signedRequest(urlStr, { method = "GET", body = "", secret, tsOffsetSec = 0 } = {}) {
  const url = new URL(urlStr);
  const ts = String(Math.floor(Date.now() / 1000) + tsOffsetSec);
  const canonical = `${ts}.${method.toUpperCase()}.${url.pathname}.${body}`;
  const sig = "sha256=" + (await hmacHex(secret, canonical));
  const headers = {
    "X-Auris-Timestamp": ts,
    "X-Auris-Signature": sig,
  };
  if (body) {
    headers["Content-Type"] = "application/json";
  }
  return new Request(urlStr, {
    method,
    headers,
    body: method === "GET" || method === "HEAD" ? undefined : body || undefined,
  });
}

function toBase64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function fromBase64Any(str) {
  const norm = str.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (norm.length % 4)) % 4;
  return new Uint8Array(Buffer.from(norm + "=".repeat(pad), "base64"));
}

const TEST_SECRET = "ephemeral-unit-test-hmac-secret-not-for-production";

class MockR2Bucket {
  constructor() {
    this.objects = new Map();
  }

  async put(key, value, options = {}) {
    const bytes =
      typeof value === "string"
        ? new TextEncoder().encode(value)
        : value instanceof Uint8Array
          ? new Uint8Array(value)
          : new Uint8Array(value);
    const text = typeof value === "string" ? value : new TextDecoder().decode(bytes);
    this.objects.set(String(key), {
      bytes,
      text,
      customMetadata: options.customMetadata ? { ...options.customMetadata } : {},
    });
  }

  async get(key, options = {}) {
    const entry = this.objects.get(String(key));
    if (!entry) return null;
    let slice = entry.bytes;
    if (options && options.range && typeof options.range.offset === "number") {
      const start = Math.max(0, options.range.offset);
      const end =
        typeof options.range.length === "number"
          ? Math.min(entry.bytes.byteLength, start + options.range.length)
          : entry.bytes.byteLength;
      slice = entry.bytes.subarray(start, end);
    }
    return {
      key: String(key),
      size: entry.bytes.byteLength,
      customMetadata: { ...entry.customMetadata },
      async arrayBuffer() {
        return slice.buffer.slice(slice.byteOffset, slice.byteOffset + slice.byteLength);
      },
      async text() {
        return new TextDecoder().decode(slice);
      },
      async json() {
        return JSON.parse(new TextDecoder().decode(slice));
      },
    };
  }

  async delete(key) {
    this.objects.delete(String(key));
  }

  has(key) {
    return this.objects.has(String(key));
  }

  get size() {
    return this.objects.size;
  }

  keys() {
    return [...this.objects.keys()];
  }
}

function createSqliteStorageWrapper(db) {
  return {
    exec(query, ...bindings) {
      const stmt = db.prepare(query);
      const rows = stmt.all(...bindings);
      return {
        [Symbol.iterator]() {
          return rows[Symbol.iterator]();
        },
        toArray() {
          return rows;
        },
        one() {
          if (rows.length !== 1) {
            throw new Error(`Expected 1 row, got ${rows.length}`);
          }
          return rows[0];
        },
      };
    },
  };
}

class MockDurableObjectNamespace {
  constructor(DoClass, env = {}, { preInitDb } = {}) {
    this.DoClass = DoClass;
    this.env = env;
    this.preInitDb = preInitDb || null;
    this.instances = new Map();
    this.databases = new Map();
    this.alarms = new Map();
  }
  idFromName(name) {
    return String(name);
  }
  getDb(id) {
    return this.databases.get(String(id)) || null;
  }
  get(id) {
    const key = String(id);
    if (!this.instances.has(key)) {
      const db = new DatabaseSync(":memory:");
      if (typeof this.preInitDb === "function") {
        this.preInitDb(db, key);
      }
      this.databases.set(key, db);
      const ctx = {
        storage: {
          sql: createSqliteStorageWrapper(db),
          setAlarm: async (tsMs) => {
            this.alarms.set(key, tsMs);
          },
        },
        getWebSockets: () => [],
      };
      this.instances.set(key, new this.DoClass(ctx, this.env));
    }
    return this.instances.get(key);
  }
}

async function decryptSealedEnvelope(envelope, { mlkemPrivateKey, x25519PrivateKey = null }) {
  assert.equal(envelope.schema, "voyager.ingress.sealed.v1");
  assert.equal(envelope.v, 1);
  assert.ok(typeof envelope.ciphertext === "string" && envelope.ciphertext.startsWith("enc:v1:"));

  const kemCt = fromBase64Any(envelope.kem_ct);
  assert.equal(kemCt.byteLength, 1088);
  const mlkemSs = new Uint8Array(
    await crypto.subtle.decapsulateBits({ name: "ML-KEM-768" }, mlkemPrivateKey, kemCt),
  );
  assert.equal(mlkemSs.byteLength, 32);

  let ikm;
  let expectedInfo;
  if (envelope.epk_x25519) {
    assert.equal(envelope.alg, "ML-KEM-768+X25519+HKDF-SHA256+AES-256-GCM");
    assert.ok(x25519PrivateKey, "x25519PrivateKey required for hybrid envelope");
    const epkRaw = fromBase64Any(envelope.epk_x25519);
    assert.equal(epkRaw.byteLength, 32);
    const epkKey = await crypto.subtle.importKey("raw", epkRaw, { name: "X25519" }, false, []);
    const x25519Ss = new Uint8Array(
      await crypto.subtle.deriveBits({ name: "X25519", public: epkKey }, x25519PrivateKey, 256),
    );
    ikm = new Uint8Array(64);
    ikm.set(mlkemSs, 0);
    ikm.set(x25519Ss, 32);
    expectedInfo = "auris:email-ingress:mlkem768-x25519:v1";
  } else {
    assert.equal(envelope.alg, "ML-KEM-768+HKDF-SHA256+AES-256-GCM");
    ikm = mlkemSs;
    expectedInfo = "auris:email-ingress:mlkem768:v1";
  }

  const aadBytes = new TextEncoder().encode(envelope.aad);
  const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", aadBytes));
  const saltHex = [...salt].map((b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(envelope.aad_sha256, saltHex);

  const hkdfKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  const dek = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: new TextEncoder().encode(expectedInfo) },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );

  const ivAndCt = fromBase64Any(envelope.ciphertext.slice("enc:v1:".length));
  const iv = ivAndCt.subarray(0, 12);
  const ct = ivAndCt.subarray(12);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aadBytes },
    dek,
    ct,
  );
  return new TextDecoder().decode(ptBuf);
}

async function sha256HexTest(input) {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function makeRelayEnvelopeV1(overrides = {}, boxOverrides = {}) {
  const kid = overrides.recipient_kid || "did:webvh:scid123#mlkem768-1";
  return {
    schema: "omarchy.relay-envelope/v1",
    v: 1,
    recipient_kid: kid,
    sealed_box: {
      schema: "omarchy.sealed-box/v1",
      v: 1,
      suite: "ML-KEM-768+X25519+AES-256-GCM",
      recipient_kid: kid,
      kem_ct_b64: toBase64(crypto.getRandomValues(new Uint8Array(1120))),
      nonce_b64: toBase64(crypto.getRandomValues(new Uint8Array(12))),
      ciphertext_b64: toBase64(crypto.getRandomValues(new Uint8Array(64))),
      tag_b64: toBase64(crypto.getRandomValues(new Uint8Array(16))),
      ...boxOverrides,
    },
    ...overrides,
  };
}

let mailboxNonceSeq = 0;
async function mailboxSignedRequest(
  urlStr,
  { method = "GET", body = "", macKey, tsOffsetSec = 0, nonce, extraHeaders = {} } = {},
) {
  const url = new URL(urlStr);
  const ts = String(Math.floor(Date.now() / 1000) + tsOffsetSec);
  const usedNonce = nonce || `nonce-${Date.now()}-${++mailboxNonceSeq}-${toBase64(crypto.getRandomValues(new Uint8Array(12))).replace(/[^A-Za-z0-9]/g, "")}`;
  const bodyHash = await sha256HexTest(body);
  const canonical = `${method.toUpperCase()}\n${url.pathname}\n${ts}\n${usedNonce}\n${bodyHash}`;
  const macHex = await hmacHex(macKey, canonical);
  const headers = {
    "X-Omarchy-Mailbox-Auth": macHex,
    "X-Omarchy-Timestamp": ts,
    "X-Omarchy-Nonce": usedNonce,
    ...extraHeaders,
  };
  if (body) {
    headers["Content-Type"] = "application/json";
  }
  return {
    nonce: usedNonce,
    request: new Request(urlStr, {
      method,
      headers,
      body: method === "GET" || method === "HEAD" || method === "DELETE" ? undefined : body || undefined,
    }),
  };
}

async function generateEd25519Identity() {
  const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    rawPub,
    multibase: encodeEd25519Multibase(rawPub),
  };
}

async function signCanonicalEd25519(privateKey, obj) {
  const bytes = new TextEncoder().encode(canonicalJsonString(obj));
  const sig = new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, bytes));
  return toBase64(sig);
}

async function buildSignedWebVhEntry({
  scid,
  versionNumber,
  previousVersionHash = null,
  versionTime,
  parameters,
  state,
  signer,
}) {
  const entryHash = await computeWebVhEntryHash({
    versionNumber,
    previousVersionHash,
    versionTime,
    parameters,
    state,
  });
  const unsigned = {
    versionId: `${versionNumber}-${entryHash}`,
    previousVersionHash,
    versionTime,
    parameters,
    state,
  };
  const signatureBase64 = await signCanonicalEd25519(signer.privateKey, unsigned);
  return {
    entryHash,
    entry: {
      ...unsigned,
      aurisProof: {
        type: "Ed25519Signature2020",
        publicKeyMultibase: signer.multibase,
        created: versionTime,
        signatureBase64,
      },
    },
  };
}

export {
  MockKVNamespace,
  MockR2Bucket,
  createSqliteStorageWrapper,
  MockDurableObjectNamespace,
  hmacHex,
  signedRequest,
  toBase64,
  fromBase64Any,
  TEST_SECRET,
  sha256HexTest,
};

export async function executeWorkerSuite(banner, ...suiteFns) {
  if (process.env.NODE_TEST_CONTEXT) {
    const { test } = await import("node:test");
    for (const suiteFn of suiteFns) {
      await suiteFn((name, fn) => test(name, fn));
    }
    return { passed: 0, failed: 0 };
  }
  let passed = 0;
  let failed = 0;
  console.log(`${banner}\n`);
  const test = async (name, fn) => {
    try {
      await fn();
      passed++;
      console.log(`  PASS  ${name}`);
    } catch (err) {
      failed++;
      console.error(`  FAIL  ${name}`);
      console.error(`        ${err && err.stack ? err.stack : err}`);
    }
  };
  for (const suiteFn of suiteFns) {
    await suiteFn(test);
  }
  console.log(`\nResults: ${passed} passed, ${failed} failed.`);
  if (failed > 0) {
    process.exit(1);
  }
  return { passed, failed };
}

export async function runOpenWorkerTests(test) {
  // ---------------------------------------------------------------------------
  // 1. Health endpoints across all 6 workers
  // ---------------------------------------------------------------------------
  await test("health: all 6 workers respond 200 with ok=true and binding status", async () => {
    const cases = [
      {
        worker: emailIngress,
        url: "https://ingress.voyager-api.link/health",
        env: { AURIS_SPOOL: new MockKVNamespace(), AURIS_NODE_DOMAIN: "node.example.com" },
        check: (j) => {
          assert.equal(j.ok, true);
          assert.equal(j.spool_bound, true);
        },
      },
      {
        worker: syncRelay,
        url: "https://sync.voyager-api.link/health",
        env: { AURIS_SYNC_KV: new MockKVNamespace() },
        check: (j) => {
          assert.equal(j.ok, true);
          assert.equal(j.service, "voyager-sync-relay");
          assert.equal(j.kv_bound, true);
        },
      },
      {
        worker: keyDirectory,
        url: "https://keys.voyager-api.link/health",
        env: { AURIS_KEYS_KV: new MockKVNamespace(), AURIS_PRIMARY_DOMAIN: "operator.example.com" },
        check: (j) => {
          assert.equal(j.ok, true);
          assert.equal(j.service, "voyager-key-directory");
          assert.equal(j.kv_bound, true);
        },
      },
      {
        worker: meshRendezvous,
        url: "https://mesh.voyager-api.link/health",
        env: { AURIS_MESH_KV: new MockKVNamespace() },
        check: (j) => {
          assert.equal(j.ok, true);
          assert.equal(j.service, "voyager-mesh-rendezvous");
          assert.equal(j.kv_bound, true);
        },
      },
      {
        worker: releasesHub,
        url: "https://releases.voyager-api.link/health",
        env: { AURIS_RELEASES_KV: new MockKVNamespace() },
        check: (j) => {
          assert.equal(j.ok, true);
          assert.equal(j.service, "voyager-releases-hub");
          assert.equal(j.kv_bound, true);
        },
      },
      {
        worker: contentVault,
        url: "https://vault.voyager-api.link/health",
        env: {
          CONTENT_VAULT_DO: { idFromName: () => "vault:default", get: () => ({ fetch: async () => new Response("ok") }) },
          CONTENT_VAULT_R2: new MockR2Bucket(),
          AURIS_VAULT_R2_PREFIX: "op-test/",
        },
        check: (j) => {
          assert.equal(j.ok, true);
          assert.equal(j.service, "voyager-content-vault");
          assert.equal(j.do_bound, true);
          assert.equal(j.r2_bound, true);
          assert.equal(j.prefix_isolated, true);
        },
      },
    ];

    for (const c of cases) {
      const res = await c.worker.fetch(new Request(c.url), c.env);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      assert.equal(
        res.headers.get("Strict-Transport-Security"),
        "max-age=63072000; includeSubDomains; preload",
      );
      const json = await res.json();
      c.check(json);

      // HEAD /health must return 200 with empty body and identical security headers
      const headRes = await c.worker.fetch(new Request(c.url, { method: "HEAD" }), c.env);
      assert.equal(headRes.status, 200);
      assert.equal(headRes.headers.get("X-Content-Type-Options"), "nosniff");
      assert.equal(headRes.headers.get("Cache-Control"), "no-store");
      assert.equal(
        headRes.headers.get("Strict-Transport-Security"),
        "max-age=63072000; includeSubDomains; preload",
      );
      assert.equal(await headRes.text(), "");
    }
  });

  // ---------------------------------------------------------------------------
  // 2. email-ingress: offline spool + HMAC /drain
  // ---------------------------------------------------------------------------
  await test("email-ingress: spools inbound email when offline and drains with valid HMAC", async () => {
    const kv = new MockKVNamespace();
    const env = {
      AURIS_SPOOL: kv,
      AURIS_WEBHOOK_SECRET: TEST_SECRET,
      AURIS_NODE_DOMAIN: "node.example.com",
    };

    // Simulate inbound email while workstation is asleep (no AURIS_INGRESS_URL)
    const headers = new Headers({
      subject: "Post-Quantum Rendezvous Test",
      "message-id": "<msg-1@example.com>",
    });
    await emailIngress.email(
      {
        from: "alice@example.com",
        to: "bob@node.example.com",
        headers,
        raw: "Hello encrypted world",
      },
      env,
    );

    // Reject non-digit timestamps on /drain (must match /^\d+$/)
    for (const badTs of ["1e10", `${Math.floor(Date.now() / 1000)}.5`, ` ${Math.floor(Date.now() / 1000)} `, "abc"]) {
      const badTsSig = "sha256=" + (await hmacHex(TEST_SECRET, `${badTs}.drain`));
      const badTsRes = await emailIngress.fetch(
        new Request("https://ingress.voyager-api.link/drain", {
          method: "POST",
          headers: { "X-Auris-Timestamp": badTs, "X-Auris-Signature": badTsSig },
        }),
        env,
      );
      assert.equal(badTsRes.status, 401, `Expected 401 for non-digit ts=${JSON.stringify(badTs)}`);
    }

    // Reject stale timestamp on /drain
    const staleTs = String(Math.floor(Date.now() / 1000) - 600);
    const staleSig = "sha256=" + (await hmacHex(TEST_SECRET, `${staleTs}.drain`));
    const staleRes = await emailIngress.fetch(
      new Request("https://ingress.voyager-api.link/drain", {
        method: "POST",
        headers: { "X-Auris-Timestamp": staleTs, "X-Auris-Signature": staleSig },
      }),
      env,
    );
    assert.equal(staleRes.status, 401);

    // Reject wrong signature on /drain
    const nowTs = String(Math.floor(Date.now() / 1000));
    const badRes = await emailIngress.fetch(
      new Request("https://ingress.voyager-api.link/drain", {
        method: "POST",
        headers: { "X-Auris-Timestamp": nowTs, "X-Auris-Signature": "sha256=" + "0".repeat(64) },
      }),
      env,
    );
    assert.equal(badRes.status, 401);

    // Valid /drain returns 1 spooled message and deletes it from KV
    const validSig = "sha256=" + (await hmacHex(TEST_SECRET, `${nowTs}.drain`));
    const drainRes = await emailIngress.fetch(
      new Request("https://ingress.voyager-api.link/drain", {
        method: "POST",
        headers: { "X-Auris-Timestamp": nowTs, "X-Auris-Signature": validSig },
      }),
      env,
    );
    assert.equal(drainRes.status, 200);
    const drained = await drainRes.json();
    assert.equal(drained.ok, true);
    assert.equal(drained.drained, 1);
    assert.equal(drained.items[0].payload.subject, "Post-Quantum Rendezvous Test");

    // Second /drain should be empty
    const secondRes = await emailIngress.fetch(
      new Request("https://ingress.voyager-api.link/drain", {
        method: "POST",
        headers: { "X-Auris-Timestamp": nowTs, "X-Auris-Signature": validSig },
      }),
      env,
    );
    assert.equal(secondRes.status, 200);
    const second = await secondRes.json();
    assert.equal(second.drained, 0);
  });

  // ---------------------------------------------------------------------------
  // 3. sync-relay: HMAC auth, plaintext rejection, enc:v1 / ML-KEM-768, filtering
  // ---------------------------------------------------------------------------
  await test("sync-relay: rejects invalid/stale HMAC and missing secret", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_SYNC_KV: kv, AURIS_API_SECRET: TEST_SECRET };

    // Missing secret configured -> 503
    const noSecretReq = await signedRequest("https://sync.voyager-api.link/deltas", {
      method: "GET",
      secret: TEST_SECRET,
    });
    const noSecretRes = await syncRelay.fetch(noSecretReq, { AURIS_SYNC_KV: kv });
    assert.equal(noSecretRes.status, 503);

    // Stale timestamp (> 300s old) -> 401
    const staleReq = await signedRequest("https://sync.voyager-api.link/deltas", {
      method: "GET",
      secret: TEST_SECRET,
      tsOffsetSec: -305,
    });
    assert.equal((await syncRelay.fetch(staleReq, env)).status, 401);

    // Future stale timestamp (> 300s ahead) -> 401
    const futureReq = await signedRequest("https://sync.voyager-api.link/deltas", {
      method: "GET",
      secret: TEST_SECRET,
      tsOffsetSec: 305,
    });
    assert.equal((await syncRelay.fetch(futureReq, env)).status, 401);

    // Wrong HMAC secret -> 401
    const wrongSecretReq = await signedRequest("https://sync.voyager-api.link/deltas", {
      method: "GET",
      secret: "wrong-secret",
    });
    assert.equal((await syncRelay.fetch(wrongSecretReq, env)).status, 401);
  });

  await test("sync-relay: rejects plaintext, missing envelope, and >1 MiB ciphertext with 400", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_SYNC_KV: kv, AURIS_API_SECRET: TEST_SECRET };

    // Plaintext without encryption envelope -> 400
    const plainBody = JSON.stringify({ plaintext: "SELECT * FROM contacts", sql: "INSERT ..." });
    const r1 = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas/workstation-a/1", {
        method: "POST",
        body: plainBody,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(r1.status, 400);

    // Valid ciphertext but missing enc:v1 / ML-KEM-768 -> 400
    const noEnvBody = JSON.stringify({ encoding: "raw", ciphertext: toBase64(new Uint8Array([1, 2, 3])) });
    const r2 = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas/workstation-a/1", {
        method: "POST",
        body: noEnvBody,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(r2.status, 400);

    // Explicit plaintext field alongside enc:v1 -> 400
    const sneakyPlain = JSON.stringify({
      encoding: "enc:v1",
      ciphertext: toBase64(new Uint8Array([1, 2, 3])),
      plaintext: "should-be-rejected",
    });
    const r3 = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas/workstation-a/1", {
        method: "POST",
        body: sneakyPlain,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(r3.status, 400);

    // Oversized ciphertext (> 1 MiB) -> 400
    const oversized = JSON.stringify({
      encoding: "enc:v1",
      ciphertext: Buffer.alloc(1024 * 1024 + 16, 0x41).toString("base64"),
    });
    const r4 = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas/workstation-a/1", {
        method: "POST",
        body: oversized,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(r4.status, 400);
  });

  await test("sync-relay: accepts enc:v1 & ML-KEM-768 deltas and filters by since & exclude_device", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_SYNC_KV: kv, AURIS_API_SECRET: TEST_SECRET };

    const d1 = JSON.stringify({
      encoding: "enc:v1",
      iv: toBase64(crypto.getRandomValues(new Uint8Array(12))),
      ciphertext: toBase64(crypto.getRandomValues(new Uint8Array(64))),
    });
    const d2 = JSON.stringify({
      kem: "ML-KEM-768",
      kem_ct: toBase64(crypto.getRandomValues(new Uint8Array(1088))),
      iv: toBase64(crypto.getRandomValues(new Uint8Array(12))),
      ciphertext: toBase64(crypto.getRandomValues(new Uint8Array(96))),
    });
    const d3 = JSON.stringify({
      encoding: "enc:v1",
      kem: "ML-KEM-768",
      ciphertext: toBase64(crypto.getRandomValues(new Uint8Array(48))),
    });

    const post1 = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas/laptop-1/10", {
        method: "POST",
        body: d1,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(post1.status, 201);

    const post2 = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas/desktop-2/12", {
        method: "POST",
        body: d2,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(post2.status, 201);

    const post3 = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas/laptop-1/15", {
        method: "POST",
        body: d3,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(post3.status, 201);

    // Query since=10, exclude_device=laptop-1 -> should only return desktop-2 epoch 12
    const listRes = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas?since=10&exclude_device=laptop-1", {
        method: "GET",
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(listRes.status, 200);
    const listed = await listRes.json();
    assert.equal(listed.ok, true);
    assert.equal(listed.count, 1);
    assert.equal(listed.deltas[0].device_id, "desktop-2");
    assert.equal(listed.deltas[0].epoch, 12);
    assert.equal(listed.deltas[0].kem, "ML-KEM-768");

    // Query since=0 without exclude -> all 3 ordered by epoch
    const allRes = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas?since=0", {
        method: "GET",
        secret: TEST_SECRET,
      }),
      env,
    );
    const all = await allRes.json();
    assert.equal(all.count, 3);
    assert.deepEqual(
      all.deltas.map((d) => d.epoch),
      [10, 12, 15],
    );
  });

  // ---------------------------------------------------------------------------
  // 4. key-directory: DID mirror + Zero-Knowledge Secure Read Links
  // ---------------------------------------------------------------------------
  await test("key-directory: validates and mirrors did:web documents via /did/:domain and /.well-known/did.json", async () => {
    const kv = new MockKVNamespace();
    const env = {
      AURIS_KEYS_KV: kv,
      AURIS_API_SECRET: TEST_SECRET,
      AURIS_PRIMARY_DOMAIN: "operator.example.com",
      AURIS_PUBLIC_ORIGIN: "https://keys.voyager-api.link",
    };

    // Reject invalid DID id (must start with did:web:)
    const badDidRes = await keyDirectory.fetch(
      await signedRequest("https://keys.voyager-api.link/did/operator.example.com", {
        method: "PUT",
        body: JSON.stringify({ id: "did:key:z6MkInvalid" }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(badDidRes.status, 400);

    // Publish valid did:web document
    const validDid = {
      "@context": ["https://www.w3.org/ns/did/v1"],
      id: "did:web:operator.example.com",
      verificationMethod: [
        {
          id: "did:web:operator.example.com#mldsa65-1",
          type: "JsonWebKey2020",
          controller: "did:web:operator.example.com",
        },
      ],
    };
    const putRes = await keyDirectory.fetch(
      await signedRequest("https://keys.voyager-api.link/did/operator.example.com", {
        method: "PUT",
        body: JSON.stringify(validDid),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(putRes.status, 200);

    // Read via /did/:domain
    const getDomainRes = await keyDirectory.fetch(
      new Request("https://keys.voyager-api.link/did/operator.example.com"),
      env,
    );
    assert.equal(getDomainRes.status, 200);
    const fetchedDid = await getDomainRes.json();
    assert.equal(fetchedDid.id, "did:web:operator.example.com");

    // Read via /.well-known/did.json
    const wkRes = await keyDirectory.fetch(
      new Request("https://keys.voyager-api.link/.well-known/did.json"),
      env,
    );
    assert.equal(wkRes.status, 200);
    const wkDid = await wkRes.json();
    assert.equal(wkDid.id, "did:web:operator.example.com");
  });

  await test("key-directory: Secure Read Link enforces strict CSP, WebCrypto AES-GCM round-trip, and burn_after_read", async () => {
    const kv = new MockKVNamespace();
    const env = {
      AURIS_KEYS_KV: kv,
      AURIS_API_SECRET: TEST_SECRET,
      AURIS_PUBLIC_ORIGIN: "https://keys.voyager-api.link",
    };

    // Client-side AES-256-GCM encryption
    const secretMessage = "Confidential post-quantum message for legacy Gmail recipient.";
    const rawKeyBytes = crypto.getRandomValues(new Uint8Array(32));
    const ivBytes = crypto.getRandomValues(new Uint8Array(12));
    const aesKey = await crypto.subtle.importKey(
      "raw",
      rawKeyBytes,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"],
    );
    const ctBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: ivBytes },
      aesKey,
      new TextEncoder().encode(secretMessage),
    );
    const ivB64 = toBase64(ivBytes);
    const ctB64 = toBase64(new Uint8Array(ctBuf));

    // Reject TTL > 7 days (604800s)
    const badTtlRes = await keyDirectory.fetch(
      await signedRequest("https://keys.voyager-api.link/secure-read", {
        method: "POST",
        body: JSON.stringify({ iv: ivB64, ciphertext: ctB64, ttl_sec: 604801, burn_after_read: true }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(badTtlRes.status, 400);

    // Create burn_after_read link
    const createRes = await keyDirectory.fetch(
      await signedRequest("https://keys.voyager-api.link/secure-read", {
        method: "POST",
        body: JSON.stringify({ iv: ivB64, ciphertext: ctB64, ttl_sec: 3600, burn_after_read: true }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.equal(created.ok, true);
    assert.ok(created.id && created.id.length >= 16);
    assert.equal(created.url, `https://keys.voyager-api.link/r/${created.id}`);

    // GET /r/:id returns self-contained HTML with strict CSP and zero external requests
    const pageRes = await keyDirectory.fetch(new Request(created.url), env);
    assert.equal(pageRes.status, 200);
    const csp = pageRes.headers.get("Content-Security-Policy") || "";
    assert.ok(csp.includes("default-src 'none'"), `CSP missing default-src 'none': ${csp}`);
    assert.ok(csp.includes("script-src 'unsafe-inline'"), `CSP missing script-src 'unsafe-inline': ${csp}`);
    assert.ok(csp.includes("style-src 'unsafe-inline'"), `CSP missing style-src 'unsafe-inline': ${csp}`);
    assert.equal(pageRes.headers.get("Referrer-Policy"), "no-referrer");
    const html = await pageRes.text();
    assert.ok(html.includes("window.location.hash"), "HTML must read decryption key from URL fragment");
    assert.ok(html.includes("AES-GCM"), "HTML must decrypt via WebCrypto AES-GCM");
    assert.equal(/https?:\/\//i.test(html), false, "HTML must contain zero external URLs");

    // First GET /api/secure-read/:id returns ciphertext and burns immediately
    const apiRes1 = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/api/secure-read/${created.id}`),
      env,
    );
    assert.equal(apiRes1.status, 200);
    const envelope = await apiRes1.json();
    assert.equal(envelope.burned, true);
    assert.equal(envelope.iv, ivB64);
    assert.equal(envelope.ciphertext, ctB64);

    // Decrypt client-side to verify full round-trip integrity
    const decryptedBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromBase64Any(envelope.iv) },
      aesKey,
      fromBase64Any(envelope.ciphertext),
    );
    assert.equal(new TextDecoder().decode(decryptedBuf), secretMessage);

    // Second GET /api/secure-read/:id MUST return 404 (burned!)
    const apiRes2 = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/api/secure-read/${created.id}`),
      env,
    );
    assert.equal(apiRes2.status, 404);
  });

  // ---------------------------------------------------------------------------
  // 5. mesh-rendezvous: register, list, revoke
  // ---------------------------------------------------------------------------
  await test("mesh-rendezvous: registers, lists, validates TTL, and revokes fleet peers", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_MESH_KV: kv, AURIS_API_SECRET: TEST_SECRET };

    const wgKey1 = toBase64(crypto.getRandomValues(new Uint8Array(32)));
    const wgKey2 = toBase64(crypto.getRandomValues(new Uint8Array(32)));
    const kemDigest1 = "a".repeat(64);
    const kemDigest2 = "b".repeat(64);

    // Reject TTL > 3600s
    const badTtl = await meshRendezvous.fetch(
      await signedRequest("https://mesh.voyager-api.link/peers/node-alpha", {
        method: "POST",
        body: JSON.stringify({
          domain: "alpha.voyagersuite.com",
          wg_pubkey: wgKey1,
          rosenpass_kem_pk_sha256: kemDigest1,
          endpoints: ["198.51.100.10:51820"],
          ttl_sec: 7200,
        }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(badTtl.status, 400);

    // Register peer 1
    const reg1 = await meshRendezvous.fetch(
      await signedRequest("https://mesh.voyager-api.link/peers/node-alpha", {
        method: "POST",
        body: JSON.stringify({
          domain: "alpha.voyagersuite.com",
          wg_pubkey: wgKey1,
          rosenpass_kem_pk_sha256: kemDigest1,
          endpoints: ["198.51.100.10:51820", "[2001:db8::10]:51820"],
          ttl_sec: 600,
        }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(reg1.status, 200);

    // Register peer 2
    const reg2 = await meshRendezvous.fetch(
      await signedRequest("https://mesh.voyager-api.link/peers/node-beta", {
        method: "POST",
        body: JSON.stringify({
          domain: "beta.voyagersuite.com",
          wg_pubkey: wgKey2,
          rosenpass_kem_pk_sha256: kemDigest2,
          endpoints: ["203.0.113.20:51820"],
        }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(reg2.status, 200);

    // List peers -> 2 live peers
    const list1 = await meshRendezvous.fetch(
      await signedRequest("https://mesh.voyager-api.link/peers", {
        method: "GET",
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(list1.status, 200);
    const peers1 = await list1.json();
    assert.equal(peers1.count, 2);
    assert.deepEqual(
      peers1.peers.map((p) => p.machine_id),
      ["node-alpha", "node-beta"],
    );

    // Revoke peer 1
    const delRes = await meshRendezvous.fetch(
      await signedRequest("https://mesh.voyager-api.link/peers/node-alpha", {
        method: "DELETE",
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(delRes.status, 200);
    const delJson = await delRes.json();
    assert.equal(delJson.revoked, true);
    assert.equal(delJson.existed, true);

    // List peers -> only node-beta remains
    const list2 = await meshRendezvous.fetch(
      await signedRequest("https://mesh.voyager-api.link/peers", {
        method: "GET",
        secret: TEST_SECRET,
      }),
      env,
    );
    const peers2 = await list2.json();
    assert.equal(peers2.count, 1);
    assert.equal(peers2.peers[0].machine_id, "node-beta");
  });

  // ---------------------------------------------------------------------------
  // 6. releases-hub: channel validation, unsigned rejection, ML-DSA-65 manifest
  // ---------------------------------------------------------------------------
  await test("releases-hub: rejects invalid channels & unsigned manifests, serves ML-DSA-65 signed manifest", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_RELEASES_KV: kv, AURIS_API_SECRET: TEST_SECRET };

    // Invalid channel -> 400
    const badChanGet = await releasesHub.fetch(
      new Request("https://releases.voyager-api.link/channels/canary/manifest.json"),
      env,
    );
    assert.equal(badChanGet.status, 400);

    // Unsigned manifest (missing mldsa65_signature) -> 400
    const unsignedPut = await releasesHub.fetch(
      await signedRequest("https://releases.voyager-api.link/channels/stable/manifest.json", {
        method: "PUT",
        body: JSON.stringify({
          version: "1.0.0",
          sha256: "e".repeat(64),
        }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(unsignedPut.status, 400);

    // Publish valid ML-DSA-65 signed manifest
    const fakeMlDsa65Sig = toBase64(crypto.getRandomValues(new Uint8Array(64)));
    const signedManifest = {
      version: "1.2.0",
      sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      mldsa65_signature: fakeMlDsa65Sig,
      signer_did: "did:web:releases.voyager-api.link",
      artifacts: [{ arch: "x86_64", filename: "auris-voyager-1.2.0-x86_64.pkg.tar.zst" }],
    };
    const putRes = await releasesHub.fetch(
      await signedRequest("https://releases.voyager-api.link/channels/stable/manifest.json", {
        method: "PUT",
        body: JSON.stringify(signedManifest),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(putRes.status, 200);
    const putJson = await putRes.json();
    assert.equal(putJson.ok, true);
    assert.equal(putJson.channel, "stable");
    assert.equal(putJson.version, "1.2.0");

    // Public telemetry-free GET returns the signed manifest
    const getRes = await releasesHub.fetch(
      new Request("https://releases.voyager-api.link/channels/stable/manifest.json"),
      env,
    );
    assert.equal(getRes.status, 200);
    assert.equal(getRes.headers.get("X-Auris-Telemetry"), "none");
    const fetched = await getRes.json();
    assert.equal(fetched.version, "1.2.0");
    assert.equal(fetched.sha256, signedManifest.sha256);
    assert.equal(fetched.mldsa65_signature, fakeMlDsa65Sig);
  });

  // ---------------------------------------------------------------------------
  // 7. Regression tests: missing webhook secret & malformed %ZZ URL encoding
  // ---------------------------------------------------------------------------
  await test("email-ingress: spools cleanly without WebCrypto DataError when AURIS_WEBHOOK_SECRET is unset", async () => {
    const kv = new MockKVNamespace();
    const env = {
      AURIS_SPOOL: kv,
      AURIS_NODE_DOMAIN: "node.example.com",
      AURIS_INGRESS_URL: "https://node.example.com/hooks/email",
    };

    await emailIngress.email(
      {
        from: "sender@example.com",
        to: "operator@node.example.com",
        headers: new Headers({
          subject: "Unconfigured Secret Spool Test",
          "message-id": "<msg-no-secret@example.com>",
        }),
        raw: "Payload should spool cleanly without throwing DataError",
      },
      env,
    );

    const listed = await kv.list({ prefix: "spool:" });
    assert.equal(listed.keys.length, 1);
    const stored = JSON.parse(await kv.get(listed.keys[0].name));
    assert.equal(stored.subject, "Unconfigured Secret Spool Test");
    assert.equal(stored.from, "sender@example.com");
  });

  await test("all workers: malformed %ZZ URL path encoding returns 400 invalid_path_encoding (never 500 URIError)", async () => {
    const syncEnv = { AURIS_SYNC_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };
    const keysEnv = { AURIS_KEYS_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };
    const meshEnv = { AURIS_MESH_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };
    const relEnv = { AURIS_RELEASES_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };

    const checks = [
      await syncRelay.fetch(
        await signedRequest("https://sync.voyager-api.link/deltas/%ZZ/1", {
          method: "POST",
          body: "{}",
          secret: TEST_SECRET,
        }),
        syncEnv,
      ),
      await syncRelay.fetch(
        await signedRequest("https://sync.voyager-api.link/deltas/node-1/%ZZ", {
          method: "POST",
          body: "{}",
          secret: TEST_SECRET,
        }),
        syncEnv,
      ),
      await keyDirectory.fetch(new Request("https://keys.voyager-api.link/did/%ZZ"), keysEnv),
      await keyDirectory.fetch(new Request("https://keys.voyager-api.link/r/%ZZ"), keysEnv),
      await keyDirectory.fetch(new Request("https://keys.voyager-api.link/api/secure-read/%ZZ"), keysEnv),
      await meshRendezvous.fetch(
        await signedRequest("https://mesh.voyager-api.link/peers/%ZZ", {
          method: "DELETE",
          secret: TEST_SECRET,
        }),
        meshEnv,
      ),
      await releasesHub.fetch(
        new Request("https://releases.voyager-api.link/channels/%ZZ/manifest.json"),
        relEnv,
      ),
    ];

    for (const res of checks) {
      assert.equal(res.status, 400);
      const body = await res.json();
      assert.equal(body.error, "invalid_path_encoding");
    }
  });

  // ---------------------------------------------------------------------------
  // 8. Adversarial hardening tests across all 5 Edge Workers
  // ---------------------------------------------------------------------------
  await test("adversarial (all 4 API workers): pre-body auth rejects missing headers before buffering and streaming limit returns 413", async () => {
    const syncEnv = { AURIS_SYNC_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };
    const keysEnv = { AURIS_KEYS_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };
    const meshEnv = { AURIS_MESH_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };
    const relEnv = { AURIS_RELEASES_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };

    // Unauthenticated streaming body must return 401 WITHOUT reading a single chunk!
    for (const [worker, url, method, env] of [
      [syncRelay, "https://sync.voyager-api.link/deltas/node-1/1", "POST", syncEnv],
      [keyDirectory, "https://keys.voyager-api.link/did/operator.example.com", "PUT", keysEnv],
      [keyDirectory, "https://keys.voyager-api.link/secure-read", "POST", keysEnv],
      [meshRendezvous, "https://mesh.voyager-api.link/peers/node-1", "POST", meshEnv],
      [releasesHub, "https://releases.voyager-api.link/channels/stable/manifest.json", "PUT", relEnv],
    ]) {
      let chunksPulled = 0;
      const stream = new ReadableStream(
        {
          pull(controller) {
            chunksPulled += 1;
            controller.enqueue(new Uint8Array(4096));
            controller.close();
          },
        },
        { highWaterMark: 0 },
      );
      const req = new Request(url, { method, body: stream, duplex: "half" });
      const res = await worker.fetch(req, env);
      assert.equal(res.status, 401, `Expected 401 without auth headers for ${url}`);
      assert.equal(req.bodyUsed, false, `Worker MUST NOT consume request.body before auth header check for ${url}`);
      assert.equal(chunksPulled, 0, `Worker MUST NOT pull stream chunks before auth header check for ${url}`);
    }

    // Oversized signed bodies (> 1.5 MiB for sync/secure-read, > 64 KiB for did/peers/manifest) -> 413 payload_too_large
    const over15MiB = JSON.stringify({ encoding: "enc:v1", ciphertext: "A".repeat(1600000) });
    const over64KiB = JSON.stringify({ id: "did:web:operator.example.com", pad: "B".repeat(70000) });

    const rSync413 = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas/node-1/1", {
        method: "POST",
        body: over15MiB,
        secret: TEST_SECRET,
      }),
      syncEnv,
    );
    assert.equal(rSync413.status, 413);

    const rSr413 = await keyDirectory.fetch(
      await signedRequest("https://keys.voyager-api.link/secure-read", {
        method: "POST",
        body: over15MiB,
        secret: TEST_SECRET,
      }),
      keysEnv,
    );
    assert.equal(rSr413.status, 413);

    const rDid413 = await keyDirectory.fetch(
      await signedRequest("https://keys.voyager-api.link/did/operator.example.com", {
        method: "PUT",
        body: over64KiB,
        secret: TEST_SECRET,
      }),
      keysEnv,
    );
    assert.equal(rDid413.status, 413);

    const rMesh413 = await meshRendezvous.fetch(
      await signedRequest("https://mesh.voyager-api.link/peers/node-1", {
        method: "POST",
        body: over64KiB,
        secret: TEST_SECRET,
      }),
      meshEnv,
    );
    assert.equal(rMesh413.status, 413);

    const rRel413 = await releasesHub.fetch(
      await signedRequest("https://releases.voyager-api.link/channels/stable/manifest.json", {
        method: "PUT",
        body: over64KiB,
        secret: TEST_SECRET,
      }),
      relEnv,
    );
    assert.equal(rRel413.status, 413);
  });

  await test("adversarial (email-ingress): caps raw email stream at 256 KiB and body_text at 64 KiB", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_SPOOL: kv, AURIS_NODE_DOMAIN: "node.example.com" };

    let emittedBytes = 0;
    const giantStream = new ReadableStream({
      pull(controller) {
        if (emittedBytes >= 2 * 1024 * 1024) {
          controller.close();
          return;
        }
        const chunk = new Uint8Array(32768).fill(0x61); // 'a'
        emittedBytes += chunk.byteLength;
        controller.enqueue(chunk);
      },
    });

    await emailIngress.email(
      {
        from: "flood@attacker.example",
        to: "operator@node.example.com",
        headers: new Headers({ subject: "Giant MIME test" }),
        raw: giantStream,
      },
      env,
    );

    // Reader must stop at/near 256 KiB instead of draining all 2 MiB
    assert.ok(emittedBytes <= 327680, `Expected streaming cap <= 320 KiB, emitted ${emittedBytes}`);
    const listed = await kv.list({ prefix: "spool:" });
    assert.equal(listed.keys.length, 1);
    const stored = JSON.parse(await kv.get(listed.keys[0].name));
    assert.equal(stored.body_text.length, 65536);
  });

  await test("adversarial (sync-relay): rejects nested plaintext, <16B ciphertext, bad iv, oversized kem_ct, bad aad_sha256", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_SYNC_KV: kv, AURIS_API_SECRET: TEST_SECRET };
    const validCt = toBase64(crypto.getRandomValues(new Uint8Array(32)));
    const validIv = toBase64(crypto.getRandomValues(new Uint8Array(12)));

    const badBodies = [
      // Nested plaintext in object
      { encoding: "enc:v1", iv: validIv, ciphertext: validCt, meta: { nested: { plaintext: "leak" } } },
      // Nested plaintext in array
      { encoding: "enc:v1", iv: validIv, ciphertext: validCt, items: [{ plaintext: "leak" }] },
      // Ciphertext shorter than 16 bytes (AES-GCM tag minimum)
      { encoding: "enc:v1", iv: validIv, ciphertext: toBase64(new Uint8Array(15)) },
      // IV too short (< 12 bytes)
      { encoding: "enc:v1", iv: toBase64(new Uint8Array(8)), ciphertext: validCt },
      // IV too long (> 32 bytes)
      { encoding: "enc:v1", iv: toBase64(new Uint8Array(40)), ciphertext: validCt },
      // kem_ct > 4096 chars
      { kem: "ML-KEM-768", kem_ct: "A".repeat(4097), iv: validIv, ciphertext: validCt },
      // aad_sha256 not 64 hex chars
      { encoding: "enc:v1", iv: validIv, ciphertext: validCt, aad_sha256: "not-a-sha256" },
    ];

    for (const bodyObj of badBodies) {
      const res = await syncRelay.fetch(
        await signedRequest("https://sync.voyager-api.link/deltas/node-1/99", {
          method: "POST",
          body: JSON.stringify(bodyObj),
          secret: TEST_SECRET,
        }),
        env,
      );
      assert.equal(res.status, 400, `Expected 400 for payload ${JSON.stringify(bodyObj).slice(0, 80)}`);
    }

    // Valid payload with aad_sha256 succeeds and includes HSTS + no-store
    const okRes = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/deltas/node-1/100", {
        method: "POST",
        body: JSON.stringify({
          encoding: "enc:v1",
          iv: validIv,
          ciphertext: validCt,
          aad_sha256: "f".repeat(64),
        }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(okRes.status, 201);
    assert.ok(okRes.headers.get("Strict-Transport-Security")?.includes("max-age=63072000"));
    assert.equal(okRes.headers.get("Cache-Control"), "no-store");
    assert.equal(okRes.headers.get("X-Content-Type-Options"), "nosniff");
  });

  await test("adversarial (key-directory): enforces doc.id === did:web:<domain> and sets HSTS/no-store/nosniff on secure-read & writes", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_KEYS_KV: kv, AURIS_API_SECRET: TEST_SECRET };

    // Spoofed doc.id for different domain -> 400 did_domain_mismatch
    const spoofRes = await keyDirectory.fetch(
      await signedRequest("https://keys.voyager-api.link/did/victim.example.com", {
        method: "PUT",
        body: JSON.stringify({ id: "did:web:attacker.example.com" }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(spoofRes.status, 400);
    const spoofJson = await spoofRes.json();
    assert.equal(spoofJson.error, "did_domain_mismatch");

    // Valid PUT /did/:domain returns HSTS + no-store + nosniff
    const okPut = await keyDirectory.fetch(
      await signedRequest("https://keys.voyager-api.link/did/operator.example.com", {
        method: "PUT",
        body: JSON.stringify({ id: "did:web:operator.example.com" }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(okPut.status, 200);
    assert.ok(okPut.headers.get("Strict-Transport-Security")?.includes("max-age=63072000"));
    assert.equal(okPut.headers.get("Cache-Control"), "no-store");
    assert.equal(okPut.headers.get("X-Content-Type-Options"), "nosniff");

    // Secure read creation + /r/:id + /api/secure-read/:id all carry HSTS, no-store, nosniff
    const srCreate = await keyDirectory.fetch(
      await signedRequest("https://keys.voyager-api.link/secure-read", {
        method: "POST",
        body: JSON.stringify({
          iv: toBase64(crypto.getRandomValues(new Uint8Array(12))),
          ciphertext: toBase64(crypto.getRandomValues(new Uint8Array(32))),
        }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(srCreate.status, 201);
    assert.ok(srCreate.headers.get("Strict-Transport-Security")?.includes("max-age=63072000"));
    assert.equal(srCreate.headers.get("Cache-Control"), "no-store");
    assert.equal(srCreate.headers.get("X-Content-Type-Options"), "nosniff");
    const { id } = await srCreate.json();

    const pageRes = await keyDirectory.fetch(new Request(`https://keys.voyager-api.link/r/${id}`), env);
    assert.equal(pageRes.status, 200);
    assert.ok(pageRes.headers.get("Strict-Transport-Security")?.includes("max-age=63072000"));
    assert.equal(pageRes.headers.get("Cache-Control"), "no-store");
    assert.equal(pageRes.headers.get("X-Content-Type-Options"), "nosniff");

    const apiRes = await keyDirectory.fetch(new Request(`https://keys.voyager-api.link/api/secure-read/${id}`), env);
    assert.equal(apiRes.status, 200);
    assert.ok(apiRes.headers.get("Strict-Transport-Security")?.includes("max-age=63072000"));
    assert.equal(apiRes.headers.get("Cache-Control"), "no-store");
    assert.equal(apiRes.headers.get("X-Content-Type-Options"), "nosniff");
  });

  await test("adversarial (mesh-rendezvous): validates host:port / [ipv6]:port endpoints, caps GET /peers at 100, sets HSTS + no-store", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_MESH_KV: kv, AURIS_API_SECRET: TEST_SECRET };
    const wgKey = toBase64(crypto.getRandomValues(new Uint8Array(32)));
    const kemDigest = "c".repeat(64);

    const badEndpoints = [
      ["not-an-endpoint"],
      ["999.999.999.999:51820"],
      ["198.51.100.10:0"],
      ["198.51.100.10:70000"],
      ["[2001:db8::1]:99999"],
      ["http://wg.example.com:51820"],
      ["wg.example.com:51820\nevil"],
    ];

    for (const endpoints of badEndpoints) {
      const res = await meshRendezvous.fetch(
        await signedRequest("https://mesh.voyager-api.link/peers/bad-node", {
          method: "POST",
          body: JSON.stringify({
            domain: "bad.voyagersuite.com",
            wg_pubkey: wgKey,
            rosenpass_kem_pk_sha256: kemDigest,
            endpoints,
          }),
          secret: TEST_SECRET,
        }),
        env,
      );
      assert.equal(res.status, 400, `Expected 400 for invalid endpoints ${JSON.stringify(endpoints)}`);
    }

    // Seed 115 peers in KV and verify GET /peers caps response at 100
    for (let i = 0; i < 115; i++) {
      const id = `node-${String(i).padStart(3, "0")}`;
      await kv.put(
        `peer:${id}`,
        JSON.stringify({
          machine_id: id,
          domain: `${id}.voyagersuite.com`,
          wg_pubkey: wgKey,
          rosenpass_kem_pk_sha256: kemDigest,
          endpoints: ["198.51.100.10:51820"],
        }),
      );
    }
    const listRes = await meshRendezvous.fetch(
      await signedRequest("https://mesh.voyager-api.link/peers", {
        method: "GET",
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(listRes.status, 200);
    assert.ok(listRes.headers.get("Strict-Transport-Security")?.includes("max-age=63072000"));
    assert.equal(listRes.headers.get("Cache-Control"), "no-store");
    const listJson = await listRes.json();
    assert.equal(listJson.count, 100);
    assert.equal(listJson.peers.length, 100);
  });

  await test("adversarial (releases-hub): allowlists stored manifest fields (strips arbitrary properties) and sets HSTS", async () => {
    const kv = new MockKVNamespace();
    const env = { AURIS_RELEASES_KV: kv, AURIS_API_SECRET: TEST_SECRET };
    const sig = toBase64(crypto.getRandomValues(new Uint8Array(64)));

    const putRes = await releasesHub.fetch(
      await signedRequest("https://releases.voyager-api.link/channels/beta/manifest.json", {
        method: "PUT",
        body: JSON.stringify({
          version: "2.0.0-beta.1",
          sha256: "d".repeat(64),
          mldsa65_signature: sig,
          signature_b64: sig,
          signature_alg: "ML-DSA-65",
          signer: "did:web:releases.voyager-api.link",
          package: "auris-voyager",
          platform: "linux-x86_64",
          artifacts: [{ arch: "x86_64", filename: "auris.pkg.tar.zst" }],
          evil_injected_field: "should-be-stripped",
          arbitrary_script: "<script>alert(1)</script>",
        }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(putRes.status, 200);
    assert.ok(putRes.headers.get("Strict-Transport-Security")?.includes("max-age=63072000"));
    assert.equal(putRes.headers.get("Cache-Control"), "no-store");

    const getRes = await releasesHub.fetch(
      new Request("https://releases.voyager-api.link/channels/beta/manifest.json"),
      env,
    );
    assert.equal(getRes.status, 200);
    assert.ok(getRes.headers.get("Strict-Transport-Security")?.includes("max-age=63072000"));
    const stored = await getRes.json();
    assert.equal(stored.version, "2.0.0-beta.1");
    assert.equal(stored.channel, "beta");
    assert.equal(stored.signer, "did:web:releases.voyager-api.link");
    assert.equal(stored.package, "auris-voyager");
    assert.equal(stored.platform, "linux-x86_64");
    assert.equal("evil_injected_field" in stored, false);
    assert.equal("arbitrary_script" in stored, false);
  });

  await test("durable-objects: IngressSpoolDO, SyncVaultDO, and MeshRendezvousDO isolate per-Operator storage & support /export", async () => {
    // 1. IngressSpoolDO: offline spool -> /export (1-click Eject) -> /drain
    const spoolDo = new MockDurableObjectNamespace(IngressSpoolDO);
    const ingressEnv = {
      INGRESS_SPOOL_DO: spoolDo,
      AURIS_OPERATOR_SLUG: "tony",
      AURIS_WEBHOOK_SECRET: TEST_SECRET,
      CF_VERSION_METADATA: { id: "ver-1", tag: "v1.1.0" },
    };
    await emailIngress.email(
      {
        from: "alice@partner.example",
        to: "tony@tonyrose.com",
        headers: new Headers({ subject: "Dedicated DO test" }),
        raw: "Body text sealed for tony",
      },
      ingressEnv,
    );
    const ts = String(Math.floor(Date.now() / 1000));
    const exportSig = await hmacHex(TEST_SECRET, `${ts}.export`);
    const expRes = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/export", {
        method: "GET",
        headers: { "X-Auris-Timestamp": ts, "X-Auris-Signature": `sha256=${exportSig}` },
      }),
      ingressEnv,
    );
    assert.equal(expRes.status, 200);
    const expJson = await expRes.json();
    assert.equal(expJson.storage, "durable_object_sqlite");
    assert.equal(expJson.count, 1);

    const drainSig = await hmacHex(TEST_SECRET, `${ts}.drain`);
    const drainRes = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/drain", {
        method: "POST",
        headers: { "X-Auris-Timestamp": ts, "X-Auris-Signature": `sha256=${drainSig}` },
      }),
      ingressEnv,
    );
    assert.equal(drainRes.status, 200);
    const drainJson = await drainRes.json();
    assert.equal(drainJson.storage, "do");
    assert.equal(drainJson.drained, 1);
    assert.ok(typeof drainJson.lease_id === "string" && drainJson.lease_id.startsWith("lease_"));
    assert.ok(Number.isInteger(drainJson.lease_expires_at));

    // 2. SyncVaultDO: enc:v1 delta write -> cursor read -> /export
    const syncDo = new MockDurableObjectNamespace(SyncVaultDO);
    const syncEnv = {
      SYNC_VAULT_DO: syncDo,
      AURIS_OPERATOR_SLUG: "tony",
      AURIS_API_SECRET: TEST_SECRET,
      CF_VERSION_METADATA: { id: "ver-2", tag: "v1.1.0" },
    };
    const validCt = toBase64(crypto.getRandomValues(new Uint8Array(32)));
    const validIv = toBase64(crypto.getRandomValues(new Uint8Array(12)));
    const putDelta = await syncRelay.fetch(
      await signedRequest("https://sync.tony.voyager-api.link/deltas/omarchy-1/42", {
        method: "POST",
        body: JSON.stringify({ encoding: "enc:v1", iv: validIv, ciphertext: validCt }),
        secret: TEST_SECRET,
      }),
      syncEnv,
    );
    assert.equal(putDelta.status, 201);
    assert.equal((await putDelta.json()).storage, "durable_object_sqlite");

    const listDelta = await syncRelay.fetch(
      await signedRequest("https://sync.tony.voyager-api.link/deltas?since=10", {
        method: "GET",
        secret: TEST_SECRET,
      }),
      syncEnv,
    );
    assert.equal(listDelta.status, 200);
    const listDeltaJson = await listDelta.json();
    assert.equal(listDeltaJson.storage, "durable_object_sqlite");
    assert.equal(listDeltaJson.count, 1);
    assert.equal(listDeltaJson.deltas[0].epoch, 42);

    // 3. MeshRendezvousDO: announce -> list -> revoke
    const meshDo = new MockDurableObjectNamespace(MeshRendezvousDO);
    const meshEnv = {
      MESH_RENDEZVOUS_DO: meshDo,
      AURIS_OPERATOR_SLUG: "tony",
      AURIS_API_SECRET: TEST_SECRET,
    };
    const wgKey = toBase64(crypto.getRandomValues(new Uint8Array(32)));
    const annRes = await meshRendezvous.fetch(
      await signedRequest("https://mesh.tony.voyager-api.link/peers/desk-1", {
        method: "POST",
        body: JSON.stringify({
          domain: "tony.voyager-api.link",
          wg_pubkey: wgKey,
          rosenpass_kem_pk_sha256: "e".repeat(64),
          endpoints: ["198.51.100.7:51820"],
        }),
        secret: TEST_SECRET,
      }),
      meshEnv,
    );
    assert.equal(annRes.status, 200);
    const peersRes = await meshRendezvous.fetch(
      await signedRequest("https://mesh.tony.voyager-api.link/peers", { method: "GET", secret: TEST_SECRET }),
      meshEnv,
    );
    assert.equal((await peersRes.json()).count, 1);

    // 4. All 6 Workers serve /.well-known/voyager-attestation.json
    for (const [workerMod, expectedRole] of [
      [emailIngress, "email-ingress"],
      [syncRelay, "sync-relay"],
      [keyDirectory, "key-directory"],
      [meshRendezvous, "mesh-rendezvous"],
      [releasesHub, "releases-hub"],
      [contentVault, "content-vault"],
    ]) {
      const att = await workerMod.fetch(
        new Request("https://op.voyager-api.link/.well-known/voyager-attestation.json"),
        { AURIS_OPERATOR_SLUG: "tony", CF_VERSION_METADATA: { id: "v-sha" } },
      );
      assert.equal(att.status, 200);
      const body = await att.json();
      assert.equal(body.role, expectedRole);
      assert.equal(body.operator_slug, "tony");
      assert.equal(body.version_metadata.id, "v-sha");
    }
  });

  await test("adversarial (open DOs): honest ML-KEM-768 attestation, MeshRendezvousDO 100-peer cap & SyncVaultDO /export pagination", async () => {
  // H1: email-ingress attestation honestly reports zero_knowledge_at_rest=true ONLY when valid ML-KEM-768 pubkey is configured
  const attPlain = await (await emailIngress.fetch(new Request("https://mail.tony.op.voyager-api.link/.well-known/voyager-attestation.json"), {})).json();
  assert.equal(attPlain.zero_knowledge_at_rest, false);
  assert.equal(attPlain.mlkem_pub_configured, false);
  assert.equal(attPlain.r2_cold_holding_bound, false);
  assert.equal(attPlain.two_phase_ack, true);

  const attMalformed = await (
    await emailIngress.fetch(new Request("https://mail.tony.op.voyager-api.link/.well-known/voyager-attestation.json"), {
      AURIS_OPERATOR_MLKEM_PUB: "mlkem768_pub_abc",
    })
  ).json();
  assert.equal(attMalformed.zero_knowledge_at_rest, false);
  assert.equal(attMalformed.mlkem_pub_configured, false);

  const validKemKp = await crypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
  const validKemSpkiB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", validKemKp.publicKey)));
  const attSealed = await (
    await emailIngress.fetch(new Request("https://mail.tony.op.voyager-api.link/.well-known/voyager-attestation.json"), {
      AURIS_OPERATOR_MLKEM_PUB: validKemSpkiB64,
      INGRESS_COLD_R2: new MockR2Bucket(),
    })
  ).json();
  assert.equal(attSealed.zero_knowledge_at_rest, true);
  assert.equal(attSealed.mlkem_pub_configured, true);
  assert.equal(attSealed.r2_cold_holding_bound, true);
  assert.equal(attSealed.two_phase_ack, true);

  // M2: MeshRendezvousDO enforces 100-peer limit (429 peer_limit_reached)
  const meshDo = new MockDurableObjectNamespace(MeshRendezvousDO);
  const stub = meshDo.get(meshDo.idFromName("cap-test"));
  for (let i = 0; i < 100; i++) {
    const r = await stub.fetch(
      new Request("https://do/peer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ record: { machine_id: `m-${String(i).padStart(3, "0")}` }, ttlSec: 3600 }),
      }),
    );
    assert.equal(r.status, 200);
  }
  const overflow = await stub.fetch(
    new Request("https://do/peer", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ record: { machine_id: "m-overflow" }, ttlSec: 3600 }),
    }),
  );
  assert.equal(overflow.status, 429);

  // M2: SyncVaultDO /export paginates cleanly with limit & next_cursor
  const syncDo = new MockDurableObjectNamespace(SyncVaultDO);
  const syncStub = syncDo.get(syncDo.idFromName("page-test"));
  for (const epoch of [1, 2, 3]) {
    await syncStub.fetch(
      new Request("https://do/put", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key: `d:${epoch}`, record: { device_id: "dev1", epoch, ciphertext_bytes: 16 }, ttlSec: 3600 }),
      }),
    );
  }
  const page1 = await (await syncStub.fetch(new Request("https://do/export?limit=2"))).json();
  assert.equal(page1.count, 2);
  assert.equal(page1.has_more, true);
  assert.equal(page1.next_cursor, "d:2");
  const page2 = await (await syncStub.fetch(new Request(`https://do/export?limit=2&cursor=${encodeURIComponent(page1.next_cursor)}`))).json();
  assert.equal(page2.count, 1);
  assert.equal(page2.has_more, false);
});

  await test("horizon-2 (crypto): pure-JS FIPS-203 ML-KEM-768 encaps matches Node 26 WebCrypto decapsulateBits & validates keys", async () => {
    const kp = await crypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw-public", kp.publicKey));
    assert.equal(spki.byteLength, 1206);
    assert.equal(raw.byteLength, 1184);

    const spkiB64 = toBase64(spki);
    const rawB64 = toBase64(raw);
    const pem = `-----BEGIN PUBLIC KEY-----\n${spkiB64.match(/.{1,64}/g).join("\n")}\n-----END PUBLIC KEY-----`;

    // Accepts SPKI PEM, SPKI DER base64, and raw 1184-byte base64
    for (const input of [pem, spkiB64, rawB64]) {
      const parsed = parseMlKem768PublicKey(input);
      assert.ok(parsed, "Valid ML-KEM-768 public key must parse");
      assert.equal(Buffer.from(parsed.raw).equals(Buffer.from(raw)), true);
      assert.equal(Buffer.from(parsed.spki).equals(Buffer.from(spki)), true);
    }

    // Rejects wrong length, bad SPKI prefix, private key PEM, and FIPS-203 coefficient >= 3329
    assert.equal(parseMlKem768PublicKey("not-a-key"), null);
    assert.equal(parseMlKem768PublicKey(toBase64(new Uint8Array(1183))), null);
    const badSpki = new Uint8Array(spki);
    badSpki[0] ^= 0xff;
    assert.equal(parseMlKem768PublicKey(toBase64(badSpki)), null);
    const badCoeff = new Uint8Array(raw);
    // Set first 12-bit coeff to 3329 (0x0d01): low byte 0x01, low nibble of byte 1 = 0x0d
    badCoeff[0] = 0x01;
    badCoeff[1] = (badCoeff[1] & 0xf0) | 0x0d;
    assert.equal(parseMlKem768PublicKey(toBase64(badCoeff)), null);
    assert.equal(parseMlKem768PublicKey(`-----BEGIN PRIVATE KEY-----\n${spkiB64}\n-----END PRIVATE KEY-----`), null);

    // Verify 5 independent pure-JS FIPS-203 encapsulations against Node 26 native WebCrypto decapsulateBits
    for (let i = 0; i < 5; i++) {
      const { ciphertext, sharedSecret } = mlKem768EncapsulatePureJs(raw);
      assert.equal(ciphertext.byteLength, 1088);
      assert.equal(sharedSecret.byteLength, 32);
      const decapped = new Uint8Array(
        await crypto.subtle.decapsulateBits({ name: "ML-KEM-768" }, kp.privateKey, ciphertext),
      );
      assert.equal(Buffer.from(sharedSecret).equals(Buffer.from(decapped)), true);
    }

    // Verify full voyager.ingress.sealed.v1 round-trip via BOTH pure-JS AND native WebCrypto paths
    const sampleJson = JSON.stringify({ from: "alice@example.com", subject: "PQ Sealed", body_text: "Secret body" });
    const expectedKid = [...new Uint8Array(await crypto.subtle.digest("SHA-256", raw))]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    for (const forcePureJs of [true, false]) {
      const envObj = await sealIngressPayload(sampleJson, {
        key: "spool:001700000000:abc",
        operatorSlug: "tony",
        createdAt: 1700000000,
        mlkemPub: pem,
        forcePureJs,
      });
      assert.equal(envObj.kid, expectedKid);
      assert.equal(envObj.aad, "voyager.ingress.sealed.v1|spool:001700000000:abc|tony|1700000000");
      assert.equal("epk_x25519" in envObj, false);
      const decrypted = await decryptSealedEnvelope(envObj, { mlkemPrivateKey: kp.privateKey });
      assert.equal(decrypted, sampleJson);
    }
  });

  await test("horizon-2 (crypto): hybrid ML-KEM-768+X25519 RAM sealing & full decryption round-trip", async () => {
    const kemKp = await crypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
    const xKp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const kemSpkiB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", kemKp.publicKey)));
    const xSpkiB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", xKp.publicKey)));
    const xRawB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("raw", xKp.publicKey)));

    assert.equal(parseX25519PublicKey(xSpkiB64)?.byteLength, 32);
    assert.equal(parseX25519PublicKey(xRawB64)?.byteLength, 32);
    assert.equal(parseX25519PublicKey("bad-x25519"), null);

    const r2 = new MockR2Bucket();
    const doEnv = { INGRESS_COLD_R2: r2, AURIS_OPERATOR_SLUG: "tony" };
    const spoolDo = new MockDurableObjectNamespace(IngressSpoolDO, doEnv);
    const env = {
      INGRESS_SPOOL_DO: spoolDo,
      INGRESS_COLD_R2: r2,
      AURIS_OPERATOR_SLUG: "tony",
      AURIS_WEBHOOK_SECRET: TEST_SECRET,
      AURIS_OPERATOR_MLKEM_PUB: kemSpkiB64,
      AURIS_OPERATOR_X25519_PUB: xSpkiB64,
    };

    await emailIngress.email(
      {
        from: "carol@partner.example",
        to: "tony@tonyrose.com",
        headers: new Headers({ subject: "Hybrid PQ+X25519 Test" }),
        raw: "Top-secret hybrid sealed message body",
      },
      env,
    );

    // Inspect raw SQLite storage directly: MUST contain zero plaintext!
    const db = spoolDo.getDb("tony");
    const rows = db.prepare("SELECT key, payload, sealed, storage_tier FROM spool_items").all();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].sealed, 1);
    assert.equal(rows[0].storage_tier, "do");
    assert.equal(rows[0].payload.includes("Top-secret hybrid sealed message body"), false);
    assert.equal(rows[0].payload.includes("Hybrid PQ+X25519 Test"), false);

    const envelope = JSON.parse(rows[0].payload);
    assert.equal(envelope.alg, "ML-KEM-768+X25519+HKDF-SHA256+AES-256-GCM");
    assert.ok(envelope.epk_x25519);

    const decrypted = JSON.parse(
      await decryptSealedEnvelope(envelope, {
        mlkemPrivateKey: kemKp.privateKey,
        x25519PrivateKey: xKp.privateKey,
      }),
    );
    assert.equal(decrypted.subject, "Hybrid PQ+X25519 Test");
    assert.equal(decrypted.body_text, "Top-secret hybrid sealed message body");
  });

  await test("horizon-2 (R2 cold holding): >64 KiB sealed payload writes directly to R2 and refuses unsealed R2 writes", async () => {
    const r2 = new MockR2Bucket();

    // Hard guard: direct helper MUST throw on unsealed payload
    await assert.rejects(
      () => putSealedToColdR2(r2, "cold/tony/unsealed.json", '{"plaintext":"nope"}', { key: "k1", sealed: 0, operator: "tony" }),
      /Refusing to write unsealed payload to R2/,
    );
    assert.equal(r2.size, 0);

    // Unsealed email (> 64 KiB) MUST NEVER touch R2
    const unsealedDo = new MockDurableObjectNamespace(IngressSpoolDO, { INGRESS_COLD_R2: r2, AURIS_OPERATOR_SLUG: "tony" });
    await emailIngress.email(
      {
        from: "plain@example.com",
        to: "tony@tonyrose.com",
        headers: new Headers({ subject: "Unsealed Large Mail" }),
        raw: "P".repeat(90000),
      },
      {
        INGRESS_SPOOL_DO: unsealedDo,
        INGRESS_COLD_R2: r2,
        AURIS_OPERATOR_SLUG: "tony",
        AURIS_WEBHOOK_SECRET: TEST_SECRET,
      },
    );
    assert.equal(r2.size, 0, "Unsealed payload must NEVER be written to R2");

    // Sealed > 64 KiB email (120 KiB) writes directly to INGRESS_COLD_R2 as ciphertext
    const kemKp = await crypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
    const kemSpkiB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", kemKp.publicKey)));
    const sealedDo = new MockDurableObjectNamespace(IngressSpoolDO, { INGRESS_COLD_R2: r2, AURIS_OPERATOR_SLUG: "tony" });
    const env = {
      INGRESS_SPOOL_DO: sealedDo,
      INGRESS_COLD_R2: r2,
      AURIS_OPERATOR_SLUG: "tony",
      AURIS_WEBHOOK_SECRET: TEST_SECRET,
      AURIS_OPERATOR_MLKEM_PUB: kemSpkiB64,
    };

    const largeBody = "LARGE-ATTACHMENT-MARKER-" + "Z".repeat(120 * 1024);
    await emailIngress.email(
      {
        from: "big@partner.example",
        to: "tony@tonyrose.com",
        headers: new Headers({ subject: "Large Cold-Held Attachment" }),
        raw: largeBody,
      },
      env,
    );

    assert.equal(r2.size, 1);
    const r2Key = r2.keys()[0];
    assert.ok(r2Key.startsWith("cold/tony/spool:") && r2Key.endsWith(".sealed.json"));
    const r2Obj = await r2.get(r2Key);
    assert.equal(r2Obj.customMetadata.sealed, "1");
    const r2Text = await r2Obj.text();
    assert.equal(r2Text.includes("LARGE-ATTACHMENT-MARKER-"), false, "R2 object must contain zero plaintext");

    // SQLite DO row must store pointer only (payload === '', storage_tier === 'r2')
    const db = sealedDo.getDb("tony");
    const row = db.prepare("SELECT key, payload, sealed, storage_tier, r2_key, payload_bytes FROM spool_items").all()[0];
    assert.equal(row.sealed, 1);
    assert.equal(row.storage_tier, "r2");
    assert.equal(row.payload, "");
    assert.equal(row.r2_key, r2Key);
    assert.ok(row.payload_bytes > 65536);

    // /drain hydrates from R2 and decrypts cleanly
    const ts = String(Math.floor(Date.now() / 1000));
    const drainSig = await hmacHex(TEST_SECRET, `${ts}.drain`);
    const drainRes = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/drain", {
        method: "POST",
        headers: { "X-Auris-Timestamp": ts, "X-Auris-Signature": `sha256=${drainSig}` },
      }),
      env,
    );
    assert.equal(drainRes.status, 200);
    const drainJson = await drainRes.json();
    assert.equal(drainJson.drained, 1);
    assert.equal(drainJson.items[0].storage_tier, "r2");
    assert.equal(drainJson.items[0].sealed, true);
    const decrypted = JSON.parse(await decryptSealedEnvelope(drainJson.items[0].payload, { mlkemPrivateKey: kemKp.privateKey }));
    assert.equal(decrypted.subject, "Large Cold-Held Attachment");
    assert.equal(decrypted.body_text, largeBody);
  });

  await test("horizon-2 (zero eviction + migration): ALTER TABLE migrates legacy DO; alarm() and >500 items spill to R2 with zero deletions", async () => {
    const r2 = new MockR2Bucket();
    const spoolDo = new MockDurableObjectNamespace(
      IngressSpoolDO,
      { INGRESS_COLD_R2: r2, AURIS_OPERATOR_SLUG: "tony" },
      {
        // Seed a legacy pre-Horizon-2 5-column spool_items table to verify safe ALTER TABLE migration
        preInitDb(db) {
          db.exec(`
            CREATE TABLE spool_items (
              key TEXT PRIMARY KEY,
              payload TEXT NOT NULL,
              sealed INTEGER NOT NULL DEFAULT 0,
              created_at INTEGER NOT NULL,
              expires_at INTEGER NOT NULL
            )
          `);
          const agedCreatedAt = Math.floor(Date.now() / 1000) - 20 * 86400; // 20 days old (> 14d!)
          db.prepare(
            `INSERT INTO spool_items (key, payload, sealed, created_at, expires_at) VALUES (?, ?, 1, ?, ?)`,
          ).run("spool:000000000001:aged", JSON.stringify({ schema: "voyager.ingress.sealed.v1", aged: true }), agedCreatedAt, agedCreatedAt + 86400);
        },
      },
    );

    const stub = spoolDo.get("tony");
    const db = spoolDo.getDb("tony");

    // Verify all 5 new columns were added by PRAGMA table_info + ALTER TABLE
    const colNames = new Set(db.prepare("PRAGMA table_info(spool_items)").all().map((r) => r.name));
    for (const col of ["storage_tier", "r2_key", "lease_id", "leased_until", "payload_bytes"]) {
      assert.ok(colNames.has(col), `Missing migrated column ${col}`);
    }

    // Trigger alarm(): 20-day-old sealed item MUST spill to R2, NEVER be deleted!
    await stub.alarm();
    const afterAlarm = db.prepare("SELECT key, payload, storage_tier, r2_key FROM spool_items").all();
    assert.equal(afterAlarm.length, 1, "alarm() must NEVER delete unacked items");
    assert.equal(afterAlarm[0].storage_tier, "r2");
    assert.equal(afterAlarm[0].payload, "");
    assert.equal(r2.has(afterAlarm[0].r2_key), true);

    // Insert 505 hot sealed items directly and trigger spill via /spool of the 505th item
    const nowSec = Math.floor(Date.now() / 1000);
    const insertStmt = db.prepare(
      `INSERT INTO spool_items (key, payload, sealed, created_at, expires_at, storage_tier, r2_key, lease_id, leased_until, payload_bytes)
       VALUES (?, ?, 1, ?, ?, 'do', '', '', 0, 64)`,
    );
    for (let i = 0; i < 504; i++) {
      const k = `spool:${String(nowSec - 1000 + i).padStart(12, "0")}:item-${String(i).padStart(3, "0")}`;
      insertStmt.run(k, JSON.stringify({ schema: "voyager.ingress.sealed.v1", idx: i }), nowSec - 1000 + i, nowSec + 86400);
    }
    const spool505 = await stub.fetch(
      new Request("https://spool.internal/spool", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          key: `spool:${String(nowSec).padStart(12, "0")}:item-504`,
          payload: JSON.stringify({ schema: "voyager.ingress.sealed.v1", idx: 504 }),
          sealed: 1,
          created_at: nowSec,
        }),
      }),
    );
    assert.equal(spool505.status, 201);

    const totalCount = db.prepare("SELECT COUNT(*) AS cnt FROM spool_items").all()[0].cnt;
    const hotCount = db.prepare("SELECT COUNT(*) AS cnt FROM spool_items WHERE storage_tier = 'do'").all()[0].cnt;
    const coldCount = db.prepare("SELECT COUNT(*) AS cnt FROM spool_items WHERE storage_tier = 'r2'").all()[0].cnt;
    assert.equal(totalCount, 506, "Zero destructive eviction: 1 aged + 505 new = 506 total rows");
    assert.equal(hotCount, 500, "Hot DO tier capped at 500 by spilling oldest sealed items to R2");
    assert.equal(coldCount, 6, "1 aged + 5 overflow = 6 rows spilled to R2");
    assert.equal(r2.size, 6, "All 6 cold rows present in R2");
  });

  await test("horizon-2 (two-phase /drain -> /ack): lease prevents duplicates, expiry re-delivers, invalid /ack rejected, valid /ack purges DO + R2", async () => {
    const kemKp = await crypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
    const kemSpkiB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", kemKp.publicKey)));
    const r2 = new MockR2Bucket();
    const spoolDo = new MockDurableObjectNamespace(IngressSpoolDO, { INGRESS_COLD_R2: r2, AURIS_OPERATOR_SLUG: "tony" });
    const env = {
      INGRESS_SPOOL_DO: spoolDo,
      INGRESS_COLD_R2: r2,
      AURIS_OPERATOR_SLUG: "tony",
      AURIS_WEBHOOK_SECRET: TEST_SECRET,
      AURIS_OPERATOR_MLKEM_PUB: kemSpkiB64,
    };

    // Spool 1 small sealed item (hot DO) + 1 large sealed item (cold R2)
    await emailIngress.email(
      {
        from: "a@example.com",
        to: "tony@tonyrose.com",
        headers: new Headers({ subject: "Small DO Item" }),
        raw: "Small sealed payload",
      },
      env,
    );
    await emailIngress.email(
      {
        from: "b@example.com",
        to: "tony@tonyrose.com",
        headers: new Headers({ subject: "Large R2 Item" }),
        raw: "B".repeat(90 * 1024),
      },
      env,
    );
    assert.equal(r2.size, 1);

    const ts = String(Math.floor(Date.now() / 1000));
    const drainSig = await hmacHex(TEST_SECRET, `${ts}.drain`);

    // Phase 1: /drain leases both items WITHOUT deleting them
    const drain1Res = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/drain?limit=10&lease_ttl_sec=60", {
        method: "POST",
        headers: { "X-Auris-Timestamp": ts, "X-Auris-Signature": `sha256=${drainSig}` },
      }),
      env,
    );
    assert.equal(drain1Res.status, 200);
    const drain1 = await drain1Res.json();
    assert.equal(drain1.ok, true);
    assert.equal(drain1.storage, "do");
    assert.equal(drain1.drained, 2);
    assert.ok(drain1.lease_id.startsWith("lease_"));
    assert.ok(drain1.lease_expires_at >= Number(ts) + 55);
    assert.deepEqual(
      drain1.items.map((i) => i.storage_tier).sort(),
      ["do", "r2"],
    );

    // Active lease prevents duplicate delivery on immediate re-drain
    const drainDupRes = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/drain", {
        method: "POST",
        headers: { "X-Auris-Timestamp": ts, "X-Auris-Signature": `sha256=${drainSig}` },
      }),
      env,
    );
    const drainDup = await drainDupRes.json();
    assert.equal(drainDup.drained, 0);

    // Expire lease in SQLite -> items MUST be re-delivered with a new lease_id!
    const db = spoolDo.getDb("tony");
    db.prepare("UPDATE spool_items SET leased_until = 1").run();

    const drain2Res = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/drain?limit=10&lease_ttl_sec=120", {
        method: "POST",
        headers: { "X-Auris-Timestamp": ts, "X-Auris-Signature": `sha256=${drainSig}` },
      }),
      env,
    );
    const drain2 = await drain2Res.json();
    assert.equal(drain2.drained, 2);
    assert.notEqual(drain2.lease_id, drain1.lease_id);
    const keys = drain2.items.map((i) => i.key);

    // /ack with wrong HMAC -> 401
    const ackBody = JSON.stringify({ lease_id: drain2.lease_id, keys });
    const badHmacAck = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/ack", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Auris-Timestamp": ts,
          "X-Auris-Signature": "sha256=" + "f".repeat(64),
        },
        body: ackBody,
      }),
      env,
    );
    assert.equal(badHmacAck.status, 401);

    // /ack with oversized body (> 64 KiB) -> 413
    const bigAckBody = JSON.stringify({ lease_id: drain2.lease_id, keys: ["k".repeat(70000)] });
    const bigAckSig = await hmacHex(TEST_SECRET, `${ts}.ack.${bigAckBody}`);
    const bigAckRes = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/ack", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Auris-Timestamp": ts,
          "X-Auris-Signature": `sha256=${bigAckSig}`,
        },
        body: bigAckBody,
      }),
      env,
    );
    assert.equal(bigAckRes.status, 413);

    // /ack with stale/wrong lease_id -> acked: 0, not_found_or_expired: 2, nothing deleted!
    const wrongLeaseBody = JSON.stringify({ lease_id: drain1.lease_id, keys });
    const wrongLeaseSig = await hmacHex(TEST_SECRET, `${ts}.ack.${wrongLeaseBody}`);
    const wrongLeaseRes = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/ack", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Auris-Timestamp": ts,
          "X-Auris-Signature": `sha256=${wrongLeaseSig}`,
        },
        body: wrongLeaseBody,
      }),
      env,
    );
    assert.equal(wrongLeaseRes.status, 200);
    const wrongLeaseJson = await wrongLeaseRes.json();
    assert.equal(wrongLeaseJson.acked, 0);
    assert.equal(wrongLeaseJson.not_found_or_expired, 2);
    assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM spool_items").all()[0].cnt, 2);
    assert.equal(r2.size, 1);

    // Phase 2: Valid /ack purges BOTH DO rows AND R2 cold object!
    const validAckSig = await hmacHex(TEST_SECRET, `${ts}.ack.${ackBody}`);
    const validAckRes = await emailIngress.fetch(
      new Request("https://mail.tony.voyager-api.link/ack", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Auris-Timestamp": ts,
          "X-Auris-Signature": `sha256=${validAckSig}`,
        },
        body: ackBody,
      }),
      env,
    );
    assert.equal(validAckRes.status, 200);
    const validAckJson = await validAckRes.json();
    assert.equal(validAckJson.ok, true);
    assert.equal(validAckJson.storage, "do");
    assert.equal(validAckJson.lease_id, drain2.lease_id);
    assert.equal(validAckJson.acked, 2);
    assert.equal(validAckJson.not_found_or_expired, 0);
    assert.equal(db.prepare("SELECT COUNT(*) AS cnt FROM spool_items").all()[0].cnt, 0);
    assert.equal(r2.size, 0, "R2 cold object must be deleted upon valid /ack");
  });

  await test("horizon-2 (adversarial fixes #1 & #4): no alarm spin without R2, 300s backoff on R2 error, and bounded spillover batches", async () => {
    // 1. Without INGRESS_COLD_R2 bound: /spool and alarm() MUST NOT schedule any alarm
    const noR2Do = new MockDurableObjectNamespace(IngressSpoolDO, { AURIS_OPERATOR_SLUG: "tony" });
    const noR2Stub = noR2Do.get("tony");
    const agedSec = Math.floor(Date.now() / 1000) - 20 * 86400;
    const rNoR2 = await noR2Stub.fetch(
      new Request("https://spool.internal/spool", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          key: "spool:000000000001:nor2",
          payload: JSON.stringify({ schema: "voyager.ingress.sealed.v1" }),
          sealed: 1,
          created_at: agedSec,
        }),
      }),
    );
    assert.equal(rNoR2.status, 201);
    assert.equal(noR2Do.alarms.has("tony"), false, "Must not schedule alarm when INGRESS_COLD_R2 is unbound");
    await noR2Stub.alarm();
    assert.equal(noR2Do.alarms.has("tony"), false, "alarm() must not spin when INGRESS_COLD_R2 is unbound");

    // 2. Transient R2 5xx error during /spool spillover: /spool STILL returns 201 and schedules >=300s backoff alarm
    let failPut = true;
    const flakyR2 = new MockR2Bucket();
    const origPut = flakyR2.put.bind(flakyR2);
    flakyR2.put = async (k, v, opts) => {
      if (failPut) throw new Error("R2 transient 503");
      return origPut(k, v, opts);
    };
    const flakyDo = new MockDurableObjectNamespace(IngressSpoolDO, {
      INGRESS_COLD_R2: flakyR2,
      AURIS_OPERATOR_SLUG: "tony",
    });
    const flakyStub = flakyDo.get("tony");
    const tBefore = Date.now();
    const resFlaky = await flakyStub.fetch(
      new Request("https://spool.internal/spool", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          key: "spool:000000000002:flaky",
          payload: JSON.stringify({ schema: "voyager.ingress.sealed.v1" }),
          sealed: 1,
          created_at: agedSec,
        }),
      }),
    );
    assert.equal(resFlaky.status, 201, "Transient R2 spillover failure must not fail committed DO /spool");
    assert.ok(
      flakyDo.alarms.get("tony") >= tBefore + 290_000,
      "Overdue spillover failure must schedule >=300s backoff (never 1s spin)",
    );

    // alarm() with failing R2 also catches cleanly and schedules >=300s backoff
    const tBeforeAlarm = Date.now();
    await flakyStub.alarm();
    assert.ok(flakyDo.alarms.get("tony") >= tBeforeAlarm + 290_000);

    // 3. Bounded spillover batch: 530 hot sealed items -> POST /spool spills at most 20, schedules backoff; alarm() spills remaining 10
    failPut = false;
    const batchR2 = new MockR2Bucket();
    const batchDo = new MockDurableObjectNamespace(IngressSpoolDO, {
      INGRESS_COLD_R2: batchR2,
      AURIS_OPERATOR_SLUG: "tony",
    });
    const batchStub = batchDo.get("tony");
    const batchDb = batchDo.getDb("tony");
    const nowSec = Math.floor(Date.now() / 1000);
    const ins = batchDb.prepare(
      `INSERT INTO spool_items (key, payload, sealed, created_at, expires_at, storage_tier, r2_key, lease_id, leased_until, payload_bytes)
       VALUES (?, ?, 1, ?, ?, 'do', '', '', 0, 64)`,
    );
    for (let i = 0; i < 529; i++) {
      ins.run(
        `spool:${String(nowSec - 1000 + i).padStart(12, "0")}:b-${String(i).padStart(3, "0")}`,
        JSON.stringify({ schema: "voyager.ingress.sealed.v1", idx: i }),
        nowSec - 1000 + i,
        nowSec + 86400,
      );
    }
    const tBeforeBatch = Date.now();
    const r530 = await batchStub.fetch(
      new Request("https://spool.internal/spool", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          key: `spool:${String(nowSec).padStart(12, "0")}:b-529`,
          payload: JSON.stringify({ schema: "voyager.ingress.sealed.v1", idx: 529 }),
          sealed: 1,
          created_at: nowSec,
        }),
      }),
    );
    assert.equal(r530.status, 201);
    assert.equal(batchR2.size, 20, "POST /spool must cap synchronous spillover batch at 20");
    assert.ok(batchDo.alarms.get("tony") >= tBeforeBatch + 290_000, "Remaining overflow schedules backoff alarm");
    await batchStub.alarm();
    assert.equal(batchR2.size, 30, "alarm() drains remaining 10 excess items to R2");
    assert.equal(batchDb.prepare("SELECT COUNT(*) AS cnt FROM spool_items WHERE storage_tier = 'do'").all()[0].cnt, 500);
  });

  await test("horizon-2 (adversarial fixes #2 & #7): sanitizes R2 paths, blocks key traversal & slug spoofing, enforces sealed schema & canColdSeal DO gate", async () => {
    const r2 = new MockR2Bucket();
    const validSealedJson = JSON.stringify({ schema: "voyager.ingress.sealed.v1", ciphertext: "enc:v1:abc" });

    // putSealedToColdR2 rejects path traversal, wrong prefixes, extra slashes, and non-sealed schema payloads
    await assert.rejects(
      () => putSealedToColdR2(r2, "cold/tony/../victim/x.sealed.json", validSealedJson, { key: "k", sealed: 1, operator: "tony" }),
      /Invalid R2 cold-holding object key/,
    );
    await assert.rejects(
      () => putSealedToColdR2(r2, "cold/tony/a/b.sealed.json", validSealedJson, { key: "k", sealed: 1, operator: "tony" }),
      /Invalid R2 cold-holding object key/,
    );
    await assert.rejects(
      () => putSealedToColdR2(r2, "evil/tony/k.sealed.json", validSealedJson, { key: "k", sealed: 1, operator: "tony" }),
      /Invalid R2 cold-holding object key/,
    );
    await assert.rejects(
      () => putSealedToColdR2(r2, "cold/tony/k.sealed.json", '{"plaintext":"smuggled"}', { key: "k", sealed: 1, operator: "tony" }),
      /Refusing to write non-sealed envelope payload to R2/,
    );
    assert.equal(r2.size, 0);

    // POST /spool rejects invalid keys with HTTP 400 and ignores spoofed body.operator_slug in favor of env.AURIS_OPERATOR_SLUG
    const spoolDo = new MockDurableObjectNamespace(IngressSpoolDO, {
      INGRESS_COLD_R2: r2,
      AURIS_OPERATOR_SLUG: "tony",
    });
    const stub = spoolDo.get("tony");
    for (const badKey of ["../victim", "spool/sub/key", "bad key with spaces", ""]) {
      const res = await stub.fetch(
        new Request("https://spool.internal/spool", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ key: badKey, payload: validSealedJson, sealed: 1 }),
        }),
      );
      assert.equal(res.status, 400, `Expected 400 for invalid spool key ${JSON.stringify(badKey)}`);
    }

    const bigSealedPayload = JSON.stringify({
      schema: "voyager.ingress.sealed.v1",
      ciphertext: "enc:v1:" + "A".repeat(70000),
    });
    const spoofRes = await stub.fetch(
      new Request("https://spool.internal/spool", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          key: "spool:001700000001:safe-key",
          payload: bigSealedPayload,
          sealed: 1,
          operator_slug: "../victim/escape",
        }),
      }),
    );
    assert.equal(spoofRes.status, 201);
    assert.equal(r2.size, 1);
    assert.equal(
      r2.keys()[0],
      "cold/tony/spool:001700000001:safe-key.sealed.json",
      "Must use env AURIS_OPERATOR_SLUG and never allow body.operator_slug prefix spoofing",
    );

    // Fix #7: canColdSeal requires INGRESS_SPOOL_DO (KV-only with R2 bound still enforces 256 KiB / 64 KiB cap)
    const kv = new MockKVNamespace();
    const r2Unused = new MockR2Bucket();
    const kemKp = await crypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
    const kemSpkiB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", kemKp.publicKey)));
    await emailIngress.email(
      {
        from: "kv@example.com",
        to: "tony@tonyrose.com",
        headers: new Headers({ subject: "KV Only Cap" }),
        raw: "K".repeat(120 * 1024),
      },
      {
        AURIS_SPOOL: kv,
        INGRESS_COLD_R2: r2Unused,
        AURIS_OPERATOR_MLKEM_PUB: kemSpkiB64,
        AURIS_OPERATOR_SLUG: "tony",
      },
    );
    assert.equal(r2Unused.size, 0, "Without INGRESS_SPOOL_DO, email() must not write to R2");
    const kvKeys = (await kv.list({ prefix: "spool:" })).keys;
    assert.equal(kvKeys.length, 1);
    const envObj = JSON.parse(await kv.get(kvKeys[0].name));
    const dec = JSON.parse(await decryptSealedEnvelope(envObj, { mlkemPrivateKey: kemKp.privateKey }));
    assert.equal(dec.body_text.length, 65536, "Without INGRESS_SPOOL_DO, body_text must stay capped at 64 KiB");
  });

  await test("horizon-2 (adversarial fix #3): eliminates DO await interleaving TOCTOU races in POST /ack and _spillHotToCold()", async () => {
    // 1. Concurrent /drain during POST /ack R2 delete MUST NOT re-lease the row (lease extended synchronously before await)
    const r2AckRace = new MockR2Bucket();
    let concurrentDrainCount = -1;
    const spoolDo1 = new MockDurableObjectNamespace(IngressSpoolDO, {
      INGRESS_COLD_R2: r2AckRace,
      AURIS_OPERATOR_SLUG: "tony",
    });
    const stub1 = spoolDo1.get("tony");
    const db1 = spoolDo1.getDb("tony");
    const bigSealed = JSON.stringify({ schema: "voyager.ingress.sealed.v1", ciphertext: "enc:v1:" + "X".repeat(70000) });
    await stub1.fetch(
      new Request("https://spool.internal/spool", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key: "spool:001700000010:race-ack", payload: bigSealed, sealed: 1 }),
      }),
    );
    const d1 = await (await stub1.fetch(new Request("https://spool.internal/drain", { method: "POST" }))).json();
    assert.equal(d1.drained, 1);

    // Set leased_until to nowSec (about to expire), then trigger concurrent /drain DURING r2.delete await!
    db1.prepare("UPDATE spool_items SET leased_until = 1").run();
    const origDel1 = r2AckRace.delete.bind(r2AckRace);
    r2AckRace.delete = async (k) => {
      const concurrentRes = await (await stub1.fetch(new Request("https://spool.internal/drain", { method: "POST" }))).json();
      concurrentDrainCount = concurrentRes.drained;
      return origDel1(k);
    };
    const ackRes = await (
      await stub1.fetch(
        new Request("https://spool.internal/ack", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ lease_id: d1.lease_id, keys: ["spool:001700000010:race-ack"] }),
        }),
      )
    ).json();
    assert.equal(concurrentDrainCount, 0, "Extended lease before R2 delete must prevent concurrent /drain re-lease");
    assert.equal(ackRes.acked, 1);
    assert.equal(r2AckRace.size, 0);

    // 2. Concurrent /ack deleting row during _spillHotToCold() R2 put MUST clean up newly-written R2 orphan!
    const r2SpillRace = new MockR2Bucket();
    const spoolDo2 = new MockDurableObjectNamespace(IngressSpoolDO, {
      INGRESS_COLD_R2: r2SpillRace,
      AURIS_OPERATOR_SLUG: "tony",
    });
    const stub2 = spoolDo2.get("tony");
    const db2 = spoolDo2.getDb("tony");
    const agedSec = Math.floor(Date.now() / 1000) - 20 * 86400;
    db2.prepare(
      `INSERT INTO spool_items (key, payload, sealed, created_at, expires_at, storage_tier, r2_key, lease_id, leased_until, payload_bytes)
       VALUES (?, ?, 1, ?, ?, 'do', '', 'lease_concurrent', ?, 64)`,
    ).run(
      "spool:000000000099:race-spill",
      JSON.stringify({ schema: "voyager.ingress.sealed.v1", race: true }),
      agedSec,
      agedSec + 86400,
      Math.floor(Date.now() / 1000) + 300,
    );

    const origPut2 = r2SpillRace.put.bind(r2SpillRace);
    r2SpillRace.put = async (k, v, opts) => {
      await origPut2(k, v, opts);
      // Simulate concurrent /ack deleting the row while R2 put was awaiting!
      await stub2.fetch(
        new Request("https://spool.internal/ack", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ lease_id: "lease_concurrent", keys: ["spool:000000000099:race-spill"] }),
        }),
      );
    };
    await stub2.alarm();
    assert.equal(db2.prepare("SELECT COUNT(*) AS cnt FROM spool_items").all()[0].cnt, 0);
    assert.equal(r2SpillRace.size, 0, "Orphan R2 object must be deleted when row was concurrently acked during spillover");
  });

  await test("horizon-2 (adversarial fixes #5 & #6): POST /drain enforces 16 MiB budget, releases lease on R2 failure, and pure-JS preserves explicit seed", async () => {
    // 1. 16 MiB drain response budget: 3 items (10 MiB, 8 MiB, 8 MiB) -> first drain returns only item 1 (10 MiB), leaving items 2 & 3 unleased
    const r2 = new MockR2Bucket();
    const spoolDo = new MockDurableObjectNamespace(IngressSpoolDO, {
      INGRESS_COLD_R2: r2,
      AURIS_OPERATOR_SLUG: "tony",
    });
    const stub = spoolDo.get("tony");
    const db = spoolDo.getDb("tony");
    const nowSec = Math.floor(Date.now() / 1000);
    const itemsSpec = [
      ["spool:001700000100:m10", 10 * 1024 * 1024],
      ["spool:001700000101:m8a", 8 * 1024 * 1024],
      ["spool:001700000102:m8b", 8 * 1024 * 1024],
    ];
    for (let i = 0; i < itemsSpec.length; i++) {
      const [k, bytes] = itemsSpec[i];
      const rk = `cold/tony/${k}.sealed.json`;
      await r2.put(rk, JSON.stringify({ schema: "voyager.ingress.sealed.v1", id: k }), {
        customMetadata: { key: k, sealed: "1", operator: "tony" },
      });
      db.prepare(
        `INSERT INTO spool_items (key, payload, sealed, created_at, expires_at, storage_tier, r2_key, lease_id, leased_until, payload_bytes)
         VALUES (?, '', 1, ?, ?, 'r2', ?, '', 0, ?)`,
      ).run(k, nowSec - 10 + i, nowSec + 86400, rk, bytes);
    }

    const dBudget1 = await (await stub.fetch(new Request("https://spool.internal/drain?limit=10", { method: "POST" }))).json();
    assert.equal(dBudget1.drained, 1, "First drain allows single 10 MiB item without exceeding 16 MiB cumulative budget");
    assert.equal(dBudget1.items[0].key, "spool:001700000100:m10");

    // Second drain immediately gets the two 8 MiB items (8 + 8 = 16 MiB <= 16 MiB)
    const dBudget2 = await (await stub.fetch(new Request("https://spool.internal/drain?limit=10", { method: "POST" }))).json();
    assert.equal(dBudget2.drained, 2);

    // 2. R2 hydration failure releases lease immediately instead of locking or returning 500
    const r2Fail = new MockR2Bucket();
    r2Fail.get = async () => {
      throw new Error("R2 transient get failure");
    };
    const failDo = new MockDurableObjectNamespace(IngressSpoolDO, {
      INGRESS_COLD_R2: r2Fail,
      AURIS_OPERATOR_SLUG: "tony",
    });
    const failStub = failDo.get("tony");
    const failDb = failDo.getDb("tony");
    failDb.prepare(
      `INSERT INTO spool_items (key, payload, sealed, created_at, expires_at, storage_tier, r2_key, lease_id, leased_until, payload_bytes)
       VALUES ('spool:001700000200:bad-r2', '', 1, ?, ?, 'r2', 'cold/tony/spool:001700000200:bad-r2.sealed.json', '', 0, 128)`,
    ).run(nowSec - 2, nowSec + 86400);
    failDb.prepare(
      `INSERT INTO spool_items (key, payload, sealed, created_at, expires_at, storage_tier, r2_key, lease_id, leased_until, payload_bytes)
       VALUES ('spool:001700000201:good-do', '{"schema":"voyager.ingress.sealed.v1"}', 1, ?, ?, 'do', '', '', 0, 40)`,
    ).run(nowSec - 1, nowSec + 86400);

    const dFailRes = await failStub.fetch(new Request("https://spool.internal/drain?limit=10", { method: "POST" }));
    assert.equal(dFailRes.status, 200, "R2 hydration error must not fail entire /drain with 500");
    const dFailJson = await dFailRes.json();
    assert.equal(dFailJson.drained, 1);
    assert.equal(dFailJson.items[0].key, "spool:001700000201:good-do");
    const badRow = failDb.prepare("SELECT lease_id, leased_until FROM spool_items WHERE key = 'spool:001700000200:bad-r2'").all()[0];
    assert.equal(badRow.lease_id, "", "Failed R2 hydration must release lease_id immediately");
    assert.equal(badRow.leased_until, 0, "Failed R2 hydration must reset leased_until=0 immediately");

    // 3. Fix #6: Pure-JS zeroization preserves caller-provided explicitRandomM and returned sharedSecret
    const kemKp = await crypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateBits", "decapsulateBits"]);
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw-public", kemKp.publicKey));
    const explicitSeed = new Uint8Array(32).fill(0x5a);
    const { ciphertext, sharedSecret } = mlKem768EncapsulatePureJs(raw, explicitSeed);
    assert.equal(explicitSeed.every((b) => b === 0x5a), true, "Caller-provided explicitRandomM must not be mutated");
    const decapped = new Uint8Array(await crypto.subtle.decapsulateBits({ name: "ML-KEM-768" }, kemKp.privateKey, ciphertext));
    assert.equal(Buffer.from(sharedSecret).equals(Buffer.from(decapped)), true);
  });

  await test("phase-4d (sync-relay v2): authenticated mailbox provisioning blocks unauthenticated DoS & duplicate keys", async () => {
    const mailboxDo = new MockDurableObjectNamespace(MailboxDO);
    const env = { MAILBOX_DO: mailboxDo, AURIS_API_SECRET: TEST_SECRET };

    const mailboxIdHex = "a".repeat(64);
    const putKey = "put-mac-key-" + "1".repeat(32);
    const popKey = "pop-mac-key-" + "2".repeat(32);
    const regBody = JSON.stringify({
      mailbox_id: mailboxIdHex,
      put_mac_key: putKey,
      pop_mac_key: popKey,
      max_envelopes: 4,
      max_bytes: 16384,
    });

    // 1. Missing provisioning secret in env -> 503
    const rNoSecret = await syncRelay.fetch(
      new Request("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: regBody,
      }),
      { MAILBOX_DO: mailboxDo },
    );
    assert.equal(rNoSecret.status, 503);

    // 2. Unauthenticated POST /v2/mailboxes/register -> 401
    const rUnauth = await syncRelay.fetch(
      new Request("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: regBody,
      }),
      env,
    );
    assert.equal(rUnauth.status, 401);

    // 3. Invalid Bearer provisioning token -> 401
    const rBadBearer = await syncRelay.fetch(
      new Request("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer forged-token" },
        body: regBody,
      }),
      env,
    );
    assert.equal(rBadBearer.status, 401);

    // 4. Reject identical put_mac_key === pop_mac_key -> 400 keys_must_be_distinct
    const rSameKeys = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        body: JSON.stringify({ mailbox_id: mailboxIdHex, put_mac_key: putKey, pop_mac_key: putKey }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(rSameKeys.status, 400);
    assert.equal((await rSameKeys.json()).error, "keys_must_be_distinct");

    // 5. Reject non-opaque human-readable mailbox_id -> 400 invalid_mailbox_id
    const rBadId = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        body: JSON.stringify({ mailbox_id: "alice@example.com", put_mac_key: putKey, pop_mac_key: popKey }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(rBadId.status, 400);
    assert.equal((await rBadId.json()).error, "invalid_mailbox_id");

    // 6. Valid operator HMAC provisioning -> 201, returns ONLY key hashes (never raw keys!)
    const rOk = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        body: regBody,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(rOk.status, 201);
    const regJson = await rOk.json();
    assert.equal(regJson.ok, true);
    assert.equal(regJson.mailbox_id, mailboxIdHex);
    assert.equal(regJson.put_mac_key_hash, await sha256HexTest(putKey));
    assert.equal(regJson.pop_mac_key_hash, await sha256HexTest(popKey));
    assert.equal(regJson.put_mac_key, undefined);
    assert.equal(regJson.pop_mac_key, undefined);

    // 7. Re-registering existing mailbox_id -> 409 mailbox_already_exists
    const rDup = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        body: regBody,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(rDup.status, 409);
    assert.equal((await rDup.json()).error, "mailbox_already_exists");

    // 8. Derived Bearer provisioning token + 32-byte base64url mailbox_id -> 201
    const derivedToken = await hmacHex(TEST_SECRET, "omarchy.mailbox.provision/v2");
    const b64uId = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url");
    const rBearerOk = await syncRelay.fetch(
      new Request("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${derivedToken}` },
        body: JSON.stringify({ mailbox_id: b64uId, put_mac_key: putKey, pop_mac_key: popKey }),
      }),
      env,
    );
    assert.equal(rBearerOk.status, 201);
    assert.equal((await rBearerOk.json()).mailbox_id, b64uId);
  });

  await test("phase-4d (sync-relay v2): split-direction HMAC, skew/replay rejection, strict envelope allowlist, quota & ACK purge (DO + KV)", async () => {
    for (const backendName of ["MailboxDO", "SyncVaultDO", "KV"]) {
      const env =
        backendName === "MailboxDO"
          ? { MAILBOX_DO: new MockDurableObjectNamespace(MailboxDO), AURIS_API_SECRET: TEST_SECRET }
          : backendName === "SyncVaultDO"
            ? { SYNC_VAULT_DO: new MockDurableObjectNamespace(SyncVaultDO), AURIS_API_SECRET: TEST_SECRET }
            : {
                AURIS_SYNC_KV: new MockKVNamespace(),
                AURIS_ALLOW_KV_FALLBACK: "true",
                AURIS_API_SECRET: TEST_SECRET,
              };

      const mailboxId = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex");
      const putKey = `put-${backendName}-` + "a".repeat(32);
      const popKey = `pop-${backendName}-` + "b".repeat(32);
      const baseUrl = `https://sync.voyager-api.link/v2/mailboxes/${mailboxId}/envelopes`;

      // Register with tight quota (max_envelopes: 2)
      const regRes = await syncRelay.fetch(
        await signedRequest("https://sync.voyager-api.link/v2/mailboxes/register", {
          method: "POST",
          body: JSON.stringify({
            mailbox_id: mailboxId,
            put_mac_key: putKey,
            pop_mac_key: popKey,
            max_envelopes: 2,
            max_bytes: 16384,
          }),
          secret: TEST_SECRET,
        }),
        env,
      );
      assert.equal(regRes.status, 201, `[${backendName}] register failed`);

      const env1Body = JSON.stringify(makeRelayEnvelopeV1());
      const env2Body = JSON.stringify(makeRelayEnvelopeV1());
      const env3Body = JSON.stringify(makeRelayEnvelopeV1());

      // 1. pop_mac_key CANNOT POST -> 403 forbidden_direction
      const popPost = await mailboxSignedRequest(baseUrl, { method: "POST", body: env1Body, macKey: popKey });
      const rPopPost = await syncRelay.fetch(popPost.request, env);
      assert.equal(rPopPost.status, 403, `[${backendName}] pop_mac_key must be rejected on POST with 403`);
      assert.equal((await rPopPost.json()).error, "forbidden_direction");

      // 2. Unknown MAC key -> 401 unauthorized
      const badMacPost = await mailboxSignedRequest(baseUrl, { method: "POST", body: env1Body, macKey: "wrong-" + "x".repeat(32) });
      assert.equal((await syncRelay.fetch(badMacPost.request, env)).status, 401);

      // 3. ±300s timestamp skew rejected -> 401 stale_timestamp
      for (const offset of [-305, 305]) {
        const skewReq = await mailboxSignedRequest(baseUrl, {
          method: "POST",
          body: env1Body,
          macKey: putKey,
          tsOffsetSec: offset,
        });
        const rSkew = await syncRelay.fetch(skewReq.request, env);
        assert.equal(rSkew.status, 401, `[${backendName}] skew ${offset}s must return 401`);
        assert.equal((await rSkew.json()).error, "stale_timestamp");
      }

      // 4. Outer & inner metadata smuggling (sender_did, thread_id, capability, plaintext) -> 400
      for (const smuggled of [
        { ...makeRelayEnvelopeV1(), sender_did: "did:webvh:alice" },
        { ...makeRelayEnvelopeV1(), thread_id: "thread-42" },
        { ...makeRelayEnvelopeV1(), capability: "cap.write" },
        { ...makeRelayEnvelopeV1(), plaintext: "leaked" },
        makeRelayEnvelopeV1({}, { sender_did: "did:webvh:alice" }),
        makeRelayEnvelopeV1({}, { thread_id: "thread-42" }),
        makeRelayEnvelopeV1({ recipient_kid: "kid-a" }, { recipient_kid: "kid-b" }),
      ]) {
        const smReq = await mailboxSignedRequest(baseUrl, {
          method: "POST",
          body: JSON.stringify(smuggled),
          macKey: putKey,
        });
        const rSmug = await syncRelay.fetch(smReq.request, env);
        assert.equal(rSmug.status, 400, `[${backendName}] smuggled metadata must be rejected with 400`);
      }

      // 5. Oversized envelope (> 128 KiB) -> 413 payload_too_large
      const hugeBody = JSON.stringify(
        makeRelayEnvelopeV1({}, { ciphertext_b64: Buffer.alloc(132 * 1024, 0x42).toString("base64") }),
      );
      const hugeReq = await mailboxSignedRequest(baseUrl, { method: "POST", body: hugeBody, macKey: putKey });
      assert.equal((await syncRelay.fetch(hugeReq.request, env)).status, 413);

      // 6. Valid POST #1 with put_mac_key -> 201
      const post1 = await mailboxSignedRequest(baseUrl, { method: "POST", body: env1Body, macKey: putKey });
      const rPost1 = await syncRelay.fetch(post1.request, env);
      assert.equal(rPost1.status, 201, `[${backendName}] valid POST #1 failed`);
      const p1Json = await rPost1.json();
      assert.equal(p1Json.queued_count, 1);
      assert.ok(p1Json.msg_id.startsWith("msg_"));

      // 7. Replaying exact same nonce -> 401 nonce_replayed
      const replayPost = await mailboxSignedRequest(baseUrl, {
        method: "POST",
        body: env1Body,
        macKey: putKey,
        nonce: post1.nonce,
      });
      const rReplay = await syncRelay.fetch(replayPost.request, env);
      assert.equal(rReplay.status, 401, `[${backendName}] replayed nonce must be rejected`);
      assert.equal((await rReplay.json()).error, "nonce_replayed");

      // 8. Valid POST #2 -> 201 (hits max_envelopes: 2); ensure distinct millisecond timestamp for KV FIFO ordering
      await new Promise((r) => setTimeout(r, 2));
      const post2 = await mailboxSignedRequest(baseUrl, { method: "POST", body: env2Body, macKey: putKey });
      const rPost2 = await syncRelay.fetch(post2.request, env);
      assert.equal(rPost2.status, 201);
      const p2Json = await rPost2.json();
      assert.equal(p2Json.queued_count, 2);

      // 9. POST #3 exceeds max_envelopes quota -> 429 mailbox_quota_exceeded
      const post3 = await mailboxSignedRequest(baseUrl, { method: "POST", body: env3Body, macKey: putKey });
      const rPost3 = await syncRelay.fetch(post3.request, env);
      assert.equal(rPost3.status, 429, `[${backendName}] 3rd envelope must hit quota cap`);
      const p3Err = await rPost3.json();
      assert.equal(p3Err.error, "mailbox_quota_exceeded");
      assert.equal(p3Err.quota, "envelope_count");

      // 10. put_mac_key CANNOT GET -> 403 forbidden_direction
      const putGet = await mailboxSignedRequest(baseUrl, { method: "GET", macKey: putKey });
      const rPutGet = await syncRelay.fetch(putGet.request, env);
      assert.equal(rPutGet.status, 403, `[${backendName}] put_mac_key must be rejected on GET with 403`);
      assert.equal((await rPutGet.json()).error, "forbidden_direction");

      // 11. put_mac_key CANNOT DELETE -> 403 forbidden_direction
      const putDel = await mailboxSignedRequest(`${baseUrl}/${p1Json.msg_id}`, { method: "DELETE", macKey: putKey });
      const rPutDel = await syncRelay.fetch(putDel.request, env);
      assert.equal(rPutDel.status, 403, `[${backendName}] put_mac_key must be rejected on DELETE with 403`);
      assert.equal((await rPutDel.json()).error, "forbidden_direction");

      // 12. pop_mac_key GET lists both envelopes FIFO
      const popGet = await mailboxSignedRequest(baseUrl, { method: "GET", macKey: popKey });
      const rPopGet = await syncRelay.fetch(popGet.request, env);
      assert.equal(rPopGet.status, 200);
      const listJson = await rPopGet.json();
      assert.equal(listJson.count, 2);
      assert.deepEqual(
        listJson.envelopes.map((e) => e.msg_id),
        [p1Json.msg_id, p2Json.msg_id],
      );
      assert.deepEqual(Object.keys(listJson.envelopes[0].envelope).sort(), [
        "recipient_kid",
        "schema",
        "sealed_box",
        "v",
      ]);

      // 13. pop_mac_key DELETE purges msg #1 and frees quota
      const popDel = await mailboxSignedRequest(`${baseUrl}/${p1Json.msg_id}`, { method: "DELETE", macKey: popKey });
      const rPopDel = await syncRelay.fetch(popDel.request, env);
      assert.equal(rPopDel.status, 200);
      const delJson = await rPopDel.json();
      assert.equal(delJson.deleted, true);
      assert.equal(delJson.queued_count, 1);

      // 14. Idempotent second DELETE on same msg_id -> 200 deleted: false
      const popDel2 = await mailboxSignedRequest(`${baseUrl}/${p1Json.msg_id}`, { method: "DELETE", macKey: popKey });
      const rPopDel2 = await syncRelay.fetch(popDel2.request, env);
      assert.equal(rPopDel2.status, 200);
      assert.equal((await rPopDel2.json()).deleted, false);

      // 15. Quota freed -> POST #3 now succeeds with 201!
      const post3Retry = await mailboxSignedRequest(baseUrl, { method: "POST", body: env3Body, macKey: putKey });
      const rPost3Retry = await syncRelay.fetch(post3Retry.request, env);
      assert.equal(rPost3Retry.status, 201, `[${backendName}] POST after DELETE must succeed once quota is freed`);
    }
  });

  await test("phase-4d (key-directory v2): did:webvh hash-chain, key rotation, aurisProof Ed25519 verify & fail-closed deactivation", async () => {
    const kv = new MockKVNamespace();
    const webvhDo = new MockDurableObjectNamespace(WebVhRegistryDO);
    const env = { WEBVH_REGISTRY_DO: webvhDo, AURIS_KEYS_KV: kv, AURIS_API_SECRET: TEST_SECRET };

    const scid = "scid_nexartis_webvh_0001";
    const did = `did:webvh:${scid}:operator.voyager-api.link`;
    const key1 = await generateEd25519Identity();
    const key2 = await generateEd25519Identity();
    const attackerKey = await generateEd25519Identity();
    const webvhUrl = `https://keys.voyager-api.link/v2/identity/webvh/${scid}`;

    // 1. Build valid genesis (v1) signed by key1
    const v1 = await buildSignedWebVhEntry({
      scid,
      versionNumber: 1,
      previousVersionHash: null,
      versionTime: "2026-12-13T07:00:00Z",
      parameters: { scid, updateKeys: [key1.multibase] },
      state: { "@context": ["https://www.w3.org/ns/did/v1"], id: did, verificationMethod: [] },
      signer: key1,
    });

    // 2. Forged aurisProof (tampered signature) -> 401 invalid_auris_proof
    const forgedV1 = structuredClone(v1.entry);
    forgedV1.aurisProof.signatureBase64 = toBase64(crypto.getRandomValues(new Uint8Array(64)));
    const rForged = await keyDirectory.fetch(
      await signedRequest(webvhUrl, { method: "PUT", body: JSON.stringify(forgedV1), secret: TEST_SECRET }),
      env,
    );
    assert.equal(rForged.status, 401);
    assert.equal((await rForged.json()).error, "invalid_auris_proof");

    // 3. Publish valid genesis v1 -> 200
    const rV1 = await keyDirectory.fetch(
      await signedRequest(webvhUrl, { method: "PUT", body: JSON.stringify(v1.entry), secret: TEST_SECRET }),
      env,
    );
    assert.equal(rV1.status, 200);
    const v1Json = await rV1.json();
    assert.equal(v1Json.versionNumber, 1);
    assert.equal(v1Json.versionId, v1.entry.versionId);

    // 4. Broken previousVersionHash on v2 -> 400 broken_hash_chain
    const brokenV2 = await buildSignedWebVhEntry({
      scid,
      versionNumber: 2,
      previousVersionHash: "f".repeat(64),
      versionTime: "2026-12-13T07:05:00Z",
      parameters: { updateKeys: [key1.multibase] },
      state: { "@context": ["https://www.w3.org/ns/did/v1"], id: did, service: [] },
      signer: key1,
    });
    const rBroken = await keyDirectory.fetch(
      await signedRequest(webvhUrl, { method: "PUT", body: JSON.stringify(brokenV2.entry), secret: TEST_SECRET }),
      env,
    );
    assert.equal(rBroken.status, 400);
    assert.equal((await rBroken.json()).error, "broken_hash_chain");

    // 5. Attacker trying to inject own key into v2 updateKeys without holding key1 -> 401 unauthorized_update_key
    const hijackV2 = await buildSignedWebVhEntry({
      scid,
      versionNumber: 2,
      previousVersionHash: v1.entryHash,
      versionTime: "2026-12-13T07:05:00Z",
      parameters: { updateKeys: [attackerKey.multibase] },
      state: { "@context": ["https://www.w3.org/ns/did/v1"], id: did },
      signer: attackerKey,
    });
    const rHijack = await keyDirectory.fetch(
      await signedRequest(webvhUrl, { method: "PUT", body: JSON.stringify(hijackV2.entry), secret: TEST_SECRET }),
      env,
    );
    assert.equal(rHijack.status, 401);
    assert.equal((await rHijack.json()).error, "unauthorized_update_key");

    // 6. Valid v2 key rotation (signed by key1, rotates updateKeys -> [key2]) uploaded as full did.jsonl -> 200
    const v2 = await buildSignedWebVhEntry({
      scid,
      versionNumber: 2,
      previousVersionHash: v1.entryHash,
      versionTime: "2026-12-13T07:05:00Z",
      parameters: { updateKeys: [key2.multibase] },
      state: { "@context": ["https://www.w3.org/ns/did/v1"], id: did, rotated: true },
      signer: key1,
    });
    const rV2 = await keyDirectory.fetch(
      await signedRequest(webvhUrl, {
        method: "PUT",
        body: `${JSON.stringify(v1.entry)}\n${JSON.stringify(v2.entry)}`,
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(rV2.status, 200);
    assert.equal((await rV2.json()).versionNumber, 2);

    // 7. Old revoked key1 CANNOT sign v3 after rotation -> 401 unauthorized_update_key
    const oldKeyV3 = await buildSignedWebVhEntry({
      scid,
      versionNumber: 3,
      previousVersionHash: v2.entryHash,
      versionTime: "2026-12-13T07:10:00Z",
      parameters: {},
      state: { "@context": ["https://www.w3.org/ns/did/v1"], id: did },
      signer: key1,
    });
    const rOldKey = await keyDirectory.fetch(
      await signedRequest(webvhUrl, { method: "PUT", body: JSON.stringify(oldKeyV3.entry), secret: TEST_SECRET }),
      env,
    );
    assert.equal(rOldKey.status, 401);
    assert.equal((await rOldKey.json()).error, "unauthorized_update_key");

    // 8. Valid v3 signed by rotated key2 deactivating the DID -> 200
    const v3Deactivate = await buildSignedWebVhEntry({
      scid,
      versionNumber: 3,
      previousVersionHash: v2.entryHash,
      versionTime: "2026-12-13T07:10:00Z",
      parameters: { deactivated: true, updateKeys: [] },
      state: { "@context": ["https://www.w3.org/ns/did/v1"], id: did, deactivated: true },
      signer: key2,
    });
    const rDeact = await keyDirectory.fetch(
      await signedRequest(webvhUrl, { method: "PUT", body: JSON.stringify(v3Deactivate.entry), secret: TEST_SECRET }),
      env,
    );
    assert.equal(rDeact.status, 200);
    const deactJson = await rDeact.json();
    assert.equal(deactJson.deactivated, true);
    assert.equal(deactJson.entries_count, 3);

    // 9. GET /v2/identity/webvh/:scid reflects deactivated state + raw JSONL format
    const rGetJson = await keyDirectory.fetch(new Request(webvhUrl), env);
    assert.equal(rGetJson.status, 200);
    const getJson = await rGetJson.json();
    assert.equal(getJson.deactivated, true);
    assert.equal(getJson.status, "deactivated");
    assert.equal(getJson.entries.length, 3);

    const rGetJsonl = await keyDirectory.fetch(new Request(`${webvhUrl}?format=jsonl`), env);
    assert.equal(rGetJsonl.status, 200);
    assert.equal((await rGetJsonl.text()).trim().split("\n").length, 3);

    // 10. Fail-closed: ANY subsequent update after deactivation MUST be rejected with 409 did_deactivated!
    const v4AfterDeact = await buildSignedWebVhEntry({
      scid,
      versionNumber: 4,
      previousVersionHash: v3Deactivate.entryHash,
      versionTime: "2026-12-13T07:15:00Z",
      parameters: { deactivated: false, updateKeys: [key2.multibase] },
      state: { "@context": ["https://www.w3.org/ns/did/v1"], id: did },
      signer: key2,
    });
    const rAfterDeact = await keyDirectory.fetch(
      await signedRequest(webvhUrl, { method: "PUT", body: JSON.stringify(v4AfterDeact.entry), secret: TEST_SECRET }),
      env,
    );
    assert.equal(rAfterDeact.status, 409);
    assert.equal((await rAfterDeact.json()).error, "did_deactivated");
  });

  await test("phase-4d (key-directory v2): atomic SPK/OPK prekey publish, concurrent single-consume OPK pop & SPK fallback (DO + KV)", async () => {
    async function buildSignedPrekeyBundle({ did, didHash, signer, spkId, opkIds, lowWater = 1, seq = 1, expiresAt }) {
      const spkPubB64 = toBase64(crypto.getRandomValues(new Uint8Array(1184)));
      const spkSignPayload = {
        did_hash: didHash,
        spk_id: spkId,
        kem_alg: "ML-KEM-768+X25519",
        public_key_b64: spkPubB64,
        ...(expiresAt ? { expires_at: expiresAt } : {}),
      };
      const spkSigB64 = await signCanonicalEd25519(signer.privateKey, spkSignPayload);
      const unsigned = {
        ...(did !== undefined ? { did } : {}),
        ...(seq !== undefined ? { seq } : {}),
        identity_key: signer.multibase,
        spk: {
          spk_id: spkId,
          kem_alg: "ML-KEM-768+X25519",
          public_key_b64: spkPubB64,
          signature_b64: spkSigB64,
          ...(expiresAt ? { expires_at: expiresAt } : {}),
        },
        opks: opkIds.map((id) => ({
          opk_id: id,
          kem_alg: "ML-KEM-768+X25519",
          public_key_b64: toBase64(crypto.getRandomValues(new Uint8Array(1184))),
        })),
        low_water_threshold: lowWater,
      };
      const proofMeta = { type: "Ed25519Signature2020", created: new Date().toISOString() };
      const proofSig = await signCanonicalEd25519(signer.privateKey, { ...unsigned, aurisProof: proofMeta });
      return {
        ...unsigned,
        aurisProof: { ...proofMeta, signatureBase64: proofSig },
      };
    }

    for (const backendName of ["PrekeyBundleDO", "KV"]) {
      const kv = new MockKVNamespace();
      const env =
        backendName === "PrekeyBundleDO"
          ? {
              PREKEY_BUNDLE_DO: new MockDurableObjectNamespace(PrekeyBundleDO),
              WEBVH_REGISTRY_DO: new MockDurableObjectNamespace(WebVhRegistryDO),
              AURIS_KEYS_KV: kv,
              AURIS_API_SECRET: TEST_SECRET,
            }
          : {
              AURIS_KEYS_KV: kv,
              AURIS_ALLOW_KV_FALLBACK: "true",
              AURIS_API_SECRET: TEST_SECRET,
            };

      const owner = await generateEd25519Identity();
      const attacker = await generateEd25519Identity();
      const did = `did:webvh:scidprekey${backendName.toLowerCase()}00001:operator.voyager-api.link`;
      const didHash = await sha256HexTest(did);
      const putUrl = `https://keys.voyager-api.link/v2/prekeys/${didHash}`;
      const claimUrl = `https://keys.voyager-api.link/v2/prekeys/${didHash}/claim`;

      // 1. Forged aurisProof rejected -> 401
      const badBundle = await buildSignedPrekeyBundle({
        did,
        didHash,
        signer: owner,
        spkId: "spk-1",
        opkIds: ["opk-1"],
        seq: 1,
      });
      badBundle.aurisProof.signatureBase64 = toBase64(crypto.getRandomValues(new Uint8Array(64)));
      const rBadProof = await keyDirectory.fetch(
        await signedRequest(putUrl, { method: "PUT", body: JSON.stringify(badBundle), secret: TEST_SECRET }),
        env,
      );
      assert.equal(rBadProof.status, 401, `[${backendName}] forged bundle aurisProof must return 401`);

      // 2. Forged SPK signature (even with valid outer aurisProof) rejected -> 401
      const badSpkBundle = await buildSignedPrekeyBundle({
        did,
        didHash,
        signer: owner,
        spkId: "spk-1",
        opkIds: ["opk-1"],
        seq: 1,
      });
      badSpkBundle.spk.signature_b64 = toBase64(crypto.getRandomValues(new Uint8Array(64)));
      const reUnsigned = { ...badSpkBundle };
      delete reUnsigned.aurisProof;
      const reProofMeta = { type: "Ed25519Signature2020", created: new Date().toISOString() };
      badSpkBundle.aurisProof = {
        ...reProofMeta,
        signatureBase64: await signCanonicalEd25519(owner.privateKey, { ...reUnsigned, aurisProof: reProofMeta }),
      };
      const rBadSpk = await keyDirectory.fetch(
        await signedRequest(putUrl, { method: "PUT", body: JSON.stringify(badSpkBundle), secret: TEST_SECRET }),
        env,
      );
      assert.equal(rBadSpk.status, 401, `[${backendName}] forged SPK signature must return 401`);

      // 3. Publish valid SPK + 3 OPKs (seq: 1, operator HMAC) -> 200
      const validBundle = await buildSignedPrekeyBundle({
        did,
        didHash,
        signer: owner,
        spkId: "spk-active-1",
        opkIds: ["opk-1", "opk-2", "opk-3"],
        lowWater: 1,
        seq: 1,
      });
      const rPut = await keyDirectory.fetch(
        await signedRequest(putUrl, { method: "PUT", body: JSON.stringify(validBundle), secret: TEST_SECRET }),
        env,
      );
      assert.equal(rPut.status, 200, `[${backendName}] valid prekey upload failed`);
      const putJson = await rPut.json();
      assert.equal(putJson.opks_added, 3);
      assert.equal(putJson.remaining_opk_count, 3);
      assert.equal(putJson.low_water, false);

      // 4. Attacker with different Ed25519 key cannot overwrite owner's bundle -> 403 identity_key_mismatch
      const attackerBundle = await buildSignedPrekeyBundle({
        did,
        didHash,
        signer: attacker,
        spkId: "spk-evil",
        opkIds: ["opk-evil"],
        seq: 2,
      });
      const rHijack = await keyDirectory.fetch(
        await signedRequest(putUrl, { method: "PUT", body: JSON.stringify(attackerBundle), secret: TEST_SECRET }),
        env,
      );
      assert.equal(rHijack.status, 403, `[${backendName}] identity key takeover must return 403`);
      assert.equal((await rHijack.json()).error, "identity_key_mismatch");

      // 5. Concurrent atomic single-consume claims (3 simultaneous senders -> 3 strictly distinct OPKs!)
      const claimResponses = await Promise.all([
        keyDirectory.fetch(new Request(claimUrl, { method: "POST" }), env),
        keyDirectory.fetch(new Request(claimUrl, { method: "POST" }), env),
        keyDirectory.fetch(new Request(claimUrl, { method: "POST" }), env),
      ]);
      const claims = [];
      for (const res of claimResponses) {
        assert.equal(res.status, 200);
        claims.push(await res.json());
      }
      const poppedIds = claims.map((c) => c.opk && c.opk.opk_id);
      assert.equal(new Set(poppedIds).size, 3, `[${backendName}] concurrent claims must never hand out duplicate OPKs`);
      assert.deepEqual(poppedIds.slice().sort(), ["opk-1", "opk-2", "opk-3"]);
      assert.deepEqual(
        claims.map((c) => c.remaining_opk_count).sort((a, b) => a - b),
        [0, 1, 2],
      );
      assert.equal(claims.find((c) => c.remaining_opk_count === 2).low_water, false);
      assert.equal(claims.find((c) => c.remaining_opk_count === 1).low_water, true);
      assert.equal(claims.find((c) => c.remaining_opk_count === 0).low_water, true);

      // 6. Exhausted OPKs -> 4th claim falls back cleanly to SPK-only with opk: null, low_water: true
      const rExhausted = await keyDirectory.fetch(new Request(claimUrl, { method: "POST" }), env);
      assert.equal(rExhausted.status, 200);
      const exhausted = await rExhausted.json();
      assert.equal(exhausted.spk.spk_id, "spk-active-1");
      assert.equal(exhausted.opk, null);
      assert.equal(exhausted.remaining_opk_count, 0);
      assert.equal(exhausted.low_water, true);

      // 7. Re-uploading already consumed opk-1 with seq: 2 does NOT resurrect it; fresh opk-4 is added
      const replenishBundle = await buildSignedPrekeyBundle({
        did,
        didHash,
        signer: owner,
        spkId: "spk-active-1",
        opkIds: ["opk-1", "opk-4"],
        lowWater: 1,
        seq: 2,
      });
      const rRep = await keyDirectory.fetch(
        await signedRequest(putUrl, { method: "PUT", body: JSON.stringify(replenishBundle), secret: TEST_SECRET }),
        env,
      );
      assert.equal(rRep.status, 200);
      const repJson = await rRep.json();
      assert.equal(repJson.opks_added, 1);
      assert.equal(repJson.remaining_opk_count, 1);

      const rClaim4 = await keyDirectory.fetch(new Request(claimUrl, { method: "POST" }), env);
      assert.equal((await rClaim4.json()).opk.opk_id, "opk-4");
    }
  });

  await test("phase-4d (adversarial): byte quota, MailboxDO alarm GC, webvh history-rewrite, revoked-DID prekey fail-closed & %ZZ paths", async () => {
    // 1. sync-relay v2: byte quota cap + MailboxDO alarm GC + %ZZ path encoding
    const mailboxDo = new MockDurableObjectNamespace(MailboxDO);
    const syncEnv = { MAILBOX_DO: mailboxDo, AURIS_API_SECRET: TEST_SECRET };
    const mailboxId = "b".repeat(64);
    const putKey = "put-byte-quota-" + "9".repeat(32);
    const popKey = "pop-byte-quota-" + "8".repeat(32);

    // Register mailbox with small byte quota (2200 bytes)
    const regRes = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        body: JSON.stringify({
          mailbox_id: mailboxId,
          put_mac_key: putKey,
          pop_mac_key: popKey,
          max_envelopes: 256,
          max_bytes: 2200,
        }),
        secret: TEST_SECRET,
      }),
      syncEnv,
    );
    assert.equal(regRes.status, 201);

    const mboxUrl = `https://sync.voyager-api.link/v2/mailboxes/${mailboxId}/envelopes`;
    const envBody1 = JSON.stringify(makeRelayEnvelopeV1()); // ~1800 bytes
    const p1 = await mailboxSignedRequest(mboxUrl, { method: "POST", body: envBody1, macKey: putKey });
    assert.equal((await syncRelay.fetch(p1.request, syncEnv)).status, 201);

    // Second envelope exceeds 2200-byte quota -> 429 byte_limit
    const p2 = await mailboxSignedRequest(mboxUrl, { method: "POST", body: envBody1, macKey: putKey });
    const rP2 = await syncRelay.fetch(p2.request, syncEnv);
    assert.equal(rP2.status, 429);
    assert.equal((await rP2.json()).quota, "byte_limit");

    // Expire stored envelope and run MailboxDO.alarm() -> purges expired rows & frees quota
    const mboxDb = mailboxDo.getDb(mailboxId);
    mboxDb.prepare("UPDATE v2_mailbox_envelopes SET expires_at = 1").run();
    mboxDb.prepare("UPDATE v2_mailbox_nonces SET expires_at = 1").run();
    mailboxDo.alarms.delete(mailboxId);
    await mailboxDo.get(mailboxId).alarm();
    assert.equal(mboxDb.prepare("SELECT COUNT(*) AS cnt FROM v2_mailbox_envelopes").all()[0].cnt, 0);
    assert.equal(mboxDb.prepare("SELECT COUNT(*) AS cnt FROM v2_mailbox_nonces").all()[0].cnt, 0);
    assert.equal(mailboxDo.alarms.has(mailboxId), false, "MailboxDO alarm() must not spin when empty");

    // Malformed %ZZ encoding on v2 mailbox & key-directory routes -> 400 invalid_path_encoding
    const badSyncPath = await syncRelay.fetch(
      new Request("https://sync.voyager-api.link/v2/mailboxes/%ZZ/envelopes", { method: "GET" }),
      syncEnv,
    );
    assert.equal(badSyncPath.status, 400);
    assert.equal((await badSyncPath.json()).error, "invalid_path_encoding");

    const kv = new MockKVNamespace();
    const keyEnv = {
      AURIS_KEYS_KV: kv,
      PREKEY_BUNDLE_DO: new MockDurableObjectNamespace(PrekeyBundleDO),
      WEBVH_REGISTRY_DO: new MockDurableObjectNamespace(WebVhRegistryDO),
      AURIS_API_SECRET: TEST_SECRET,
    };
    for (const [method, url] of [
      ["GET", "https://keys.voyager-api.link/v2/identity/webvh/%ZZ"],
      ["PUT", "https://keys.voyager-api.link/v2/prekeys/%ZZ"],
      ["POST", "https://keys.voyager-api.link/v2/prekeys/%ZZ/claim"],
    ]) {
      const r = await keyDirectory.fetch(new Request(url, { method }), keyEnv);
      assert.equal(r.status, 400);
      assert.equal((await r.json()).error, "invalid_path_encoding");
    }

    // 2. key-directory v2: history rewrite rejected, revoked DID blocks prekeys
    const scid = "scid_adv_revocation_01";
    const did = `did:webvh:${scid}:operator.voyager-api.link`;
    const didHash = await sha256HexTest(did);
    const k1 = await generateEd25519Identity();
    const webvhUrl = `https://keys.voyager-api.link/v2/identity/webvh/${scid}`;

    const v1 = await buildSignedWebVhEntry({
      scid,
      versionNumber: 1,
      previousVersionHash: null,
      versionTime: "2026-12-13T08:00:00Z",
      parameters: { scid, updateKeys: [k1.multibase] },
      state: { id: did },
      signer: k1,
    });
    assert.equal(
      (await keyDirectory.fetch(await signedRequest(webvhUrl, { method: "PUT", body: JSON.stringify(v1.entry), secret: TEST_SECRET }), keyEnv)).status,
      200,
    );

    // History rewrite (altered v1 + v2) -> 409 history_rewrite_rejected
    const v1Alt = await buildSignedWebVhEntry({
      scid,
      versionNumber: 1,
      previousVersionHash: null,
      versionTime: "2026-12-13T08:00:01Z",
      parameters: { scid, updateKeys: [k1.multibase] },
      state: { id: did, tampered: true },
      signer: k1,
    });
    const v2FromAlt = await buildSignedWebVhEntry({
      scid,
      versionNumber: 2,
      previousVersionHash: v1Alt.entryHash,
      versionTime: "2026-12-13T08:01:00Z",
      parameters: {},
      state: { id: did },
      signer: k1,
    });
    const rRewrite = await keyDirectory.fetch(
      await signedRequest(webvhUrl, {
        method: "PUT",
        body: `${JSON.stringify(v1Alt.entry)}\n${JSON.stringify(v2FromAlt.entry)}`,
        secret: TEST_SECRET,
      }),
      keyEnv,
    );
    assert.equal(rRewrite.status, 409);
    assert.equal((await rRewrite.json()).error, "history_rewrite_rejected");

    // Deactivate DID -> then prekey PUT and prekey CLAIM both fail closed with 409 did_deactivated
    const v2Deact = await buildSignedWebVhEntry({
      scid,
      versionNumber: 2,
      previousVersionHash: v1.entryHash,
      versionTime: "2026-12-13T08:02:00Z",
      parameters: { deactivated: true, updateKeys: [] },
      state: { id: did, deactivated: true },
      signer: k1,
    });
    assert.equal(
      (await keyDirectory.fetch(await signedRequest(webvhUrl, { method: "PUT", body: JSON.stringify(v2Deact.entry), secret: TEST_SECRET }), keyEnv)).status,
      200,
    );

    const rClaimRevoked = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/v2/prekeys/${didHash}/claim`, { method: "POST" }),
      keyEnv,
    );
    assert.equal(rClaimRevoked.status, 409);
    assert.equal((await rClaimRevoked.json()).error, "did_deactivated");

    const spkPubB64 = toBase64(crypto.getRandomValues(new Uint8Array(1184)));
    const spkSig = await signCanonicalEd25519(k1.privateKey, {
      did_hash: didHash,
      spk_id: "spk-rev",
      kem_alg: "ML-KEM-768+X25519",
      public_key_b64: spkPubB64,
    });
    const unsignedRevPrekey = {
      did,
      seq: 1,
      identity_key: k1.multibase,
      spk: { spk_id: "spk-rev", kem_alg: "ML-KEM-768+X25519", public_key_b64: spkPubB64, signature_b64: spkSig },
      opks: [],
    };
    const revPrekeyBody = {
      ...unsignedRevPrekey,
      aurisProof: {
        type: "Ed25519Signature2020",
        created: new Date().toISOString(),
        signatureBase64: await signCanonicalEd25519(k1.privateKey, unsignedRevPrekey),
      },
    };
    const rPutRevoked = await keyDirectory.fetch(
      await signedRequest(`https://keys.voyager-api.link/v2/prekeys/${didHash}`, {
        method: "PUT",
        body: JSON.stringify(revPrekeyBody),
        secret: TEST_SECRET,
      }),
      keyEnv,
    );
    assert.equal(rPutRevoked.status, 409);
    assert.equal((await rPutRevoked.json()).error, "did_deactivated");
  });

  await test("phase-4d (security review regressions #1-#9): P0 prekey binding, P1 revocation/squatting/rollback/DO-required, P2 hardening", async () => {
    async function makePrekeyPayload({ did, didHash, signer, spkId, opkIds = [], seq, created, expiresAt, rawIdentityKey }) {
      const spkPubB64 = toBase64(crypto.getRandomValues(new Uint8Array(1184)));
      const spkSign = {
        did_hash: didHash,
        spk_id: spkId,
        kem_alg: "ML-KEM-768+X25519",
        public_key_b64: spkPubB64,
        ...(expiresAt ? { expires_at: expiresAt } : {}),
      };
      const spkSig = await signCanonicalEd25519(signer.privateKey, spkSign);
      const unsigned = {
        ...(did !== undefined ? { did } : {}),
        ...(seq !== undefined ? { seq } : {}),
        identity_key: rawIdentityKey !== undefined ? rawIdentityKey : signer.multibase,
        spk: {
          spk_id: spkId,
          kem_alg: "ML-KEM-768+X25519",
          public_key_b64: spkPubB64,
          signature_b64: spkSig,
          ...(expiresAt ? { expires_at: expiresAt } : {}),
        },
        opks: opkIds.map((id) => ({
          opk_id: id,
          kem_alg: "ML-KEM-768+X25519",
          public_key_b64: toBase64(crypto.getRandomValues(new Uint8Array(1184))),
        })),
      };
      const proofMeta = { type: "Ed25519Signature2020", created: created || new Date().toISOString() };
      const sig = await signCanonicalEd25519(signer.privateKey, { ...unsigned, aurisProof: proofMeta });
      return { ...unsigned, aurisProof: { ...proofMeta, signatureBase64: sig } };
    }

    // --- Fix #5 (P1): Fail closed with 503 durable_object_required when DO bindings absent & no opt-in ---
    const kvOnlySyncEnv = { AURIS_SYNC_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };
    const rNoMboxDo = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        body: JSON.stringify({ put_mac_key: "p".repeat(32), pop_mac_key: "q".repeat(32) }),
        secret: TEST_SECRET,
      }),
      kvOnlySyncEnv,
    );
    assert.equal(rNoMboxDo.status, 503);
    assert.equal((await rNoMboxDo.json()).error, "durable_object_required");

    const kvOnlyKeyEnv = { AURIS_KEYS_KV: new MockKVNamespace(), AURIS_API_SECRET: TEST_SECRET };
    for (const [method, url] of [
      ["GET", "https://keys.voyager-api.link/v2/identity/webvh/scid_test_0000000001"],
      ["PUT", `https://keys.voyager-api.link/v2/prekeys/${"a".repeat(64)}`],
      ["POST", `https://keys.voyager-api.link/v2/prekeys/${"a".repeat(64)}/claim`],
    ]) {
      const r = await keyDirectory.fetch(new Request(url, { method }), kvOnlyKeyEnv);
      assert.equal(r.status, 503);
      assert.equal((await r.json()).error, "durable_object_required");
    }

    // --- Fix #3 (P1): Genesis squatting blocked without HMAC unless SCID is cryptographically self-certified; PRIMARY_DOMAIN enforced ---
    const webvhDo = new MockDurableObjectNamespace(WebVhRegistryDO);
    const prekeyDo = new MockDurableObjectNamespace(PrekeyBundleDO);
    const strictKeyEnv = {
      WEBVH_REGISTRY_DO: webvhDo,
      PREKEY_BUNDLE_DO: prekeyDo,
      AURIS_API_SECRET: TEST_SECRET,
      AURIS_PRIMARY_DOMAIN: "voyager-api.link",
    };
    const aliceKey = await generateEd25519Identity();
    const aliceVmKey = await generateEd25519Identity();
    const evilKey = await generateEd25519Identity();

    // Unauthenticated arbitrary SCID -> 401 unauthorized (blocks squatting!)
    const squatScid = "scid_squatter_0000000001";
    const squatDid = `did:webvh:${squatScid}:operator.voyager-api.link`;
    const squatV1 = await buildSignedWebVhEntry({
      scid: squatScid,
      versionNumber: 1,
      previousVersionHash: null,
      versionTime: "2026-12-13T09:00:00Z",
      parameters: { scid: squatScid, updateKeys: [evilKey.multibase] },
      state: { id: squatDid },
      signer: evilKey,
    });
    const rSquat = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/v2/identity/webvh/${squatScid}`, {
        method: "PUT",
        headers: { "Content-Type": "application/jsonl" },
        body: JSON.stringify(squatV1.entry),
      }),
      strictKeyEnv,
    );
    assert.equal(rSquat.status, 401);

    // Domain scoping enforcement: unauthorized domain evil.example -> 403 domain_not_authorized
    const badDomV1 = await buildSignedWebVhEntry({
      scid: squatScid,
      versionNumber: 1,
      previousVersionHash: null,
      versionTime: "2026-12-13T09:00:00Z",
      parameters: { scid: squatScid, updateKeys: [aliceKey.multibase] },
      state: { id: `did:webvh:${squatScid}:evil.example` },
      signer: aliceKey,
    });
    const rBadDom = await keyDirectory.fetch(
      await signedRequest(`https://keys.voyager-api.link/v2/identity/webvh/${squatScid}`, {
        method: "PUT",
        body: JSON.stringify(badDomV1.entry),
        secret: TEST_SECRET,
      }),
      strictKeyEnv,
    );
    assert.equal(rBadDom.status, 403);
    assert.equal((await rBadDom.json()).error, "domain_not_authorized");

    // Self-certifying SCID genesis (scid === computeWebVhGenesisScid) succeeds WITHOUT operator HMAC!
    const selfCertTime = "2026-12-13T09:00:00Z";
    const selfCertParamsTemplate = { scid: "{SCID}", updateKeys: [aliceKey.multibase] };
    const selfCertStateTemplate = {
      "@context": ["https://www.w3.org/ns/did/v1"],
      id: "did:webvh:{SCID}:alice.voyager-api.link",
      verificationMethod: [
        { id: "did:webvh:{SCID}:alice.voyager-api.link#ed25519-vm", type: "Multikey", publicKeyMultibase: aliceVmKey.multibase },
      ],
    };
    const selfCertScid = await computeWebVhGenesisScid({
      versionTime: selfCertTime,
      parameters: selfCertParamsTemplate,
      state: selfCertStateTemplate,
    });
    const aliceDid = `did:webvh:${selfCertScid}:alice.voyager-api.link`;
    const aliceDidHash = await sha256HexTest(aliceDid);
    const selfCertV1 = await buildSignedWebVhEntry({
      scid: selfCertScid,
      versionNumber: 1,
      previousVersionHash: null,
      versionTime: selfCertTime,
      parameters: { scid: selfCertScid, updateKeys: [aliceKey.multibase] },
      state: {
        "@context": ["https://www.w3.org/ns/did/v1"],
        id: aliceDid,
        verificationMethod: [
          { id: `${aliceDid}#ed25519-vm`, type: "Multikey", publicKeyMultibase: aliceVmKey.multibase },
        ],
      },
      signer: aliceKey,
    });
    const selfCertUrl = `https://keys.voyager-api.link/v2/identity/webvh/${selfCertScid}`;
    const rSelfCert = await keyDirectory.fetch(
      new Request(selfCertUrl, { method: "PUT", headers: { "Content-Type": "application/jsonl" }, body: JSON.stringify(selfCertV1.entry) }),
      strictKeyEnv,
    );
    assert.equal(rSelfCert.status, 200);

    // --- Fix #2 (P1) & Fix #6 (P2): Immutable state.id, deeply nested prefix caught (400), plaintext in prefix caught (400) ---
    const mutatedIdV2 = await buildSignedWebVhEntry({
      scid: selfCertScid,
      versionNumber: 2,
      previousVersionHash: selfCertV1.entryHash,
      versionTime: "2026-12-13T09:01:00Z",
      parameters: {},
      state: { id: `did:webvh:${selfCertScid}:other.voyager-api.link` },
      signer: aliceKey,
    });
    const rMutId = await keyDirectory.fetch(
      new Request(selfCertUrl, { method: "PUT", headers: { "Content-Type": "application/jsonl" }, body: JSON.stringify(mutatedIdV2.entry) }),
      strictKeyEnv,
    );
    assert.equal(rMutId.status, 400);
    assert.equal((await rMutId.json()).error, "did_state_id_immutable");

    // Nested plaintext hidden in prefix entry -> 400 plaintext_rejected
    const prefixPlaintext = { ...structuredClone(selfCertV1.entry), state: { ...selfCertV1.entry.state, nested: { plaintext: "leak" } } };
    const rPrefixPlain = await keyDirectory.fetch(
      new Request(selfCertUrl, {
        method: "PUT",
        headers: { "Content-Type": "application/jsonl" },
        body: `${JSON.stringify(prefixPlaintext)}\n${JSON.stringify(mutatedIdV2.entry)}`,
      }),
      strictKeyEnv,
    );
    assert.equal(rPrefixPlain.status, 400);
    assert.equal((await rPrefixPlain.json()).error, "plaintext_rejected");

    // Deeply nested (>32) prefix entry -> clean 400 (no 500 crash)
    let deep = {};
    let cur = deep;
    for (let i = 0; i < 40; i++) {
      cur.next = {};
      cur = cur.next;
    }
    const deepPrefix = { ...structuredClone(selfCertV1.entry), extra: deep };
    const rDeepPrefix = await keyDirectory.fetch(
      new Request(selfCertUrl, {
        method: "PUT",
        headers: { "Content-Type": "application/jsonl" },
        body: `${JSON.stringify(deepPrefix)}\n${JSON.stringify(mutatedIdV2.entry)}`,
      }),
      strictKeyEnv,
    );
    assert.equal(rDeepPrefix.status, 400);

    // Concurrent WebVhRegistryDO writes serialize cleanly (exactly one wins v2, other gets 409)
    const v2A = await buildSignedWebVhEntry({
      scid: selfCertScid,
      versionNumber: 2,
      previousVersionHash: selfCertV1.entryHash,
      versionTime: "2026-12-13T09:02:00Z",
      parameters: {},
      state: { ...selfCertV1.entry.state, tag: "A" },
      signer: aliceKey,
    });
    const v2B = await buildSignedWebVhEntry({
      scid: selfCertScid,
      versionNumber: 2,
      previousVersionHash: selfCertV1.entryHash,
      versionTime: "2026-12-13T09:02:01Z",
      parameters: {},
      state: { ...selfCertV1.entry.state, tag: "B" },
      signer: aliceKey,
    });
    const [resA, resB] = await Promise.all([
      keyDirectory.fetch(new Request(selfCertUrl, { method: "PUT", headers: { "Content-Type": "application/jsonl" }, body: JSON.stringify(v2A.entry) }), strictKeyEnv),
      keyDirectory.fetch(new Request(selfCertUrl, { method: "PUT", headers: { "Content-Type": "application/jsonl" }, body: JSON.stringify(v2B.entry) }), strictKeyEnv),
    ]);
    assert.deepEqual([resA.status, resB.status].sort((a, b) => a - b), [200, 409]);

    // --- Fix #1 (P0) & Fix #9 (P2): Prekey binding to did:webvh + unauth takeover blocked + JWK private "d" stripped ---
    const unanchoredDidHash = "c".repeat(64);
    const unauthBundle = await makePrekeyPayload({ did: null, didHash: unanchoredDidHash, signer: evilKey, spkId: "spk-u", seq: 1 });
    const rUnauthPrekey = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/v2/prekeys/${unanchoredDidHash}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(unauthBundle),
      }),
      strictKeyEnv,
    );
    assert.equal(rUnauthPrekey.status, 401, "Unauthenticated prekey first-write without did:webvh binding must fail");

    // Attacker with unlisted key CANNOT bind prekeys to Alice's did:webvh (even with operator HMAC!) -> 403 unauthorized_identity_key
    const evilForAlice = await makePrekeyPayload({ did: aliceDid, didHash: aliceDidHash, signer: evilKey, spkId: "spk-evil", seq: 1 });
    const rEvilForAlice = await keyDirectory.fetch(
      await signedRequest(`https://keys.voyager-api.link/v2/prekeys/${aliceDidHash}`, {
        method: "PUT",
        body: JSON.stringify(evilForAlice),
        secret: TEST_SECRET,
      }),
      strictKeyEnv,
    );
    assert.equal(rEvilForAlice.status, 403);
    assert.equal((await rEvilForAlice.json()).error, "unauthorized_identity_key");

    // Alice's verificationMethod Ed25519 key succeeds WITHOUT operator HMAC; accidental JWK "d" & extra fields are stripped!
    const jwkWithSecretD = {
      kty: "OKP",
      crv: "Ed25519",
      x: Buffer.from(aliceVmKey.rawPub).toString("base64url"),
      d: "ACCIDENTAL_PRIVATE_KEY_MATERIAL_MUST_BE_STRIPPED",
      extra_prop: "evil",
    };
    const aliceBundle1 = await makePrekeyPayload({
      did: aliceDid,
      didHash: aliceDidHash,
      signer: aliceVmKey,
      spkId: "spk-alice-1",
      opkIds: ["opk-a1", "opk-a2"],
      seq: 1,
      rawIdentityKey: jwkWithSecretD,
    });
    const rAlicePut1 = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/v2/prekeys/${aliceDidHash}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(aliceBundle1),
      }),
      strictKeyEnv,
    );
    assert.equal(rAlicePut1.status, 200);

    // Claim verifies stored identity_key is normalized strict 3-key public JWK (zero "d", zero extra_prop)
    const rAliceClaim1 = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/v2/prekeys/${aliceDidHash}/claim`, { method: "POST" }),
      strictKeyEnv,
    );
    assert.equal(rAliceClaim1.status, 200);
    const aliceClaim1 = await rAliceClaim1.json();
    assert.deepEqual(Object.keys(aliceClaim1.identity_key).sort(), ["crv", "kty", "x"]);
    assert.equal(aliceClaim1.identity_key.d, undefined);

    // --- Fix #4 (P1): SPK rollback/replay -> 409 replay_or_rollback & expired SPK -> 400 spk_expired ---
    const rReplaySameSeq = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/v2/prekeys/${aliceDidHash}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(aliceBundle1),
      }),
      strictKeyEnv,
    );
    assert.equal(rReplaySameSeq.status, 409);
    assert.equal((await rReplaySameSeq.json()).error, "replay_or_rollback");

    const expiredSpkBundle = await makePrekeyPayload({
      did: aliceDid,
      didHash: aliceDidHash,
      signer: aliceVmKey,
      spkId: "spk-exp",
      seq: 2,
      expiresAt: "2020-01-01T00:00:00Z",
    });
    const rExpSpk = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/v2/prekeys/${aliceDidHash}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(expiredSpkBundle),
      }),
      strictKeyEnv,
    );
    assert.equal(rExpSpk.status, 400);
    assert.equal((await rExpSpk.json()).error, "spk_expired");

    // Timestamp-only mode (no seq): tampering aurisProof.created fails signature (401); replaying same created returns 409
    const tsDidHash = "d".repeat(64);
    const tsNow1 = new Date(Date.now() - 2000).toISOString();
    const tsBundle1 = await makePrekeyPayload({ did: null, didHash: tsDidHash, signer: aliceKey, spkId: "spk-ts-1", created: tsNow1 });
    const rTs1 = await keyDirectory.fetch(
      await signedRequest(`https://keys.voyager-api.link/v2/prekeys/${tsDidHash}`, {
        method: "PUT",
        body: JSON.stringify(tsBundle1),
        secret: TEST_SECRET,
      }),
      strictKeyEnv,
    );
    assert.equal(rTs1.status, 200);
    const rTsReplay = await keyDirectory.fetch(
      await signedRequest(`https://keys.voyager-api.link/v2/prekeys/${tsDidHash}`, {
        method: "PUT",
        body: JSON.stringify(tsBundle1),
        secret: TEST_SECRET,
      }),
      strictKeyEnv,
    );
    assert.equal(rTsReplay.status, 409);
    assert.equal((await rTsReplay.json()).error, "replay_or_rollback");

    const tamperedCreated = structuredClone(tsBundle1);
    tamperedCreated.aurisProof.created = new Date().toISOString();
    const rTamperedTs = await keyDirectory.fetch(
      await signedRequest(`https://keys.voyager-api.link/v2/prekeys/${tsDidHash}`, {
        method: "PUT",
        body: JSON.stringify(tamperedCreated),
        secret: TEST_SECRET,
      }),
      strictKeyEnv,
    );
    assert.equal(rTamperedTs.status, 401);

    // --- Fix #2 (P1): Updating prekeys with did: null preserves existing bundle.did; DO-only deactivation still blocks claim! ---
    const nullDidUpdate = await makePrekeyPayload({
      did: null,
      didHash: aliceDidHash,
      signer: aliceVmKey,
      spkId: "spk-alice-2",
      seq: 2,
    });
    const rNullDidUpd = await keyDirectory.fetch(
      await signedRequest(`https://keys.voyager-api.link/v2/prekeys/${aliceDidHash}`, {
        method: "PUT",
        body: JSON.stringify(nullDidUpdate),
        secret: TEST_SECRET,
      }),
      strictKeyEnv,
    );
    assert.equal(rNullDidUpd.status, 200);
    assert.equal((await rNullDidUpd.json()).did, aliceDid, "bundle.did must NEVER be overwritten with null");

    // Deactivate Alice's DID in WebVhRegistryDO (no KV bound in strictKeyEnv!) -> claim MUST fail closed with 409 did_deactivated
    const latestAlice = await (await keyDirectory.fetch(new Request(selfCertUrl), strictKeyEnv)).json();
    const v3Deact = await buildSignedWebVhEntry({
      scid: selfCertScid,
      versionNumber: 3,
      previousVersionHash: latestAlice.entryHash,
      versionTime: "2026-12-13T09:05:00Z",
      parameters: { deactivated: true, updateKeys: [] },
      state: { id: aliceDid, deactivated: true },
      signer: aliceKey,
    });
    assert.equal(
      (await keyDirectory.fetch(new Request(selfCertUrl, { method: "PUT", headers: { "Content-Type": "application/jsonl" }, body: JSON.stringify(v3Deact.entry) }), strictKeyEnv)).status,
      200,
    );
    // Even if PrekeyBundleDO's revoked table were cleared, live WebVhRegistryDO check via preserved bundle.did STILL blocks claim!
    prekeyDo.getDb(aliceDidHash).prepare("DELETE FROM prekey_revoked_dids").run();
    const rClaimAfterDeact = await keyDirectory.fetch(
      new Request(`https://keys.voyager-api.link/v2/prekeys/${aliceDidHash}/claim`, { method: "POST" }),
      strictKeyEnv,
    );
    assert.equal(rClaimAfterDeact.status, 409);
    assert.equal((await rClaimAfterDeact.json()).error, "did_deactivated");

    // --- Fix #7 & #8 (P2): MailboxDO tsNum re-verification + T+605 nonce TTL + hashed static Bearer token check ---
    const mboxDo = new MockDurableObjectNamespace(MailboxDO);
    const staticTok = "super-secret-provisioning-token-v2";
    const mboxEnv = { MAILBOX_DO: mboxDo, AURIS_MAILBOX_PROVISIONING_TOKEN: staticTok };
    const mboxId = "e".repeat(64);
    const putK = "put-p2-test-" + "1".repeat(32);
    const popK = "pop-p2-test-" + "2".repeat(32);

    // Wrong-length and same-length invalid tokens rejected with 401; exact static token succeeds with 201
    for (const badTok of ["short", "x".repeat(staticTok.length), staticTok + "extra"]) {
      const rBad = await syncRelay.fetch(
        new Request("https://sync.voyager-api.link/v2/mailboxes/register", {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${badTok}` },
          body: JSON.stringify({ mailbox_id: mboxId, put_mac_key: putK, pop_mac_key: popK }),
        }),
        mboxEnv,
      );
      assert.equal(rBad.status, 401);
    }
    const rTokOk = await syncRelay.fetch(
      new Request("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${staticTok}` },
        body: JSON.stringify({ mailbox_id: mboxId, put_mac_key: putK, pop_mac_key: popK }),
      }),
      mboxEnv,
    );
    assert.equal(rTokOk.status, 201);

    // Future timestamp at +295s stores nonce expires_at >= tsNum + 305 (strictly > now + 600 - 1)
    const futureOffset = 295;
    const nowBefore = Math.floor(Date.now() / 1000);
    const futReq = await mailboxSignedRequest(`https://sync.voyager-api.link/v2/mailboxes/${mboxId}/envelopes`, {
      method: "POST",
      body: JSON.stringify(makeRelayEnvelopeV1()),
      macKey: putK,
      tsOffsetSec: futureOffset,
    });
    assert.equal((await syncRelay.fetch(futReq.request, mboxEnv)).status, 201);
    const nonceRow = mboxDo
      .getDb(mboxId)
      .prepare("SELECT expires_at FROM v2_mailbox_nonces WHERE nonce_key = ?")
      .all(`${mboxId}:${futReq.nonce}`)[0];
    assert.ok(nonceRow && Number(nonceRow.expires_at) >= nowBefore + futureOffset + 305, "Nonce TTL must cover tsNum + REPLAY_WINDOW_SEC + 5");

    // Direct stale tsNum check inside MailboxDO rejects with 401 stale_timestamp
    const staleTs = Math.floor(Date.now() / 1000) - 400;
    const bodyStr = JSON.stringify(makeRelayEnvelopeV1());
    const canonicalStale = `POST\n/v2/mailboxes/${mboxId}/envelopes\n${staleTs}\nnonce-stale-do-check-0001\n${await sha256HexTest(bodyStr)}`;
    const rStaleDo = await mboxDo.get(mboxId).fetch(
      new Request("https://sync.internal/v2/mailbox/enqueue", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mailboxId: mboxId,
          canonical: canonicalStale,
          providedHex: await hmacHex(putK, canonicalStale),
          nonce: "nonce-stale-do-check-0001",
          tsNum: staleTs,
          rawBody: bodyStr,
          ttlHeader: null,
        }),
      }),
    );
    assert.equal(rStaleDo.status, 401);
    assert.equal((await rStaleDo.json()).error, "stale_timestamp");
  });

  await test("phase-4e (sync-relay v2): RelayEnvelopeV1 wire_digest round-trip & strict validation + consolidated /v2/mailbox/register route", async () => {
    const mboxDo = new MockDurableObjectNamespace(MailboxDO);
    const env = { MAILBOX_DO: mboxDo, AURIS_API_SECRET: TEST_SECRET };
    const mailboxId = "b".repeat(64);
    const putKey = "put-wire-digest-" + "a".repeat(32);
    const popKey = "pop-wire-digest-" + "b".repeat(32);

    // 1. Canonical POST /v2/mailbox/register succeeds (201)
    const regCanonical = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/v2/mailbox/register", {
        method: "POST",
        body: JSON.stringify({
          mailbox_id: mailboxId,
          put_mac_key: putKey,
          pop_mac_key: popKey,
        }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(regCanonical.status, 201);
    const regJson = await regCanonical.json();
    assert.equal(regJson.mailbox_id, mailboxId);

    // 2. Compat alias POST /v2/mailboxes/register hits the same handler -> 409 mailbox_already_exists
    const regDupAlias = await syncRelay.fetch(
      await signedRequest("https://sync.voyager-api.link/v2/mailboxes/register", {
        method: "POST",
        body: JSON.stringify({
          mailbox_id: mailboxId,
          put_mac_key: putKey,
          pop_mac_key: popKey,
        }),
        secret: TEST_SECRET,
      }),
      env,
    );
    assert.equal(regDupAlias.status, 409);
    assert.equal((await regDupAlias.json()).error, "mailbox_already_exists");

    const baseUrl = `https://sync.voyager-api.link/v2/mailboxes/${mailboxId}/envelopes`;

    // 3. Valid lowercase 64-hex wire_digest succeeds (201) and round-trips verbatim on GET
    const validDigest = "0123456789abcdef".repeat(4);
    const validEnv = makeRelayEnvelopeV1({ wire_digest: validDigest });
    const postValid = await mailboxSignedRequest(baseUrl, {
      method: "POST",
      body: JSON.stringify(validEnv),
      macKey: putKey,
    });
    const rValid = await syncRelay.fetch(postValid.request, env);
    assert.equal(rValid.status, 201, "RelayEnvelopeV1 with valid lowercase 64-hex wire_digest must succeed");

    const getReq = await mailboxSignedRequest(baseUrl, { method: "GET", macKey: popKey });
    const rGet = await syncRelay.fetch(getReq.request, env);
    assert.equal(rGet.status, 200);
    const getJson = await rGet.json();
    assert.equal(getJson.count, 1);
    assert.equal(getJson.envelopes[0].envelope.wire_digest, validDigest);

    // 4. Invalid wire_digest values (uppercase hex, non-hex, wrong length, empty, non-string) -> 400 invalid_wire_digest
    for (const badDigest of [
      "0123456789ABCDEF".repeat(4), // uppercase hex rejected
      "g".repeat(64),               // non-hex rejected
      "a".repeat(63),               // too short
      "a".repeat(65),               // too long
      "",                           // empty string
      12345,                        // non-string
      null,                         // null
    ]) {
      const badReq = await mailboxSignedRequest(baseUrl, {
        method: "POST",
        body: JSON.stringify(makeRelayEnvelopeV1({ wire_digest: badDigest })),
        macKey: putKey,
      });
      const rBad = await syncRelay.fetch(badReq.request, env);
      assert.equal(rBad.status, 400, `invalid wire_digest (${JSON.stringify(badDigest)}) must fail with 400`);
      const badErr = await rBad.json();
      assert.equal(badErr.error, "invalid_wire_digest");
    }

    // 5. Unexpected extra field alongside valid wire_digest -> 400 disallowed_envelope_field
    const extraReq = await mailboxSignedRequest(baseUrl, {
      method: "POST",
      body: JSON.stringify({ ...makeRelayEnvelopeV1({ wire_digest: validDigest }), unexpected_meta: "nope" }),
      macKey: putKey,
    });
    const rExtra = await syncRelay.fetch(extraReq.request, env);
    assert.equal(rExtra.status, 400);
    const extraErr = await rExtra.json();
    assert.equal(extraErr.error, "disallowed_envelope_field");
    assert.equal(extraErr.field, "unexpected_meta");
  });

  await test("content-vault (BlobObjectV2): Ed25519 PoP v2, 512 KiB per-chunk R2, Merkle proof, VaultGrant 206, 0s revoke & sync_seq catalog", async () => {
    const mkaPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const devAPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const devBPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const mkaPkB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("raw", mkaPair.publicKey)));
    const devAPkB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("raw", devAPair.publicKey)));
    const devBPkB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("raw", devBPair.publicKey)));

    const vaultR2 = new MockR2Bucket();
    const env = {
      AURIS_OPERATOR_SLUG: "tony",
      AURIS_WORKER_NAME: "op-tony-content-vault",
      AURIS_VAULT_R2_PREFIX: "op_tony_001/",
      AURIS_MKA_ROOT_PK: mkaPkB64,
      AURIS_VAULT_GRANT_SECRET: "ephemeral-vault-grant-secret-for-unit-tests-2026",
      AURIS_VAULT_QUOTA_BYTES: String(2 * 1024 * 1024),
      CONTENT_VAULT_DO: null,
      CONTENT_VAULT_R2: vaultR2,
    };
    const vaultDo = new MockDurableObjectNamespace(ContentVaultDO, env);
    env.CONTENT_VAULT_DO = vaultDo;

    async function popRequest(urlStr, { method = "GET", body = null, deviceKid, privateKey, nonce } = {}) {
      const url = new URL(urlStr);
      const bodyBytes =
        body === null || body === undefined
          ? new Uint8Array(0)
          : typeof body === "string"
            ? new TextEncoder().encode(body)
            : body;
      const bodyHash = Buffer.from(await crypto.subtle.digest("SHA-256", bodyBytes)).toString("hex");
      const ts = String(Math.floor(Date.now() / 1000));
      const useNonce = nonce || `nonce_${nodeCrypto.randomBytes(12).toString("hex")}`;
      const canonical = `${ts}.${useNonce}.${method.toUpperCase()}.${url.host}${url.pathname}${url.search}.${bodyHash}`;
      const sig = new Uint8Array(
        await crypto.subtle.sign({ name: "Ed25519" }, privateKey, new TextEncoder().encode(canonical)),
      );
      const headers = {
        "X-Omarchy-Device-Kid": deviceKid,
        "X-Omarchy-Timestamp": ts,
        "X-Omarchy-Nonce": useNonce,
        "X-Omarchy-Signature": toBase64(sig),
      };
      if (typeof body === "string") headers["Content-Type"] = "application/json";
      return new Request(urlStr, {
        method,
        headers,
        body: method === "GET" || method === "HEAD" ? undefined : bodyBytes,
      });
    }

    // 0. Health & attestation + prefix escape guard
    const healthRes = await contentVault.fetch(new Request("https://vault.tony.op.voyager-api.link/health"), env);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.do_bound, true);
    assert.equal(healthJson.r2_bound, true);
    assert.equal(healthJson.prefix_isolated, true);
    assert.throws(() => buildScopedChunkR2Key("../evil/", "vb_0123456789", 0), /invalid_vault_r2_prefix/);

    // 1. MKA Root registers Device A & Device B; replay nonce rejected (409)
    const fixedNonce = "fixed_replay_nonce_1234567890";
    const regA = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/devices/register", {
      method: "POST",
      deviceKid: "mka-root",
      privateKey: mkaPair.privateKey,
      nonce: fixedNonce,
      body: JSON.stringify({ device_kid: "dev-omarchy-01", ed25519_pk_b64: devAPkB64 }),
    });
    assert.equal((await contentVault.fetch(regA, env)).status, 201);

    const regAReplay = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/devices/register", {
      method: "POST",
      deviceKid: "mka-root",
      privateKey: mkaPair.privateKey,
      nonce: fixedNonce,
      body: JSON.stringify({ device_kid: "dev-omarchy-01", ed25519_pk_b64: devAPkB64 }),
    });
    assert.equal((await contentVault.fetch(regAReplay, env)).status, 409, "Replayed PoP nonce must fail 409");

    const regB = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/devices/register", {
      method: "POST",
      deviceKid: "mka-root",
      privateKey: mkaPair.privateKey,
      body: JSON.stringify({ device_kid: "dev-macos-02", ed25519_pk_b64: devBPkB64 }),
    });
    assert.equal((await contentVault.fetch(regB, env)).status, 201);

    // 2. Multi-chunk 512 KiB bundle upload (3 chunks) + server Merkle root verification
    const chunk0 = nodeCrypto.randomBytes(512 * 1024 + 16);
    const chunk1 = nodeCrypto.randomBytes(512 * 1024 + 16);
    const chunk2 = nodeCrypto.randomBytes(12000 + 16);
    const chunks = [new Uint8Array(chunk0), new Uint8Array(chunk1), new Uint8Array(chunk2)];
    const leaves = [];
    for (let i = 0; i < chunks.length; i++) {
      leaves.push(await computeChunkLeafHashBytes(i, chunks[i]));
    }
    const merkleRoot = Buffer.from(await computeMerkleRootBytes(leaves)).toString("hex");
    const totalCipherBytes = chunks.reduce((s, c) => s + c.byteLength, 0);
    const bundleId = "vb_2026_stream_01";

    const initReq = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/bundles/init", {
      method: "POST",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
      body: JSON.stringify({
        bundle_id: bundleId,
        vault_scope: "op:tony_001",
        cipher_suite: "hkdf-sha256+aes-256-gcm-512k",
        chunk_size_bytes: 524288,
        total_chunks: 3,
        total_ciphertext_bytes: totalCipherBytes,
        ciphertext_merkle_sha256: merkleRoot,
        manifest_sha256: "a".repeat(64),
        acl_device_kids: ["dev-omarchy-01", "dev-macos-02"],
      }),
    });
    assert.equal((await contentVault.fetch(initReq, env)).status, 201);

    // Tampered chunk 1 upload causes complete -> 422 merkle_root_mismatch
    const tampered = new Uint8Array(chunks[1]);
    tampered[0] ^= 0xff;
    for (let i = 0; i < 3; i++) {
      const putReq = await popRequest(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/chunks/${i}`, {
        method: "PUT",
        deviceKid: "dev-omarchy-01",
        privateKey: devAPair.privateKey,
        body: i === 1 ? tampered : chunks[i],
      });
      assert.equal((await contentVault.fetch(putReq, env)).status, 200);
    }
    // Verify R2 keys are tenant-prefixed per-chunk objects
    assert.equal(vaultR2.has("op_tony_001/vb_2026_stream_01/chunks/00000000"), true);
    assert.equal(vaultR2.has("op_tony_001/vb_2026_stream_01/chunks/00000002"), true);

    const badComplete = await popRequest(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/complete`, {
      method: "POST",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
    });
    const badCompleteRes = await contentVault.fetch(badComplete, env);
    assert.equal(badCompleteRes.status, 422);
    assert.equal((await badCompleteRes.json()).error, "merkle_root_mismatch");

    // Re-upload real chunk 1 & complete -> 200 ready
    const fixChunk1 = await popRequest(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/chunks/1`, {
      method: "PUT",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
      body: chunks[1],
    });
    assert.equal((await contentVault.fetch(fixChunk1, env)).status, 200);
    const okComplete = await popRequest(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/complete`, {
      method: "POST",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
    });
    assert.equal((await contentVault.fetch(okComplete, env)).status, 200);

    // 3. Device B mints VaultGrant, verifies O(log N) Merkle proof, fetches HTTP 206 with exact Content-Range
    const grantReq = await popRequest(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/grants`, {
      method: "POST",
      deviceKid: "dev-macos-02",
      privateKey: devBPair.privateKey,
      body: JSON.stringify({ ttl_sec: 120 }),
    });
    const grantRes = await contentVault.fetch(grantReq, env);
    assert.equal(grantRes.status, 200);
    const grantJson = await grantRes.json();
    assert.equal(grantJson.auth_scheme, "VaultGrant");

    // ?grant= query param is hard-rejected (400 query_grant_forbidden)
    const badQueryRes = await contentVault.fetch(
      new Request(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/chunks/2?grant=${grantJson.grant_token}`),
      env,
    );
    assert.equal(badQueryRes.status, 400);
    assert.equal((await badQueryRes.json()).error, "query_grant_forbidden");

    // Merkle inclusion proof verification for chunk 2
    const proofRes = await contentVault.fetch(
      new Request(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/merkle-proof?chunk=2`, {
        headers: { Authorization: `VaultGrant ${grantJson.grant_token}` },
      }),
      env,
    );
    assert.equal(proofRes.status, 200);
    const proofJson = await proofRes.json();
    assert.equal(proofJson.root_sha256, merkleRoot);
    assert.equal(await verifyMerkleProof(proofJson), true);

    // HTTP 206 Partial Content returns exact Content-Range + exact slice bytes
    const rangeRes = await contentVault.fetch(
      new Request(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/chunks/2`, {
        headers: {
          Authorization: `VaultGrant ${grantJson.grant_token}`,
          Range: "bytes=100-355",
        },
      }),
      env,
    );
    assert.equal(rangeRes.status, 206);
    assert.equal(rangeRes.headers.get("Content-Range"), `bytes 100-355/${chunks[2].byteLength}`);
    assert.equal(rangeRes.headers.get("Content-Length"), "256");
    const sliced = new Uint8Array(await rangeRes.arrayBuffer());
    assert.deepEqual(sliced, chunks[2].subarray(100, 356));

    // 4. 0s ACL Revocation immediately blocks existing VaultGrant (403 acl_revoked)
    const revokeAclReq = await popRequest(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/acl/revoke`, {
      method: "POST",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
      body: JSON.stringify({ device_kids: ["dev-macos-02"] }),
    });
    assert.equal((await contentVault.fetch(revokeAclReq, env)).status, 200);

    const postRevokeRes = await contentVault.fetch(
      new Request(`https://vault.tony.op.voyager-api.link/v1/vault/bundles/${bundleId}/chunks/2`, {
        headers: { Authorization: `VaultGrant ${grantJson.grant_token}` },
      }),
      env,
    );
    assert.equal(postRevokeRes.status, 403);
    assert.equal((await postRevokeRes.json()).error, "acl_revoked");

    // 5. Monotonic sync_seq padded encrypted catalog + plaintext rejection + sticky tombstones
    const pad1k = toBase64(nodeCrypto.randomBytes(1024));
    const nonce12 = toBase64(nodeCrypto.randomBytes(12));
    const tag16 = toBase64(nodeCrypto.randomBytes(16));

    const badPlainCat = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/catalog/items/item_01", {
      method: "PUT",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
      body: JSON.stringify({
        schema: "omarchy.vault-catalog-envelope/v1",
        v: 1,
        key_epoch: 1,
        nonce_b64: nonce12,
        ciphertext_b64: pad1k,
        tag_b64: tag16,
        title: "LEAKED_PLAINTEXT",
      }),
    });
    assert.equal((await contentVault.fetch(badPlainCat, env)).status, 400);

    const putCat1 = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/catalog/items/item_01", {
      method: "PUT",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
      body: JSON.stringify({
        schema: "omarchy.vault-catalog-envelope/v1",
        v: 1,
        key_epoch: 1,
        nonce_b64: nonce12,
        ciphertext_b64: pad1k,
        tag_b64: tag16,
        deleted: false,
      }),
    });
    const rCat1 = await contentVault.fetch(putCat1, env);
    assert.equal(rCat1.status, 200);
    assert.equal((await rCat1.json()).sync_seq, 1);

    // Delete item_01 -> tombstone at seq 2; resurrect attempt -> 409 tombstone_sticky
    const delCat1 = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/catalog/items/item_01", {
      method: "PUT",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
      body: JSON.stringify({
        schema: "omarchy.vault-catalog-envelope/v1",
        v: 1,
        key_epoch: 1,
        nonce_b64: nonce12,
        ciphertext_b64: pad1k,
        tag_b64: tag16,
        deleted: true,
      }),
    });
    assert.equal((await contentVault.fetch(delCat1, env)).status, 200);

    const resCat1 = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/catalog/items/item_01", {
      method: "PUT",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
      body: JSON.stringify({
        schema: "omarchy.vault-catalog-envelope/v1",
        v: 1,
        key_epoch: 1,
        nonce_b64: nonce12,
        ciphertext_b64: pad1k,
        tag_b64: tag16,
        deleted: false,
      }),
    });
    assert.equal((await contentVault.fetch(resCat1, env)).status, 409);

    const deltasReq = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/catalog/deltas?since_seq=0", {
      method: "GET",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
    });
    const deltasJson = await (await contentVault.fetch(deltasReq, env)).json();
    assert.equal(deltasJson.current_seq, 2);
    assert.equal(deltasJson.items.length, 1);
    assert.notEqual(deltasJson.items[0].deleted_at, null);

    // 6. Export snapshot (MKA admin only)
    const expReq = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/export", {
      method: "GET",
      deviceKid: "mka-root",
      privateKey: mkaPair.privateKey,
    });
    const expJson = await (await contentVault.fetch(expReq, env)).json();
    assert.equal(expJson.schema, "omarchy.content-vault-export/v1");
    assert.equal(expJson.bundles.length, 1);
    assert.equal(expJson.catalog.length, 1);

    // 7. Quota enforcement (507) + 0s device revocation
    const overQuota = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/bundles/init", {
      method: "POST",
      deviceKid: "dev-omarchy-01",
      privateKey: devAPair.privateKey,
      body: JSON.stringify({
        bundle_id: "vb_over_quota_01",
        vault_scope: "op:tony_001",
        cipher_suite: "hkdf-sha256+aes-256-gcm-512k",
        chunk_size_bytes: 524288,
        total_chunks: 10,
        total_ciphertext_bytes: 5 * 1024 * 1024,
        ciphertext_merkle_sha256: "b".repeat(64),
        manifest_sha256: "c".repeat(64),
      }),
    });
    assert.equal((await contentVault.fetch(overQuota, env)).status, 507);

    const revokeDevB = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/devices/dev-macos-02/revoke", {
      method: "POST",
      deviceKid: "mka-root",
      privateKey: mkaPair.privateKey,
    });
    assert.equal((await contentVault.fetch(revokeDevB, env)).status, 200);

    const revokedPop = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/devices", {
      method: "GET",
      deviceKid: "dev-macos-02",
      privateKey: devBPair.privateKey,
    });
    assert.equal((await contentVault.fetch(revokedPop, env)).status, 403);
  });

  await test("content-vault: Merkle odd-tail width equivocation and HTTP 416 range rejection", async () => {
    const leaves = [];
    for (let i = 0; i < 4; i++) {
      leaves.push(await computeChunkLeafHashBytes(i, new Uint8Array([i, i + 1, i + 2, i + 3])));
    }
    const packed = new Uint8Array(4 * 32);
    leaves.forEach((leaf, idx) => packed.set(leaf, idx * 32));
    const validProof = await buildMerkleProof(packed, 4, 2);
    assert.equal(await verifyMerkleProof(validProof), true);
    assert.equal(await verifyMerkleProof({ ...validProof, total_chunks: 3 }), false);

    const mkaPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const devPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const mkaPkB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("raw", mkaPair.publicKey)));
    const devPkB64 = toBase64(new Uint8Array(await crypto.subtle.exportKey("raw", devPair.publicKey)));
    const vaultR2 = new MockR2Bucket();
    const env = {
      AURIS_OPERATOR_SLUG: "tony",
      AURIS_WORKER_NAME: "op-tony-content-vault",
      AURIS_VAULT_R2_PREFIX: "op_tony_001/",
      AURIS_MKA_ROOT_PK: mkaPkB64,
      AURIS_VAULT_GRANT_SECRET: "ephemeral-vault-grant-secret-for-unit-tests-2026",
      AURIS_VAULT_QUOTA_BYTES: String(2 * 1024 * 1024),
      CONTENT_VAULT_DO: null,
      CONTENT_VAULT_R2: vaultR2,
    };
    env.CONTENT_VAULT_DO = new MockDurableObjectNamespace(ContentVaultDO, env);

    async function popRequest(urlStr, { method = "GET", body = null, deviceKid, privateKey, nonce } = {}) {
      const url = new URL(urlStr);
      const bodyBytes =
        body === null || body === undefined
          ? new Uint8Array(0)
          : typeof body === "string"
            ? new TextEncoder().encode(body)
            : body;
      const bodyHash = Buffer.from(await crypto.subtle.digest("SHA-256", bodyBytes)).toString("hex");
      const ts = String(Math.floor(Date.now() / 1000));
      const usedNonce = nonce || nodeCrypto.randomBytes(12).toString("hex");
      const transcript = `${ts}.${usedNonce}.${method.toUpperCase()}.${url.host}${url.pathname}${url.search}.${bodyHash}`;
      const sigBuf = await crypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(transcript));
      return new Request(urlStr, {
        method,
        headers: {
          "Content-Type": bodyBytes.length > 0 && typeof body === "string" ? "application/json" : "application/octet-stream",
          "X-Omarchy-Device-Kid": deviceKid,
          "X-Omarchy-Timestamp": ts,
          "X-Omarchy-Nonce": usedNonce,
          "X-Omarchy-Signature": toBase64(new Uint8Array(sigBuf)),
        },
        body: method === "GET" || method === "HEAD" ? undefined : bodyBytes,
      });
    }

    const regReq = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/devices/register", {
      method: "POST",
      deviceKid: "mka-root",
      privateKey: mkaPair.privateKey,
      body: JSON.stringify({ device_kid: "dev-range-01", ed25519_pk_b64: devPkB64, label: "range" }),
    });
    assert.equal((await contentVault.fetch(regReq, env)).status, 201);

    const chunk0 = new Uint8Array(64).fill(0x41);
    const merkle0 = Buffer.from(await computeMerkleRootBytes([await computeChunkLeafHashBytes(0, chunk0)])).toString("hex");
    const initReq = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/bundles/init", {
      method: "POST",
      deviceKid: "dev-range-01",
      privateKey: devPair.privateKey,
      body: JSON.stringify({
        bundle_id: "vb_range_test_01",
        vault_scope: "op:tony_001",
        cipher_suite: "hkdf-sha256+aes-256-gcm-512k",
        chunk_size_bytes: 65536,
        total_chunks: 1,
        total_ciphertext_bytes: chunk0.byteLength,
        ciphertext_merkle_sha256: merkle0,
        manifest_sha256: "d".repeat(64),
      }),
    });
    assert.equal((await contentVault.fetch(initReq, env)).status, 201);

    const putChunkReq = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/bundles/vb_range_test_01/chunks/0", {
      method: "PUT",
      deviceKid: "dev-range-01",
      privateKey: devPair.privateKey,
      body: chunk0,
    });
    assert.equal((await contentVault.fetch(putChunkReq, env)).status, 200);

    const completeReq = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/bundles/vb_range_test_01/complete", {
      method: "POST",
      deviceKid: "dev-range-01",
      privateKey: devPair.privateKey,
      body: "{}",
    });
    assert.equal((await contentVault.fetch(completeReq, env)).status, 200);

    const grantReq = await popRequest("https://vault.tony.op.voyager-api.link/v1/vault/bundles/vb_range_test_01/grants", {
      method: "POST",
      deviceKid: "dev-range-01",
      privateKey: devPair.privateKey,
      body: JSON.stringify({ ttl_sec: 120 }),
    });
    const grantRes = await contentVault.fetch(grantReq, env);
    assert.equal(grantRes.status, 200);
    const { grant_token: grantToken } = await grantRes.json();

    const unsatRange = await contentVault.fetch(
      new Request("https://vault.tony.op.voyager-api.link/v1/vault/bundles/vb_range_test_01/chunks/0", {
        method: "GET",
        headers: {
          Authorization: `VaultGrant ${grantToken}`,
          Range: "bytes=999-1200",
        },
      }),
      env,
    );
    assert.equal(unsatRange.status, 416);
    assert.equal(unsatRange.headers.get("Content-Range"), "bytes */64");
  });
}

const isDirectMain =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectMain) {
  await executeWorkerSuite("Running Auris Voyager Open Edge Workers test suite (5 MIT Workers)...", runOpenWorkerTests);
}
