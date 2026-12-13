// Auris Voyager Suite — Zero-Knowledge Cloudflare Email Ingress & Durable Edge Holding Worker
// Single self-contained zero-dependency ESM module (inlined via ?raw for Cloudflare WfP upload).
//
// Horizon #2 — Durable Zero-Knowledge Edge Holding:
//   - Immediate in-RAM FIPS-203 ML-KEM-768 (+ optional X25519 hybrid) HKDF-SHA256 + AES-256-GCM sealing
//     (`voyager.ingress.sealed.v1`) before ANY payload touches Durable Object SQLite or R2 cold storage.
//   - Zero-eviction `IngressSpoolDO` (SQLite) + `INGRESS_COLD_R2` encrypted cold holding (up to 10 MiB).
//   - Hard guard refusing any unsealed write to R2.
//   - Two-phase crash-safe `POST /drain` (lease) -> `POST /ack` (purge from DO + R2).
//   - Honest cryptographic attestation at `/.well-known/voyager-attestation.json`.

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: false });

const MAX_RAW_EMAIL_BYTES = 262144; // 256 KiB cap when R2/sealing unavailable
const MAX_RAW_EMAIL_BYTES_COLD = 10 * 1024 * 1024; // 10 MiB cap when sealed + R2 cold holding bound
const MAX_BODY_TEXT_CHARS = 65536; // 64 KiB cap when R2/sealing unavailable
const MAX_HEADER_CHARS = 1024;
const MAX_AUTH_RESULTS_CHARS = 2048;
const MAX_ACK_BODY_BYTES = 65536; // 64 KiB cap on POST /ack body
const DEFAULT_SPOOL_TTL_SEC = 14 * 86400; // 14-day advisory metadata / hot-to-cold tiering age
const HOT_TO_COLD_AGE_SEC = 14 * 86400; // Spill hot sealed DO rows to R2 after 14 days (never delete)
const HOT_INLINE_THRESHOLD_BYTES = 65536; // > 64 KiB sealed payloads write directly to INGRESS_COLD_R2
const MAX_HOT_DO_ITEMS = 500; // Spill oldest sealed DO rows to R2 above 500 (never evict/delete)
const SPOOL_SPILL_BATCH_LIMIT = 20; // Bound synchronous spillover per POST /spool call
const ALARM_SPILL_BATCH_LIMIT = 50; // Bound spillover per DO alarm() invocation
const ALARM_RETRY_BACKOFF_MS = 300_000; // 5-minute backoff when overdue/overflow rows remain
const MAX_DRAIN_RESPONSE_BYTES = 16 * 1024 * 1024; // 16 MiB response cap per POST /drain (always >= 1 item)
const DEFAULT_LEASE_TTL_SEC = 300;
const MIN_LEASE_TTL_SEC = 30;
const MAX_LEASE_TTL_SEC = 900;
const ACK_R2_DELETE_LEASE_EXTEND_SEC = 60;
const MAX_WS_CONNECTIONS = 16;

const SPOOL_KEY_RE = /^[A-Za-z0-9:._-]{1,256}$/;
const R2_COLD_KEY_RE = /^cold\/[a-z0-9._-]+\/[A-Za-z0-9:._-]+\.sealed\.json$/;

// Exact 22-byte ASN.1 SPKI prefix for NIST FIPS-203 ML-KEM-768 (OID 2.16.840.1.101.3.4.4.2)
const MLKEM768_SPKI_PREFIX = new Uint8Array([
  0x30, 0x82, 0x04, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
  0x01, 0x65, 0x03, 0x04, 0x04, 0x02, 0x03, 0x82, 0x04, 0xa1, 0x00,
]);
const MLKEM768_EK_BYTES = 1184;
const MLKEM768_SPKI_BYTES = 1206;
const MLKEM768_CT_BYTES = 1088;

// Exact 12-byte ASN.1 SPKI prefix for RFC 8410 X25519 (OID 1.3.101.110)
const X25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
]);

// ============================================================================
// Pure-JS FIPS-202 Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
// ============================================================================

const MASK64 = 0xffffffffffffffffn;

const KECCAK_RC = (() => {
  const rc = new BigUint64Array(24);
  let r = 1;
  for (let round = 0; round < 24; round++) {
    let c = 0n;
    for (let j = 0; j < 7; j++) {
      const bitPos = (1 << j) - 1;
      if (r & 1) {
        c |= 1n << BigInt(bitPos);
      }
      r = ((r << 1) ^ ((r & 0x80) ? 0x71 : 0)) & 0xff;
    }
    rc[round] = c;
  }
  return rc;
})();

function rotl64(x, n) {
  if (n === 0n) return x;
  return ((x << n) | (x >> (64n - n))) & MASK64;
}

function keccakF1600(state) {
  const c = new BigUint64Array(5);
  const d = new BigUint64Array(5);
  const b = new BigUint64Array(5);

  for (let round = 0; round < 24; round++) {
    // Theta
    for (let x = 0; x < 5; x++) {
      c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5] ^ rotl64(c[(x + 1) % 5], 1n);
    }
    for (let i = 0; i < 25; i++) {
      state[i] ^= d[i % 5];
    }

    // Rho & Pi
    let x = 1;
    let y = 0;
    let current = state[1];
    for (let t = 0; t < 24; t++) {
      const rot = BigInt((((t + 1) * (t + 2)) >> 1) & 63);
      const nx = y;
      const ny = (2 * x + 3 * y) % 5;
      const idx = nx + 5 * ny;
      const temp = state[idx];
      state[idx] = rotl64(current, rot);
      current = temp;
      x = nx;
      y = ny;
    }

    // Chi
    for (let row = 0; row < 25; row += 5) {
      b[0] = state[row];
      b[1] = state[row + 1];
      b[2] = state[row + 2];
      b[3] = state[row + 3];
      b[4] = state[row + 4];
      for (let i = 0; i < 5; i++) {
        state[row + i] = b[i] ^ ((~b[(i + 1) % 5] & MASK64) & b[(i + 2) % 5]);
      }
    }

    // Iota
    state[0] ^= KECCAK_RC[round];
  }
}

class KeccakSponge {
  constructor(rateBytes, domainSep) {
    this.rate = rateBytes;
    this.domainSep = domainSep;
    this.state = new BigUint64Array(25);
    this.buf = new Uint8Array(200);
    this.pos = 0;
    this.squeezing = false;
  }

  _xorBlockToState() {
    const lanes = this.rate >> 3;
    for (let i = 0; i < lanes; i++) {
      const off = i << 3;
      const lane =
        BigInt(this.buf[off]) |
        (BigInt(this.buf[off + 1]) << 8n) |
        (BigInt(this.buf[off + 2]) << 16n) |
        (BigInt(this.buf[off + 3]) << 24n) |
        (BigInt(this.buf[off + 4]) << 32n) |
        (BigInt(this.buf[off + 5]) << 40n) |
        (BigInt(this.buf[off + 6]) << 48n) |
        (BigInt(this.buf[off + 7]) << 56n);
      this.state[i] ^= lane;
    }
    this.buf.fill(0, 0, this.rate);
  }

  _extractBlockFromState() {
    const lanes = this.rate >> 3;
    for (let i = 0; i < lanes; i++) {
      let lane = this.state[i];
      const off = i << 3;
      this.buf[off] = Number(lane & 0xffn);
      this.buf[off + 1] = Number((lane >> 8n) & 0xffn);
      this.buf[off + 2] = Number((lane >> 16n) & 0xffn);
      this.buf[off + 3] = Number((lane >> 24n) & 0xffn);
      this.buf[off + 4] = Number((lane >> 32n) & 0xffn);
      this.buf[off + 5] = Number((lane >> 40n) & 0xffn);
      this.buf[off + 6] = Number((lane >> 48n) & 0xffn);
      this.buf[off + 7] = Number((lane >> 56n) & 0xffn);
    }
  }

  absorb(bytes) {
    let off = 0;
    while (off < bytes.length) {
      const take = Math.min(this.rate - this.pos, bytes.length - off);
      for (let i = 0; i < take; i++) {
        this.buf[this.pos + i] ^= bytes[off + i];
      }
      this.pos += take;
      off += take;
      if (this.pos === this.rate) {
        this._xorBlockToState();
        keccakF1600(this.state);
        this.pos = 0;
      }
    }
    return this;
  }

  _finalizeAbsorb() {
    if (this.squeezing) return;
    this.buf[this.pos] ^= this.domainSep;
    this.buf[this.rate - 1] ^= 0x80;
    this._xorBlockToState();
    keccakF1600(this.state);
    this._extractBlockFromState();
    this.pos = 0;
    this.squeezing = true;
  }

  squeeze(outLen) {
    this._finalizeAbsorb();
    const out = new Uint8Array(outLen);
    let off = 0;
    while (off < outLen) {
      if (this.pos === this.rate) {
        keccakF1600(this.state);
        this._extractBlockFromState();
        this.pos = 0;
      }
      const take = Math.min(this.rate - this.pos, outLen - off);
      out.set(this.buf.subarray(this.pos, this.pos + take), off);
      this.pos += take;
      off += take;
    }
    return out;
  }
}

function sha3_256(bytes) {
  return new KeccakSponge(136, 0x06).absorb(bytes).squeeze(32);
}

function sha3_512(bytes) {
  return new KeccakSponge(72, 0x06).absorb(bytes).squeeze(64);
}

function shake128Xof(bytes) {
  return new KeccakSponge(168, 0x1f).absorb(bytes);
}

function shake256(bytes, outLen) {
  return new KeccakSponge(136, 0x1f).absorb(bytes).squeeze(outLen);
}

// ============================================================================
// Pure-JS NIST FIPS-203 ML-KEM-768 Encapsulation (k=3, n=256, q=3329)
// ============================================================================

const MLKEM_Q = 3329;
const MLKEM_K = 3;
const MLKEM_N = 256;
const MLKEM_INV_128 = 3303; // 128^-1 mod 3329

function modPow(base, exp, mod) {
  let result = 1;
  let b = base % mod;
  let e = exp;
  while (e > 0) {
    if (e & 1) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1;
  }
  return result;
}

function bitRev7(x) {
  let r = 0;
  for (let i = 0; i < 7; i++) {
    r = (r << 1) | ((x >> i) & 1);
  }
  return r;
}

const MLKEM_ZETAS = (() => {
  const z = new Int32Array(128);
  for (let i = 0; i < 128; i++) {
    z[i] = modPow(17, bitRev7(i), MLKEM_Q);
  }
  return z;
})();

const MLKEM_BASEMUL_ZETAS = (() => {
  const z = new Int32Array(128);
  for (let i = 0; i < 128; i++) {
    z[i] = modPow(17, 2 * bitRev7(i) + 1, MLKEM_Q);
  }
  return z;
})();

function mlkemNtt(f) {
  const fHat = Int32Array.from(f);
  let i = 1;
  for (let len = 128; len >= 2; len >>= 1) {
    for (let start = 0; start < 256; start += len << 1) {
      const zeta = MLKEM_ZETAS[i++];
      for (let j = start; j < start + len; j++) {
        const t = (zeta * fHat[j + len]) % MLKEM_Q;
        let diff = fHat[j] - t;
        if (diff < 0) diff += MLKEM_Q;
        let sum = fHat[j] + t;
        if (sum >= MLKEM_Q) sum -= MLKEM_Q;
        fHat[j + len] = diff;
        fHat[j] = sum;
      }
    }
  }
  return fHat;
}

function mlkemInvNtt(fHat) {
  const f = Int32Array.from(fHat);
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < 256; start += len << 1) {
      const zeta = MLKEM_ZETAS[i--];
      for (let j = start; j < start + len; j++) {
        const t = f[j];
        let sum = t + f[j + len];
        if (sum >= MLKEM_Q) sum -= MLKEM_Q;
        let diff = f[j + len] - t;
        if (diff < 0) diff += MLKEM_Q;
        f[j] = sum;
        f[j + len] = (zeta * diff) % MLKEM_Q;
      }
    }
  }
  for (let j = 0; j < 256; j++) {
    f[j] = (f[j] * MLKEM_INV_128) % MLKEM_Q;
  }
  return f;
}

function mlkemMultiplyNttsAccum(acc, aHat, bHat) {
  for (let i = 0; i < 128; i++) {
    const idx = i << 1;
    const a0 = aHat[idx];
    const a1 = aHat[idx + 1];
    const b0 = bHat[idx];
    const b1 = bHat[idx + 1];
    const gamma = MLKEM_BASEMUL_ZETAS[i];
    const c0 = (a0 * b0 + ((a1 * b1) % MLKEM_Q) * gamma) % MLKEM_Q;
    const c1 = (a0 * b1 + a1 * b0) % MLKEM_Q;
    acc[idx] = (acc[idx] + c0) % MLKEM_Q;
    acc[idx + 1] = (acc[idx + 1] + c1) % MLKEM_Q;
  }
}

function mlkemSampleNtt(rho, byte0, byte1) {
  const seed = new Uint8Array(34);
  seed.set(rho, 0);
  seed[32] = byte0;
  seed[33] = byte1;
  const xof = shake128Xof(seed);
  const aHat = new Int32Array(MLKEM_N);
  let j = 0;
  while (j < MLKEM_N) {
    const block = xof.squeeze(168);
    for (let pos = 0; pos < 168 && j < MLKEM_N; pos += 3) {
      const b0 = block[pos];
      const b1 = block[pos + 1];
      const b2 = block[pos + 2];
      const d1 = b0 | ((b1 & 0x0f) << 8);
      const d2 = (b1 >> 4) | (b2 << 4);
      if (d1 < MLKEM_Q) {
        aHat[j++] = d1;
      }
      if (d2 < MLKEM_Q && j < MLKEM_N) {
        aHat[j++] = d2;
      }
    }
  }
  return aHat;
}

function mlkemSamplePolyCbd2(seed32, nonceByte) {
  const prfInput = new Uint8Array(33);
  let bytes = null;
  try {
    prfInput.set(seed32, 0);
    prfInput[32] = nonceByte;
    bytes = shake256(prfInput, 128); // 64 * eta (eta=2)
    const f = new Int32Array(MLKEM_N);
    for (let i = 0; i < 128; i++) {
      const b = bytes[i];
      const x0 = (b & 1) + ((b >> 1) & 1);
      const y0 = ((b >> 2) & 1) + ((b >> 3) & 1);
      const x1 = ((b >> 4) & 1) + ((b >> 5) & 1);
      const y1 = ((b >> 6) & 1) + ((b >> 7) & 1);
      f[i << 1] = (x0 - y0 + MLKEM_Q) % MLKEM_Q;
      f[(i << 1) + 1] = (x1 - y1 + MLKEM_Q) % MLKEM_Q;
    }
    return f;
  } finally {
    prfInput.fill(0);
    if (bytes) bytes.fill(0);
  }
}

function mlkemDecodePoly12Checked(bytes, offset) {
  const poly = new Int32Array(MLKEM_N);
  for (let i = 0; i < 128; i++) {
    const b0 = bytes[offset + 3 * i];
    const b1 = bytes[offset + 3 * i + 1];
    const b2 = bytes[offset + 3 * i + 2];
    const c0 = b0 | ((b1 & 0x0f) << 8);
    const c1 = (b1 >> 4) | (b2 << 4);
    if (c0 >= MLKEM_Q || c1 >= MLKEM_Q) {
      return null;
    }
    poly[i << 1] = c0;
    poly[(i << 1) + 1] = c1;
  }
  return poly;
}

function mlkemCompress10(x) {
  return Math.floor(((x << 10) + 1664) / MLKEM_Q) & 0x3ff;
}

function mlkemCompress4(x) {
  return Math.floor(((x << 4) + 1664) / MLKEM_Q) & 0x0f;
}

function mlkemEncodeU10(uVec, out, outOffset) {
  let off = outOffset;
  for (let p = 0; p < MLKEM_K; p++) {
    const poly = uVec[p];
    for (let i = 0; i < 64; i++) {
      const idx = i << 2;
      const c0 = mlkemCompress10(poly[idx]);
      const c1 = mlkemCompress10(poly[idx + 1]);
      const c2 = mlkemCompress10(poly[idx + 2]);
      const c3 = mlkemCompress10(poly[idx + 3]);
      out[off++] = c0 & 0xff;
      out[off++] = ((c0 >> 8) & 0x03) | ((c1 & 0x3f) << 2);
      out[off++] = ((c1 >> 6) & 0x0f) | ((c2 & 0x0f) << 4);
      out[off++] = ((c2 >> 4) & 0x3f) | ((c3 & 0x03) << 6);
      out[off++] = (c3 >> 2) & 0xff;
    }
  }
}

function mlkemEncodeV4(vPoly, out, outOffset) {
  let off = outOffset;
  for (let i = 0; i < 128; i++) {
    const c0 = mlkemCompress4(vPoly[i << 1]);
    const c1 = mlkemCompress4(vPoly[(i << 1) + 1]);
    out[off++] = (c0 & 0x0f) | ((c1 & 0x0f) << 4);
  }
}

/**
 * Pure-JS FIPS-203 ML-KEM-768 Encaps (Algorithm 17 + Algorithm 14 K-PKE.Encrypt).
 * Accepts a 1184-byte raw encapsulation key (or parsed key object) and optional 32-byte randomness `m`.
 * Returns `{ ciphertext: Uint8Array(1088), sharedSecret: Uint8Array(32) }`.
 */
export function mlKem768EncapsulatePureJs(ekInput, explicitRandomM = null) {
  const ek = ekInput instanceof Uint8Array ? ekInput : ekInput?.raw;
  if (!(ek instanceof Uint8Array) || ek.byteLength !== MLKEM768_EK_BYTES) {
    throw new Error("Invalid ML-KEM-768 encapsulation key length");
  }

  // Decode t_hat[0..2] with FIPS-203 modulus validation (< 3329)
  const tHat = new Array(MLKEM_K);
  for (let i = 0; i < MLKEM_K; i++) {
    const poly = mlkemDecodePoly12Checked(ek, i * 384);
    if (!poly) {
      throw new Error("Invalid ML-KEM-768 encapsulation key coefficient >= 3329");
    }
    tHat[i] = poly;
  }
  const rho = ek.subarray(1152, 1184);

  // m <- B^32; (K, r) <- G(m || H(ek))
  let m;
  let internalM = null;
  if (explicitRandomM !== null) {
    if (!(explicitRandomM instanceof Uint8Array) || explicitRandomM.byteLength !== 32) {
      throw new Error("ML-KEM-768 encapsulation seed m must be 32 bytes");
    }
    m = explicitRandomM;
  } else {
    internalM = new Uint8Array(32);
    crypto.getRandomValues(internalM);
    m = internalM;
  }

  const gInput = new Uint8Array(64);
  let kr = null;
  const yPolys = [];
  const yHat = new Array(MLKEM_K);
  const e1 = new Array(MLKEM_K);
  let e2 = null;

  try {
    const hEk = sha3_256(ek);
    gInput.set(m, 0);
    gInput.set(hEk, 32);
    kr = sha3_512(gInput);
    const sharedSecret = kr.slice(0, 32);
    const r = kr.subarray(32, 64);

    // K-PKE.Encrypt(ek, m, r)
    let nonce = 0;
    for (let i = 0; i < MLKEM_K; i++) {
      const yPoly = mlkemSamplePolyCbd2(r, nonce++);
      yPolys.push(yPoly);
      yHat[i] = mlkemNtt(yPoly);
    }
    for (let i = 0; i < MLKEM_K; i++) {
      e1[i] = mlkemSamplePolyCbd2(r, nonce++);
    }
    e2 = mlkemSamplePolyCbd2(r, nonce++);

    // u = NTT^-1(A_hat^T * y_hat) + e1
    // Note: A_hat[i][j] = SampleNTT(rho || j || i), so A_hat^T[i][j] = SampleNTT(rho || i || j)
    const uVec = new Array(MLKEM_K);
    for (let i = 0; i < MLKEM_K; i++) {
      const acc = new Int32Array(MLKEM_N);
      for (let j = 0; j < MLKEM_K; j++) {
        const aHatTij = mlkemSampleNtt(rho, i, j);
        mlkemMultiplyNttsAccum(acc, aHatTij, yHat[j]);
      }
      const uPoly = mlkemInvNtt(acc);
      for (let c = 0; c < MLKEM_N; c++) {
        let s = uPoly[c] + e1[i][c];
        if (s >= MLKEM_Q) s -= MLKEM_Q;
        uPoly[c] = s;
      }
      uVec[i] = uPoly;
    }

    // v = NTT^-1(t_hat^T * y_hat) + e2 + Decompress_1(m)
    const vAcc = new Int32Array(MLKEM_N);
    for (let i = 0; i < MLKEM_K; i++) {
      mlkemMultiplyNttsAccum(vAcc, tHat[i], yHat[i]);
    }
    const vPoly = mlkemInvNtt(vAcc);
    for (let i = 0; i < 32; i++) {
      const byte = m[i];
      for (let bit = 0; bit < 8; bit++) {
        const idx = (i << 3) + bit;
        const mu = (byte >> bit) & 1 ? 1665 : 0;
        vPoly[idx] = (vPoly[idx] + e2[idx] + mu) % MLKEM_Q;
      }
    }

    const ciphertext = new Uint8Array(MLKEM768_CT_BYTES);
    mlkemEncodeU10(uVec, ciphertext, 0);
    mlkemEncodeV4(vPoly, ciphertext, 960);
    return { ciphertext, sharedSecret };
  } finally {
    if (internalM) internalM.fill(0);
    gInput.fill(0);
    if (kr) kr.fill(0);
    for (const p of yPolys) if (p) p.fill(0);
    for (const p of yHat) if (p) p.fill(0);
    for (const p of e1) if (p) p.fill(0);
    if (e2) e2.fill(0);
  }
}

// ============================================================================
// Encoding, Key Parsing & Hybrid ML-KEM-768 (+ X25519) RAM Sealing
// ============================================================================

function toHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function randomHex(byteLength) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

function bytesToBase64(bytes) {
  const CHUNK = 32768;
  const parts = [];
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const slice = bytes.subarray(i, Math.min(i + CHUNK, bytes.length));
    parts.push(String.fromCharCode.apply(null, slice));
  }
  return btoa(parts.join(""));
}

function decodeBase64Strict(input) {
  if (typeof input !== "string") return null;
  let cleaned = input.trim();
  if (!cleaned) return null;
  // Support base64url as well as standard base64
  cleaned = cleaned.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]+=*$/.test(cleaned)) return null;
  const rem = cleaned.length % 4;
  if (rem === 1) return null;
  if (rem > 0) cleaned += "=".repeat(4 - rem);
  try {
    const bin = atob(cleaned);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch (_err) {
    return null;
  }
}

function stripPemPublicKey(input) {
  if (typeof input !== "string") return null;
  const trimmed = input.trim();
  if (!trimmed) return null;
  if (/PRIVATE KEY/i.test(trimmed)) return null;
  if (trimmed.includes("-----BEGIN")) {
    const m = trimmed.match(/-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----/);
    if (!m) return null;
    return m[1].replace(/\s+/g, "");
  }
  return trimmed;
}

function bytesStartWith(buf, prefix) {
  if (buf.byteLength < prefix.byteLength) return false;
  for (let i = 0; i < prefix.byteLength; i++) {
    if (buf[i] !== prefix[i]) return false;
  }
  return true;
}

/**
 * Parses and validates an ML-KEM-768 encapsulation public key from:
 *   - SPKI PEM (`-----BEGIN PUBLIC KEY-----...`)
 *   - raw base64 SPKI DER (1206 bytes with exact 22-byte ML-KEM-768 SPKI prefix)
 *   - raw 1184-byte base64 encapsulation key
 * Validates exact 1184-byte raw key length AND FIPS-203 coefficient modulus check (< 3329).
 * Returns `{ raw: Uint8Array(1184), spki: Uint8Array(1206) }` or `null`.
 */
export function parseMlKem768PublicKey(input) {
  const b64 = stripPemPublicKey(input);
  if (!b64) return null;
  const decoded = decodeBase64Strict(b64);
  if (!decoded) return null;

  let raw;
  let spki;
  if (decoded.byteLength === MLKEM768_SPKI_BYTES) {
    if (!bytesStartWith(decoded, MLKEM768_SPKI_PREFIX)) {
      return null;
    }
    spki = decoded;
    raw = decoded.slice(MLKEM768_SPKI_PREFIX.byteLength);
  } else if (decoded.byteLength === MLKEM768_EK_BYTES) {
    raw = decoded;
    spki = new Uint8Array(MLKEM768_SPKI_BYTES);
    spki.set(MLKEM768_SPKI_PREFIX, 0);
    spki.set(raw, MLKEM768_SPKI_PREFIX.byteLength);
  } else {
    return null;
  }

  // FIPS-203 Section 7.2 encapsulation key modulus check: every 12-bit coeff in raw[0..1151] must be < 3329
  for (let i = 0; i < 384; i++) {
    const b0 = raw[3 * i];
    const b1 = raw[3 * i + 1];
    const b2 = raw[3 * i + 2];
    const c0 = b0 | ((b1 & 0x0f) << 8);
    const c1 = (b1 >> 4) | (b2 << 4);
    if (c0 >= MLKEM_Q || c1 >= MLKEM_Q) {
      return null;
    }
  }

  return { raw, spki };
}

/**
 * Parses an optional X25519 public key (raw 32-byte base64 or 44-byte SPKI PEM/DER).
 * Returns `Uint8Array(32)` or `null`.
 */
export function parseX25519PublicKey(input) {
  if (input instanceof Uint8Array) {
    return input.byteLength === 32 ? input : null;
  }
  const b64 = stripPemPublicKey(input);
  if (!b64) return null;
  const decoded = decodeBase64Strict(b64);
  if (!decoded) return null;
  if (decoded.byteLength === 32) {
    return decoded;
  }
  if (decoded.byteLength === 44 && bytesStartWith(decoded, X25519_SPKI_PREFIX)) {
    return decoded.slice(12);
  }
  return null;
}

/**
 * Zero-dependency ML-KEM-768 encapsulation:
 *   1. Fast path: native WebCrypto `crypto.subtle.encapsulateBits({ name: "ML-KEM-768" })` when supported.
 *   2. Fallback: FIPS-203-exact pure-JS ML-KEM-768 (`mlKem768EncapsulatePureJs`).
 */
export async function mlKem768Encapsulate(pubKeyInput, options = {}) {
  const pubKey = typeof pubKeyInput === "string" ? parseMlKem768PublicKey(pubKeyInput) : pubKeyInput;
  if (!pubKey || !(pubKey.raw instanceof Uint8Array) || pubKey.raw.byteLength !== MLKEM768_EK_BYTES) {
    throw new Error("Invalid ML-KEM-768 public key");
  }

  if (!options.forcePureJs && typeof crypto?.subtle?.encapsulateBits === "function") {
    try {
      let cryptoKey;
      try {
        cryptoKey = await crypto.subtle.importKey(
          "spki",
          pubKey.spki,
          { name: "ML-KEM-768" },
          false,
          ["encapsulateBits"],
        );
      } catch (_spkiErr) {
        cryptoKey = await crypto.subtle.importKey(
          "raw-public",
          pubKey.raw,
          { name: "ML-KEM-768" },
          false,
          ["encapsulateBits"],
        );
      }
      const res = await crypto.subtle.encapsulateBits({ name: "ML-KEM-768" }, cryptoKey);
      const ciphertext = new Uint8Array(res.ciphertext);
      const sharedSecret = new Uint8Array(res.sharedKey);
      if (ciphertext.byteLength === MLKEM768_CT_BYTES && sharedSecret.byteLength === 32) {
        return { ciphertext, sharedSecret };
      }
    } catch (_err) {
      // Catch NotSupportedError or runtime unavailability and fall back to pure-JS FIPS-203
    }
  }

  return mlKem768EncapsulatePureJs(pubKey.raw);
}

/**
 * Seals an inbound email payload in RAM into the locked `voyager.ingress.sealed.v1` envelope.
 * Matches C++20 Core decryption byte-for-byte.
 */
export async function sealIngressPayload(plaintext, options) {
  const {
    key,
    operatorSlug,
    createdAt,
    mlkemPub,
    x25519Pub = null,
    forcePureJs = false,
  } = options || {};

  const parsedMlkem = typeof mlkemPub === "string" ? parseMlKem768PublicKey(mlkemPub) : mlkemPub;
  if (!parsedMlkem || !(parsedMlkem.raw instanceof Uint8Array) || parsedMlkem.raw.byteLength !== MLKEM768_EK_BYTES) {
    throw new Error("Valid ML-KEM-768 public key is required to seal ingress payload");
  }

  const { ciphertext: mlkemCt, sharedSecret: mlkemSs } = await mlKem768Encapsulate(parsedMlkem, {
    forcePureJs,
  });

  const parsedX25519 = x25519Pub ? parseX25519PublicKey(x25519Pub) : null;
  let x25519Ss = null;
  let ikm = null;
  let alg;
  let info;
  let epkX25519 = null;

  try {
    if (parsedX25519) {
      const eph = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
      const peerPub = await crypto.subtle.importKey("raw", parsedX25519, { name: "X25519" }, false, []);
      x25519Ss = new Uint8Array(
        await crypto.subtle.deriveBits({ name: "X25519", public: peerPub }, eph.privateKey, 256),
      );
      const epkRaw = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
      epkX25519 = bytesToBase64(epkRaw);
      ikm = new Uint8Array(64);
      ikm.set(mlkemSs, 0);
      ikm.set(x25519Ss, 32);
      alg = "ML-KEM-768+X25519+HKDF-SHA256+AES-256-GCM";
      info = "auris:email-ingress:mlkem768-x25519:v1";
    } else {
      ikm = mlkemSs;
      alg = "ML-KEM-768+HKDF-SHA256+AES-256-GCM";
      info = "auris:email-ingress:mlkem768:v1";
    }

    const kidBytes = new Uint8Array(await crypto.subtle.digest("SHA-256", parsedMlkem.raw));
    const kid = toHex(kidBytes);

    const aad = `voyager.ingress.sealed.v1|${key}|${operatorSlug}|${createdAt}`;
    const aadBytes = TEXT_ENCODER.encode(aad);
    const salt = new Uint8Array(await crypto.subtle.digest("SHA-256", aadBytes));

    const hkdfKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
    const dek = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt,
        info: TEXT_ENCODER.encode(info),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"],
    );

    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const plaintextBytes = typeof plaintext === "string" ? TEXT_ENCODER.encode(plaintext) : plaintext;
    const aesCt = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aadBytes },
        dek,
        plaintextBytes,
      ),
    );

    const ivAndCt = new Uint8Array(12 + aesCt.byteLength);
    ivAndCt.set(iv, 0);
    ivAndCt.set(aesCt, 12);

    const envelope = {
      schema: "voyager.ingress.sealed.v1",
      v: 1,
      alg,
      kid,
      kem_ct: bytesToBase64(mlkemCt),
      ...(epkX25519 ? { epk_x25519: epkX25519 } : {}),
      aad,
      aad_sha256: toHex(salt),
      ciphertext: "enc:v1:" + bytesToBase64(ivAndCt),
    };

    return envelope;
  } finally {
    if (mlkemSs) mlkemSs.fill(0);
    if (x25519Ss) x25519Ss.fill(0);
    if (ikm) ikm.fill(0);
  }
}

function sanitizeR2OperatorSlug(raw) {
  const s = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/\.\./g, "-")
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  if (!s || s === "." || s === ".." || s.includes("..")) {
    return "operator";
  }
  return s;
}

function isValidSpoolKey(key) {
  return typeof key === "string" && SPOOL_KEY_RE.test(key) && !key.includes("..") && !key.includes("/");
}

/**
 * HARD GUARD: R2 cold-holding write helper.
 * Refuses ANY payload that is not ML-KEM-768 sealed (`sealed === 1`) or does not match
 * the `voyager.ingress.sealed.v1` envelope schema, and strictly validates the R2 object path.
 */
export async function putSealedToColdR2(r2Bucket, r2Key, payloadText, metadata) {
  if (!metadata || Number(metadata.sealed) !== 1) {
    throw new Error("Refusing to write unsealed payload to R2");
  }
  if (typeof payloadText !== "string" || !payloadText.includes('"voyager.ingress.sealed.v1"')) {
    throw new Error("Refusing to write non-sealed envelope payload to R2");
  }
  if (typeof r2Key !== "string" || r2Key.includes("..") || !R2_COLD_KEY_RE.test(r2Key)) {
    throw new Error("Invalid R2 cold-holding object key");
  }
  if (!r2Bucket || typeof r2Bucket.put !== "function") {
    throw new Error("INGRESS_COLD_R2 bucket is not bound");
  }
  await r2Bucket.put(r2Key, payloadText, {
    customMetadata: {
      key: String(metadata.key || ""),
      sealed: "1",
      operator: sanitizeR2OperatorSlug(metadata.operator),
    },
  });
}

// ============================================================================
// HMAC & Request Utilities
// ============================================================================

async function hmacSha256Bytes(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    TEXT_ENCODER.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, TEXT_ENCODER.encode(message)));
}

function timingSafeEqualStrings(a, b) {
  const ab = TEXT_ENCODER.encode(a);
  const bb = TEXT_ENCODER.encode(b);
  if (ab.byteLength !== bb.byteLength) {
    return false;
  }
  return crypto.subtle.timingSafeEqual(ab, bb);
}

function getOperatorSpoolStub(env) {
  if (!env.INGRESS_SPOOL_DO) return null;
  const doName = String(env.AURIS_OPERATOR_SLUG || env.AURIS_NODE_DOMAIN || "operator-spool");
  const j = String(env.AURIS_DO_JURISDICTION || "default");
  const ns =
    (j === "eu" || j === "fedramp") && typeof env.INGRESS_SPOOL_DO.jurisdiction === "function"
      ? env.INGRESS_SPOOL_DO.jurisdiction(j)
      : env.INGRESS_SPOOL_DO;
  const id = ns.idFromName(doName);
  return ns.get(id);
}

async function readRequestTextWithCap(request, maxBytes) {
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
      if (!value || value.byteLength === 0) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        try {
          await reader.cancel();
        } catch (_err) {}
        return { ok: false, status: 413, error: "payload_too_large" };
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
  return { ok: true, text: TEXT_DECODER.decode(merged) };
}

function parseMaybeJson(text) {
  if (typeof text !== "string") return text;
  try {
    return JSON.parse(text);
  } catch (_err) {
    return text;
  }
}

// ============================================================================
// Durable Zero-Eviction Operator SQLite DO + R2 Cold Holding (`IngressSpoolDO`)
// ============================================================================

/**
 * Operator-Dedicated SQLite-Backed Durable Object for Email Ingress Spooling,
 * R2 Encrypted Cold Holding, Two-Phase Lease/Ack Delivery & Live WebSocket Push.
 *
 * Zero-Eviction Invariant:
 *   - Unacked items are NEVER deleted by TTL alarms or FIFO capacity caps.
 *   - Sealed items exceeding 64 KiB, >500 hot DO items, or >14d hot age spill
 *     safely to `INGRESS_COLD_R2` (put first, then SQLite pointer update).
 *   - Items are purged ONLY upon authenticated two-phase `POST /ack` matching
 *     both `key` and active `lease_id`.
 */
export class IngressSpoolDO {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env || {};
    this.sql = ctx?.storage?.sql || null;
    this._mem = new Map();
    if (this.sql) {
      this.sql.exec(
        `CREATE TABLE IF NOT EXISTS spool_items (
           key TEXT PRIMARY KEY,
           payload TEXT NOT NULL,
           sealed INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL,
           expires_at INTEGER NOT NULL,
           storage_tier TEXT NOT NULL DEFAULT 'do',
           r2_key TEXT NOT NULL DEFAULT '',
           lease_id TEXT NOT NULL DEFAULT '',
           leased_until INTEGER NOT NULL DEFAULT 0,
           payload_bytes INTEGER NOT NULL DEFAULT 0
         )`,
      );
      // Safe idempotent ALTER TABLE migration for existing DO SQLite tables
      const existingCols = new Set(
        [...this.sql.exec(`PRAGMA table_info(spool_items)`)].map((r) => String(r.name)),
      );
      const migrations = [
        ["storage_tier", `ALTER TABLE spool_items ADD COLUMN storage_tier TEXT NOT NULL DEFAULT 'do'`],
        ["r2_key", `ALTER TABLE spool_items ADD COLUMN r2_key TEXT NOT NULL DEFAULT ''`],
        ["lease_id", `ALTER TABLE spool_items ADD COLUMN lease_id TEXT NOT NULL DEFAULT ''`],
        ["leased_until", `ALTER TABLE spool_items ADD COLUMN leased_until INTEGER NOT NULL DEFAULT 0`],
        ["payload_bytes", `ALTER TABLE spool_items ADD COLUMN payload_bytes INTEGER NOT NULL DEFAULT 0`],
      ];
      for (const [col, ddl] of migrations) {
        if (!existingCols.has(col)) {
          this.sql.exec(ddl);
        }
      }
      this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_spool_expires ON spool_items (expires_at)`);
      this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_spool_lease ON spool_items (leased_until, created_at)`);
      this.sql.exec(`CREATE INDEX IF NOT EXISTS idx_spool_tier ON spool_items (storage_tier, created_at)`);
    }
  }

  _operatorSlug(overrideSlug = "") {
    // Always prefer bound env slug over request body to prevent shared-bucket prefix spoofing
    return sanitizeR2OperatorSlug(
      this.env?.AURIS_OPERATOR_SLUG || this.env?.AURIS_NODE_DOMAIN || overrideSlug || "operator",
    );
  }

  _coldR2Key(key, operatorSlug) {
    return `cold/${this._operatorSlug(operatorSlug)}/${key}.sealed.json`;
  }

  async _scheduleNextAlarm(options = {}) {
    if (!this.ctx?.storage?.setAlarm || !this.env?.INGRESS_COLD_R2) return;
    let nextSpillAtMs = null;
    let hotCount = 0;
    let hasHotSealed = false;
    if (this.sql) {
      const rows = [
        ...this.sql.exec(
          `SELECT MIN(created_at) AS min_created, COUNT(*) AS sealed_cnt
           FROM spool_items
           WHERE storage_tier = 'do' AND sealed = 1`,
        ),
      ];
      if (rows.length > 0 && Number(rows[0].sealed_cnt || 0) > 0 && rows[0].min_created !== null && rows[0].min_created !== undefined) {
        hasHotSealed = true;
        nextSpillAtMs = (Number(rows[0].min_created) + HOT_TO_COLD_AGE_SEC) * 1000;
      }
      const hotRows = [
        ...this.sql.exec(`SELECT COUNT(*) AS cnt FROM spool_items WHERE storage_tier = 'do'`),
      ];
      hotCount = Number(hotRows[0]?.cnt || 0);
    } else {
      for (const rec of this._mem.values()) {
        if (rec.storage_tier === "do") {
          hotCount += 1;
          if (rec.sealed === 1) {
            hasHotSealed = true;
            const spillMs = (rec.created_at + HOT_TO_COLD_AGE_SEC) * 1000;
            if (nextSpillAtMs === null || spillMs < nextSpillAtMs) {
              nextSpillAtMs = spillMs;
            }
          }
        }
      }
    }
    if (!hasHotSealed) return;
    const nowMs = Date.now();
    const needsBackoff = Boolean(options.retryBackoff) || hotCount > MAX_HOT_DO_ITEMS || (nextSpillAtMs !== null && nextSpillAtMs <= nowMs);
    if (needsBackoff) {
      await this.ctx.storage.setAlarm(nowMs + ALARM_RETRY_BACKOFF_MS);
    } else if (nextSpillAtMs !== null) {
      await this.ctx.storage.setAlarm(Math.max(nowMs + ALARM_RETRY_BACKOFF_MS, nextSpillAtMs));
    }
  }

  _broadcastWake(event) {
    if (!this.ctx?.getWebSockets) return;
    const msg = JSON.stringify(event);
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(msg);
      } catch (_err) {}
    }
  }

  /**
   * Spills aged (>14d) or excess (>MAX_HOT_DO_ITEMS) hot sealed DO rows to `INGRESS_COLD_R2`.
   * Writes to R2 FIRST, then conditionally updates the SQLite pointer; deletes any R2 orphan
   * if the row was concurrently acked/deleted during the R2 put await.
   * NEVER deletes unacked items.
   */
  async _spillHotToCold(nowSec, { maxBatch = SPOOL_SPILL_BATCH_LIMIT } = {}) {
    const r2 = this.env?.INGRESS_COLD_R2;
    if (!r2) return { spilled: 0, hasMore: false };

    const ageCutoff = nowSec - HOT_TO_COLD_AGE_SEC;
    const operatorSlug = this._operatorSlug();
    const batchCap = Math.max(1, Math.floor(maxBatch));
    let remainingBudget = batchCap;
    let spilled = 0;
    let hasMore = false;

    if (this.sql) {
      // 1. Spill hot sealed rows older than HOT_TO_COLD_AGE_SEC (14 days), bounded by batchCap
      const agedRows = [
        ...this.sql.exec(
          `SELECT key, payload, sealed FROM spool_items
           WHERE storage_tier = 'do' AND sealed = 1 AND created_at <= ?
           ORDER BY created_at ASC LIMIT ?`,
          ageCutoff,
          remainingBudget + 1,
        ),
      ];
      if (agedRows.length > remainingBudget) {
        hasMore = true;
      }
      const agedSlice = agedRows.slice(0, remainingBudget);
      for (const row of agedSlice) {
        const r2Key = this._coldR2Key(row.key, operatorSlug);
        await putSealedToColdR2(r2, r2Key, row.payload, {
          key: row.key,
          sealed: row.sealed,
          operator: operatorSlug,
        });
        this.sql.exec(
          `UPDATE spool_items SET payload = '', storage_tier = 'r2', r2_key = ?
           WHERE key = ? AND storage_tier = 'do' AND sealed = 1`,
          r2Key,
          row.key,
        );
        const updated = Number([...this.sql.exec(`SELECT changes() AS n`)][0]?.n || 0);
        if (updated === 0) {
          try {
            await r2.delete(r2Key);
          } catch (_err) {}
        } else {
          spilled += 1;
        }
        remainingBudget -= 1;
      }

      // 2. Spill oldest hot sealed rows when hot DO count exceeds MAX_HOT_DO_ITEMS
      const countRows = [
        ...this.sql.exec(`SELECT COUNT(*) AS cnt FROM spool_items WHERE storage_tier = 'do'`),
      ];
      const hotCount = Number(countRows[0]?.cnt || 0);
      if (hotCount > MAX_HOT_DO_ITEMS) {
        const excess = hotCount - MAX_HOT_DO_ITEMS;
        if (excess > remainingBudget) {
          hasMore = true;
        }
        if (remainingBudget > 0) {
          const overflowLimit = Math.min(excess, remainingBudget);
          const overflowRows = [
            ...this.sql.exec(
              `SELECT key, payload, sealed FROM spool_items
               WHERE storage_tier = 'do' AND sealed = 1
               ORDER BY created_at ASC LIMIT ?`,
              overflowLimit,
            ),
          ];
          for (const row of overflowRows) {
            const r2Key = this._coldR2Key(row.key, operatorSlug);
            await putSealedToColdR2(r2, r2Key, row.payload, {
              key: row.key,
              sealed: row.sealed,
              operator: operatorSlug,
            });
            this.sql.exec(
              `UPDATE spool_items SET payload = '', storage_tier = 'r2', r2_key = ?
               WHERE key = ? AND storage_tier = 'do' AND sealed = 1`,
              r2Key,
              row.key,
            );
            const updated = Number([...this.sql.exec(`SELECT changes() AS n`)][0]?.n || 0);
            if (updated === 0) {
              try {
                await r2.delete(r2Key);
              } catch (_err) {}
            } else {
              spilled += 1;
            }
            remainingBudget -= 1;
          }
        }
      }
    } else {
      const hotSealedAged = [...this._mem.values()]
        .filter((r) => r.storage_tier === "do" && r.sealed === 1 && r.created_at <= ageCutoff)
        .sort((a, b) => a.created_at - b.created_at);
      if (hotSealedAged.length > remainingBudget) {
        hasMore = true;
      }
      for (const rec of hotSealedAged.slice(0, remainingBudget)) {
        const r2Key = this._coldR2Key(rec.key, operatorSlug);
        await putSealedToColdR2(r2, r2Key, rec.payload, {
          key: rec.key,
          sealed: rec.sealed,
          operator: operatorSlug,
        });
        const cur = this._mem.get(rec.key);
        if (!cur || cur.storage_tier !== "do" || cur.sealed !== 1) {
          try {
            await r2.delete(r2Key);
          } catch (_err) {}
        } else {
          cur.payload = "";
          cur.storage_tier = "r2";
          cur.r2_key = r2Key;
          spilled += 1;
        }
        remainingBudget -= 1;
      }

      const hotAll = [...this._mem.values()].filter((r) => r.storage_tier === "do");
      if (hotAll.length > MAX_HOT_DO_ITEMS) {
        const excess = hotAll.length - MAX_HOT_DO_ITEMS;
        if (excess > remainingBudget) {
          hasMore = true;
        }
        if (remainingBudget > 0) {
          const overflow = hotAll
            .filter((r) => r.sealed === 1)
            .sort((a, b) => a.created_at - b.created_at)
            .slice(0, Math.min(excess, remainingBudget));
          for (const rec of overflow) {
            const r2Key = this._coldR2Key(rec.key, operatorSlug);
            await putSealedToColdR2(r2, r2Key, rec.payload, {
              key: rec.key,
              sealed: rec.sealed,
              operator: operatorSlug,
            });
            const cur = this._mem.get(rec.key);
            if (!cur || cur.storage_tier !== "do" || cur.sealed !== 1) {
              try {
                await r2.delete(r2Key);
              } catch (_err) {}
            } else {
              cur.payload = "";
              cur.storage_tier = "r2";
              cur.r2_key = r2Key;
              spilled += 1;
            }
            remainingBudget -= 1;
          }
        }
      }
    }

    return { spilled, hasMore };
  }

  async _hydratePayload(row) {
    if (row.storage_tier === "r2" && row.r2_key) {
      if (!this.env?.INGRESS_COLD_R2) {
        throw new Error(`INGRESS_COLD_R2 missing while hydrating ${row.r2_key}`);
      }
      const obj = await this.env.INGRESS_COLD_R2.get(row.r2_key);
      if (!obj) {
        return null;
      }
      return await obj.text();
    }
    return row.payload;
  }

  async alarm() {
    const nowSec = Math.floor(Date.now() / 1000);
    let spillRetryBackoff = false;
    try {
      const spillRes = await this._spillHotToCold(nowSec, { maxBatch: ALARM_SPILL_BATCH_LIMIT });
      spillRetryBackoff = Boolean(spillRes?.hasMore);
    } catch (_err) {
      spillRetryBackoff = true;
    }
    await this._scheduleNextAlarm({ retryBackoff: spillRetryBackoff });
  }

  async fetch(request) {
    const url = new URL(request.url);
    const nowSec = Math.floor(Date.now() / 1000);

    // Hibernatable WebSocket upgrade for instant desktop aurisd push
    if (request.method === "GET" && url.pathname === "/ws") {
      if (request.headers.get("Upgrade") !== "websocket" || typeof WebSocketPair === "undefined") {
        return jsonNoStore({ error: "websocket_upgrade_required" }, 426);
      }
      if (this.ctx?.getWebSockets && this.ctx.getWebSockets().length >= MAX_WS_CONNECTIONS) {
        return jsonNoStore({ error: "ws_connection_limit_reached", max: MAX_WS_CONNECTIONS }, 429);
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

    if (request.method === "POST" && url.pathname === "/spool") {
      const body = await request.json();
      const key =
        body.key !== undefined && body.key !== null
          ? String(body.key)
          : `spool:${String(nowSec).padStart(12, "0")}:${crypto.randomUUID()}`;
      if (!isValidSpoolKey(key)) {
        return jsonNoStore({ error: "invalid_spool_key" }, 400);
      }
      const payload = typeof body.payload === "string" ? body.payload : JSON.stringify(body.payload || {});
      const sealed = body.sealed ? 1 : 0;
      const createdAtRaw = Number(body.created_at ?? nowSec);
      const createdAt = Number.isFinite(createdAtRaw) && createdAtRaw > 0 ? Math.floor(createdAtRaw) : nowSec;
      const ttlRaw = Number(body.ttl_sec ?? DEFAULT_SPOOL_TTL_SEC);
      const ttl = Math.max(
        60,
        Math.min(365 * 86400, Number.isFinite(ttlRaw) ? Math.floor(ttlRaw) : DEFAULT_SPOOL_TTL_SEC),
      );
      const expiresAt = createdAt + ttl;
      const payloadBytes = TEXT_ENCODER.encode(payload).byteLength;
      const operatorSlug = this._operatorSlug(body.operator_slug || "");

      let storageTier = "do";
      let r2Key = "";
      let storedPayload = payload;

      // Direct-to-R2 cold holding for sealed payloads exceeding 64 KiB hot inline threshold
      if (sealed === 1 && this.env?.INGRESS_COLD_R2 && payloadBytes > HOT_INLINE_THRESHOLD_BYTES) {
        r2Key = this._coldR2Key(key, operatorSlug);
        await putSealedToColdR2(this.env.INGRESS_COLD_R2, r2Key, payload, {
          key,
          sealed,
          operator: operatorSlug,
        });
        storageTier = "r2";
        storedPayload = "";
      }

      if (this.sql) {
        this.sql.exec(
          `INSERT OR REPLACE INTO spool_items
             (key, payload, sealed, created_at, expires_at, storage_tier, r2_key, lease_id, leased_until, payload_bytes)
           VALUES (?, ?, ?, ?, ?, ?, ?, '', 0, ?)`,
          key,
          storedPayload,
          sealed,
          createdAt,
          expiresAt,
          storageTier,
          r2Key,
          payloadBytes,
        );
      } else {
        this._mem.set(key, {
          key,
          payload: storedPayload,
          sealed,
          created_at: createdAt,
          expires_at: expiresAt,
          storage_tier: storageTier,
          r2_key: r2Key,
          lease_id: "",
          leased_until: 0,
          payload_bytes: payloadBytes,
        });
      }

      let spillRetryBackoff = false;
      try {
        const spillRes = await this._spillHotToCold(nowSec, { maxBatch: SPOOL_SPILL_BATCH_LIMIT });
        spillRetryBackoff = Boolean(spillRes?.hasMore);
      } catch (_err) {
        // Transient R2 spillover failure must never fail an already-committed DO write
        spillRetryBackoff = true;
      }
      await this._scheduleNextAlarm({ retryBackoff: spillRetryBackoff });
      this._broadcastWake({
        type: "email.spooled",
        key,
        sealed: Boolean(sealed),
        storage_tier: storageTier,
        created_at: createdAt,
      });
      return jsonNoStore(
        { ok: true, key, sealed: Boolean(sealed), storage_tier: storageTier, payload_bytes: payloadBytes },
        201,
      );
    }

    // Phase 1: Lease items without deleting (crash-safe delivery with 16 MiB response budget)
    if (request.method === "POST" && url.pathname === "/drain") {
      const limitRaw = Number(url.searchParams.get("limit") || 25);
      const limit = Math.max(1, Math.min(100, Number.isFinite(limitRaw) ? Math.floor(limitRaw) : 25));
      const leaseTtlRaw = Number(url.searchParams.get("lease_ttl_sec") || DEFAULT_LEASE_TTL_SEC);
      const leaseTtlSec = Math.max(
        MIN_LEASE_TTL_SEC,
        Math.min(
          MAX_LEASE_TTL_SEC,
          Number.isFinite(leaseTtlRaw) ? Math.floor(leaseTtlRaw) : DEFAULT_LEASE_TTL_SEC,
        ),
      );
      const leaseId = "lease_" + randomHex(16);
      const leasedUntil = nowSec + leaseTtlSec;

      let candidateRows = [];
      if (this.sql) {
        candidateRows = [
          ...this.sql.exec(
            `SELECT key, payload, sealed, storage_tier, r2_key, created_at, payload_bytes
             FROM spool_items
             WHERE leased_until <= ?
             ORDER BY created_at ASC
             LIMIT ?`,
            nowSec,
            limit,
          ),
        ];
      } else {
        candidateRows = [...this._mem.values()]
          .filter((r) => r.leased_until <= nowSec)
          .sort((a, b) => a.created_at - b.created_at)
          .slice(0, limit);
      }

      // Enforce 16 MiB cumulative drain budget while always allowing at least 1 item (up to 10 MiB cold email)
      const rows = [];
      let cumulativeBytes = 0;
      for (const r of candidateRows) {
        const estBytes =
          Number(r.payload_bytes) > 0
            ? Number(r.payload_bytes)
            : typeof r.payload === "string"
              ? r.payload.length
              : 0;
        if (rows.length > 0 && cumulativeBytes + estBytes > MAX_DRAIN_RESPONSE_BYTES) {
          break;
        }
        rows.push(r);
        cumulativeBytes += estBytes;
      }

      if (this.sql) {
        for (const r of rows) {
          this.sql.exec(
            `UPDATE spool_items SET lease_id = ?, leased_until = ? WHERE key = ?`,
            leaseId,
            leasedUntil,
            r.key,
          );
        }
      } else {
        for (const r of rows) {
          r.lease_id = leaseId;
          r.leased_until = leasedUntil;
        }
      }

      const items = [];
      for (const r of rows) {
        let rawPayload = null;
        try {
          rawPayload = await this._hydratePayload(r);
        } catch (_err) {
          rawPayload = null;
        }
        if (rawPayload === null) {
          // Release lease immediately on R2 hydration failure instead of locking for leaseTtlSec
          if (this.sql) {
            this.sql.exec(
              `UPDATE spool_items SET lease_id = '', leased_until = 0 WHERE key = ? AND lease_id = ?`,
              r.key,
              leaseId,
            );
          } else {
            const rec = this._mem.get(r.key);
            if (rec && rec.lease_id === leaseId) {
              rec.lease_id = "";
              rec.leased_until = 0;
            }
          }
          continue;
        }
        items.push({
          key: r.key,
          payload: parseMaybeJson(rawPayload),
          sealed: Boolean(r.sealed),
          storage_tier: r.storage_tier || "do",
          created_at: Number(r.created_at),
          lease_id: leaseId,
        });
      }

      return jsonNoStore({
        ok: true,
        storage: "do",
        lease_id: leaseId,
        lease_expires_at: leasedUntil,
        drained: items.length,
        items,
      });
    }

    // Phase 2: Purge only after local SQLCipher commit confirmation matching (key, lease_id)
    if (request.method === "POST" && url.pathname === "/ack") {
      let body;
      try {
        body = await request.json();
      } catch (_err) {
        return jsonNoStore({ error: "invalid_ack_payload" }, 400);
      }
      const leaseId = typeof body?.lease_id === "string" ? body.lease_id.trim() : "";
      const keys = Array.isArray(body?.keys) ? body.keys : [];
      if (
        !leaseId ||
        leaseId.length > 128 ||
        keys.length < 1 ||
        keys.length > 100 ||
        !keys.every((k) => typeof k === "string" && k.trim().length > 0 && k.length <= 256)
      ) {
        return jsonNoStore({ error: "invalid_ack_payload" }, 400);
      }

      let acked = 0;
      let notFoundOrExpired = 0;

      for (const key of keys) {
        if (this.sql) {
          const matched = [
            ...this.sql.exec(
              `SELECT key, storage_tier, r2_key FROM spool_items WHERE key = ? AND lease_id = ?`,
              key,
              leaseId,
            ),
          ];
          if (matched.length === 0) {
            notFoundOrExpired += 1;
            continue;
          }
          const row = matched[0];
          if (row.storage_tier === "r2" && row.r2_key && this.env?.INGRESS_COLD_R2) {
            // Synchronously extend lease before awaiting R2 delete to prevent concurrent /drain TOCTOU re-lease
            this.sql.exec(
              `UPDATE spool_items SET leased_until = MAX(leased_until, ?) WHERE key = ? AND lease_id = ?`,
              nowSec + ACK_R2_DELETE_LEASE_EXTEND_SEC,
              key,
              leaseId,
            );
            try {
              await this.env.INGRESS_COLD_R2.delete(row.r2_key);
            } catch (err) {
              const msg = String(err?.message || err || "");
              if (!/not[\s_-]?found|404|no such key/i.test(msg)) {
                throw err;
              }
            }
          }
          this.sql.exec(`DELETE FROM spool_items WHERE key = ? AND lease_id = ?`, key, leaseId);
          const deletedCount = Number([...this.sql.exec(`SELECT changes() AS n`)][0]?.n || 0);
          if (deletedCount > 0) {
            acked += 1;
          } else {
            notFoundOrExpired += 1;
          }
        } else {
          const rec = this._mem.get(key);
          if (!rec || rec.lease_id !== leaseId) {
            notFoundOrExpired += 1;
            continue;
          }
          if (rec.storage_tier === "r2" && rec.r2_key && this.env?.INGRESS_COLD_R2) {
            rec.leased_until = Math.max(rec.leased_until, nowSec + ACK_R2_DELETE_LEASE_EXTEND_SEC);
            try {
              await this.env.INGRESS_COLD_R2.delete(rec.r2_key);
            } catch (err) {
              const msg = String(err?.message || err || "");
              if (!/not[\s_-]?found|404|no such key/i.test(msg)) {
                throw err;
              }
            }
          }
          const cur = this._mem.get(key);
          if (cur && cur.lease_id === leaseId && this._mem.delete(key)) {
            acked += 1;
          } else {
            notFoundOrExpired += 1;
          }
        }
      }

      return jsonNoStore({
        ok: true,
        storage: "do",
        lease_id: leaseId,
        acked,
        not_found_or_expired: notFoundOrExpired,
      });
    }

    if (request.method === "GET" && url.pathname === "/export") {
      const limitRaw = Number(url.searchParams.get("limit") || 50);
      const limit = Math.max(1, Math.min(100, Number.isFinite(limitRaw) ? Math.floor(limitRaw) : 50));
      const cursorParam = (url.searchParams.get("cursor") || "").trim();
      const cursorKey = cursorParam === "0" ? "" : cursorParam;
      let rows = [];
      if (this.sql) {
        rows = [
          ...this.sql.exec(
            `SELECT key, payload, sealed, storage_tier, r2_key, created_at, expires_at
             FROM spool_items
             WHERE key > ?
             ORDER BY key ASC
             LIMIT ?`,
            cursorKey,
            limit + 1,
          ),
        ];
      } else {
        rows = [...this._mem.values()]
          .filter((r) => r.key > cursorKey)
          .sort((a, b) => String(a.key).localeCompare(String(b.key)))
          .slice(0, limit + 1);
      }
      const hasMore = rows.length > limit;
      const pageRows = hasMore ? rows.slice(0, limit) : rows;
      const items = [];
      for (const r of pageRows) {
        const rawPayload = await this._hydratePayload(r);
        if (rawPayload === null) continue;
        items.push({
          key: r.key,
          sealed: Boolean(r.sealed),
          storage_tier: r.storage_tier || "do",
          created_at: Number(r.created_at),
          expires_at: Number(r.expires_at),
          payload: parseMaybeJson(rawPayload),
        });
      }
      return jsonNoStore({
        ok: true,
        export_version: 1,
        storage: "durable_object_sqlite",
        exported_at: new Date().toISOString(),
        count: items.length,
        has_more: hasMore,
        next_cursor: hasMore ? pageRows[pageRows.length - 1].key : null,
        items,
      });
    }

    return jsonNoStore({ error: "not_found" }, 404);
  }

  webSocketMessage(ws, message) {
    if (String(message) === "ping") {
      try {
        ws.send("pong");
      } catch (_err) {}
    }
  }
}

const HEALTH_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
};

function jsonNoStore(body, status = 200) {
  return Response.json(body, {
    status,
    headers: {
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    },
  });
}

async function readRawEmailWithCap(rawSource, maxBytes = MAX_RAW_EMAIL_BYTES) {
  const resp = new Response(rawSource);
  if (!resp.body) {
    return "";
  }
  const reader = resp.body.getReader();
  const chunks = [];
  let totalBytes = 0;
  try {
    while (totalBytes < maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const remaining = maxBytes - totalBytes;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        totalBytes += remaining;
        try {
          await reader.cancel();
        } catch (_err) {}
        break;
      }
      chunks.push(value);
      totalBytes += value.byteLength;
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
  return TEXT_DECODER.decode(merged);
}

function validateTimestampHeader(ts) {
  if (!/^\d+$/.test(ts)) return false;
  const tsNum = Number(ts);
  if (!Number.isFinite(tsNum)) return false;
  return Math.abs(Math.floor(Date.now() / 1000) - tsNum) <= 300;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const workerName = env.AURIS_WORKER_NAME || "auris-email-ingress";
    const domain = env.AURIS_NODE_DOMAIN || "unconfigured";

    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/health") {
      if (request.method === "HEAD") {
        return new Response(null, { status: 200, headers: HEALTH_HEADERS });
      }
      const mlkemKeyValid = Boolean(parseMlKem768PublicKey(env.AURIS_OPERATOR_MLKEM_PUB));
      return Response.json(
        {
          ok: true,
          worker: workerName,
          domain,
          storage_backend: env.INGRESS_SPOOL_DO ? "durable_object_sqlite" : (env.AURIS_SPOOL ? "kv" : "none"),
          spool_bound: Boolean(env.INGRESS_SPOOL_DO || env.AURIS_SPOOL),
          do_bound: Boolean(env.INGRESS_SPOOL_DO),
          r2_cold_holding_bound: Boolean(env.INGRESS_COLD_R2),
          zero_knowledge_at_rest: mlkemKeyValid,
        },
        { headers: HEALTH_HEADERS },
      );
    }

    if (request.method === "GET" && url.pathname === "/.well-known/voyager-attestation.json") {
      const mlkemKeyValid = Boolean(parseMlKem768PublicKey(env.AURIS_OPERATOR_MLKEM_PUB));
      const x25519KeyValid = Boolean(parseX25519PublicKey(env.AURIS_OPERATOR_X25519_PUB));
      return jsonNoStore({
        ok: true,
        role: "email-ingress",
        worker: workerName,
        operator_slug: env.AURIS_OPERATOR_SLUG || null,
        domain,
        storage_backend: env.INGRESS_SPOOL_DO ? "durable_object_sqlite" : "kv",
        ws_hibernation: Boolean(env.INGRESS_SPOOL_DO),
        // Honest cryptographic attestation: true ONLY when a FIPS-203-valid ML-KEM-768 pubkey is active.
        zero_knowledge_at_rest: mlkemKeyValid,
        mlkem_pub_configured: mlkemKeyValid,
        x25519_hybrid_configured: mlkemKeyValid && x25519KeyValid,
        r2_cold_holding_bound: Boolean(env.INGRESS_COLD_R2),
        two_phase_ack: true,
        do_jurisdiction: env.AURIS_DO_JURISDICTION || "default",
        version_metadata: env.CF_VERSION_METADATA || null,
      });
    }

    // Authenticated Hibernatable WebSocket push or 1-click Eject export via Operator's dedicated DO
    if (request.method === "GET" && (url.pathname === "/ws" || url.pathname === "/export") && env.INGRESS_SPOOL_DO) {
      if (!env.AURIS_WEBHOOK_SECRET) {
        return jsonNoStore({ error: "secret_not_configured" }, 503);
      }
      const ts = request.headers.get("X-Auris-Timestamp") || "";
      const sig = request.headers.get("X-Auris-Signature") || "";
      if (!validateTimestampHeader(ts)) {
        return jsonNoStore({ error: "unauthorized" }, 401);
      }
      const action = url.pathname === "/ws" ? "ws" : "export";
      const expected = "sha256=" + toHex(await hmacSha256Bytes(env.AURIS_WEBHOOK_SECRET, `${ts}.${action}`));
      if (!timingSafeEqualStrings(sig, expected)) {
        return jsonNoStore({ error: "unauthorized" }, 401);
      }
      const stub = getOperatorSpoolStub(env);
      return stub.fetch(request);
    }

    // Phase 1: Authenticated POST /drain (leases items in DO without deleting)
    if (request.method === "POST" && url.pathname === "/drain" && (env.INGRESS_SPOOL_DO || env.AURIS_SPOOL)) {
      if (!env.AURIS_WEBHOOK_SECRET) {
        return jsonNoStore({ error: "secret_not_configured" }, 503);
      }
      const ts = request.headers.get("X-Auris-Timestamp") || "";
      const sig = request.headers.get("X-Auris-Signature") || "";
      if (!validateTimestampHeader(ts)) {
        return jsonNoStore({ error: "unauthorized" }, 401);
      }
      const expected = "sha256=" + toHex(await hmacSha256Bytes(env.AURIS_WEBHOOK_SECRET, `${ts}.drain`));
      if (!timingSafeEqualStrings(sig, expected)) {
        return jsonNoStore({ error: "unauthorized" }, 401);
      }

      if (env.INGRESS_SPOOL_DO) {
        const stub = getOperatorSpoolStub(env);
        const doUrl = new URL("https://spool.internal/drain");
        const limitParam = url.searchParams.get("limit");
        const leaseTtlParam = url.searchParams.get("lease_ttl_sec");
        if (limitParam !== null) doUrl.searchParams.set("limit", limitParam);
        if (leaseTtlParam !== null) doUrl.searchParams.set("lease_ttl_sec", leaseTtlParam);
        return stub.fetch(new Request(doUrl.toString(), { method: "POST" }));
      }

      const listed = await env.AURIS_SPOOL.list({ prefix: "spool:", limit: 25 });
      const items = [];
      for (const k of listed.keys) {
        const val = await env.AURIS_SPOOL.get(k.name);
        if (val) {
          items.push({ key: k.name, payload: parseMaybeJson(val) });
          await env.AURIS_SPOOL.delete(k.name);
        }
      }
      return jsonNoStore({ ok: true, storage: "kv", drained: items.length, items });
    }

    // Phase 2: Authenticated POST /ack (purges committed items from DO + R2)
    if (request.method === "POST" && url.pathname === "/ack" && (env.INGRESS_SPOOL_DO || env.AURIS_SPOOL)) {
      if (!env.AURIS_WEBHOOK_SECRET) {
        return jsonNoStore({ error: "secret_not_configured" }, 503);
      }
      const ts = request.headers.get("X-Auris-Timestamp") || "";
      const sig = request.headers.get("X-Auris-Signature") || "";
      // Pre-body auth header check so unauthenticated requests never buffer request.body
      if (!validateTimestampHeader(ts) || !sig.startsWith("sha256=")) {
        return jsonNoStore({ error: "unauthorized" }, 401);
      }

      const bodyRes = await readRequestTextWithCap(request, MAX_ACK_BODY_BYTES);
      if (!bodyRes.ok) {
        return jsonNoStore({ error: bodyRes.error }, bodyRes.status);
      }
      const rawBody = bodyRes.text;

      const expected = "sha256=" + toHex(await hmacSha256Bytes(env.AURIS_WEBHOOK_SECRET, `${ts}.ack.${rawBody}`));
      if (!timingSafeEqualStrings(sig, expected)) {
        return jsonNoStore({ error: "unauthorized" }, 401);
      }

      let parsed;
      try {
        parsed = JSON.parse(rawBody);
      } catch (_err) {
        return jsonNoStore({ error: "invalid_ack_payload" }, 400);
      }
      const leaseId = typeof parsed?.lease_id === "string" ? parsed.lease_id.trim() : "";
      const keys = Array.isArray(parsed?.keys) ? parsed.keys : null;
      if (
        !leaseId ||
        leaseId.length > 128 ||
        !keys ||
        keys.length < 1 ||
        keys.length > 100 ||
        !keys.every((k) => typeof k === "string" && k.trim().length > 0 && k.length <= 256)
      ) {
        return jsonNoStore({ error: "invalid_ack_payload" }, 400);
      }

      if (env.INGRESS_SPOOL_DO) {
        const stub = getOperatorSpoolStub(env);
        return stub.fetch(
          new Request("https://spool.internal/ack", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ lease_id: leaseId, keys }),
          }),
        );
      }

      // Legacy KV fallback
      let acked = 0;
      let notFoundOrExpired = 0;
      for (const k of keys) {
        const existing = await env.AURIS_SPOOL.get(k);
        if (existing !== null) {
          await env.AURIS_SPOOL.delete(k);
          acked += 1;
        } else {
          notFoundOrExpired += 1;
        }
      }
      return jsonNoStore({
        ok: true,
        storage: "kv",
        lease_id: leaseId,
        acked,
        not_found_or_expired: notFoundOrExpired,
      });
    }

    return jsonNoStore({ error: "not_found" }, 404);
  },

  async email(message, env) {
    const mlkemKey = parseMlKem768PublicKey(env.AURIS_OPERATOR_MLKEM_PUB);
    const x25519Key = parseX25519PublicKey(env.AURIS_OPERATOR_X25519_PUB);
    const canColdSeal = Boolean(mlkemKey && env.INGRESS_SPOOL_DO && env.INGRESS_COLD_R2);
    const maxRawBytes = canColdSeal ? MAX_RAW_EMAIL_BYTES_COLD : MAX_RAW_EMAIL_BYTES;
    const maxBodyChars = canColdSeal ? MAX_RAW_EMAIL_BYTES_COLD : MAX_BODY_TEXT_CHARS;

    const rawText = await readRawEmailWithCap(message.raw, maxRawBytes);
    const clip = (v, max = MAX_HEADER_CHARS) => String(v || "").slice(0, max);
    const createdAtSec = Math.floor(Date.now() / 1000);
    const ts = String(createdAtSec);
    const tsPadded = ts.padStart(12, "0");
    const operatorSlug = String(env.AURIS_OPERATOR_SLUG || env.AURIS_NODE_DOMAIN || "operator");

    const payload = JSON.stringify({
      from: clip(message.from, 320),
      to: clip(message.to, 320),
      subject: clip(message.headers.get("subject") || "(no subject)", MAX_HEADER_CHARS),
      message_id: clip(message.headers.get("message-id") || "", 512),
      in_reply_to: clip(message.headers.get("in-reply-to") || "", 512),
      authentication_results: clip(message.headers.get("authentication-results") || "", MAX_AUTH_RESULTS_CHARS),
      list_unsubscribe: clip(message.headers.get("list-unsubscribe") || "", MAX_HEADER_CHARS),
      body_text: rawText.slice(0, maxBodyChars),
      received_at: new Date(createdAtSec * 1000).toISOString(),
    });

    const target = String(env.AURIS_INGRESS_URL || "").trim();
    const spoolToStorage = async () => {
      const key = `spool:${tsPadded}:${crypto.randomUUID()}`;
      let storedPayload = payload;
      let sealed = 0;

      if (mlkemKey) {
        const envelope = await sealIngressPayload(payload, {
          key,
          operatorSlug,
          createdAt: createdAtSec,
          mlkemPub: mlkemKey,
          x25519Pub: x25519Key,
        });
        storedPayload = JSON.stringify(envelope);
        sealed = 1;
      }

      if (env.INGRESS_SPOOL_DO) {
        const stub = getOperatorSpoolStub(env);
        const spoolRes = await stub.fetch(
          new Request("https://spool.internal/spool", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              key,
              payload: storedPayload,
              sealed,
              created_at: createdAtSec,
              operator_slug: operatorSlug,
              ttl_sec: DEFAULT_SPOOL_TTL_SEC,
            }),
          }),
        );
        if (!spoolRes.ok) {
          throw new Error(`IngressSpoolDO /spool failed (HTTP ${spoolRes.status})`);
        }
      } else if (env.AURIS_SPOOL) {
        await env.AURIS_SPOOL.put(key, storedPayload, { expirationTtl: 604800 });
      }
    };

    let validHttpsTarget = false;
    if (target) {
      try {
        validHttpsTarget = new URL(target).protocol === "https:";
      } catch (_err) {
        validHttpsTarget = false;
      }
    }

    if (!validHttpsTarget || !env.AURIS_WEBHOOK_SECRET) {
      await spoolToStorage();
      return;
    }

    const sig = "sha256=" + toHex(await hmacSha256Bytes(env.AURIS_WEBHOOK_SECRET, `${ts}.${payload}`));

    try {
      const res = await fetch(target, {
        method: "POST",
        redirect: "manual",
        signal: AbortSignal.timeout(8000),
        headers: {
          "Content-Type": "application/json",
          "X-Auris-Timestamp": ts,
          "X-Auris-Signature": sig,
        },
        body: payload,
      });
      if (!res.ok) {
        await spoolToStorage();
      }
    } catch (_err) {
      await spoolToStorage();
    }
  },
};
