// Auris Voyager Suite — Telemetry-Free ML-DSA-65 Signed Release Manifest Hub
// Service: releases.voyager-api.link
// Serves channel release manifests (stable, beta, nightly) signed with ML-DSA-65.
// Unsigned or incomplete manifests are strictly rejected at publish time.

const SERVICE_NAME = "voyager-releases-hub";
const REPLAY_WINDOW_SEC = 300;
const MAX_MANIFEST_BODY_BYTES = 65536; // 64 KiB
const ALLOWED_CHANNELS = new Set(["stable", "beta", "nightly"]);
const ALLOWED_OPTIONAL_FIELDS = [
  "signature_b64",
  "signature_alg",
  "signer",
  "package",
  "platform",
  "artifacts",
];
const VERSION_RE = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
const SIGNATURE_RE = /^[A-Za-z0-9+/=_-]{32,16384}$/;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
const SIG_HEADER_RE = /^sha256=[0-9a-fA-F]{64}$/;
const HSTS_HEADER = "max-age=63072000; includeSubDomains; preload";

function parseSemver(v) {
  const m = String(v || "").match(/^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split(".") : [],
  };
}

function comparePrerelease(aIds, bIds) {
  // SemVer 2.0.0 §11.4: a version without pre-release has higher precedence than one with pre-release.
  if (aIds.length === 0 && bIds.length === 0) return 0;
  if (aIds.length === 0) return 1;
  if (bIds.length === 0) return -1;
  const len = Math.max(aIds.length, bIds.length);
  for (let i = 0; i < len; i++) {
    if (i >= aIds.length) return -1;
    if (i >= bIds.length) return 1;
    const x = aIds[i];
    const y = bIds[i];
    if (x === y) continue;
    const xNum = /^\d+$/.test(x);
    const yNum = /^\d+$/.test(y);
    if (xNum && yNum) return Number(x) < Number(y) ? -1 : 1;
    if (xNum) return -1;
    if (yNum) return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

function isVersionRollback(prevVersion, nextVersion) {
  const a = parseSemver(prevVersion);
  const b = parseSemver(nextVersion);
  if (!b) return true; // Fail closed: reject non-semver targets
  if (!a) return false;
  if (b.major !== a.major) return b.major < a.major;
  if (b.minor !== a.minor) return b.minor < a.minor;
  if (b.patch !== a.patch) return b.patch < a.patch;
  return comparePrerelease(b.prerelease, a.prerelease) < 0;
}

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

const HEALTH_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
};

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
          channels: [...ALLOWED_CHANNELS],
          kv_bound: Boolean(env.AURIS_RELEASES_KV),
        },
        { headers: HEALTH_HEADERS },
      );
    }

    if (request.method === "GET" && url.pathname === "/.well-known/voyager-attestation.json") {
      return Response.json(
        {
          ok: true,
          role: "releases-hub",
          service: SERVICE_NAME,
          worker: workerName,
          operator_slug: env.AURIS_OPERATOR_SLUG || null,
          channels: [...ALLOWED_CHANNELS],
          version_metadata: env.CF_VERSION_METADATA || null,
        },
        { headers: HEALTH_HEADERS },
      );
    }

    // GET / PUT /channels/:channel/manifest.json
    const channelMatch = url.pathname.match(/^\/channels\/([^/]+)\/manifest\.json$/);
    if (channelMatch) {
      if (!env.AURIS_RELEASES_KV) {
        return jsonNoStore({ error: "kv_not_configured" }, 503);
      }
      const decodedChannel = safeDecode(channelMatch[1]);
      if (decodedChannel === null) {
        return jsonNoStore({ error: "invalid_path_encoding" }, 400);
      }
      const channel = decodedChannel.toLowerCase();
      if (!ALLOWED_CHANNELS.has(channel)) {
        return jsonNoStore(
          { error: "invalid_channel", allowed: [...ALLOWED_CHANNELS] },
          400,
        );
      }

      const kvKey = `channel:${channel}:manifest`;

      if (request.method === "GET") {
        const raw = await env.AURIS_RELEASES_KV.get(kvKey);
        if (!raw) {
          return jsonNoStore({ error: "manifest_not_found", channel }, 404);
        }
        return new Response(raw, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=60",
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": HSTS_HEADER,
            "X-Auris-Telemetry": "none",
          },
        });
      }

      if (request.method === "PUT") {
        const preAuth = precheckHmacHeaders(request, env);
        if (!preAuth.ok) {
          return jsonNoStore({ error: preAuth.error }, preAuth.status);
        }
        const bodyRes = await readBodyWithLimit(request, MAX_MANIFEST_BODY_BYTES);
        if (!bodyRes.ok) {
          return jsonNoStore({ error: bodyRes.error, max_bytes: bodyRes.max_bytes }, bodyRes.status);
        }
        const rawBody = bodyRes.text;
        const auth = await verifyHmac(request, url.pathname, rawBody, env);
        if (!auth.ok) {
          return jsonNoStore({ error: auth.error }, auth.status);
        }

        let manifest;
        try {
          manifest = JSON.parse(rawBody);
        } catch (_err) {
          return jsonNoStore({ error: "invalid_json" }, 400);
        }
        if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
          return jsonNoStore({ error: "invalid_manifest" }, 400);
        }

        const version = typeof manifest.version === "string" ? manifest.version.trim() : "";
        const sha256 = typeof manifest.sha256 === "string" ? manifest.sha256.trim() : "";
        const mldsa65Signature =
          typeof manifest.mldsa65_signature === "string"
            ? manifest.mldsa65_signature.trim()
            : "";

        if (!VERSION_RE.test(version)) {
          return jsonNoStore({ error: "invalid_version" }, 400);
        }
        if (!SHA256_HEX_RE.test(sha256)) {
          return jsonNoStore({ error: "invalid_sha256" }, 400);
        }
        if (!SIGNATURE_RE.test(mldsa65Signature)) {
          return jsonNoStore(
            { error: "mldsa65_signature_required", detail: "Valid ML-DSA-65 signature is required" },
            400,
          );
        }
        if (
          manifest.signature_b64 !== undefined &&
          String(manifest.signature_b64).trim() !== mldsa65Signature
        ) {
          return jsonNoStore(
            { error: "signature_mismatch", detail: "signature_b64 must match mldsa65_signature" },
            400,
          );
        }

        let publishedAt = new Date().toISOString();
        if (typeof manifest.published_at === "string" && manifest.published_at.trim()) {
          const pubCandidate = manifest.published_at.trim();
          const parsedMs = Date.parse(pubCandidate);
          if (!ISO_UTC_RE.test(pubCandidate) || !Number.isFinite(parsedMs)) {
            return jsonNoStore({ error: "invalid_published_at" }, 400);
          }
          publishedAt = pubCandidate;
        }

        // Prevent silent version rollback on an existing channel
        const existingRaw = await env.AURIS_RELEASES_KV.get(kvKey);
        if (existingRaw) {
          try {
            const existing = JSON.parse(existingRaw);
            if (existing?.version && isVersionRollback(existing.version, version)) {
              return jsonNoStore(
                { error: "version_rollback_rejected", current_version: existing.version, attempted_version: version },
                409,
              );
            }
          } catch (_err) {}
        }

        const stored = {
          version,
          channel,
          sha256: sha256.toLowerCase(),
          mldsa65_signature: mldsa65Signature,
          published_at: publishedAt,
        };
        for (const field of ALLOWED_OPTIONAL_FIELDS) {
          if (!Object.prototype.hasOwnProperty.call(manifest, field) || manifest[field] === undefined) {
            continue;
          }
          if (field === "artifacts") {
            if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length > 32) {
              return jsonNoStore({ error: "invalid_artifacts" }, 400);
            }
            const cleanArtifacts = [];
            for (const item of manifest.artifacts) {
              const artName = typeof item?.name === "string" ? item.name : typeof item?.filename === "string" ? item.filename : "";
              if (
                !item ||
                typeof item !== "object" ||
                artName.length === 0 ||
                artName.length > 160 ||
                (item.sha256 !== undefined && (typeof item.sha256 !== "string" || !SHA256_HEX_RE.test(item.sha256)))
              ) {
                return jsonNoStore({ error: "invalid_artifact_entry" }, 400);
              }
              cleanArtifacts.push({
                ...(typeof item.name === "string" ? { name: item.name } : {}),
                ...(typeof item.filename === "string" ? { filename: item.filename } : {}),
                ...(typeof item.sha256 === "string" ? { sha256: item.sha256.toLowerCase() } : {}),
                ...(typeof item.component === "string" ? { component: item.component.slice(0, 64) } : {}),
                ...(typeof item.arch === "string" ? { arch: item.arch.slice(0, 32) } : {}),
                ...(Number.isInteger(item.size_bytes) && item.size_bytes >= 0 ? { size_bytes: item.size_bytes } : {}),
              });
            }
            stored.artifacts = cleanArtifacts;
          } else {
            const val = String(manifest[field]).trim();
            if (val.length > 16384) {
              return jsonNoStore({ error: `invalid_${field}` }, 400);
            }
            stored[field] = val;
          }
        }

        await env.AURIS_RELEASES_KV.put(kvKey, JSON.stringify(stored));

        return jsonNoStore({
          ok: true,
          channel,
          version: stored.version,
          sha256: stored.sha256,
          published_at: stored.published_at,
        });
      }
    }

    return jsonNoStore({ error: "not_found" }, 404);
  },
};
