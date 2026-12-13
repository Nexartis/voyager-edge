# Voyager Key Directory & Secure Read Links (`keys.voyager-api.link`)

Global post-quantum `did:web` / `did:webvh` registry, atomic SPK/OPK prekey bundle directory, WKD/MTA-STS host, and Zero-Knowledge Secure Read Link service for legacy email recipients.

## Security Design

- **`did:web` Mirror:** Publicly serves `/.well-known/did.json` and `/did/:domain` from `AURIS_KEYS_KV` (`Cache-Control: public, max-age=300`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`). Writes via `PUT /did/:domain` require HMAC-SHA256 authentication, scope checks against `AURIS_PRIMARY_DOMAIN`, and exact `doc.id === "did:web:" + domain`.
- **`did:webvh` v2 Verifiable History (`/v2/identity/webvh/:scid`):** Backed by `WEBVH_REGISTRY_DO` SQLite Durable Object (requires DO by default unless `AURIS_ALLOW_KV_FALLBACK=true` for dev). Enforces cryptographic entry hash-chaining (`computeWebVhEntryHash`), `Ed25519` `aurisProof` verification, key-rotation lineage, and fail-closed deactivation (`webvh:revoked:<didHash>` + atomic propagation to `PrekeyBundleDO`).
- **Atomic SPK/OPK Prekeys v2 (`/v2/prekeys/:didHash` & `/v2/prekeys/:didHash/claim`):** Backed by `PREKEY_BUNDLE_DO` SQLite Durable Object (`MAX_OPKS_PER_BATCH = 200`, `MAX_OPKS_STORED = 500`) for race-free single-consume One-Time Prekey popping with Signed Prekey fallback, monotonic `seq` / `proof.created` anti-rollback, `did:webvh` key-binding checks, and fail-closed `409 did_deactivated` rejection when revoked. Any nested `plaintext` field returns `400 plaintext_rejected`.
- **Zero-Knowledge Secure Read Links (`POST /secure-read`, `GET /r/:id`, `GET /api/secure-read/:id`):** Backed by `SECURE_READ_DO` SQLite Durable Object (with `AURIS_KEYS_KV` fallback). Clients encrypt locally with AES-256-GCM and keep `#k=<base64url-key>` strictly in the URL fragment; `GET /r/:id` strips `#k=` via `history.replaceState` under strict headers:
  - `Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
  - `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`
- `GET /health` and `HEAD /health` emit `HEALTH_HEADERS`.

## Authentication

Privileged HMAC-SHA256 endpoints use `AURIS_API_SECRET` and a **300-second** replay window:

- `X-Auris-Timestamp`: Unix timestamp in seconds (`/^\d+$/`)
- `X-Auris-Signature`: `sha256=<hex(HMAC-SHA256(AURIS_API_SECRET, "${ts}.${method}.${pathname}.${body}"))>`
- Self-certified `did:webvh` genesis/rotation updates (`PUT /v2/identity/webvh/:scid`) and bound `did:webvh` prekey uploads (`PUT /v2/prekeys/:didHash`) verify Ed25519 `aurisProof` signatures directly against active `did:webvh` keys when authenticated via key binding or HMAC.

## Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Worker health (`ok`, `service`, `worker`, `primary_domain`, `kv_bound`, `prekey_do_bound`, `webvh_do_bound`, `v2_webvh`, `v2_prekeys`) |
| `HEAD` | `/health` | Public | Empty `200 OK` liveness check with `HEALTH_HEADERS` |
| `GET` | `/.well-known/voyager-attestation.json` | Public | Worker attestation (`role`, `do_jurisdiction`, `do_bound`, `prekey_do_bound`, `webvh_do_bound`, `CF_VERSION_METADATA`) |
| `GET` | `/.well-known/mta-sts.txt` | Public | Serve RFC 8461 MTA-STS policy configured via `AURIS_MTA_STS_*` vars |
| `GET` | `/.well-known/openpgpkey/hu/:zbase32` | Public | Serve OpenPGP Web Key Directory (WKD) binary key from `AURIS_KEYS_KV` (also supports optional domain path segment) |
| `GET` | `/.well-known/did.json` | Public | Serve primary domain `did:web` document (`AURIS_PRIMARY_DOMAIN`, or request hostname) |
| `GET` | `/did/:domain` | Public | Serve mirrored `did:web` document for `:domain` |
| `PUT` | `/did/:domain` | HMAC | Publish/update `did:web` document (`doc.id === "did:web:" + domain`, body `<= 64 KiB`) |
| `POST` | `/secure-read` | HMAC | Store AES-256-GCM ciphertext (`iv` 12–32 B, `ciphertext` `16 B..1 MiB`, `ttl_sec` `60..604800` default `86400`, `burn_after_read`); returns `201 Created` |
| `GET` | `/r/:id` | Public | Zero-knowledge WebCrypto decryption HTML page (strict CSP, `X-Frame-Options: DENY`) |
| `GET` | `/api/secure-read/:id` | Public | Fetch ciphertext envelope (burns atomically inside `SecureReadDO` / KV when `burn_after_read: true`) |
| `GET` | `/v2/identity/webvh/:scid` | Public | Fetch verified `did:webvh` state JSON or `did.jsonl` (`?format=jsonl` / `Accept: application/jsonl`) |
| `PUT` | `/v2/identity/webvh/:scid` | HMAC / `aurisProof` | Publish or append hash-chained `did:webvh` entries (`<= 256 KiB`, `<= 1000` entries) |
| `PUT` | `/v2/prekeys/:didHash` | HMAC / `did:webvh` binding | Upload signed SPK + up to `200` OPKs (`<= 256 KiB`, max `500` stored OPKs) |
| `POST` | `/v2/prekeys/:didHash/claim` | Public | Atomically claim SPK + single-consume one OPK from `PrekeyBundleDO` (`409 did_deactivated` if revoked) |

## Environment Variables & Bindings

For compatibility with existing Voyager Workstation releases, Workers preserve the historical `AURIS_*` environment variable names:

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `AURIS_WORKER_NAME` | Var | `voyager-key-directory` | Worker name reported by `GET /health` |
| `AURIS_OPERATOR_SLUG` | Var | `null` | Operator slug reported in attestation |
| `AURIS_PRIMARY_DOMAIN` | Var | *(request hostname)* | Primary domain served by `GET /.well-known/did.json` and WKD/MTA-STS |
| `AURIS_PUBLIC_ORIGIN` | Var | *(request `url.origin`)* | Public origin used to build returned `/r/:id` URLs |
| `AURIS_DO_JURISDICTION` | Var | `default` | Durable Object jurisdiction (`default`, `eu`, or `fedramp`) |
| `AURIS_ALLOW_KV_FALLBACK` | Var | `"false"` | Set `"true"` only in KV-only dev environments lacking `PREKEY_BUNDLE_DO` / `WEBVH_REGISTRY_DO` |
| `AURIS_ALLOW_UNAUTH_WEBVH_DEV` | Var | `"false"` | Set `"true"` only in dev to bypass HMAC when submitting unsigned/non-self-certified test chains |
| `AURIS_MTA_STS_MX` | Var | `*.<primaryDomain>` | MX host value emitted by `/.well-known/mta-sts.txt` |
| `AURIS_MTA_STS_MODE` | Var | `enforce` | MTA-STS mode (`enforce` or `testing`) |
| `AURIS_MTA_STS_MAX_AGE` | Var | `604800` | MTA-STS `max_age` clamped to `86400..31557600` |
| `AURIS_API_SECRET` | Secret | *(required for HMAC writes)* | Shared HMAC-SHA256 API secret |
| `SECURE_READ_DO` | SQLite DO Binding | *(preferred)* | Dedicated `SecureReadDO` for atomic burn-after-read links |
| `PREKEY_BUNDLE_DO` | SQLite DO Binding | *(required for v2 prod)* | Dedicated `PrekeyBundleDO` for atomic single-consume OPK claims |
| `WEBVH_REGISTRY_DO` | SQLite DO Binding | *(required for v2 prod)* | Dedicated `WebVhRegistryDO` for `did:webvh` log persistence |
| `AURIS_KEYS_KV` | KV Binding | *(required for `did:web` / WKD)* | Cloudflare KV namespace storing `did:<domain>`, `wkd:*`, and legacy fallback records |

## Deploy

```bash
cp wrangler.toml.example wrangler.toml
# Edit wrangler.toml with your account_id, AURIS_PRIMARY_DOMAIN, AURIS_PUBLIC_ORIGIN, KV ID, and Durable Object migrations
wrangler secret put AURIS_API_SECRET
CI=true WRANGLER_SEND_METRICS=false wrangler deploy
```

## License

MIT License — Copyright (c) 2026 Nexartis LLC. See [LICENSE](./LICENSE).
