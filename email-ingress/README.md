# Voyager Email Ingress (`ingress.voyager-api.link`)

Zero-knowledge Cloudflare Email Worker and durable zero-eviction edge holding spool (`IngressSpoolDO` + `INGRESS_COLD_R2` + KV fallback) for `aurisd` in the Auris Voyager Suite.

## Zero-Knowledge & Security Design

- Inbound email handled by `email(message, env)` is normalized into a JSON payload (`from`, `to`, `subject`, `message_id`, `in_reply_to`, `authentication_results`, `list_unsubscribe`, `body_text`, `received_at`). When both a valid ML-KEM-768 key (`AURIS_OPERATOR_MLKEM_PUB`) and `INGRESS_SPOOL_DO` + `INGRESS_COLD_R2` are configured, the stream/body cap is **10 MiB** (`10485760` bytes); otherwise the stream cap is **256 KiB** and `body_text` is capped at **64 KiB** (`65536` characters).
- Payloads are signed with HMAC-SHA256 and forwarded over an outbound-only TLS 1.3 `X25519MLKEM768` Cloudflare Tunnel to loopback `aurisd` (`AURIS_INGRESS_URL`, typically `/hooks/email`, strictly validated as `https:`).
- **FIPS-203 ML-KEM-768 RAM Sealing (`voyager.ingress.sealed.v1`):** Before any spooled payload touches Durable Object SQLite or R2, when `AURIS_OPERATOR_MLKEM_PUB` is valid (SPKI PEM, 1206-byte SPKI DER base64, or 1184-byte raw base64), the Worker seals it in RAM using FIPS-203 ML-KEM-768 (+ optional `AURIS_OPERATOR_X25519_PUB` hybrid) with HKDF-SHA256 + AES-256-GCM bound to per-item AAD (`aad_sha256`). Any unsealed write to `INGRESS_COLD_R2` is refused.
- **Zero-Eviction Hot-to-Cold Holding:** `IngressSpoolDO` (SQLite DO) holds hot spooled records (`<= 64 KiB` inline) and spills aged (`> 14` days) or excess (`> 500` items) sealed items, or any sealed item exceeding `64 KiB`, directly into `INGRESS_COLD_R2` (`cold/<slug>/<key>.sealed.json`) with **zero destructive eviction**. Legacy `AURIS_SPOOL` KV fallback buffers offline payloads under `spool:<unix_ts>:<uuid>` with a 7-day TTL (`604800` seconds).
- **Two-Phase Lease & Purge (`/drain` -> `/ack`):** `POST /drain` returns up to `limit` (`1..100`, default `25`, bounded by a `16 MiB` cumulative response budget) items under a time-limited `lease_id` (`30..900` seconds, default `300`) without deleting them; items are purged from `IngressSpoolDO` and `INGRESS_COLD_R2` only upon matching `POST /ack` confirmation.
- `GET /health` and `HEAD /health` emit `HEALTH_HEADERS` (`Content-Type: application/json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`).

## Authentication

All privileged operations use constant-time HMAC-SHA256 (`crypto.subtle.timingSafeEqual`) with `AURIS_WEBHOOK_SECRET` (matching libsecret key `webhook:email_hmac`) and a **300-second** replay window:

- `X-Auris-Timestamp`: Unix timestamp in seconds (`/^\d+$/`)
- `X-Auris-Signature`: `sha256=<hex(HMAC-SHA256(AURIS_WEBHOOK_SECRET, canonical))>`
  - **`POST /drain`:** canonical string is `${ts}.drain`
  - **`POST /ack`:** canonical string is `${ts}.ack.${rawBody}` (verified pre-body on header format, body capped at 64 KiB)
  - **`GET /ws` and `GET /export`:** canonical string is `${ts}.ws` or `${ts}.export`
  - **Outbound webhook forwarding (`email(message, env)` -> `AURIS_INGRESS_URL`):** canonical string is `${ts}.${payload}`

## Endpoints & Handlers

| Method / Handler | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Worker health (`{ ok, worker, domain, storage_backend, spool_bound, do_bound, r2_cold_holding_bound, zero_knowledge_at_rest }`) with `HEALTH_HEADERS` |
| `HEAD` | `/health` | Public | Empty `200 OK` liveness check with `HEALTH_HEADERS` |
| `GET` | `/.well-known/voyager-attestation.json` | Public | Honest cryptographic attestation (`zero_knowledge_at_rest`, `mlkem_pub_configured`, `x25519_hybrid_configured`, `r2_cold_holding_bound`, `two_phase_ack`, `do_jurisdiction`, `CF_VERSION_METADATA`) |
| `GET` | `/ws` | HMAC (`${ts}.ws`) | Hibernatable WebSocket push (`IngressSpoolDO`) for instant desktop wake-up when new mail spools |
| `GET` | `/export?cursor=<key>&limit=<1..100>` | HMAC (`${ts}.export`) | Paginated 1-click Eject export of active spooled records (hydrating cold R2 envelopes when needed) |
| `POST` | `/drain?limit=<1..100>&lease_ttl_sec=<30..900>` | HMAC (`${ts}.drain`) | Phase 1: Lease up to `100` spooled emails (`16 MiB` cumulative cap) in `IngressSpoolDO` (or pop up to `25` in KV fallback) |
| `POST` | `/ack` | HMAC (`${ts}.ack.${rawBody}`) | Phase 2: Purge lease-matched `{ lease_id, keys }` from `IngressSpoolDO` and `INGRESS_COLD_R2` after local SQLCipher commit |
| `email(message, env)` | Cloudflare Email Routing | Outbound HMAC (`${ts}.${payload}`) | Forward live to `https:` `AURIS_INGRESS_URL`, or ML-KEM-768 RAM-seal (`voyager.ingress.sealed.v1`) and spool to `IngressSpoolDO` + `INGRESS_COLD_R2` (or `AURIS_SPOOL` KV) |

## Environment Variables & Bindings

For compatibility with existing Voyager Workstation releases, Workers preserve the historical `AURIS_*` environment variable names:

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `AURIS_WORKER_NAME` | Var | `auris-email-ingress` | Worker name reported by `GET /health` and attestation |
| `AURIS_OPERATOR_SLUG` | Var | `null` | Operator slug partitioning Durable Object & cold R2 prefixes |
| `AURIS_NODE_DOMAIN` | Var | `unconfigured` | Node/operator domain reported by `GET /health` |
| `AURIS_INGRESS_URL` | Var | *(optional)* | Target `https:` tunnel webhook URL (e.g., `https://operator.example.com/hooks/email`); if unset, email spools at the edge |
| `AURIS_DO_JURISDICTION` | Var | `default` | Durable Object jurisdiction (`default`, `eu`, or `fedramp`) |
| `AURIS_OPERATOR_MLKEM_PUB` | Var | *(recommended)* | FIPS-203 ML-KEM-768 public key (SPKI PEM, 1206B SPKI base64, or 1184B raw base64) enabling `voyager.ingress.sealed.v1` at rest |
| `AURIS_OPERATOR_X25519_PUB` | Var | *(optional)* | X25519 public key (SPKI PEM/DER or 32B raw base64) enabling hybrid `ML-KEM-768+X25519` RAM sealing |
| `AURIS_WEBHOOK_SECRET` | Secret | *(required)* | Shared HMAC-SHA256 secret (must match libsecret key `webhook:email_hmac`) |
| `INGRESS_SPOOL_DO` | SQLite DO Binding | *(preferred per-Operator)* | Dedicated per-Operator `IngressSpoolDO` SQLite Durable Object |
| `INGRESS_COLD_R2` | R2 Bucket Binding | *(recommended with DO)* | Encrypted cold holding bucket (`voyager.ingress.sealed.v1` only; up to `10 MiB` per item) |
| `AURIS_SPOOL` | KV Binding | *(standalone fallback)* | Cloudflare KV namespace storing offline spooled emails (`604800`s TTL) when `INGRESS_SPOOL_DO` is unbound |

## Deploy

```bash
cp wrangler.toml.example wrangler.toml
# Edit wrangler.toml with your account_id, AURIS_OPERATOR_SLUG, AURIS_NODE_DOMAIN, AURIS_INGRESS_URL, AURIS_OPERATOR_MLKEM_PUB, DO/R2 bindings
wrangler secret put AURIS_WEBHOOK_SECRET   # Must match libsecret key `webhook:email_hmac`
CI=true WRANGLER_SEND_METRICS=false wrangler deploy
```

## Drain Offline Spool from Native C++20 `auris-core`

```bash
auris-core drain-spool https://ingress.voyager-api.link <node-domain>
```

## License

MIT License — Copyright (c) 2026 Nexartis LLC. See [LICENSE](./LICENSE).
