# Voyager Sync Relay (`sync.voyager-api.link`)

Zero-knowledge encrypted multi-machine WAL delta relay (`SyncVaultDO`) and directed pairwise blind-relay mailbox router (`MailboxDO`) for the Auris Voyager Suite.

## Zero-Knowledge & Security Design

- **Encrypted WAL Deltas (`/deltas` & `SyncVaultDO`):** Plaintext payloads (any nested key named `plaintext` or forbidden cleartext structures) are rejected with `400 Bad Request` (`plaintext_rejected`). Every delta must declare `encoding: "enc:v1"` or `kem: "ML-KEM-768"` / `"ML-KEM-1024"`, valid base64/base64url `ciphertext` (`16 B .. 1 MiB`), optional `iv`/`nonce` (`12..32` decoded bytes), optional `kem_ct` (`<= 4096` chars), and optional 64-hex `aad_sha256`. Request bodies are capped at **1.5 MiB** (`1572864` bytes). `SyncVaultDO` stores encrypted deltas in SQLite with TTL expiry alarms, Hibernatable WebSocket fan-out (`/ws`), and paginated Eject export (`/export`).
- **Directed Pairwise Blind-Relay Mailboxes v2 (`/v2/mailbox/*` & `MailboxDO`):** Requires `MAILBOX_DO` or `SYNC_VAULT_DO` SQLite Durable Object by default (`503 durable_object_required` unless `AURIS_ALLOW_KV_FALLBACK=true`). Enforces:
  - Distinct provisioning authentication (`AURIS_MAILBOX_PROVISIONING_SECRET`, `AURIS_API_SECRET`, or static Bearer `AURIS_MAILBOX_PROVISIONING_TOKEN`) returning only SHA-256 key hashes (never raw keys).
  - Split-direction per-mailbox HMAC keys (`put_mac_key` for `POST`, distinct `pop_mac_key` for `GET`/`DELETE`) via headers `X-Omarchy-Mailbox-Auth`, `X-Omarchy-Timestamp`, `X-Omarchy-Nonce`, and optional `X-Omarchy-TTL-Sec` (`60..604800`s) over canonical `"${METHOD}\n${pathname}\n${ts}\n${nonce}\n${sha256(body)}"`.
  - Strict anti-replay nonce tracking in SQLite (`MAILBOX_NONCE_TTL_SEC = 600`s) + `±300`s clock window + per-mailbox envelope count (`<= 256`) and byte quotas (`1 KiB .. 8 MiB`), with `128 KiB` max envelope size.
  - Strict `omarchy.relay-envelope/v1` allowlist (`schema`, `v`, `recipient_kid`, `sealed_box`, optional lowercase 64-hex `wire_digest`); unexpected fields return `400 disallowed_envelope_field`.
- `GET /health` and `HEAD /health` emit `HEALTH_HEADERS` (`Content-Type: application/json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`).

## Authentication

- **`/deltas`, `/ws`, `/export`:** HMAC-SHA256 using `AURIS_API_SECRET` (`300`-second replay window):
  - `X-Auris-Timestamp`: Unix timestamp in seconds (`/^\d+$/`)
  - `X-Auris-Signature`: `sha256=<hex(HMAC-SHA256(AURIS_API_SECRET, "${ts}.${method}.${pathname}.${body}"))>`
- **`/v2/mailbox/register` & `/v2/mailboxes/register`:** Operator HMAC (`AURIS_MAILBOX_PROVISIONING_SECRET` / `AURIS_API_SECRET`) or `Authorization: Bearer <AURIS_MAILBOX_PROVISIONING_TOKEN>`.
- **`/v2/mailboxes/:id/envelopes*`:** Pairwise `X-Omarchy-Mailbox-Auth`, `X-Omarchy-Timestamp`, and `X-Omarchy-Nonce` checked inside `MailboxDO` / `SyncVaultDO` against `put_mac_key` (`POST`) or `pop_mac_key` (`GET` / `DELETE`).

## Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Worker health (`ok`, `service`, `worker`, `storage_backend`, `kv_bound`, `do_bound`, `mailbox_do_bound`, `v2_mailboxes`) |
| `HEAD` | `/health` | Public | Empty `200 OK` liveness check with `HEALTH_HEADERS` |
| `GET` | `/.well-known/voyager-attestation.json` | Public | Worker attestation (`role`, `operator_slug`, `storage_backend`, `ws_hibernation`, `ciphertext_only`, `v2_mailboxes`, `CF_VERSION_METADATA`) |
| `GET` | `/ws` | HMAC | Hibernatable WebSocket delta fan-out (`SyncVaultDO`) across Operator workstations |
| `GET` | `/export?cursor=<key>&limit=<1..100>` | HMAC | Paginated encrypted 1-click Eject export of stored deltas from `SyncVaultDO` |
| `POST` | `/deltas/:deviceId/:epoch` | HMAC | Store encrypted WAL delta (`enc:v1` / `ML-KEM-768` / `ML-KEM-1024`, `ciphertext <= 1 MiB`); returns `201 Created` |
| `GET` | `/deltas?since=<epoch>&exclude_device=<deviceId>&limit=<1..500>` | HMAC | List encrypted deltas newer than `since` sorted by `epoch` ascending then `device_id` |
| `POST` | `/v2/mailbox/register` *(alias: `/v2/mailboxes/register`)* | HMAC / Bearer Token | Provision a directed pairwise blind-relay mailbox (`mailbox_id`, distinct `put_mac_key` & `pop_mac_key`, quotas) in `MailboxDO` / `SyncVaultDO` |
| `POST` | `/v2/mailboxes/:id/envelopes` | Put-MAC (`X-Omarchy-*`) | Enqueue a metadata-stripped `omarchy.relay-envelope/v1` (`wire_digest` optional lowercase 64-hex); enforces quotas & strict field allowlist |
| `GET` | `/v2/mailboxes/:id/envelopes?limit=<1..100>` | Pop-MAC (`X-Omarchy-*`) | List queued encrypted envelopes ordered by `created_ms`, `msg_id` |
| `DELETE` | `/v2/mailboxes/:id/envelopes/:msgId` | Pop-MAC (`X-Omarchy-*`) | Atomic ACK purge of a delivered envelope |

## Environment Variables & Bindings

For compatibility with existing Voyager Workstation releases, Workers preserve the historical `AURIS_*` environment variable names:

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `AURIS_WORKER_NAME` | Var | `voyager-sync-relay` | Worker name reported by `GET /health` and attestation |
| `AURIS_OPERATOR_SLUG` | Var | `null` | Operator slug partitioning `SyncVaultDO` |
| `AURIS_DO_JURISDICTION` | Var | `default` | Durable Object jurisdiction (`default`, `eu`, or `fedramp`) |
| `AURIS_SYNC_TTL_SEC` | Var | `2592000` (30 days) | Delta expiration TTL in seconds (clamped to `60..2592000`) |
| `AURIS_ALLOW_KV_FALLBACK` | Var | `"false"` | Set `"true"` only in dev environments lacking `MAILBOX_DO` / `SYNC_VAULT_DO` |
| `AURIS_API_SECRET` | Secret | *(required)* | Shared HMAC-SHA256 API secret |
| `AURIS_MAILBOX_PROVISIONING_SECRET` | Secret | *(`AURIS_API_SECRET`)* | Dedicated HMAC secret overriding `AURIS_API_SECRET` for mailbox registration |
| `AURIS_MAILBOX_PROVISIONING_TOKEN` | Secret | *(optional)* | Static Bearer provisioning token for mailbox registration |
| `SYNC_VAULT_DO` | SQLite DO Binding | *(preferred per-Operator)* | Dedicated `SyncVaultDO` SQLite Durable Object |
| `MAILBOX_DO` | SQLite DO Binding | *(preferred for v2)* | Dedicated per-mailbox `MailboxDO` SQLite Durable Object |
| `AURIS_SYNC_KV` | KV Binding | *(standalone fallback)* | Cloudflare KV namespace storing encrypted deltas when DOs are unbound |

## Deploy

```bash
cp wrangler.toml.example wrangler.toml
# Edit wrangler.toml with your account_id, AURIS_SYNC_TTL_SEC, DO migrations, and KV namespace ID
wrangler secret put AURIS_API_SECRET
CI=true WRANGLER_SEND_METRICS=false wrangler deploy
```

## Quick Verification

```bash
# Public health & honest runtime attestation
curl -fsSL https://sync.voyager-api.link/health | jq .
curl -fsSL https://sync.voyager-api.link/.well-known/voyager-attestation.json | jq .

# Signed 1-Click Eject export (canonical: "${ts}.GET./export.")
TS=$(date +%s)
SIG=$(printf '%s.GET./export.' "$TS" | openssl dgst -sha256 -hmac "$AURIS_API_SECRET" -hex | awk '{print $NF}')
curl -fsSL \
  -H "X-Auris-Timestamp: $TS" \
  -H "X-Auris-Signature: sha256=$SIG" \
  "https://sync.voyager-api.link/export?limit=100" | jq .
```

## License

MIT License — Copyright (c) 2026 Nexartis LLC. See [LICENSE](./LICENSE).
