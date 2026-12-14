# Voyager Mesh Rendezvous (`mesh.voyager-api.link`)

Authenticated WireGuard + Rosenpass ML-KEM fleet peer discovery worker for the Auris Voyager Suite.

## Validation & Security Design

- All `/peers/:machineId` registrations are strictly validated before storage in `MeshRendezvousDO` or `AURIS_MESH_KV`:
  - `:machineId`: `^[A-Za-z0-9._-]{1,64}$`
  - `domain`: lowercase DNS hostname matching `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$` (`<= 253` chars)
  - `wg_pubkey`: WireGuard base64 public key matching `^[A-Za-z0-9+/]{42,44}={0,2}$`
  - `rosenpass_kem_pk_sha256`: 64-character hex SHA-256 digest matching `^[0-9a-fA-F]{64}$` (normalized to lowercase on storage)
  - `endpoints[]`: array of **1..16** non-empty endpoint strings, each **<= 128** trimmed characters
  - `ttl_sec`: optional integer in **`60..3600`** seconds (defaults to `AURIS_MESH_DEFAULT_TTL_SEC`, clamped to `60..3600`, fallback `600`)
- `GET /health` and `HEAD /health` emit `HEALTH_HEADERS`:
  - `Content-Type: application/json; charset=utf-8`
  - `X-Content-Type-Options: nosniff`
  - `Cache-Control: no-store`
  - `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`

## Authentication

All `/peers` endpoints require constant-time HMAC-SHA256 authentication with a **300-second** replay window:

- `X-Auris-Timestamp`: Unix timestamp in seconds (`/^\d+$/`)
- `X-Auris-Signature`: `sha256=<hex(HMAC-SHA256(AURIS_API_SECRET, "${ts}.${method}.${pathname}.${body}"))>`

## Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Worker health (`{ ok, service, worker, storage_backend, kv_bound, do_bound }`) with `HEALTH_HEADERS` |
| `HEAD` | `/health` | Public | Empty `200 OK` liveness check with `HEALTH_HEADERS` |
| `GET` | `/.well-known/voyager-attestation.json` | Public | Worker role, storage backend, and `CF_VERSION_METADATA` attestation |
| `POST` | `/peers/:machineId` | HMAC | Register or refresh `{ domain, wg_pubkey, rosenpass_kem_pk_sha256, endpoints[], ttl_sec? }` (`endpoints[]` `1..16` <= 128 chars, `ttl_sec` `60..3600`, default `600`, max `100` active peers) |
| `GET` | `/peers` | HMAC | List all live fleet peers sorted by `machine_id` |
| `DELETE` | `/peers/:machineId` | HMAC | Immediately revoke/remove a peer |

## Environment Variables & Bindings

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `AURIS_WORKER_NAME` | Var | `voyager-mesh-rendezvous` | Worker name reported by `GET /health` |
| `AURIS_OPERATOR_SLUG` | Var | *(optional)* | Operator slug reported in attestation and used to name the Durable Object (`mesh:<slug>`) |
| `AURIS_DO_JURISDICTION` | Var | `default` | Optional Durable Object jurisdiction (`eu` or `fedramp`) |
| `AURIS_MESH_DEFAULT_TTL_SEC` | Var | `600` | Default peer registration TTL in seconds when `ttl_sec` is omitted (integer clamped to `60..3600`) |
| `AURIS_API_SECRET` | Secret | *(required)* | Shared HMAC-SHA256 API secret |
| `MESH_RENDEZVOUS_DO` | SQLite DO Binding | *(preferred per-Operator)* | Dedicated per-Operator `MeshRendezvousDO` SQLite Durable Object (Alarm TTL expiry, 100-peer cap, `AURIS_DO_JURISDICTION`) |
| `AURIS_MESH_KV` | KV Binding | *(standalone fallback)* | Cloudflare KV namespace storing live peer records (`peer:<machineId>`) |

## Deploy

```bash
cp wrangler.toml.example wrangler.toml
# Edit wrangler.toml with your account_id, AURIS_WORKER_NAME, AURIS_MESH_DEFAULT_TTL_SEC, and AURIS_MESH_KV namespace ID
wrangler secret put AURIS_API_SECRET
CI=true WRANGLER_SEND_METRICS=false wrangler deploy
```

## Quick Verification

```bash
# Public health & runtime attestation
curl -fsSL https://mesh.voyager-api.link/health | jq .
curl -fsSL https://mesh.voyager-api.link/.well-known/voyager-attestation.json | jq .

# Example peer registration payload (signed with "${ts}.POST./peers/workstation-01.${body}")
cat <<'JSON'
{
  "domain": "workstation-01.voyagersuite.com",
  "wg_pubkey": "<base64-wireguard-public-key>",
  "rosenpass_kem_pk_sha256": "<64-hex-sha256-of-rosenpass-kem-pk>",
  "endpoints": ["203.0.113.10:51820"],
  "ttl_sec": 600
}
JSON
```

## License

MIT License — Copyright (c) 2026 Nexartis LLC. See [LICENSE](./LICENSE).
