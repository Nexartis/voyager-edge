# Content Vault Worker (`vault.voyager-api.link`)

Sovereign Verifiable Encrypted Blob & Catalog Plane (`ContentVaultDO` + R2 `CONTENT_VAULT_R2`) implementing `BlobObjectV2`.

## Security & Trust Boundary Properties
- **Per-Chunk R2 Storage (`<AURIS_VAULT_R2_PREFIX><bundle_id>/chunks/<idx_8hex>`):** Avoids R2 5 MiB multipart limits and supports resumable chunk uploads.
- **Server-Verified SHA-256 Merkle Tree + `O(log N)` Proofs:** Validates leaf hashes, proof depth, bit-path parity, and odd-tail duplication before finalizing bundles (`GET /v1/vault/bundles/:bundleId/merkle-proof?chunk=<idx>`).
- **0-Second Revocation & Proof-of-Possession:** Ed25519 PoP v2 headers (`X-Omarchy-Device-{Kid,Timestamp,Nonce,Signature}`) with persistent replay nonces; `Authorization: VaultGrant <token>` only (`?grant=` / `?token=` query tokens rejected fail-closed).
- **Residency Confinement:** Enforces `CONTENT_VAULT_DO.jurisdiction(j)` for `eu` / `fedramp` when `AURIS_DO_JURISDICTION` is configured, and confines all R2 keys to normalized `AURIS_VAULT_R2_PREFIX`.
- **Padded Encrypted Catalog Deltas:** Fixed `1024` / `4096` byte padding buckets with monotonic `sync_seq` and sticky tombstones.

## Authentication

- **Owner / Registered Device PoP v2 (`X-Omarchy-*`) or Admin HMAC (`X-Auris-*`):**
  - Ed25519 PoP v2 headers: `X-Omarchy-Device-Kid`, `X-Omarchy-Device-Timestamp`, `X-Omarchy-Device-Nonce`, `X-Omarchy-Device-Signature` (`mka-root` verified against `AURIS_MKA_ROOT_PK`; registered devices verified against `ContentVaultDO`).
  - Admin HMAC-SHA256 fallback (300-second replay window): `X-Auris-Timestamp`, `X-Auris-Nonce`, `X-Auris-Signature` signed with `AURIS_API_SECRET`.
- **Streaming Read Grants (`Authorization: VaultGrant <token>`):** Signed capability token verified by `ContentVaultDO` against grant epoch/expiry/revocation state. Query-string tokens (`?grant=`, `?token=`) are always rejected.

## Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Worker health (`{ ok, service, worker, do_bound, r2_bound, prefix_isolated, mka_bound }`) |
| `HEAD` | `/health` | Public | Empty `200 OK` liveness check with security headers |
| `GET` | `/.well-known/voyager-attestation.json` | Public | Worker role, DO jurisdiction, binding telemetry, and `CF_VERSION_METADATA` |
| `POST` | `/v1/vault/devices/register` | `mka-root` / HMAC | Register an active Ed25519 device key |
| `POST` | `/v1/vault/devices/:kid/revoke` | `mka-root` / HMAC | Immediately revoke a device key |
| `GET` | `/v1/vault/devices` | PoP v2 / HMAC | List registered devices and revocation state |
| `POST` | `/v1/vault/bundles/init` | PoP v2 / HMAC | Initialize a `BlobObjectV2` chunked upload and reserve quota |
| `PUT` | `/v1/vault/bundles/:id/chunks/:idx` | PoP v2 / HMAC | Upload an encrypted bundle chunk (`<= 512 KiB` default / bounded payload) |
| `POST` | `/v1/vault/bundles/:id/complete` | PoP v2 / HMAC | Verify chunk count, SHA-256 Merkle root, and commit bundle metadata |
| `GET` | `/v1/vault/bundles/:id` | PoP v2 / HMAC / Grant | Inspect bundle metadata and status |
| `DELETE` | `/v1/vault/bundles/:id` | PoP v2 / HMAC | Delete bundle metadata and sweep R2 chunk objects |
| `GET` | `/v1/vault/bundles/:id/chunks/:idx` | `VaultGrant` / PoP v2 / HMAC | Stream encrypted chunk bytes (`200 OK` or HTTP `206 Partial Content` / `416`) |
| `GET` | `/v1/vault/bundles/:id/merkle-proof?chunk=<idx>` | `VaultGrant` / PoP v2 / HMAC | Fetch server-stored `O(log N)` binary SHA-256 Merkle inclusion proof |
| `POST` | `/v1/vault/bundles/:id/grants` | PoP v2 / HMAC | Issue short-lived `Authorization: VaultGrant` token for chunk reads & proofs |
| `POST` | `/v1/vault/bundles/:id/acl/grant` | PoP v2 / HMAC | Grant read/epoch ACL access on a bundle |
| `POST` | `/v1/vault/bundles/:id/acl/revoke` | PoP v2 / HMAC | Bump revocation epoch (`0s` immediate invalidation of prior grants) |
| `PUT` | `/v1/vault/catalog/items/:itemId` | PoP v2 / HMAC | Upsert padded encrypted catalog envelope (`1024`/`4096` B, rejects plaintext keys) |
| `GET` | `/v1/vault/catalog/deltas?since_seq=<n>` | PoP v2 / HMAC | Poll monotonic `sync_seq` encrypted catalog envelopes + sticky tombstones |
| `GET` | `/v1/vault/export` | `mka-root` / HMAC | 1-Click Eject paginated export of active bundles & encrypted catalog records |

## Environment Variables & Bindings

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `AURIS_WORKER_NAME` | Var | `voyager-content-vault` | Worker name reported by `/health` and attestation |
| `AURIS_OPERATOR_SLUG` | Var | `default` | Operator slug scoping Durable Object `vault:<slug>` |
| `AURIS_DO_JURISDICTION` | Var | `default` | Set to `eu` or `fedramp` to enforce `CONTENT_VAULT_DO.jurisdiction(...)` |
| `AURIS_VAULT_R2_PREFIX` | Var | *(recommended)* | Normalized R2 key prefix confining all chunk objects to a tenant namespace |
| `AURIS_VAULT_QUOTA_BYTES` | Var | *(unlimited if unset)* | Per-vault byte quota enforced during bundle init and chunk upload |
| `AURIS_MKA_ROOT_PK` | Secret | *(required for device reg)* | Base64 Ed25519 Machine Key Authority (`mka-root`) public key |
| `AURIS_VAULT_GRANT_SECRET` | Secret | *(falls back to `AURIS_API_SECRET`)* | Dedicated HMAC key signing `VaultGrant` capability tokens |
| `AURIS_API_SECRET` | Secret | *(required for admin HMAC)* | Shared HMAC-SHA256 admin API secret |
| `CONTENT_VAULT_DO` | SQLite DO Binding | *(required)* | `ContentVaultDO` SQLite Durable Object namespace |
| `CONTENT_VAULT_R2` | R2 Binding | *(required)* | R2 bucket storing encrypted chunks under `AURIS_VAULT_R2_PREFIX` |

## Quick Verification & Bundle Flow

```bash
# Public health & runtime attestation (verifies ContentVaultDO, R2 binding, prefix isolation, DO jurisdiction)
curl -fsSL https://vault.voyager-api.link/health | jq .
curl -fsSL https://vault.voyager-api.link/.well-known/voyager-attestation.json | jq .

# BlobObjectV2 lifecycle (signed via Ed25519 PoP v2 X-Omarchy-* or admin X-Auris-* HMAC):
# 1. Initialize bundle quota & chunked upload:
#    POST /v1/vault/bundles/init
# 2. Upload encrypted 512 KiB chunks to R2 prefix:
#    PUT  /v1/vault/bundles/:bundleId/chunks/0
# 3. Commit & verify SHA-256 Merkle root (odd-tail leaf duplication):
#    POST /v1/vault/bundles/:bundleId/complete
# 4. Stream encrypted chunks & verify O(log N) Merkle proofs with a revocable grant:
#    GET  /v1/vault/bundles/:bundleId/merkle-proof?chunk=0 \
#         -H "Authorization: VaultGrant <token>"
#    GET  /v1/vault/bundles/:bundleId/chunks/0 \
#         -H "Authorization: VaultGrant <token>" \
#         -H "Range: bytes=0-65535"
```

## Deployment
```bash
cp wrangler.toml.example wrangler.toml
# Populate account_id and CONTENT_VAULT_R2 bucket_name in wrangler.toml
CI=true WRANGLER_SEND_METRICS=false wrangler deploy
```
