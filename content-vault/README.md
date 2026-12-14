# Content Vault Worker (`content-vault`)

Sovereign Verifiable Encrypted Blob & Catalog Plane (`ContentVaultDO` + R2 `CONTENT_VAULT_R2`) implementing `BlobObjectV2`.

## Security & Trust Boundary Properties
- **Per-Chunk R2 Storage (`<AURIS_VAULT_R2_PREFIX><bundle_id>/chunks/<idx_8hex>`):** Avoids R2 5 MiB multipart limits and supports resumable chunk uploads.
- **Server-Verified SHA-256 Merkle Tree + `O(log N)` Proofs:** Validates leaf hashes, proof depth, bit-path parity, and odd-tail duplication before finalizing bundles (`GET /v1/vault/bundles/:bundleId/chunks/:idx/merkle-proof`).
- **0-Second Revocation & Proof-of-Possession:** Ed25519 PoP v2 headers (`X-Omarchy-Device-{Kid,Timestamp,Nonce,Signature}`) with persistent replay nonces; `Authorization: VaultGrant <token>` only (`?grant=` / `?token=` query tokens rejected fail-closed).
- **Residency Confinement:** Enforces `CONTENT_VAULT_DO.jurisdiction(j)` for `eu` / `fedramp` when `AURIS_DO_JURISDICTION` is configured, and confines all R2 keys to normalized `AURIS_VAULT_R2_PREFIX`.
- **Padded Encrypted Catalog Deltas:** Fixed `1024` / `4096` byte padding buckets with monotonic `sync_seq` and sticky tombstones.

## Deployment
```bash
cp wrangler.toml.example wrangler.toml
# Populate account_id and CONTENT_VAULT_R2 bucket_name in wrangler.toml
CI=true WRANGLER_SEND_METRICS=false wrangler deploy
```
