# Security Policy

## Trust-Boundary Security Model

`Nexartis/voyager-edge` contains the six open-source, zero-knowledge Cloudflare Workers that form the public network trust boundary for the [Voyager Suite](https://voyagersuite.com):

- **RAM-First Post-Quantum Sealing (`email-ingress`):** Unencrypted inbound email is sealed in Worker RAM with FIPS-203 `ML-KEM-768` (+ optional `X25519` hybrid) + HKDF-SHA256 + AES-256-GCM (`voyager.ingress.sealed.v1`) before touching `IngressSpoolDO` or `INGRESS_COLD_R2`. Unsealed writes to R2 are rejected.
- **Ciphertext-Only Sync & Blind Relay (`sync-relay`):** `SyncVaultDO` and `MailboxDO` reject plaintext payloads (`400`), enforce strict envelope schemas and field allowlists (`omarchy.relay-envelope/v1`), require constant-time HMAC-SHA256 authentication with a 300-second replay window, and enforce split-direction `put_mac_key` / `pop_mac_key` isolation for v2 mailboxes.
- **Verifiable Identity & Prekeys (`key-directory`):** `WebVhRegistryDO` verifies `did:webvh` hash chains and `Ed25519` `aurisProof` signatures directly on the edge, propagates deactivation fail-closed to `PrekeyBundleDO` (`409 did_deactivated`), and enforces fragment-only `#k=` key isolation with strict CSP (`frame-ancestors 'none'`, `X-Frame-Options: DENY`) on Secure Read Links.
- **Content Vault (`content-vault`):** `ContentVaultDO` enforces Ed25519 PoP v2 + HMAC replay nonces, `Authorization: VaultGrant` tokens with 0s epoch revocation (rejecting `?grant=` / `?token=` query strings), binary SHA-256 Merkle proofs with odd-tail duplication checks, normalized `AURIS_VAULT_R2_PREFIX` confinement, plaintext-key rejection on padded catalog envelopes, and `CONTENT_VAULT_DO.jurisdiction(j)` for `eu` / `fedramp`.
- **Pre-Body Authentication & Resource Limits:** All privileged endpoints verify headers and replay windows before buffering request bodies, cap payload sizes (`413`), reject malformed URL percent-encoding (`400`), and emit `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
- **Zero Secrets in Repository:** Production `wrangler.toml` files, account IDs, KV namespace IDs, and HMAC secrets are strictly gitignored and verified clean in CI.

## Supported Versions

Security fixes are applied to the latest release tag and `prod`.

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@nexartis.com** (or via GitHub Private Vulnerability Reporting) rather than opening a public issue. Include the affected Worker (`email-ingress`, `sync-relay`, `key-directory`, `mesh-rendezvous`, `releases-hub`, or `content-vault`), reproduction steps, and commit hash or release tag.
