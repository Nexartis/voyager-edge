# Voyager Edge (`Nexartis/voyager-edge`)

Open-source, MIT-licensed, zero-knowledge trust-boundary Cloudflare Workers for the [Voyager Suite](https://voyagersuite.com) ([Interactive Showcase](https://nexartis.github.io/voyager-edge/) · [Live Edge Hub](https://voyager-api.link/)).

Every Worker in this repository sits directly on the cryptographic trust boundary between untrusted network traffic and your local [Omarchy](https://github.com/Nexartis/omarchy-kit) workstation. All six Workers are zero-dependency ES modules with SQLite Durable Objects, verifiable cryptographic attestations, and a zero-dependency Node.js test suite (`37` tests).

## The 6 Trust-Boundary Workers

| Worker | Durable Objects | Storage | Responsibility |
| :--- | :--- | :--- | :--- |
| [`email-ingress`](./email-ingress/) | `IngressSpoolDO` | SQLite DO + R2 (`INGRESS_COLD_R2`) + KV fallback | Inbound Cloudflare Email Routing ingress, live TLS 1.3 tunnel forwarding, FIPS-203 ML-KEM-768 RAM sealing, zero-eviction hot-to-cold R2 holding, two-phase `/drain` -> `/ack`, and hibernatable WebSocket push (`/ws`). |
| [`sync-relay`](./sync-relay/) | `SyncVaultDO`, `MailboxDO` | SQLite DO + KV fallback | Ciphertext-only WAL delta sync (`enc:v1` / `ML-KEM-768` / `ML-KEM-1024`), hibernatable WebSocket delta fan-out, and v2 metadata-stripped blind-relay pairwise mailboxes (`omarchy.relay-envelope/v1`) with split-direction Put/Pop HMAC auth. |
| [`key-directory`](./key-directory/) | `WebVhRegistryDO`, `PrekeyBundleDO`, `SecureReadDO` | SQLite DO + KV fallback | `did:web` mirror, hash-chained Ed25519 `did:webvh` v2 verifiable history with fail-closed deactivation, atomic single-consume SPK/OPK prekey claims, WKD/MTA-STS, and zero-knowledge Secure Read Links (`/r/:id` with fragment-only `#k=` key). |
| [`mesh-rendezvous`](./mesh-rendezvous/) | `MeshRendezvousDO` | SQLite DO + KV fallback | Ephemeral WireGuard + Rosenpass fleet peer discovery (`wg_pubkey`, `rosenpass_kem_pk_sha256`, validated endpoints, 100-peer cap, automatic Alarm TTL expiry). |
| [`releases-hub`](./releases-hub/) | — | KV (`AURIS_RELEASES_KV`) | Telemetry-free (`X-Auris-Telemetry: none`), `ML-DSA-65`-signed release manifest distribution (`stable`, `beta`, `nightly`). |
| [`content-vault`](./content-vault/) | `ContentVaultDO` | SQLite DO + R2 (`CONTENT_VAULT_R2`) | Sovereign verifiable `BlobObjectV2` store with 512 KiB per-chunk R2 objects, server-verified binary SHA-256 Merkle proofs (`/merkle-proof`), Ed25519 PoP v2 + HMAC replay defense, `Authorization: VaultGrant` with 0s DO revocation, HTTP `206` range reads, monotonic `sync_seq` padded encrypted catalog deltas, and `eu`/`fedramp` DO jurisdiction enforcement. |

## Zero-Knowledge & Post-Quantum Architecture

- **FIPS-203 ML-KEM-768 RAM Sealing (`email-ingress`):** When an Operator's workstation is offline, `email-ingress` seals inbound mail in Worker RAM *before* it ever touches Durable Object SQLite or R2 (`voyager.ingress.sealed.v1`). Sealing uses a pure-JS FIPS-203 `ML-KEM-768` implementation (verified in CI against Node.js WebCrypto `ML-KEM-768` `decapsulateBits`), optionally combined in hybrid mode with `X25519`, deriving a per-item AES-256-GCM key via HKDF-SHA256 bound to `aad_sha256`. Unsealed writes to `INGRESS_COLD_R2` are unconditionally rejected.
- **Zero-Eviction Holding & Two-Phase Commit (`IngressSpoolDO` + `INGRESS_COLD_R2`):** Sealed items `<= 64 KiB` live hot in `IngressSpoolDO`; items `> 64 KiB`, older than 14 days, or beyond 500 hot items spill cleanly into R2 with zero destructive eviction. `POST /drain` grants a time-limited lease; `POST /ack` purges DO + R2 only after the local SQLCipher database commits.
- **Ciphertext-Only Sync & Blind-Relay Mailboxes (`SyncVaultDO` & `MailboxDO`):** `sync-relay` enforces strict ciphertext envelopes and rejects any `plaintext` or nested `plaintext` field (`400`). Pairwise `/v2/mailboxes/:id/envelopes` enforce a strict field allowlist (`omarchy.relay-envelope/v1` + optional lowercase 64-hex `wire_digest`), separate `put_mac_key` vs `pop_mac_key` authentication, and replay-protected nonces.
- **Verifiable Identity & Race-Free Prekeys (`WebVhRegistryDO` & `PrekeyBundleDO`):** `did:webvh` log updates validate cryptographic hash chains and `Ed25519` `aurisProof` signatures directly in the Worker; revocation atomically propagates to `PrekeyBundleDO` and fails closed with `409 did_deactivated`. One-Time Prekey claims pop atomically inside SQLite DO storage with Signed Prekey fallback.
- **Sovereign Verifiable Content Vault (`ContentVaultDO` / `BlobObjectV2`):** Stores per-chunk R2 objects under an immutable tenant prefix (`AURIS_VAULT_R2_PREFIX`) with server-verified SHA-256 Merkle trees, Ed25519 PoP v2 + HMAC replay defense, `Authorization: VaultGrant` headers (no `?grant=` query tokens) with instant DO revocation, spec-compliant HTTP `206 Partial Content`, 24h orphan upload GC, padded encrypted catalog sync (`sync_seq`), and `CONTENT_VAULT_DO.jurisdiction(j)` enforcement when `AURIS_DO_JURISDICTION` is `eu` or `fedramp`.
- **Fail-Closed Auth & Hardened Headers:** Privileged routes verify constant-time HMAC-SHA256 (`crypto.subtle.timingSafeEqual`) within a 300-second replay window before buffering request bodies, reject malformed percent-encoding (`400`), enforce strict body size caps (`413`), and emit `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Strict-Transport-Security`.
- **Honest Runtime Attestation:** `GET /.well-known/voyager-attestation.json` exposes exact storage backend, Durable Object jurisdiction, ML-KEM-768 sealing readiness, and `CF_VERSION_METADATA` for client verification.

## Self-Hosting & 1-Click Eject

You own your keys and can move off hosted infrastructure to your own Cloudflare account at any time without vendor lock-in:

1. **Export existing encrypted state (1-Click Eject):**
   - Call `GET /export?cursor=<key>&limit=100` (HMAC-signed) on your hosted `email-ingress` (`IngressSpoolDO`) and `sync-relay` (`SyncVaultDO`) instances to paginate all sealed/encrypted records (cold R2 items are hydrated automatically as sealed envelopes).
2. **Deploy any or all 6 Workers to your own Cloudflare account:**
   ```bash
   cd email-ingress   # repeat for sync-relay, key-directory, mesh-rendezvous, releases-hub, content-vault
   cp wrangler.toml.example wrangler.toml
   # Fill in your Cloudflare account_id, KV namespace IDs, R2 bucket, and routes in wrangler.toml (gitignored)
   wrangler secret put AURIS_WEBHOOK_SECRET   # or AURIS_API_SECRET (+ optional AURIS_VAULT_GRANT_SECRET / AURIS_MKA_ROOT_PK for content-vault) per worker README
   CI=true WRANGLER_SEND_METRICS=false wrangler deploy
   ```
3. **Point your Voyager Suite client** to your own Worker custom domains and verify `GET /health` and `GET /.well-known/voyager-attestation.json`.

See each Worker's `README.md` and `wrangler.toml.example` for exact bindings, Durable Object migrations, and environment variables.

## Wire & Environment Name Compatibility

> **Note:** Environment variable prefixes (`AURIS_*`), HTTP signature headers (`X-Auris-Timestamp`, `X-Auris-Signature`, `X-Auris-Telemetry`), and proof keys (`aurisProof`) are **stable compatibility wire/environment names** preserved across Voyager Suite clients (`auris-core`, `aurisd`, `voyager-mail`) and self-hosted edge deployments. Do not rename them without a coordinated protocol version bump.

## Local Testing & Verification

Requires Node.js `>= 24.7` (for built-in `node:sqlite` and WebCrypto `ML-KEM-768` `decapsulateBits`). Zero `npm install` required:

```bash
# Run the full 37-test open edge worker suite
node --test test-open-workers.mjs

# Syntax-check all 6 Workers
for w in email-ingress sync-relay key-directory mesh-rendezvous releases-hub content-vault; do
  node --check "$w/worker.js"
done
```

## Related Projects

- [Voyager Edge Showcase](https://nexartis.github.io/voyager-edge/) & [Voyager API Hub](https://voyager-api.link) — Interactive documentation and live edge status
- [Voyager Suite](https://voyagersuite.com) — Post-quantum local-first communication & workstation suite
- [`Nexartis/omarchy-kit`](https://github.com/Nexartis/omarchy-kit) ([Showcase](https://nexartis.github.io/omarchy-kit/)) — MIT-licensed C++20 / Qt 6 foundational libraries, `OmarchyKit::Crypto`, and `omarchy-meshd`
- [`Nexartis/omarchy-rocks`](https://github.com/Nexartis/omarchy-rocks) ([Showcase](https://nexartis.github.io/omarchy-rocks/)) — Native Linux Wayland broadcast & vault player using `BlobObjectV2` and RAM-only `VaultStreamProxy`
- [Nexartis Cognition](https://nexartis.ai) — Open-source research, provenance ledger, and systems map

## License

MIT License — Copyright (c) 2026 Nexartis. See [LICENSE](./LICENSE) and [REUSE.toml](./REUSE.toml).
