# Contributing to Voyager Edge

Thank you for contributing to `Nexartis/voyager-edge`! This repository provides the six MIT-licensed, zero-dependency Cloudflare Workers on the Voyager Suite trust boundary.

## Prerequisites

- Node.js `>= 24.7` (with built-in `node:sqlite` and WebCrypto `ML-KEM-768` support)
- Optional: `wrangler` CLI if testing live deployments against your own Cloudflare account

## Verification Loop

```bash
# 1. Run the full zero-dependency test suite (37 tests)
node --test test-open-workers.mjs

# 2. Verify syntax of all 6 Workers
for w in email-ingress sync-relay key-directory mesh-rendezvous releases-hub content-vault; do
  node --check "$w/worker.js"
done
```

## Engineering & Security Rules

1. **Zero external runtime dependencies:** Each `*/worker.js` must remain a self-contained ES module targeting the Cloudflare Workers WebCrypto + SQLite Durable Objects runtime.
2. **Preserve fail-closed security invariants:**
   - Never weaken constant-time HMAC verification (`crypto.subtle.timingSafeEqual`), 300-second replay windows, pre-body auth checks, body size caps, plaintext rejection, or R2 sealing gates.
   - Never log or persist plaintext payloads, secret keys, or URL fragments.
   - Keep `AURIS_*` environment variables and `X-Auris-*` HTTP wire headers backward-compatible with Voyager Suite clients.
3. **Never commit secrets or real Cloudflare configs:** Keep `wrangler.toml`, `.dev.vars`, and real `account_id` / KV namespace IDs strictly out of Git. Only `wrangler.toml.example` templates with placeholder values belong in version control.
4. **Pure MIT & SPDX hygiene:** All contributions are licensed under the MIT License and covered by [REUSE.toml](./REUSE.toml).

## Pull Request Checklist

- [ ] `node --test test-open-workers.mjs` passes 100%
- [ ] `node --check` passes for all 6 `*/worker.js` files
- [ ] New security or protocol behavior includes focused unit/adversarial tests in `test-open-workers.mjs`
- [ ] No `wrangler.toml`, secrets, or real Cloudflare account/namespace IDs are included
