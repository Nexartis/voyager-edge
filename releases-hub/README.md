# Voyager Releases Hub (`releases.voyager-api.link`)

Telemetry-free, `ML-DSA-65`-signed release manifest server for the Auris Voyager Suite.

## Channels

Only `stable`, `beta`, and `nightly` channels are accepted (normalized to lowercase). All other channels return `400 Bad Request` (`invalid_channel`).

## Authentication & Signing Requirement

Publishing a manifest via `PUT /channels/:channel/manifest.json` requires:

- Constant-time HMAC-SHA256 authentication with a **300-second** replay window:
  - `X-Auris-Timestamp`: Unix timestamp in seconds (`/^\d+$/`)
  - `X-Auris-Signature`: `sha256=<hex(HMAC-SHA256(AURIS_API_SECRET, "${ts}.${method}.${pathname}.${body}"))>`
- `version`: release version string matching `^[A-Za-z0-9._+-]{1,64}$`
- `sha256`: 64-character hex digest matching `^[0-9a-fA-F]{64}$` (normalized to lowercase on storage)
- `mldsa65_signature`: `ML-DSA-65` signature matching `^[A-Za-z0-9+/=_-]{32,16384}$`
- `published_at`: optional non-empty timestamp string (defaults to current ISO-8601 UTC timestamp if omitted or blank)

Unsigned or invalid manifests are rejected with `400 Bad Request`.

## Security & Telemetry Headers

- `GET /health` and `HEAD /health` emit `HEALTH_HEADERS`:
  - `Content-Type: application/json; charset=utf-8`
  - `X-Content-Type-Options: nosniff`
  - `Cache-Control: no-store`
  - `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`
- `GET /channels/:channel/manifest.json` emits:
  - `Content-Type: application/json; charset=utf-8`
  - `Cache-Control: public, max-age=60`
  - `X-Content-Type-Options: nosniff`
  - `X-Auris-Telemetry: none`

## Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Worker health (`{ ok, service, worker, channels, kv_bound }`) with `HEALTH_HEADERS` |
| `HEAD` | `/health` | Public | Empty `200 OK` liveness check with `HEALTH_HEADERS` |
| `GET` | `/.well-known/voyager-attestation.json` | Public | Worker role, operator slug, KV binding telemetry, and `CF_VERSION_METADATA` attestation |
| `GET` | `/channels/:channel/manifest.json` | Public | Fetch `ML-DSA-65`-signed release manifest (`X-Auris-Telemetry: none`, `Cache-Control: public, max-age=60`) |
| `PUT` | `/channels/:channel/manifest.json` | HMAC | Publish a signed manifest (`version`, lowercase-normalized `sha256`, `mldsa65_signature`, optional `published_at`) |

## Environment Variables & Bindings

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `AURIS_WORKER_NAME` | Var | `voyager-releases-hub` | Worker name reported by `GET /health` |
| `AURIS_OPERATOR_SLUG` | Var | *(optional)* | Operator slug reported in `/.well-known/voyager-attestation.json` |
| `AURIS_API_SECRET` | Secret | *(required for `PUT`)* | Shared HMAC-SHA256 API secret |
| `AURIS_RELEASES_KV` | KV Binding | *(required)* | Cloudflare KV namespace storing channel manifests (`channel:<channel>:manifest`) |

## Verify a Release Manifest from Native C++20 `auris-core`

```bash
auris-core release-check stable https://releases.voyager-api.link /usr/share/auris/keys/voyager-release.mldsa65.pub.pem
```

*(For local `./bin/install-local` installations, the public verification key is installed at `~/.local/share/auris/keys/voyager-release.mldsa65.pub.pem`.)*

## Deploy

```bash
cp wrangler.toml.example wrangler.toml
# Edit wrangler.toml with your account_id, AURIS_WORKER_NAME, and AURIS_RELEASES_KV namespace ID
wrangler secret put AURIS_API_SECRET
CI=true WRANGLER_SEND_METRICS=false wrangler deploy
```

## License

MIT License — Copyright (c) 2026 Nexartis LLC. See [LICENSE](./LICENSE).
