# opendrm architecture

opendrm is a self-hosted DRM control plane. Phase 1 (built) is the key store,
license server and policy engine. The packager and the console are planned
(see Phases). Operators run it on their own servers. Nobody is billed per
device, per license or per customer.

The UI/UX for every surface is designed in Paper:
"opendrm — Design Language & Product UI".

## Stack

| Piece | Language | Notes |
|---|---|---|
| Server: license server, key store, policy, CLI (packager planned) | Go | One static binary (`opendrm`). A Docker image is planned; there is no Dockerfile yet |
| Console and website (planned) | Vue.js (TypeScript) | Not built yet. Intended to build to static files served by the Go binary |
| Playback-token SDK | Python first, Node next (planned) | Used by the operator's backend. The Python SDK is not on PyPI yet; install it from its repository |
| Players | Shaka (web), Media3 (Android), AVPlayer (iOS), expo-video | Intended to need configuration only, no fork. Not tested yet |

## Request flow (every play)

```
player ──(license challenge + Bearer playback token)──► opendrm /v1/license/clearkey
                                                         or /v1/hls-key/{kid}
                                                         │
                                  1. token signature      │  invalid_token
                                  2. token age            │  token_expired
                                  3. entitled to title    │  not_entitled
                                  4. device not revoked   │  device_revoked
                                  5. country              │  geo_blocked
                                  6. security level       │  security_level
                                  7. streams at once      │  concurrency
                                                         ▼
                                  DRM backend wraps the content key
                                  (clearkey · hls-aes now; widevine · fairplay later)
```

Streams are checked last because a granted request takes a stream slot; a
request denied for any other reason must not use one up.

## Packages

| Path | What it does |
|---|---|
| `internal/keystore` | Content keys (16-byte KID + 16-byte AES key). Every key is wrapped with the master key (AES-256-GCM, KID as associated data) before it is stored. |
| `internal/token` | Playback tokens: HS256 JWTs signed by the operator's backend with a shared secret. |
| `internal/policy` | Per-title rules: required claims, token age, stream limit, blocked countries. |
| `internal/session` | Active-stream tracking with a lease (renewed by each license request) and device revocation. |
| `internal/license` | HTTP handlers for each DRM system and the shared authorisation pipeline. |
| `internal/config` | `opendrm.json` loading and defaults. |
| `internal/db` | Postgres pool and embedded, numbered SQL migrations (plus River's). |
| `internal/tenant` | Tenants, hosts, per-tenant policies and keys; resolves each license request to a tenant by Host. |
| `internal/events` | Transactional outbox: an event row is written in the same transaction as the change it describes, and a River job per webhook endpoint delivers it. |
| `internal/jobs` | River client: webhook delivery and the hourly purge of deleted tenants. |
| `internal/usage` | Licenses granted/denied and peak streams per tenant per day. |
| `internal/entitlement` | Verifies Enterprise license files offline (ed25519) and decides edition limits. |
| `internal/admin` | Admin HTTP API (`/admin/v1`), bearer-token protected, on its own listener. |
| `cmd/opendrm` | CLI: `serve`, `migrate`, `keys`, `token`, `version`. |

## Two modes

| | File mode | Postgres mode |
|---|---|---|
| Turned on by | no `OPENDRM_DATABASE_URL` | `OPENDRM_DATABASE_URL` set |
| Tenants | one | one (Community) or as many as the license allows |
| Keys | `data/keys.json` | `content_keys`, wrapped with the tenant's data key |
| Admin API, webhooks, usage | no | yes |

In Postgres mode each tenant has a random 32-byte data key, stored wrapped by
the master key with the tenant id as associated data. Content keys and the
tenant's token secret are wrapped by that data key. A key row copied to
another tenant cannot be unwrapped there, and purging a tenant destroys its
data key, so its content keys are unrecoverable even from backups taken
after the purge.

Deleting a tenant stops its playback at once; it can be restored for 7 days,
after which the hourly purge job removes it. Events and usage rows remain.

## Events

Every change writes an event row in the same transaction (tenant created,
suspended, resumed, deleted, restored, purged; host added or removed; token
secret rotated; key created; policy updated or deleted; license file
uploaded). Event writes take an advisory lock until commit, so sequence
numbers become visible in order and `GET /admin/v1/events?after=<seq>` never
skips one. For each configured webhook a River job posts the event as a
CloudEvent (`type` prefixed `org.opendrm.`, extensions `tenantid` and
`sequence`), signed the Standard Webhooks way. Give the secret as `whsec_` plus base64
(`echo whsec_$(openssl rand -base64 32)`) and receivers can verify with any
Standard Webhooks library using the same string. Deliveries retry with backoff
for about a day; a 410 answer stops them.

## Enterprise license file

A license file is JSON holding a base64 payload and an ed25519 signature,
issued by Shipscale. openDRM verifies it offline against public keys built
into the binary (`internal/entitlement/keys`) and never phones home. It can
be put on disk (`license_file` in opendrm.json) or uploaded with
`PUT /admin/v1/license`; the one that expires last wins. When it expires,
playback is not affected: for 30 days nothing new can be added that needs
Enterprise, after which Community limits apply.

Client SDKs live in separate Apache-2.0 repositories under
[opendrm-org](https://github.com/opendrm-org), starting with
[opendrm-python](https://github.com/opendrm-org/opendrm-python)
(`playback_token()` for the operator's backend).

## DRM backends

| System | Status | Covers |
|---|---|---|
| ClearKey (W3C EME) | Phase 1 | Chrome, Firefox, Edge, Android (software protection) |
| HLS AES-128 key delivery | Phase 1 | Safari, iOS (software protection) |
| Widevine | Phase 2, after Google's credentials | Browsers, Android (L1 hardware on most phones) |
| FairPlay | Phase 2, after Apple's credentials | Safari, iOS, Apple TV (hardware) |

Keys marked `requires_hardware` (typically the 1080p track) are never released
to a software-only system. For ClearKey the license simply omits those keys, so
the player restricts itself to the lower renditions.

## Phases

1. **License server (this phase):** key store, tokens, policy, streams,
   ClearKey and HLS-AES endpoints, CLI, Python SDK.
2. **Packaging:** `opendrm package` (CMAF cbcs, HLS + DASH) and the SPEKE v2
   endpoint for AWS MediaConvert.
3. **Widevine and FairPlay backends** once credentials arrive.
4. **Console (Vue)**, persistent license log, admin API, CDN URL signing.
5. Offline licenses, forensic watermarking, leak tracing.
