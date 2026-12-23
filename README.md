# opendrm

Self-hosted DRM. No toll per viewer.

opendrm is a source-available license server, key store and policy engine for
video. You run it on your own servers, keep your own keys, and pay nobody per
device, per license or per customer. It is free for a single organization to
self-host; see [License](#license).

## Status

Phase 1 (license server) works today:

- ClearKey licenses for Chrome, Firefox, Edge and Android
- HLS AES-128 key delivery for Safari and iOS
- FairPlay Streaming licenses for Safari and Apple devices, using your own
  Apple credentials and Apple's Key Server Module ([docs/fairplay.md](docs/fairplay.md))
- Playback tokens signed by your backend (Python SDK:
  [opendrm-python](https://github.com/opendrm-org/opendrm-python))
- Policies: required claims, token age, streams at once, blocked countries
- Hardware-only keys (e.g. 1080p) are never released to software-only systems
- Content keys wrapped with a master key (AES-256-GCM) at rest

With Postgres (set `OPENDRM_DATABASE_URL`) it also gives you:

- Tenants, each served on its own hostnames, with its own data key, policies
  and token secret (Community serves one; an Enterprise license adds more)
- An admin API on a separate port, used by the console and openDRM Cloud
- Signed webhooks for every change (CloudEvents, Standard Webhooks signatures)
  and an event feed you can poll
- Daily usage: licenses granted and denied, peak streams

The Widevine backend comes next, once credentials from Google arrive. See
[docs/architecture.md](docs/architecture.md) and
[docs/getting-drm-credentials.md](docs/getting-drm-credentials.md).

## Try it

```sh
go build -o bin/opendrm ./cmd/opendrm
cp opendrm.example.json opendrm.json
export OPENDRM_TOKEN_SECRET=$(openssl rand -hex 32)

bin/opendrm keys create -title ip-c3 -track sd -policy paid-members
bin/opendrm keys create -title ip-c3 -track 1080p -policy paid-members -hardware
bin/opendrm serve
```

Mint a test token and request a ClearKey license:

```sh
TOKEN=$(bin/opendrm token -user user_1 -title ip-c3 -claim plan=paid)
curl -X POST localhost:8080/v1/license/clearkey \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"kids":["<base64url kid>"],"type":"temporary"}'
```

## Run with Postgres

```sh
export OPENDRM_DATABASE_URL=postgres://opendrm:secret@localhost:5432/opendrm
export OPENDRM_ADMIN_TOKEN=$(openssl rand -hex 32)
bin/opendrm serve          # migrates, then serves :8080 and the admin API on 127.0.0.1:8081

# already have keys from file mode? copy them in (same master key):
bin/opendrm keys import -from data/keys.json

curl -H "Authorization: Bearer $OPENDRM_ADMIN_TOKEN" localhost:8081/admin/v1/instance
```

The admin API is described in [docs/admin-api.md](docs/admin-api.md).

## Layout

| Path | |
|---|---|
| `cmd/opendrm` | server and CLI |
| `internal/` | key store, tokens, policy, sessions, license endpoints, tenants, admin API, events, jobs |
| `web/` | Vue console (coming) |
| `docs/` | architecture and credential guides |

## License

The server, console and CLI are under the [Business Source License 1.1](LICENSE):
free to self-host in production for your own organization. Hosting it for
others, running more than one tenant, or offering it as a service needs a
commercial license. Each release becomes Apache-2.0 four years after it ships.

The client SDKs live in their own repositories under
[opendrm-org](https://github.com/opendrm-org) (for example
[opendrm-python](https://github.com/opendrm-org/opendrm-python) and
[opendrm-js](https://github.com/opendrm-org/opendrm-js)). They are Apache-2.0,
so you can embed them anywhere.

Details, including what Enterprise adds, are in [LICENSING.md](LICENSING.md).
