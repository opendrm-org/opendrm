# Admin API

Postgres mode only. It listens on `admin_listen` (default `127.0.0.1:8081`),
not on the port players reach, and is off until `OPENDRM_ADMIN_TOKEN` (32+
characters) is set. Every request needs:

```
Authorization: Bearer $OPENDRM_ADMIN_TOKEN
```

Bodies are JSON. Errors look like
`{"error": {"code": "tenant_not_found", "message": "..."}}`.

## Instance and license

| | |
|---|---|
| `GET /admin/v1/instance` | instance id, version, edition, license state, tenant count |
| `GET /admin/v1/license` | license state: `edition`, `phase` (`none`, `active`, `grace`, `expired`), the license, `grace_ends` |
| `PUT /admin/v1/license` | body: the license file as issued. Verified before it is stored. |

## Tenants

| | |
|---|---|
| `GET /admin/v1/tenants[?include_deleted=true]` | list |
| `POST /admin/v1/tenants` | `{"id", "name", "plan", "hosts": [...]}`; answers `{"tenant", "token_secret"}`. **The token secret is shown only here.** |
| `GET /admin/v1/tenants/{id}` | one tenant |
| `POST /admin/v1/tenants/{id}/suspend` · `/resume` | playback is refused while suspended (`service_suspended`) |
| `DELETE /admin/v1/tenants/{id}` | stops playback; restorable for 7 days (`purge_after`) |
| `POST /admin/v1/tenants/{id}/restore` | within the window |
| `POST /admin/v1/tenants/{id}/token-secret/rotate` | `{"token_secret"}`; the old secret stops working at once |
| `POST /admin/v1/tenants/{id}/hosts` | `{"host": "drm.example.com"}` |
| `DELETE /admin/v1/tenants/{id}/hosts/{host}` | |
| `GET /admin/v1/tenants/{id}/policies` | stored policies, plus opendrm.json ones for `default` (`source: "config"`) |
| `PUT /admin/v1/tenants/{id}/policies/{name}` | a policy, as in opendrm.json |
| `DELETE /admin/v1/tenants/{id}/policies/{name}` | |
| `GET /admin/v1/tenants/{id}/keys[?title=]` | key metadata; key material is never returned |
| `POST /admin/v1/tenants/{id}/keys` | `{"title", "track", "policy", "requires_hardware"}` |
| `GET /admin/v1/tenants/{id}/fairplay` | the stored FairPlay credentials described: `subject`, `not_after`, `certificate_sha1`, `encryption_scheme`; never the keys |
| `PUT /admin/v1/tenants/{id}/fairplay` | `{"certificate", "private_key_1024", "private_key_2048", "provisioning_data", "ask", "encryption_scheme"}`: binary files base64, keys PEM, ASk hex. See [fairplay.md](fairplay.md). |
| `DELETE /admin/v1/tenants/{id}/fairplay` | |
| `GET /admin/v1/tenants/{id}/usage[?from=YYYY-MM-DD&to=]` | daily licenses granted/denied and peak streams (default: last 30 days) |

## Usage and events

| | |
|---|---|
| `GET /admin/v1/usage[?tenant=&from=&to=]` | every tenant's daily usage |
| `GET /admin/v1/events[?after=<seq>&limit=<n>&tenant=]` | events with `seq > after`, oldest first, up to 1000; resume from `next_after` |

## Codes

| HTTP | code |
|---|---|
| 400 | `invalid`, `bad_json`, `bad_date`, `unknown_policy`, `license_malformed`, `license_unknown_key`, `license_bad_signature`, `license_wrong_instance` |
| 401 | `unauthorized` |
| 403 | `edition_limit` |
| 404 | `tenant_not_found`, `key_not_found`, `fairplay_not_configured`, `not_found` |
| 409 | `tenant_exists`, `tenant_deleted`, `tenant_not_deleted`, `host_taken`, `secret_from_environment` |
| 410 | `restore_window_passed` |
