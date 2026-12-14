# FairPlay Streaming

openDRM issues FairPlay Streaming (FPS) licenses for Safari on the Mac and for
every browser and app on iPhone, iPad, Apple TV and Vision Pro.

FairPlay licenses go through the same checks as every other system: playback
token, policy, country, revoked devices and concurrent streams. FairPlay counts
as hardware-backed, so it can receive hardware-only keys (e.g. 1080p and 4K).

## What you need

1. **FairPlay credentials** from Apple, issued to your Apple Developer account's
   Account Holder. See [getting-drm-credentials.md](getting-drm-credentials.md#fairplay-streaming).
   You end up with four files:

   | File | What it is |
   | --- | --- |
   | `fps_certificate.bin` | your FPS certificate (public; players download it) |
   | 1024-bit private key (PEM) | the key you generated for the certificate request |
   | 2048-bit private key (PEM) | the second key you generated |
   | `provisioning_data.bin` | from Apple's `fps_bundle.zip` |

   Credentials from before SDK 5 have an **ASk** (hex) instead of the 2048-bit
   key and provisioning data. openDRM accepts both.

2. **Apple's Key Server Module (KSM).** Apple's FairPlay Streaming Server SDK
   contains the KSM, which turns a device's request (SPC) into a license (CKC).
   Apple licenses it to your developer account, so openDRM can't ship it:
   download the SDK from <https://developer.apple.com/streaming/fps/>, build the
   reference server in `Development/Key_Server_Module/Rust`, and run it where
   only openDRM can reach it (localhost, or a private network). Requests to
   the KSM carry your private keys. openDRM Cloud runs the KSM for you.

## Configure

```json
"fairplay": {
  "ksm_url": "http://127.0.0.1:8090/fps",
  "lease_seconds": 43200,

  "certificate_file": "fairplay/fps_certificate.bin",
  "private_key_1024_file": "fairplay/priv_key_1024.pem",
  "private_key_2048_file": "fairplay/priv_key_2048.pem",
  "provisioning_data_file": "fairplay/provisioning_data.bin"
}
```

- `ksm_url` turns FairPlay on. Without it the FairPlay endpoints answer 501.
- `lease_seconds` is how long a key stays usable on the device (default 12 h).
- The four file settings hold the **default tenant's** credentials (file mode,
  or single-tenant Postgres mode). Paths are relative to `opendrm.json`. Use
  `ask_env` (an env var holding the hex ASk) for pre-SDK 5 credentials, and
  `"encryption_scheme": "cbc-ts"` if you package with HLS sample-AES TS
  instead of fMP4 `cbcs`.

In Postgres mode each tenant uploads its own credentials instead:

```sh
curl -X PUT localhost:8081/admin/v1/tenants/acme/fairplay \
  -H "Authorization: Bearer $OPENDRM_ADMIN_TOKEN" \
  -d "{\"certificate\": \"$(base64 -w0 fps_certificate.bin)\",
       \"private_key_1024\": $(jq -Rs . priv_key_1024.pem),
       \"private_key_2048\": $(jq -Rs . priv_key_2048.pem),
       \"provisioning_data\": \"$(base64 -w0 provisioning_data.bin)\"}"
```

openDRM checks that the 1024-bit key matches the certificate before storing
anything, then wraps the private keys and provisioning data with the tenant's
data key. `GET` describes the stored set (subject, expiry, SHA-1) without
secrets; `DELETE` removes it.

## Package your content

Encrypt with `cbcs` (fMP4/CMAF) or sample-AES (TS) and write the key URI as
`skd://<key id>`, with the key ID as a UUID or 32 hex characters.

**Use the key ID as the IV.** openDRM gives the KSM the key ID's 16 bytes as the
content IV. Packagers that let you set the IV (Shaka Packager `--iv`, Bento4
`--iv`) should be given the same 16 bytes as the KID.

Track names choose the content type Apple's KSM enforces: names with `audio`
are audio; `uhd`, `2160` or `4k` are UHD (HDCP Type 1); `sd`, `240`–`576` are SD;
everything else is HD (HDCP Type 0, which Apple requires for HD). Hardware-only
SD keys also get HDCP Type 0.

## Endpoints

| | |
| --- | --- |
| `GET /v1/fairplay/certificate` | the tenant's `fps_certificate.bin`. Public; cacheable for an hour. |
| `POST /v1/license/fairplay` | SPC in, CKC out. Needs the playback token (`Authorization: Bearer`, or `?token=`). |

The license endpoint accepts the request shapes players send, and answers in
the same shape:

| Request | Response |
| --- | --- |
| raw SPC bytes, key named with `?kid=` or `?uri=` | raw CKC (`application/octet-stream`) |
| `{"spc": "<base64>", "kid" or "uri": "skd://..."}` | `{"ckc": "<base64>"}` |
| Apple's sample format: `{"fairplay-streaming-request": {"streaming-keys": [{"id", "uri", "spc"}]}}` | `{"fairplay-streaming-response": {"streaming-keys": [{"id", "uri", "status": 0, "ckc"}]}}` |
| form `spc=<base64>&assetId=<kid>` | `<ckc>base64</ckc>` |

If the request doesn't name the key, openDRM asks the KSM which asset the SPC
is for and uses that, so `skd://<key id>` in the playlist is enough.

Refusals use the same JSON as the other license endpoints, plus:

| HTTP | `reason` | |
| --- | --- | --- |
| 501 | `fairplay_unavailable` | no KSM configured, or the tenant has no credentials |
| 400 | `invalid_spc` | the KSM rejected the SPC; `detail.ksm_status` has Apple's status code |

When the KSM rejects an SPC the stream slot the request took is given back.

## Player setup

- **Safari (EME):** fetch the certificate from `/v1/fairplay/certificate`,
  create the session with `skd://<key id>`, and POST the SPC to
  `/v1/license/fairplay` with the playback token.
- **iOS / tvOS (`AVContentKeySession`):** use the same certificate URL; in
  `contentKeySession(_:didProvide:)` POST the SPC bytes to
  `/v1/license/fairplay` and hand the CKC bytes back.
