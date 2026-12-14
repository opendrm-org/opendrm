# Getting DRM credentials

opendrm is software. It never holds DRM credentials itself: every operator (the
company that runs the streaming service) applies for its own. Apple in particular
only approves the streaming service, not a vendor acting for it.

To reach browsers, Android and iOS you need two:

| DRM | Covers | Cost | Who applies |
|---|---|---|---|
| Widevine | Chrome, Firefox, Edge, Android | No fee; a license agreement with Google is required | Your company |
| FairPlay Streaming | Safari (Mac), every browser on iPhone/iPad, iOS apps | Included in the Apple Developer Program (US$99/yr) | The **Account Holder** of your Apple Developer account |

PlayReady is not needed for these targets.

## FairPlay Streaming

Apple issues FairPlay credentials only to the **Account Holder** of an Apple
Developer account that owns, or is licensed to stream, the content. A DRM
vendor can't request them on your behalf; you request them, and openDRM (or
openDRM Cloud) uses them.

1. Sign in to <https://developer.apple.com/streaming/fps/> as the Account
   Holder (admins and developers see "Your account can't access this page")
   and request FairPlay Streaming access. The form asks whether you own or
   license the content and what your service is. Expect a few days.
2. Once approved, make two private keys and certificate signing requests:

   ```sh
   openssl req -new -newkey rsa:1024 -nodes -keyout priv_key_1024.pem -out csr_1024.csr \
     -subj "/CN=Your Company FairPlay/O=Your Company/C=US"
   openssl req -new -newkey rsa:2048 -nodes -keyout priv_key_2048.pem -out csr_2048.csr \
     -subj "/CN=Your Company FairPlay/O=Your Company/C=US"
   ```

   If you already have a 1024-bit FairPlay key you may reuse it. openDRM Cloud's
   FairPlay setup page generates these for you.
3. In **Certificates, IDs & Profiles → Certificates → +**, choose **FairPlay
   Streaming Certificate**, pick the current SDK version, upload both CSRs and
   download `fps_bundle.zip`. It holds `fps_certificate.bin` and
   `provisioning_data.bin`.
4. Give openDRM the certificate, the provisioning data and both private keys:
   see [fairplay.md](fairplay.md).

Keep the private keys in a secret manager. If you lose them you must request a
new certificate, and players using the old one stop working.

## Widevine

1. Go to <https://www.widevine.com>, open **Contact**, and choose **General
   Questions** to start a license agreement. (Licensees use **Support**
   instead.) Google's contact page: <https://developers.google.com/widevine/contact/support>.
2. Google issues per-organization credentials, first for the **Test**
   environment, then **Production**. There is no fee.
3. Have ready: legal entity, website, what you stream, platforms, rough
   subscriber and monthly-playback numbers, and whether you will run your own
   license service (opendrm) or a Google-hosted one.
4. Approval for small companies can be slow. Interim option: put one of the
   [Widevine third-party license providers](https://www.widevine.com/solutions/widevine-providers)
   behind opendrm's license API, keep keys and entitlement rules in opendrm, and
   swap the provider out once your own credentials arrive.

## Until credentials arrive

opendrm's software-only backends need no agreements:

- **ClearKey** for Chrome, Firefox, Edge and Android, using the same CBCS files
  that Widevine will use later.
- **AES-128 HLS** for Safari and iOS, with keys served behind session tokens.

These stop casual downloading and link sharing, not a determined attacker.
Combine them with signed CDN URLs, concurrency limits and watermarking.
