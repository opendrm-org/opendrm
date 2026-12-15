# License signing public keys

Each `<key-id>.pub` file here holds one base64-encoded ed25519 public key.
openDRM accepts an Enterprise license file only if it is signed by the
private key matching one of these files.

The private keys live only in the private `license-issuer` repository's
secret store. Never put a private key in this repository.

To rotate: add the new `.pub` file, ship a release, start signing with the
new key, and remove the old file once every license signed with it expired.
