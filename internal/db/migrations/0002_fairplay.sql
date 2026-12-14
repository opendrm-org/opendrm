-- FairPlay Streaming credentials, one set per tenant. The certificate is
-- public (players download it); the private keys, provisioning data and ASk
-- are wrapped by the tenant's data key, so purging the tenant destroys them.
CREATE TABLE fairplay_credentials (
    tenant_id   text PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    certificate bytea NOT NULL,
    -- nonce || AES-256-GCM(tenant key, JSON of the secret parts).
    wrapped_secrets  bytea NOT NULL,
    encryption_scheme text NOT NULL DEFAULT 'cbcs' CHECK (encryption_scheme IN ('cbcs', 'cbc-ts')),
    subject     text NOT NULL,
    not_after   timestamptz NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT now()
);
