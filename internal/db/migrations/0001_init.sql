-- openDRM schema, version 1.
--
-- Every row that belongs to an operator carries tenant_id. A self-hosted
-- Community deployment has exactly one tenant, "default".

-- One row describing this deployment. The instance id is shown in the console
-- and may be named in an Enterprise license file.
CREATE TABLE instance (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    instance_id text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
INSERT INTO instance (instance_id)
VALUES ('inst_' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 16));

CREATE TABLE tenants (
    id     text PRIMARY KEY CHECK (id ~ '^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$'),
    name   text NOT NULL,
    plan   text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'deleted')),
    -- The tenant's data key (AES-256), wrapped by the master key with the
    -- tenant id as associated data. Content keys and the token secret are
    -- wrapped with it. Set to NULL when the tenant is purged, which makes
    -- every remaining copy of its content keys unreadable.
    wrapped_key   bytea,
    master_key_id text NOT NULL,
    -- Playback-token secret, wrapped by the tenant key. NULL for the default
    -- tenant, which reads its secret from the environment.
    wrapped_token_secret bytea,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    suspended_at timestamptz,
    deleted_at   timestamptz
);

-- Hostnames that route license requests to a tenant, e.g. drm.kathaa.tv.
CREATE TABLE tenant_hosts (
    host       text PRIMARY KEY CHECK (host = lower(host)),
    tenant_id  text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX tenant_hosts_tenant ON tenant_hosts (tenant_id);

-- Policies for tenants other than "default" (which keeps its policies in
-- opendrm.json). spec has the same shape as a policy in opendrm.json.
CREATE TABLE policies (
    tenant_id  text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name       text NOT NULL,
    spec       jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, name)
);

CREATE TABLE content_keys (
    tenant_id         text NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kid               uuid NOT NULL,
    -- nonce || AES-256-GCM(tenant key, content key), KID as associated data.
    wrapped_key       bytea NOT NULL,
    title             text NOT NULL,
    track             text NOT NULL,
    policy            text NOT NULL,
    requires_hardware boolean NOT NULL DEFAULT false,
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, kid)
);
CREATE INDEX content_keys_title ON content_keys (tenant_id, title);

-- The outbox. A row is written in the same transaction as the change it
-- describes; River jobs deliver it to webhooks, and the admin API serves it
-- as a feed. Rows outlive their tenant on purpose (audit and billing).
CREATE TABLE events (
    id         bigserial PRIMARY KEY,
    event_id   uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    tenant_id  text,
    type       text NOT NULL,
    subject    text NOT NULL DEFAULT '',
    data       jsonb NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX events_tenant ON events (tenant_id, id);

-- Daily usage per tenant. Shown to operators and to openDRM Cloud; never
-- used to charge per license.
CREATE TABLE usage_daily (
    tenant_id        text NOT NULL,
    day              date NOT NULL,
    licenses_granted bigint NOT NULL DEFAULT 0,
    licenses_denied  bigint NOT NULL DEFAULT 0,
    peak_streams     integer NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, day)
);

-- The uploaded Enterprise license file, if any.
CREATE TABLE license_file (
    singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    raw         text NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT now()
);
