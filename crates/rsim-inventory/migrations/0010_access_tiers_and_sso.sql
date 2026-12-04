-- Access tiers, SSO providers, group mappings, auth settings, atomic scopes,
-- per-table allowlists and federated user identities.

CREATE TABLE access_tiers (
    id bigserial PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    built_in boolean NOT NULL DEFAULT false,
    scopes text[] NOT NULL DEFAULT ARRAY[]::text[] CHECK (
        scopes <@ ARRAY[
            'rsim.twin.query',
            'rsim.twin.topology',
            'rsim.twin.tables',
            'rsim.twin.export',
            'rsim.twin.sources',
            'rsim.twin.coverage',
            'rsim.twin.claims',
            'rsim.whatif.read',
            'rsim.whatif.write',
            'rsim.inventory.read',
            'rsim.inventory.collect',
            'rsim.inventory.write',
            'rsim.mcp',
            'rsim.tokens.own',
            'rsim.admin'
        ]
    ),
    allowed_tables text[],
    default_own_tokens boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO access_tiers (name, built_in, scopes, allowed_tables, default_own_tokens) VALUES
(
    'admin',
    true,
    ARRAY[
        'rsim.twin.query',
        'rsim.twin.topology',
        'rsim.twin.tables',
        'rsim.twin.export',
        'rsim.twin.sources',
        'rsim.twin.coverage',
        'rsim.twin.claims',
        'rsim.whatif.read',
        'rsim.whatif.write',
        'rsim.inventory.read',
        'rsim.inventory.collect',
        'rsim.inventory.write',
        'rsim.mcp',
        'rsim.tokens.own',
        'rsim.admin'
    ],
    NULL,
    true
),
(
    'superuser',
    true,
    ARRAY[
        'rsim.twin.query',
        'rsim.twin.topology',
        'rsim.twin.tables',
        'rsim.twin.export',
        'rsim.twin.sources',
        'rsim.twin.coverage',
        'rsim.twin.claims',
        'rsim.whatif.read',
        'rsim.whatif.write',
        'rsim.inventory.read',
        'rsim.inventory.collect',
        'rsim.inventory.write',
        'rsim.mcp',
        'rsim.tokens.own'
    ],
    NULL,
    true
),
(
    'change-assessor',
    true,
    ARRAY[
        'rsim.twin.query',
        'rsim.twin.topology',
        'rsim.twin.tables',
        'rsim.twin.export',
        'rsim.twin.sources',
        'rsim.twin.coverage',
        'rsim.twin.claims',
        'rsim.whatif.read',
        'rsim.whatif.write',
        'rsim.inventory.read'
    ],
    NULL,
    false
),
(
    'sre',
    true,
    ARRAY[
        'rsim.twin.query',
        'rsim.twin.topology',
        'rsim.twin.tables',
        'rsim.twin.export',
        'rsim.twin.sources',
        'rsim.twin.coverage',
        'rsim.twin.claims',
        'rsim.whatif.read',
        'rsim.inventory.read',
        'rsim.inventory.collect'
    ],
    NULL,
    false
),
(
    'read-all',
    true,
    ARRAY[
        'rsim.twin.query',
        'rsim.twin.topology',
        'rsim.twin.tables',
        'rsim.twin.export',
        'rsim.twin.coverage',
        'rsim.twin.claims',
        'rsim.inventory.read'
    ],
    NULL,
    false
),
(
    'mcp-access',
    true,
    ARRAY['rsim.mcp'],
    NULL,
    false
);

CREATE TABLE sso_providers (
    id bigserial PRIMARY KEY,
    slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    display_name text NOT NULL CHECK (display_name <> '' AND length(display_name) <= 100),
    protocol text NOT NULL CHECK (protocol IN ('oidc', 'saml')),
    enabled boolean NOT NULL DEFAULT false,
    issuer_url text,
    client_id text,
    sealed bytea,
    secret_key_id text CHECK (secret_key_id IS NULL OR secret_key_id ~ '^[0-9a-f]{16}$'),
    secret_revision bigint NOT NULL DEFAULT 0 CHECK (secret_revision >= 0),
    oidc_scopes text NOT NULL DEFAULT 'openid profile email groups',
    group_claim text NOT NULL DEFAULT 'groups',
    username_claim text NOT NULL DEFAULT 'preferred_username',
    ca_file text,
    sp_entity_id text,
    idp_entity_id text,
    idp_sso_url text,
    idp_certificates text[] NOT NULL DEFAULT ARRAY[]::text[],
    group_attribute text NOT NULL DEFAULT 'groups',
    username_attribute text NOT NULL DEFAULT '',
    want_assertions_signed boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE group_mappings (
    id bigserial PRIMARY KEY,
    provider_id bigint NOT NULL REFERENCES sso_providers (id) ON DELETE CASCADE,
    external_group text NOT NULL CHECK (external_group <> '' AND length(external_group) <= 256),
    tier_id bigint NOT NULL REFERENCES access_tiers (id) ON DELETE RESTRICT,
    manage_own_api_keys boolean NOT NULL DEFAULT false,
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider_id, external_group, tier_id)
);
CREATE INDEX group_mappings_provider ON group_mappings (provider_id);

CREATE TABLE auth_settings (
    id smallint PRIMARY KEY CHECK (id = 1),
    local_enabled boolean NOT NULL DEFAULT true,
    sso_token_max_days integer NOT NULL DEFAULT 90 CHECK (sso_token_max_days BETWEEN 1 AND 3650)
);
INSERT INTO auth_settings (id, local_enabled, sso_token_max_days) VALUES (1, true, 90);

ALTER TABLE users
    ADD COLUMN tier_id bigint REFERENCES access_tiers (id) ON DELETE RESTRICT,
    ADD COLUMN manage_own_api_keys boolean NOT NULL DEFAULT false,
    ADD COLUMN auth_source text NOT NULL DEFAULT 'local' CHECK (auth_source IN ('local', 'oidc', 'saml')),
    ADD COLUMN provider_id bigint REFERENCES sso_providers (id) ON DELETE CASCADE,
    ADD COLUMN external_subject text,
    ADD COLUMN sso_groups text[] NOT NULL DEFAULT ARRAY[]::text[];

UPDATE users SET tier_id = (
    SELECT id FROM access_tiers WHERE name = CASE users.role
        WHEN 'admin' THEN 'admin'
        WHEN 'operator' THEN 'change-assessor'
        ELSE 'read-all'
    END
);

ALTER TABLE users
    DROP COLUMN role,
    ALTER COLUMN password_hash DROP NOT NULL,
    DROP CONSTRAINT IF EXISTS users_password_hash_check,
    ADD CONSTRAINT users_auth_source_check CHECK (
        (auth_source = 'local'
            AND password_hash IS NOT NULL
            AND password_hash LIKE '$argon2id$%'
            AND tier_id IS NOT NULL
            AND provider_id IS NULL
            AND external_subject IS NULL)
        OR (auth_source IN ('oidc', 'saml')
            AND password_hash IS NULL
            AND provider_id IS NOT NULL
            AND external_subject IS NOT NULL
            AND external_subject <> '')
    );

CREATE UNIQUE INDEX users_federated_subject ON users (provider_id, external_subject) WHERE provider_id IS NOT NULL;

ALTER TABLE api_tokens
    ADD COLUMN allowed_tables text[],
    DROP CONSTRAINT IF EXISTS api_tokens_scopes_check;

UPDATE api_tokens SET scopes = (
    SELECT ARRAY(
        SELECT DISTINCT s FROM unnest(
            CASE WHEN 'rsim.read' = ANY(scopes) THEN ARRAY[
                'rsim.twin.query',
                'rsim.twin.topology',
                'rsim.twin.tables',
                'rsim.twin.export',
                'rsim.twin.coverage',
                'rsim.twin.claims',
                'rsim.inventory.read'
            ] ELSE ARRAY[]::text[] END
            || CASE WHEN 'rsim.scenario.write' = ANY(scopes) THEN ARRAY[
                'rsim.whatif.read',
                'rsim.whatif.write'
            ] ELSE ARRAY[]::text[] END
            || CASE WHEN 'rsim.inventory.write' = ANY(scopes) THEN ARRAY[
                'rsim.inventory.read',
                'rsim.inventory.collect',
                'rsim.inventory.write'
            ] ELSE ARRAY[]::text[] END
            || CASE WHEN 'rsim.admin' = ANY(scopes) THEN ARRAY[
                'rsim.admin',
                'rsim.mcp'
            ] ELSE ARRAY[]::text[] END
        ) AS s
    )
)
WHERE scopes && ARRAY['rsim.read', 'rsim.scenario.write', 'rsim.inventory.write', 'rsim.admin'];

ALTER TABLE api_tokens
    ADD CONSTRAINT api_tokens_scopes_check CHECK (
        cardinality(scopes) > 0
        AND scopes <@ ARRAY[
            'rsim.twin.query',
            'rsim.twin.topology',
            'rsim.twin.tables',
            'rsim.twin.export',
            'rsim.twin.sources',
            'rsim.twin.coverage',
            'rsim.twin.claims',
            'rsim.whatif.read',
            'rsim.whatif.write',
            'rsim.inventory.read',
            'rsim.inventory.collect',
            'rsim.inventory.write',
            'rsim.mcp',
            'rsim.admin'
        ]
    );

ALTER TABLE auth_events
    DROP CONSTRAINT IF EXISTS auth_events_event_check,
    ADD CONSTRAINT auth_events_event_check CHECK (event IN (
        'setup', 'sign_in', 'sign_in_failed', 'sign_in_refused', 'sign_out',
        'token_created', 'token_revoked', 'token_revoked_by_admin',
        'user_created', 'user_changed', 'user_deleted',
        'tier_created', 'tier_changed', 'tier_deleted',
        'provider_created', 'provider_changed', 'provider_deleted',
        'mapping_created', 'mapping_changed', 'mapping_deleted',
        'settings_changed', 'refused'
    ));

CREATE TABLE saml_seen_assertions (
    provider_id bigint NOT NULL REFERENCES sso_providers (id) ON DELETE CASCADE,
    assertion_id text NOT NULL CHECK (assertion_id <> '' AND length(assertion_id) <= 512),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (provider_id, assertion_id)
);
CREATE INDEX saml_seen_assertions_expiry ON saml_seen_assertions (expires_at);
