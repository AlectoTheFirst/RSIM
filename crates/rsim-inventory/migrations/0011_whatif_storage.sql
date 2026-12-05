-- The named scenarios, the guardrail suites and the Git sources of
-- rsim-api.

CREATE TABLE github_sources (
    slug text PRIMARY KEY CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    repo text NOT NULL CHECK (repo ~ '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'),
    branch text NOT NULL DEFAULT 'main' CHECK (branch <> ''),
    scenarios_path text NOT NULL DEFAULT 'scenarios',
    suites_path text NOT NULL DEFAULT 'suites',
    include_prs boolean NOT NULL DEFAULT true,
    api_base text NOT NULL DEFAULT 'https://api.github.com' CHECK (api_base LIKE 'https://%'),
    token_sealed bytea,
    token_key_id text,
    webhook_secret_sealed bytea,
    webhook_key_id text,
    ca_pem text,
    poll_seconds integer NOT NULL DEFAULT 300
        CHECK (poll_seconds = 0 OR poll_seconds BETWEEN 30 AND 86400),
    etag text,
    last_synced_at timestamptz,
    last_sha text,
    last_error text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE scenarios (
    name text PRIMARY KEY CHECK (name ~ '^[a-z0-9-]{1,63}$'),
    origin text NOT NULL CHECK (origin IN ('draft', 'workspace', 'github_branch', 'github_pr')),
    owner_user_id bigint REFERENCES users (id) ON DELETE CASCADE,
    owner_session text,
    description text NOT NULL DEFAULT '',
    suites text[] NOT NULL DEFAULT ARRAY[]::text[],
    body jsonb NOT NULL,
    source_slug text REFERENCES github_sources (slug) ON DELETE CASCADE,
    source_path text,
    source_ref text,
    source_sha text,
    pr_number integer,
    pr_url text,
    sync_error text,
    expires_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL CHECK (updated_by <> '')
);

CREATE INDEX scenarios_origin_idx ON scenarios (origin);
CREATE INDEX scenarios_owner_idx ON scenarios (owner_user_id) WHERE origin = 'draft';
CREATE INDEX scenarios_expires_idx ON scenarios (expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX scenarios_source_idx ON scenarios (source_slug) WHERE source_slug IS NOT NULL;

CREATE TABLE suites (
    name text PRIMARY KEY CHECK (name ~ '^[a-z0-9-]{1,63}$'),
    origin text NOT NULL CHECK (origin IN ('workspace', 'github_branch')),
    body jsonb NOT NULL,
    source_slug text REFERENCES github_sources (slug) ON DELETE CASCADE,
    source_path text,
    source_sha text,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text NOT NULL CHECK (updated_by <> '')
);

CREATE INDEX suites_source_idx ON suites (source_slug) WHERE source_slug IS NOT NULL;
