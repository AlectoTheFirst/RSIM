CREATE TABLE query_quotas (
    installation_id bytea PRIMARY KEY REFERENCES installation,
    insertion_order bigint NOT NULL DEFAULT 0 CHECK (insertion_order >= 0),
    entries integer NOT NULL DEFAULT 0 CHECK (entries BETWEEN 0 AND 16384),
    total_bytes bigint NOT NULL DEFAULT 0 CHECK (total_bytes BETWEEN 0 AND 67108864)
);

CREATE TABLE subject_quotas (
    installation_id bytea NOT NULL,
    subject_id bytea NOT NULL,
    entries integer NOT NULL DEFAULT 0 CHECK (entries BETWEEN 0 AND 1024),
    total_bytes bigint NOT NULL DEFAULT 0 CHECK (total_bytes BETWEEN 0 AND 8388608),
    PRIMARY KEY (installation_id, subject_id),
    FOREIGN KEY (installation_id) REFERENCES query_quotas,
    FOREIGN KEY (installation_id, subject_id) REFERENCES identity_versions
);

CREATE TABLE query_references (
    installation_id bytea NOT NULL,
    subject_id bytea NOT NULL,
    client_id bytea CHECK (length(client_id) = 16),
    reference bytea NOT NULL CHECK (length(reference) = 24),
    lookup_key bytea NOT NULL CHECK (length(lookup_key) = 32),
    arguments bytea NOT NULL CHECK (length(arguments) BETWEEN 1 AND 1048576),
    insertion_order bigint NOT NULL CHECK (insertion_order > 0),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, reference),
    UNIQUE (installation_id, insertion_order),
    FOREIGN KEY (installation_id, subject_id) REFERENCES subject_quotas
);
CREATE INDEX private_lookup ON query_references (installation_id, subject_id, client_id, lookup_key);
CREATE INDEX oldest_reference ON query_references (installation_id, subject_id, insertion_order);

CREATE TABLE workspace_objects (
    installation_id bytea NOT NULL,
    object_id bytea NOT NULL CHECK (length(object_id) = 16),
    owner_id bytea NOT NULL,
    kind text NOT NULL CHECK (kind IN ('saved_query','draft','scenario','suite','git_source')),
    revision bigint NOT NULL CHECK (revision > 0),
    body_digest bytea NOT NULL CHECK (length(body_digest) = 32),
    PRIMARY KEY (installation_id, object_id),
    FOREIGN KEY (installation_id, owner_id) REFERENCES identity_versions
);

CREATE TABLE workspace_rights (
    installation_id bytea NOT NULL,
    object_id bytea NOT NULL,
    subject_id bytea NOT NULL,
    can_write boolean NOT NULL,
    approval_revision bigint NOT NULL CHECK (approval_revision >= 0),
    PRIMARY KEY (installation_id, object_id, subject_id),
    FOREIGN KEY (installation_id, object_id) REFERENCES workspace_objects,
    FOREIGN KEY (installation_id, subject_id) REFERENCES identity_versions
);

CREATE TABLE integration_approvals (
    installation_id bytea NOT NULL,
    object_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    source_epoch bigint NOT NULL CHECK (source_epoch > 0),
    endpoint_digest bytea NOT NULL CHECK (length(endpoint_digest) = 32),
    expires_at timestamptz NOT NULL,
    enabled boolean NOT NULL DEFAULT false,
    PRIMARY KEY (installation_id, object_id),
    FOREIGN KEY (installation_id, object_id) REFERENCES workspace_objects,
    FOREIGN KEY (installation_id, operation_id) REFERENCES authority_history
);
