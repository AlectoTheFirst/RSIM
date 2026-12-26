CREATE TABLE device_trust (
    installation_id bytea NOT NULL REFERENCES installation,
    device_id bytea NOT NULL CHECK (length(device_id) = 16),
    transport text NOT NULL CHECK (transport IN ('ssh','tls')),
    revision bigint NOT NULL CHECK (revision > 0),
    previous_pin bytea CHECK (length(previous_pin) = 32),
    approved_pin bytea NOT NULL CHECK (length(approved_pin) = 32),
    endpoint_digest bytea NOT NULL CHECK (length(endpoint_digest) = 32),
    policy_digest bytea NOT NULL CHECK (length(policy_digest) = 32),
    operation_id bytea NOT NULL,
    PRIMARY KEY (installation_id, device_id, transport, revision),
    FOREIGN KEY (installation_id, operation_id) REFERENCES authority_history,
    CHECK (previous_pin IS DISTINCT FROM approved_pin)
);

CREATE TABLE service_jobs (
    installation_id bytea NOT NULL REFERENCES installation,
    job_id bytea NOT NULL CHECK (length(job_id) = 16),
    subject_id bytea NOT NULL CHECK (length(subject_id) = 16),
    delegation_id bytea CHECK (length(delegation_id) = 16),
    purpose text NOT NULL CHECK (purpose IN ('replace_pin','collect','site_import','export',
        'schedule','git_poll','webhook','notification','maintenance','draft_cleanup','delegation')),
    service name NOT NULL,
    source_epoch bigint NOT NULL CHECK (source_epoch > 0),
    approval_revision bigint NOT NULL CHECK (approval_revision >= 0),
    target_digest bytea NOT NULL CHECK (length(target_digest) = 32),
    idempotency_key bytea NOT NULL CHECK (length(idempotency_key) = 32),
    expires_at timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('queued','claimed','retry','in_flight',
        'unknown','completed','failed','quarantined')),
    quarantine_reason integer,
    PRIMARY KEY (installation_id, job_id),
    UNIQUE (installation_id, idempotency_key),
    CHECK ((state = 'quarantined') = (quarantine_reason IS NOT NULL))
);
CREATE INDEX job_claims ON service_jobs (installation_id, service, source_epoch, state);

CREATE TABLE recovery_markers (
    installation_id bytea NOT NULL REFERENCES installation,
    set_sequence bigint NOT NULL CHECK (set_sequence > 0),
    operation_id bytea NOT NULL CHECK (length(operation_id) = 16),
    graph_digest bytea NOT NULL,
    registry_revision bigint NOT NULL,
    inventory_at_cut bigint NOT NULL CHECK (inventory_at_cut >= 0),
    inventory_at_collection bigint NOT NULL CHECK (inventory_at_collection BETWEEN 0 AND inventory_at_cut),
    authorization_revision bigint NOT NULL CHECK (authorization_revision >= 0),
    authorization_digest bytea NOT NULL CHECK (length(authorization_digest) = 32),
    trust_revision bigint NOT NULL CHECK (trust_revision >= 0),
    trust_digest bytea NOT NULL CHECK (length(trust_digest) = 32),
    activity_position bigint NOT NULL CHECK (activity_position >= 0),
    denial_position bigint NOT NULL CHECK (denial_position >= 0),
    cut_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, set_sequence),
    UNIQUE (installation_id, operation_id),
    FOREIGN KEY (installation_id, graph_digest) REFERENCES publications (installation_id, digest),
    FOREIGN KEY (installation_id, registry_revision) REFERENCES registry_versions
);

CREATE TABLE backup_sets (
    installation_id bytea NOT NULL,
    set_sequence bigint NOT NULL,
    state text NOT NULL CHECK (state IN ('copying','copied','integrity_checked',
        'restore_verified','quarantined','expired')),
    envelope_digest bytea CHECK (length(envelope_digest) = 32),
    receipt_digest bytea CHECK (length(receipt_digest) = 32),
    restore_proof bytea CHECK (length(restore_proof) = 32),
    PRIMARY KEY (installation_id, set_sequence),
    FOREIGN KEY (installation_id, set_sequence) REFERENCES recovery_markers,
    CHECK (state IN ('copying','quarantined','expired') OR envelope_digest IS NOT NULL),
    CHECK (state NOT IN ('integrity_checked','restore_verified') OR receipt_digest IS NOT NULL),
    CHECK (state <> 'restore_verified' OR restore_proof IS NOT NULL)
);

CREATE TABLE backup_inventory (
    installation_id bytea NOT NULL,
    set_sequence bigint NOT NULL,
    digest bytea NOT NULL CHECK (length(digest) = 32),
    byte_length bigint NOT NULL CHECK (byte_length > 0),
    purpose integer NOT NULL CHECK (purpose > 0),
    PRIMARY KEY (installation_id, set_sequence, digest),
    FOREIGN KEY (installation_id, set_sequence) REFERENCES backup_sets
);
