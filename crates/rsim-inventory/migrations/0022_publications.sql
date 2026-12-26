-- The descriptor includes its signature. The descriptor digest covers every byte.
CREATE TABLE registry_versions (
    installation_id bytea NOT NULL REFERENCES installation,
    revision bigint NOT NULL CHECK (revision >= 0),
    digest bytea NOT NULL CHECK (length(digest) = 32),
    signed_reference bytea NOT NULL CHECK (length(signed_reference) BETWEEN 1 AND 16777216),
    PRIMARY KEY (installation_id, revision),
    UNIQUE (installation_id, digest),
    CHECK (digest = sha256(signed_reference))
);

CREATE TABLE publications (
    installation_id bytea NOT NULL REFERENCES installation,
    counter bigint NOT NULL CHECK (counter >= 0),
    parent_digest bytea CHECK (length(parent_digest) = 32),
    digest bytea NOT NULL CHECK (length(digest) = 32),
    descriptor bytea NOT NULL CHECK (length(descriptor) BETWEEN 1 AND 16777216),
    registry_revision bigint NOT NULL,
    index_digest bytea NOT NULL CHECK (length(index_digest) = 32),
    cycle bigint CHECK (cycle >= 0),
    snapshot_time_ms bigint CHECK (snapshot_time_ms >= 0),
    inventory_version bigint NOT NULL CHECK (inventory_version >= 0),
    writer_epoch bigint NOT NULL CHECK (writer_epoch > 0),
    checkpoint boolean NOT NULL,
    PRIMARY KEY (installation_id, counter),
    UNIQUE (installation_id, digest),
    UNIQUE (installation_id, counter, digest, registry_revision),
    UNIQUE (installation_id, parent_digest),
    FOREIGN KEY (installation_id, registry_revision) REFERENCES registry_versions,
    FOREIGN KEY (installation_id, parent_digest) REFERENCES publications (installation_id, digest),
    CHECK ((counter = 0) = (parent_digest IS NULL)),
    CHECK ((cycle IS NULL) = (snapshot_time_ms IS NULL)),
    CHECK (counter > 0 OR cycle IS NULL),
    CHECK (NOT checkpoint OR cycle IS NOT NULL),
    CHECK (digest = sha256(descriptor))
);

ALTER TABLE installation ADD CONSTRAINT current_publication
    FOREIGN KEY (installation_id, publication_counter, publication_digest, registry_revision)
    REFERENCES publications (installation_id, counter, digest, registry_revision)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE graph_retention (
    installation_id bytea NOT NULL,
    graph_digest bytea NOT NULL,
    retained_until timestamptz NOT NULL,
    protected_hold boolean NOT NULL DEFAULT false,
    marked_at timestamptz,
    PRIMARY KEY (installation_id, graph_digest),
    FOREIGN KEY (installation_id, graph_digest) REFERENCES publications (installation_id, digest)
);

CREATE TABLE graph_pins (
    installation_id bytea NOT NULL,
    graph_digest bytea NOT NULL,
    holder_id bytea NOT NULL CHECK (length(holder_id) = 16),
    pin_id bytea NOT NULL CHECK (length(pin_id) = 16),
    kind text NOT NULL CHECK (kind IN ('read','build','backup','migration','publish','rotation')),
    service name NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, pin_id),
    FOREIGN KEY (installation_id, graph_digest) REFERENCES publications (installation_id, digest)
);
CREATE INDEX graph_holders ON graph_pins (installation_id, graph_digest, holder_id);

CREATE TABLE key_versions (
    installation_id bytea NOT NULL REFERENCES installation,
    key_id bytea NOT NULL CHECK (length(key_id) = 32),
    key_version bigint NOT NULL CHECK (key_version > 0),
    purpose integer NOT NULL CHECK (purpose > 0),
    recipient_id bytea NOT NULL CHECK (length(recipient_id) = 16),
    status text NOT NULL CHECK (status IN ('active','read_only','recovery_only','revoked','destroyed')),
    escrow_receipt bytea NOT NULL CHECK (length(escrow_receipt) = 32),
    PRIMARY KEY (installation_id, key_id, key_version),
    UNIQUE (installation_id, key_id, key_version, purpose)
);
ALTER TABLE service_leases ADD FOREIGN KEY (installation_id, key_id, key_version, purpose)
    REFERENCES key_versions (installation_id, key_id, key_version, purpose);
CREATE TABLE key_dependencies (
    installation_id bytea NOT NULL,
    key_id bytea NOT NULL,
    key_version bigint NOT NULL,
    kind text NOT NULL CHECK (kind IN ('graph','wrap','pin','escrow','replica','backup','rollback')),
    reference_digest bytea NOT NULL CHECK (length(reference_digest) = 32),
    PRIMARY KEY (installation_id, key_id, key_version, kind, reference_digest),
    FOREIGN KEY (installation_id, key_id, key_version) REFERENCES key_versions
);
