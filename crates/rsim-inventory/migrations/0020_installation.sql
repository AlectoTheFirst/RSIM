-- An empty schema has no installation. Only provisioning inserts the first row.
CREATE TABLE installation (
    installation_id bytea PRIMARY KEY CHECK (length(installation_id) = 16),
    primary_id bytea NOT NULL CHECK (length(primary_id) = 16),
    writer_id bytea NOT NULL CHECK (length(writer_id) = 16),
    recovery_epoch bigint NOT NULL CHECK (recovery_epoch > 0),
    writer_epoch bigint NOT NULL CHECK (writer_epoch > 0),
    lifecycle text NOT NULL CHECK (lifecycle IN ('enrolling','empty','serving','blocked','recovery')),
    enrollment_closed boolean NOT NULL,
    authorization_revision bigint NOT NULL CHECK (authorization_revision >= 0),
    authorization_digest bytea NOT NULL CHECK (length(authorization_digest) = 32),
    publication_counter bigint NOT NULL CHECK (publication_counter >= 0),
    publication_digest bytea NOT NULL CHECK (length(publication_digest) = 32),
    registry_revision bigint NOT NULL CHECK (registry_revision >= 0),
    trust_revision bigint NOT NULL CHECK (trust_revision >= 0),
    schema_version integer NOT NULL CHECK (schema_version > 0),
    policy_version bigint NOT NULL CHECK (policy_version > 0),
    CHECK (lifecycle = 'blocked' OR enrollment_closed = (lifecycle <> 'enrolling'))
);
CREATE UNIQUE INDEX one_installation ON installation ((true));

CREATE TABLE authority_history (
    installation_id bytea NOT NULL REFERENCES installation,
    operation_id bytea NOT NULL CHECK (length(operation_id) = 16),
    predecessor installation NOT NULL,
    successor installation NOT NULL,
    kind text NOT NULL CHECK (kind IN ('grant','denial','close_enrollment','publish',
        'trust','registry','failover','recovery','maintenance','policy')),
    actor_id bytea NOT NULL CHECK (length(actor_id) = 16),
    target_digest bytea NOT NULL CHECK (length(target_digest) = 32),
    change_digest bytea NOT NULL CHECK (length(change_digest) = 32),
    decision text NOT NULL CHECK (decision IN ('allow','deny')),
    outcome text NOT NULL CHECK (outcome IN ('committed','refused')),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, operation_id),
    CHECK ((predecessor).installation_id IS NOT DISTINCT FROM installation_id
       AND (successor).installation_id IS NOT DISTINCT FROM installation_id)
);

CREATE TABLE authority_approvals (
    installation_id bytea NOT NULL REFERENCES installation,
    operation_id bytea NOT NULL CHECK (length(operation_id) = 16),
    approver_id bytea NOT NULL CHECK (length(approver_id) = 16),
    change_digest bytea NOT NULL CHECK (length(change_digest) = 32),
    authorization_revision bigint NOT NULL CHECK (authorization_revision >= 0),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    PRIMARY KEY (installation_id, operation_id, approver_id),
    CHECK (issued_at < expires_at AND expires_at <= issued_at + interval '5 minutes')
);

CREATE TABLE enrollment (
    installation_id bytea PRIMARY KEY REFERENCES installation,
    verifier bytea NOT NULL CHECK (length(verifier) = 32),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (issued_at < expires_at AND expires_at <= issued_at + interval '15 minutes')
);

CREATE TABLE service_leases (
    installation_id bytea NOT NULL REFERENCES installation,
    lease_id bytea NOT NULL CHECK (length(lease_id) = 16),
    service name NOT NULL,
    instance_id bytea NOT NULL CHECK (length(instance_id) = 16),
    boot_id bytea NOT NULL CHECK (length(boot_id) = 16),
    recovery_epoch bigint NOT NULL CHECK (recovery_epoch > 0),
    writer_epoch bigint NOT NULL CHECK (writer_epoch > 0),
    authorization_revision bigint NOT NULL CHECK (authorization_revision >= 0),
    policy_version bigint NOT NULL CHECK (policy_version > 0),
    purpose integer NOT NULL CHECK (purpose > 0),
    key_id bytea NOT NULL CHECK (length(key_id) = 32),
    key_version bigint NOT NULL CHECK (key_version > 0),
    checked_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (installation_id, lease_id),
    CHECK (checked_at < expires_at AND expires_at <= checked_at + interval '60 seconds')
);
CREATE INDEX service_leases_expiry ON service_leases (installation_id, expires_at);

CREATE FUNCTION protect_installation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.installation_id <> OLD.installation_id
        OR (OLD.enrollment_closed AND NOT NEW.enrollment_closed)
        OR NEW.recovery_epoch < OLD.recovery_epoch OR NEW.writer_epoch < OLD.writer_epoch
        OR (NEW.primary_id <> OLD.primary_id AND
            (NEW.recovery_epoch = OLD.recovery_epoch OR NEW.writer_epoch = OLD.writer_epoch))
        OR (NEW.writer_id <> OLD.writer_id AND NEW.writer_epoch = OLD.writer_epoch)
        OR NEW.authorization_revision < OLD.authorization_revision
        OR NEW.publication_counter < OLD.publication_counter
        OR NEW.registry_revision < OLD.registry_revision OR NEW.trust_revision < OLD.trust_revision
        OR NEW.policy_version < OLD.policy_version OR NEW.schema_version < OLD.schema_version
        OR ((NEW.authorization_revision = OLD.authorization_revision)
            <> (NEW.authorization_digest = OLD.authorization_digest))
        OR ((NEW.publication_counter = OLD.publication_counter)
            <> (NEW.publication_digest = OLD.publication_digest)) THEN
        RAISE EXCEPTION 'invalid installation transition' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER installation_transition BEFORE UPDATE ON installation
    FOR EACH ROW EXECUTE FUNCTION protect_installation();
