CREATE TABLE identity_versions (
    installation_id bytea NOT NULL REFERENCES installation,
    subject_id bytea NOT NULL CHECK (length(subject_id) = 16),
    user_id bigint NOT NULL REFERENCES users,
    revision bigint NOT NULL CHECK (revision > 0),
    enabled boolean NOT NULL DEFAULT false,
    issuer_digest bytea CHECK (length(issuer_digest) = 32),
    subject_digest bytea CHECK (length(subject_digest) = 32),
    validated_at timestamptz,
    valid_until timestamptz,
    PRIMARY KEY (installation_id, subject_id),
    UNIQUE (installation_id, user_id),
    UNIQUE (installation_id, issuer_digest, subject_digest),
    CHECK ((issuer_digest IS NULL) = (subject_digest IS NULL)),
    CHECK ((validated_at IS NULL) = (valid_until IS NULL)),
    CHECK (issuer_digest IS NULL OR NOT enabled OR validated_at IS NOT NULL),
    CHECK (valid_until > validated_at AND valid_until <= validated_at + interval '5 minutes')
);

CREATE TABLE authenticators (
    installation_id bytea NOT NULL,
    subject_id bytea NOT NULL,
    factor_id bytea NOT NULL CHECK (length(factor_id) = 16),
    kind text NOT NULL CHECK (kind IN ('password','webauthn','federation')),
    verifier bytea NOT NULL CHECK (length(verifier) BETWEEN 1 AND 65536),
    revision bigint NOT NULL CHECK (revision > 0),
    revoked boolean NOT NULL DEFAULT false,
    PRIMARY KEY (installation_id, factor_id),
    FOREIGN KEY (installation_id, subject_id) REFERENCES identity_versions
);

CREATE TABLE access_verifiers (
    installation_id bytea NOT NULL,
    subject_id bytea NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    verifier bytea NOT NULL CHECK (length(verifier) = 32),
    kind text NOT NULL CHECK (kind IN ('token','session')),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz NOT NULL,
    issued_scopes text[] NOT NULL,
    allowed_tables text[],
    PRIMARY KEY (installation_id, verifier),
    FOREIGN KEY (installation_id, subject_id) REFERENCES identity_versions,
    CHECK (last_used_at >= issued_at AND last_used_at < expires_at),
    CHECK (expires_at <= issued_at + CASE WHEN kind = 'session' THEN interval '168 hours'
                                           ELSE interval '2160 hours' END),
    CHECK (kind <> 'token' OR NOT (issued_scopes && ARRAY['rsim.tokens.own','rsim.twin.config']))
);

CREATE TABLE service_grants (
    installation_id bytea NOT NULL,
    service name NOT NULL,
    instance_id bytea NOT NULL CHECK (length(instance_id) = 16),
    owner_id bytea NOT NULL,
    audience bytea NOT NULL CHECK (length(audience) = 16),
    purpose integer NOT NULL,
    key_id bytea NOT NULL,
    key_version bigint NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false,
    PRIMARY KEY (installation_id, service, instance_id, purpose, key_id, key_version),
    FOREIGN KEY (installation_id, owner_id) REFERENCES identity_versions,
    FOREIGN KEY (installation_id, key_id, key_version, purpose)
        REFERENCES key_versions (installation_id, key_id, key_version, purpose)
);

CREATE TABLE recovery_identity (
    installation_id bytea PRIMARY KEY REFERENCES installation,
    operation_id bytea NOT NULL CHECK (length(operation_id) = 16),
    verifier bytea NOT NULL CHECK (length(verifier) = 32),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed boolean NOT NULL DEFAULT false,
    CHECK (issued_at < expires_at AND expires_at <= issued_at + interval '15 minutes')
);

-- Stop legacy credentials and remove automatic configuration access at provisioning.
CREATE FUNCTION activate_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE access_tiers SET scopes = array_remove(scopes, 'rsim.twin.config')
        WHERE 'rsim.twin.config' = ANY(scopes);
    UPDATE api_tokens SET revoked = true WHERE NOT revoked;
    DELETE FROM sessions;
    UPDATE users SET disabled = true WHERE NOT disabled;
    UPDATE group_mappings SET enabled = false WHERE enabled;
    UPDATE sso_providers SET enabled = false WHERE enabled;
    RETURN NEW;
END $$;
CREATE TRIGGER activate_identity AFTER INSERT ON installation
    FOR EACH ROW EXECUTE FUNCTION activate_identity();
