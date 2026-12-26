-- Only new leases have a witnessed tuple and grant identity at issuance.
CREATE TABLE lease_guard (
    installation_id bytea NOT NULL,
    lease_id bytea NOT NULL,
    issued_for installation NOT NULL,
    owner_id bytea NOT NULL CHECK (length(owner_id) = 16),
    owner_revision bigint NOT NULL CHECK (owner_revision > 0),
    audience bytea NOT NULL CHECK (length(audience) = 16),
    recipient_id bytea NOT NULL CHECK (length(recipient_id) = 16),
    PRIMARY KEY (installation_id, lease_id),
    FOREIGN KEY (installation_id, lease_id) REFERENCES service_leases ON DELETE CASCADE,
    CHECK ((issued_for).installation_id IS NOT DISTINCT FROM installation_id)
);

CREATE FUNCTION bind_lease_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO lease_guard
        SELECT g.installation_id, NEW.lease_id, i, g.owner_id, u.revision, g.audience, k.recipient_id
        FROM service_grants g
        JOIN installation i ON i.installation_id = g.installation_id
        JOIN key_versions k ON k.installation_id = g.installation_id AND k.key_id = g.key_id
            AND k.key_version = g.key_version AND k.purpose = g.purpose
        JOIN identity_versions u ON u.installation_id = g.installation_id AND u.subject_id = g.owner_id
        JOIN users account ON account.id = u.user_id
        WHERE g.installation_id = NEW.installation_id AND g.instance_id = NEW.instance_id
          AND g.service = NEW.service AND g.purpose = NEW.purpose
          AND g.key_id = NEW.key_id AND g.key_version = NEW.key_version
          AND NOT g.revoked AND g.expires_at >= NEW.expires_at AND k.status = 'active'
          AND k.recipient_id = NEW.instance_id AND u.enabled AND NOT account.disabled
          AND (u.validated_at IS NULL OR u.validated_at <= clock_timestamp())
          AND (u.valid_until IS NULL OR u.valid_until >= NEW.expires_at)
          AND i.lifecycle IN ('empty','serving') AND i.enrollment_closed
          AND i.recovery_epoch = NEW.recovery_epoch AND i.writer_epoch = NEW.writer_epoch
          AND i.authorization_revision = NEW.authorization_revision AND i.policy_version = NEW.policy_version
          AND i.schema_version = (SELECT max(version) FROM schema_migrations);
    IF NOT FOUND OR NEW.checked_at > clock_timestamp() OR NEW.expires_at <= clock_timestamp() THEN
        RAISE EXCEPTION 'lease context unavailable' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER bind_lease AFTER INSERT ON service_leases
    FOR EACH ROW EXECUTE FUNCTION bind_lease_guard();

-- Call inside a scoped owner routine before the mutation and after waits.
-- The installation lock serializes the final transaction with revocation.
CREATE FUNCTION guard_mutation(expected installation, lease bytea, holder name, instance bytea,
    boot bytea, purpose_code integer, root_id bytea, version_no bigint, recipient bytea,
    writer_required boolean) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    state installation;
    tx_ms integer;
    statement_ms integer;
    lock_ms integer;
    observed timestamptz;
    earliest timestamptz;
    deadline timestamptz;
BEGIN
    SELECT setting::integer INTO STRICT tx_ms FROM pg_settings WHERE name = 'transaction_timeout';
    SELECT setting::integer INTO STRICT statement_ms FROM pg_settings WHERE name = 'statement_timeout';
    SELECT setting::integer INTO STRICT lock_ms FROM pg_settings WHERE name = 'lock_timeout';
    IF current_user <> 'rsim_owner' OR session_user IS DISTINCT FROM holder
        OR writer_required IS NULL OR pg_is_in_recovery()
        OR current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') <> 'on'
        OR current_setting('transaction_isolation') <> 'read committed'
        OR current_setting('max_prepared_transactions')::integer <> 0
        OR tx_ms NOT BETWEEN 1 AND 2000 OR statement_ms NOT BETWEEN 1 AND 1500
        OR lock_ms NOT BETWEEN 1 AND 500 OR statement_ms >= tx_ms OR lock_ms >= statement_ms THEN
        RAISE EXCEPTION 'unbounded or unauthorized transaction' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO state FROM installation WHERE installation_id = (expected).installation_id FOR UPDATE;
    IF NOT FOUND OR state IS DISTINCT FROM expected OR state.lifecycle NOT IN ('empty','serving')
        OR NOT state.enrollment_closed OR state.schema_version <> (SELECT max(version) FROM schema_migrations)
        OR (writer_required AND (holder NOT IN ('rsim_collector','rsim_rotation')
                                OR state.writer_id IS DISTINCT FROM instance)) THEN
        RAISE EXCEPTION 'installation changed' USING ERRCODE = '42501';
    END IF;
    SELECT greatest(l.checked_at, u.validated_at), least(l.expires_at, g.expires_at, u.valid_until)
        INTO earliest, deadline
        FROM service_leases l
        JOIN lease_guard b ON b.installation_id = l.installation_id AND b.lease_id = l.lease_id
        JOIN service_grants g ON g.installation_id = l.installation_id AND g.service = l.service
            AND g.instance_id = l.instance_id AND g.purpose = l.purpose
            AND g.key_id = l.key_id AND g.key_version = l.key_version
        JOIN key_versions k ON k.installation_id = g.installation_id AND k.key_id = g.key_id
            AND k.key_version = g.key_version AND k.purpose = g.purpose
        JOIN identity_versions u ON u.installation_id = g.installation_id AND u.subject_id = g.owner_id
        JOIN users account ON account.id = u.user_id
        WHERE l.installation_id = state.installation_id AND l.lease_id = lease
          AND l.service = holder AND l.instance_id = instance AND l.boot_id = boot
          AND l.purpose = purpose_code AND l.key_id = root_id AND l.key_version = version_no
          AND l.recovery_epoch = state.recovery_epoch AND l.writer_epoch = state.writer_epoch
          AND l.authorization_revision = state.authorization_revision AND l.policy_version = state.policy_version
          AND b.issued_for IS NOT DISTINCT FROM state AND b.owner_id = g.owner_id
          AND b.audience = g.audience AND b.owner_revision = u.revision
          AND k.recipient_id = recipient AND b.recipient_id = recipient AND k.status = 'active'
          AND NOT g.revoked AND u.enabled AND NOT account.disabled
        FOR SHARE OF l, b, g, k, u, account;
    observed := clock_timestamp();
    -- Leave enough time for the entire transaction even after a lock wait.
    IF deadline IS NULL OR earliest > observed OR observed < transaction_timestamp()
        OR observed >= transaction_timestamp() + tx_ms * interval '1 millisecond'
        OR observed + tx_ms * interval '1 millisecond' >= deadline THEN
        RAISE EXCEPTION 'lease or grant unavailable' USING ERRCODE = '42501';
    END IF;
END $$;

ALTER FUNCTION pin_publication(bytea,bytea,bytea,bytea,bytea,text) RENAME TO insert_graph_pin;
ALTER FUNCTION insert_graph_pin SECURITY INVOKER;

CREATE FUNCTION pin_publication(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, recipient bytea,
    pin bytea, graph bytea, pin_kind text) RETURNS bytea LANGUAGE plpgsql AS $$
DECLARE
    descriptor_bytes bytea;
    writer_required boolean := pin_kind IN ('publish','rotation');
    -- Backups pin ciphertext with their backup grant and cannot open store keys.
    pin_purpose integer := CASE WHEN pin_kind = 'backup' THEN 10 ELSE 1 END;
BEGIN
    PERFORM guard_mutation(expected, lease, session_user, holder, boot, pin_purpose, root_id, version_no,
        recipient, writer_required);
    descriptor_bytes := insert_graph_pin((expected).installation_id,lease,holder,pin,graph,pin_kind);
    PERFORM guard_mutation(expected, lease, session_user, holder, boot, pin_purpose, root_id, version_no,
        recipient, writer_required);
    RETURN descriptor_bytes;
END $$;

DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC', current_schema());
    EXECUTE format('REVOKE ALL ON TABLE %I.lease_guard FROM PUBLIC', current_schema());
    IF current_schema() <> 'public' THEN RETURN; END IF;
    IF current_user <> 'rsim_owner' THEN
        RAISE EXCEPTION 'installation owner required' USING ERRCODE = '42501';
    END IF;
    REVOKE EXECUTE ON FUNCTION insert_graph_pin FROM rsim_api, rsim_collector, rsim_rotation, rsim_backup;
    ALTER FUNCTION bind_lease_guard SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION guard_mutation SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION pin_publication SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION pin_publication TO rsim_api, rsim_collector, rsim_rotation, rsim_backup;
    PERFORM verify_runtime_grants();
END $$;
