-- Only a fresh read on the durable primary can supply a candidate for the witness.
CREATE FUNCTION verify_authority(site bytea) RETURNS SETOF installation
    LANGUAGE sql STABLE STRICT AS $$
    SELECT * FROM installation WHERE installation_id = site
      AND NOT pg_is_in_recovery() AND current_setting('fsync') = 'on'
      AND current_setting('synchronous_commit') = 'on'
      AND current_setting('transaction_isolation') = 'read committed'
      AND current_setting('server_version_num')::integer / 10000 = 17
      AND schema_version = 26
$$;

-- An approval from the authority process binds the exact primary tuple.
CREATE FUNCTION acquire_lease(expected installation, lease bytea, holder name, instance bytea,
    boot bytea, purpose_code integer, root_id bytea, version_no bigint,
    started_at timestamptz, deadline timestamptz)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    state installation;
BEGIN
    SELECT * INTO STRICT state FROM installation
        WHERE installation_id = (expected).installation_id FOR UPDATE;
    IF session_user <> 'rsim_authority' OR state IS DISTINCT FROM expected
        OR state.lifecycle NOT IN ('empty','serving')
        OR current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') <> 'on'
        OR NOT EXISTS (
            SELECT FROM service_grants g
            JOIN key_versions k USING (installation_id, key_id, key_version, purpose)
            JOIN identity_versions u ON u.installation_id = g.installation_id AND u.subject_id = g.owner_id
            WHERE g.installation_id = state.installation_id AND g.service = holder
              AND g.instance_id = instance AND g.purpose = purpose_code
              AND g.key_id = root_id AND g.key_version = version_no AND NOT g.revoked
              AND u.enabled AND (u.valid_until IS NULL OR u.valid_until >= deadline)
              AND g.expires_at >= deadline AND k.status = 'active')
        OR started_at > clock_timestamp() OR deadline <= clock_timestamp() THEN
        RAISE EXCEPTION 'lease denied' USING ERRCODE = '42501';
    END IF;
    INSERT INTO service_leases VALUES (state.installation_id, lease, holder, instance, boot,
        state.recovery_epoch, state.writer_epoch, state.authorization_revision, state.policy_version,
        purpose_code, root_id, version_no, started_at, deadline);
END $$;

CREATE FUNCTION pin_publication(site bytea, lease bytea, holder bytea, pin bytea,
    graph bytea, pin_kind text) RETURNS bytea LANGUAGE plpgsql AS $$
DECLARE
    state installation;
    descriptor_bytes bytea;
    deadline timestamptz;
BEGIN
    SELECT * INTO STRICT state FROM installation WHERE installation_id = site FOR UPDATE;
    IF state.lifecycle NOT IN ('empty','serving')
       OR current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') <> 'on'
       OR pin_kind IS NULL OR NOT (CASE session_user
              WHEN 'rsim_api' THEN pin_kind IN ('read','build')
              WHEN 'rsim_collector' THEN pin_kind IN ('read','publish')
              WHEN 'rsim_backup' THEN pin_kind = 'backup'
              WHEN 'rsim_rotation' THEN pin_kind = 'rotation'
              ELSE false END) THEN
        RAISE EXCEPTION 'pin denied' USING ERRCODE = '42501';
    END IF;
    SELECT expires_at INTO STRICT deadline FROM service_leases
        WHERE installation_id = site AND lease_id = lease AND instance_id = holder
          AND service = session_user AND recovery_epoch = state.recovery_epoch
          AND writer_epoch = state.writer_epoch AND policy_version = state.policy_version
          AND authorization_revision = state.authorization_revision;
    SELECT p.descriptor INTO STRICT descriptor_bytes FROM publications p
        LEFT JOIN graph_retention r ON r.installation_id = p.installation_id AND r.graph_digest = p.digest
        WHERE p.installation_id = site AND p.digest = graph AND r.marked_at IS NULL
          AND (graph = state.publication_digest OR r.protected_hold OR r.retained_until > clock_timestamp());
    INSERT INTO graph_pins (installation_id, graph_digest, holder_id, pin_id, kind, service)
        VALUES (site, graph, holder, pin, pin_kind, session_user);
    IF deadline <= clock_timestamp() THEN
        RAISE EXCEPTION 'lease expired' USING ERRCODE = '42501';
    END IF;
    RETURN descriptor_bytes;
END $$;

CREATE FUNCTION release_read_pin(site bytea, holder bytea, pin bytea)
    RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    PERFORM FROM installation WHERE installation_id = site FOR UPDATE;
    DELETE FROM graph_pins WHERE installation_id = site AND holder_id = holder AND pin_id = pin
        AND service = session_user AND kind IN ('read','build','publish','rotation');
    IF NOT FOUND THEN RAISE EXCEPTION 'pin unavailable' USING ERRCODE = '42501'; END IF;
END $$;

-- Keep database time and serial numbers out of the committed authorization order.
CREATE FUNCTION revoke_service(expected installation, op bytea, actor bytea,
    instance bytea, change_hash bytea, next_hash bytea, outcome_event bytea)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    state installation;
    prior installation;
BEGIN
    SELECT * INTO STRICT state FROM installation
        WHERE installation_id = (expected).installation_id FOR UPDATE;
    IF session_user <> 'rsim_authority' OR state IS DISTINCT FROM expected
        OR current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') <> 'on'
        OR NOT EXISTS (SELECT FROM audit_reservations
            WHERE installation_id = state.installation_id AND operation_id = op
              AND actor_id = actor AND resource_digest = sha256(instance)
              AND epoch = state.recovery_epoch AND authorization_revision = state.authorization_revision
              AND service = session_user AND stream = 'activity') THEN
        RAISE EXCEPTION 'authority mismatch' USING ERRCODE = '42501';
    END IF;
    prior := state;
    UPDATE service_grants SET revoked = true
        WHERE installation_id = state.installation_id AND instance_id = instance AND NOT revoked;
    IF NOT FOUND THEN RAISE EXCEPTION 'no active grant' USING ERRCODE = '55000'; END IF;
    DELETE FROM service_leases WHERE installation_id = state.installation_id AND instance_id = instance;
    UPDATE installation SET authorization_revision = authorization_revision + 1,
        authorization_digest = next_hash WHERE installation_id = state.installation_id
        RETURNING * INTO STRICT state;
    INSERT INTO authority_history (installation_id, operation_id, predecessor, successor, kind,
        actor_id, target_digest, change_digest, decision, outcome)
        VALUES (state.installation_id, op, prior, state, 'denial', actor, sha256(instance),
            change_hash, 'allow', 'committed');
    PERFORM finish_action(state.installation_id, op, outcome_event, 'completed', 0);
END $$;

CREATE FUNCTION transition_history(site bytea, op bytea) RETURNS SETOF authority_history
    LANGUAGE sql STABLE STRICT AS $$
    SELECT * FROM authority_history WHERE installation_id = site AND operation_id = op
      AND session_user = 'rsim_authority' AND NOT pg_is_in_recovery()
      AND current_setting('transaction_isolation') = 'read committed'
      AND current_setting('fsync') = 'on' AND current_setting('synchronous_commit') = 'on'
$$;

-- Grant only the procedures in the service's allowlist. The installer checks
-- effective access again after migration and after restoring a database.
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT role_name::name,
        CASE WHEN role_name IN ('rsim_restore','rsim_converter','rsim_verifier','rsim_key_release')
                THEN ARRAY[]::name[]
             WHEN role_name = 'rsim_audit'
                THEN ARRAY['verify_authority','next_audit_batch','acknowledge_audit',
                           'begin_audit_heartbeat','acknowledge_audit_heartbeat']::name[]
             ELSE ARRAY['verify_authority','reserve_audit','finish_action']::name[] ||
                CASE WHEN role_name = 'rsim_authority'
                        THEN ARRAY['transition_history','acquire_lease','revoke_service']::name[]
                     WHEN role_name IN ('rsim_api','rsim_collector','rsim_rotation')
                        THEN ARRAY['pin_publication','release_read_pin']::name[]
                     WHEN role_name = 'rsim_prune' THEN ARRAY['reclaim_audit']::name[]
                     WHEN role_name = 'rsim_backup' THEN ARRAY['pin_publication']::name[]
                     ELSE ARRAY[]::name[]
                END
        END
    FROM unnest(ARRAY[
        'rsim_api','rsim_collector','rsim_authority','rsim_grant_admin','rsim_rotation',
        'rsim_git','rsim_webhook','rsim_backup','rsim_audit','rsim_prune',
        'rsim_restore','rsim_converter','rsim_verifier','rsim_key_release'
    ]) AS roles(role_name)
$$;

CREATE FUNCTION verify_runtime_grants() RETURNS void LANGUAGE plpgsql
    SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    profile record;
    r name;
    database_role boolean;
BEGIN
    IF current_user <> 'rsim_owner' OR NOT EXISTS (
        SELECT FROM pg_roles WHERE rolname = current_user AND NOT rolcanlogin AND NOT rolsuper
    ) OR NOT EXISTS (
        SELECT FROM pg_namespace WHERE nspname = 'public' AND nspowner = 'rsim_owner'::regrole
    ) THEN
        RAISE EXCEPTION 'installation owner required' USING ERRCODE = '42501';
    END IF;
    FOR profile IN SELECT * FROM runtime_permissions() LOOP
        r := profile.service;
        database_role := r <> 'rsim_key_release';
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r
            AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit))
            OR EXISTS (SELECT FROM pg_auth_members WHERE member = r::text::regrole)
            OR has_schema_privilege(r, 'public', 'CREATE, USAGE WITH GRANT OPTION')
            OR has_schema_privilege(r, 'public', 'USAGE') <> database_role
            OR has_database_privilege(r, current_database(), 'CREATE, TEMP, CONNECT WITH GRANT OPTION')
            OR has_database_privilege(r, current_database(), 'CONNECT') <> database_role THEN
            RAISE EXCEPTION 'invalid runtime role %', r USING ERRCODE = '42501';
        END IF;
        IF EXISTS (
            SELECT FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace
                AND CASE WHEN c.relkind IN ('r','p','v','m','f') THEN (
                    has_table_privilege(r, c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
                    OR has_any_column_privilege(r, c.oid, 'INSERT,UPDATE,REFERENCES,SELECT WITH GRANT OPTION')
                    OR (c.relname <> 'schema_migrations' AND has_any_column_privilege(r, c.oid, 'SELECT'))) ELSE false END
        ) OR EXISTS (
            SELECT FROM pg_attribute a WHERE a.attrelid = 'public.schema_migrations'::regclass
                AND a.attnum > 0 AND NOT a.attisdropped
                AND has_column_privilege(r, a.attrelid, a.attnum, 'SELECT')
                    <> (cardinality(profile.procedures) > 0 AND a.attname IN ('version','name'))
        ) OR EXISTS (
            SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace
                AND CASE WHEN relkind = 'S' THEN has_sequence_privilege(r, oid, 'USAGE,SELECT,UPDATE')
                         ELSE false END
        ) THEN
            RAISE EXCEPTION 'invalid relation access for %', r USING ERRCODE = '42501';
        END IF;
        IF EXISTS (
            SELECT FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND (
                has_function_privilege(r, p.oid, 'EXECUTE WITH GRANT OPTION')
                OR has_function_privilege(r, p.oid, 'EXECUTE') <> (p.proname = ANY(profile.procedures)))
        ) OR EXISTS (
            SELECT FROM unnest(profile.procedures) AS f(allowed)
            WHERE 1 <> (SELECT count(*) FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace
                AND p.proname = f.allowed AND p.prosecdef AND p.proowner = 'rsim_owner'::regrole
                AND 'search_path=pg_catalog, public, pg_temp' = ANY(p.proconfig))
        ) THEN
            RAISE EXCEPTION 'invalid procedure access for %', r USING ERRCODE = '42501';
        END IF;
    END LOOP;
END $$;

DO $$
DECLARE
    namespace name := current_schema();
    routine regprocedure;
    profile record;
    allowed name;
BEGIN
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM PUBLIC', namespace);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM PUBLIC', namespace);
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC', namespace);
    IF namespace <> 'public' THEN
        -- Isolated upgrade tests have no service logins or elevated functions.
        RETURN;
    END IF;
    IF current_user <> 'rsim_owner' THEN
        RAISE EXCEPTION 'installation owner required' USING ERRCODE = '42501';
    END IF;
    FOR routine IN SELECT oid::regprocedure FROM pg_proc
        WHERE pronamespace = 'public'::regnamespace AND proowner = 'rsim_owner'::regrole
          AND proname IN (SELECT unnest(procedures) FROM runtime_permissions())
    LOOP
        EXECUTE format('ALTER FUNCTION %s SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp',
            routine);
    END LOOP;
    FOR profile IN SELECT * FROM runtime_permissions() WHERE cardinality(procedures) > 0 LOOP
        EXECUTE format('GRANT SELECT (version, name) ON schema_migrations TO %I', profile.service);
        FOREACH allowed IN ARRAY profile.procedures LOOP
            EXECUTE format('GRANT EXECUTE ON FUNCTION %I TO %I', allowed, profile.service);
        END LOOP;
    END LOOP;
    PERFORM verify_runtime_grants();
END $$;
