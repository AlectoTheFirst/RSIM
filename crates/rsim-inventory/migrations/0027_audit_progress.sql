-- An upgrade leaves the installation blocked until the witnessed version matches.
CREATE OR REPLACE FUNCTION verify_authority(site bytea) RETURNS SETOF installation
    LANGUAGE sql STABLE STRICT AS $$
    SELECT * FROM installation WHERE installation_id = site
      AND NOT pg_is_in_recovery() AND current_setting('fsync') = 'on'
      AND current_setting('synchronous_commit') = 'on'
      AND current_setting('transaction_isolation') = 'read committed'
      AND current_setting('server_version_num')::integer / 10000 = 17
      AND schema_version = (SELECT max(version) FROM schema_migrations)
$$;

CREATE FUNCTION audit_progress(site bytea, lane text)
    RETURNS TABLE (tail bigint, acknowledged bigint, reclaimed bigint, reserved bigint,
                   capacity bigint, last_confirmed timestamptz, observed_at timestamptz)
    LANGUAGE sql VOLATILE STRICT AS $$
    SELECT c.tail, c.acknowledged, c.reclaimed, c.reserved, c.capacity, c.last_confirmed, clock_timestamp()
    FROM audit_cursors c WHERE c.installation_id = site AND c.stream = lane
      AND NOT pg_is_in_recovery() AND current_setting('fsync') = 'on'
      AND current_setting('synchronous_commit') = 'on'
      AND current_setting('transaction_isolation') = 'read committed'
$$;

CREATE INDEX incomplete_actions ON audit_reservations (installation_id, service, operation_id)
    WHERE remaining > 0;

CREATE FUNCTION pending_audit(site bytea, after_id bytea, batch_limit integer)
    RETURNS TABLE (operation_id bytea, remaining integer, epoch bigint,
                   authorization_revision bigint, has_intent boolean)
    LANGUAGE sql STABLE AS $$
    SELECT r.operation_id, r.remaining, r.epoch, r.authorization_revision,
           EXISTS (SELECT FROM audit_events e WHERE e.installation_id = site
                   AND e.operation_id = r.operation_id AND e.kind = 'intent')
    FROM audit_reservations r WHERE r.installation_id = site AND r.service = session_user
      AND r.remaining > 0 AND (after_id IS NULL OR r.operation_id > after_id)
      AND batch_limit BETWEEN 1 AND 256 AND NOT pg_is_in_recovery()
    ORDER BY r.operation_id LIMIT batch_limit
$$;

-- Bind the key context on the first insert. A retry cannot change a committed event.
CREATE FUNCTION reserve_key_audit(site bytea, op bytea, event bytea, actor bytea, delegation bytea,
    resource bytea, action_code integer, permission integer, decision text, reason integer,
    outcomes integer, purpose integer, version_no bigint) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    pos bigint;
    existing boolean;
BEGIN
    IF purpose IS NULL OR purpose <= 0 OR version_no IS NULL OR version_no <= 0 THEN
        RAISE EXCEPTION 'invalid key context' USING ERRCODE = '23514';
    END IF;
    PERFORM FROM installation WHERE installation_id = site FOR UPDATE;
    existing := EXISTS (SELECT FROM audit_reservations WHERE installation_id = site AND operation_id = op);
    pos := reserve_audit(site,op,event,actor,delegation,resource,action_code,permission,decision,reason,outcomes);
    IF existing THEN
        IF NOT EXISTS (SELECT FROM audit_reservations WHERE installation_id = site
            AND operation_id = op AND key_purpose = purpose AND key_version = version_no) THEN
            RAISE EXCEPTION 'conflicting key context' USING ERRCODE = '23505';
        END IF;
    ELSE
        UPDATE audit_reservations SET key_purpose = purpose, key_version = version_no
            WHERE installation_id = site AND operation_id = op;
    END IF;
    RETURN pos;
END $$;

-- An idempotent audit retry must never commit a repeated business mutation.
CREATE FUNCTION finish_once(site bytea, op bytea, event bytea, outcome text, reason integer)
    RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    state installation;
    queue audit_cursors;
BEGIN
    SELECT * INTO STRICT state FROM installation WHERE installation_id = site FOR SHARE;
    SELECT * INTO STRICT queue FROM audit_cursors
        WHERE installation_id = site AND stream = 'activity' FOR UPDATE;
    IF EXISTS (SELECT FROM audit_events WHERE installation_id = site AND event_id = event) THEN
        RAISE EXCEPTION 'outcome already committed' USING ERRCODE = '23505';
    END IF;
    IF outcome IN ('completed','release','intent') AND
        (state.lifecycle NOT IN ('empty','serving','enrolling')
         OR queue.last_confirmed > clock_timestamp()
         OR queue.last_confirmed <= clock_timestamp() - interval '1 hour'
         OR NOT EXISTS (SELECT FROM audit_reservations
              WHERE installation_id = site AND operation_id = op AND service = session_user
              AND epoch = state.recovery_epoch AND authorization_revision = state.authorization_revision)) THEN
        RAISE EXCEPTION 'stale action' USING ERRCODE = '55000';
    END IF;
    RETURN finish_action(site,op,event,outcome,reason);
END $$;

-- A supervisor fences the former worker before recording an unknown outcome.
CREATE FUNCTION reconcile_incomplete(site bytea, op bytea, event bytea, observed_remaining integer)
    RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    pos bigint;
    available integer;
BEGIN
    PERFORM FROM installation WHERE installation_id = site FOR SHARE;
    PERFORM FROM audit_cursors WHERE installation_id = site AND stream = 'activity' FOR UPDATE;
    SELECT remaining INTO STRICT available FROM audit_reservations
        WHERE installation_id = site AND operation_id = op AND service = session_user FOR UPDATE;
    IF available <= 0 OR available IS DISTINCT FROM observed_remaining THEN
        RAISE EXCEPTION 'stale reservation' USING ERRCODE = '40001';
    END IF;
    pos := finish_once(site, op, event, 'unknown', 0);
    UPDATE audit_reservations SET remaining = 0 WHERE installation_id = site AND operation_id = op;
    UPDATE audit_cursors SET reserved = reserved - (available - 1)
        WHERE installation_id = site AND stream = 'activity';
    RETURN pos;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO base_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT b.service, b.procedures ||
        CASE WHEN 'reserve_audit' = ANY(b.procedures)
                THEN ARRAY['audit_progress','pending_audit','reserve_key_audit','finish_once','reconcile_incomplete']::name[]
             WHEN b.service = 'rsim_audit' THEN ARRAY['audit_progress']::name[]
             ELSE ARRAY[]::name[] END
    FROM base_permissions() b
$$;

DO $$
DECLARE
    profile record;
    routine regprocedure;
    allowed name;
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC', current_schema());
    IF current_schema() <> 'public' THEN RETURN; END IF;
    IF current_user <> 'rsim_owner' THEN
        RAISE EXCEPTION 'installation owner required' USING ERRCODE = '42501';
    END IF;
    FOR routine IN SELECT oid::regprocedure FROM pg_proc
        WHERE pronamespace = 'public'::regnamespace AND proowner = 'rsim_owner'::regrole
          AND proname IN ('verify_authority','audit_progress','pending_audit','reserve_key_audit','finish_once','reconcile_incomplete')
    LOOP
        EXECUTE format('ALTER FUNCTION %s SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp',
            routine);
    END LOOP;
    FOR profile IN SELECT * FROM runtime_permissions() LOOP
        FOREACH allowed IN ARRAY profile.procedures LOOP
            IF allowed IN ('audit_progress','pending_audit','reserve_key_audit','finish_once','reconcile_incomplete') THEN
                EXECUTE format('GRANT EXECUTE ON FUNCTION %I TO %I', allowed, profile.service);
            END IF;
        END LOOP;
    END LOOP;
    PERFORM verify_runtime_grants();
END $$;
