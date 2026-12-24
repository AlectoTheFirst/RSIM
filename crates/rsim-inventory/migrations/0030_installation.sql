CREATE TABLE installation_policy (
    installation_id bytea PRIMARY KEY REFERENCES installation,
    owner_key bytea NOT NULL CHECK (length(owner_key) = 32)
);

CREATE TABLE identity_attempts (
    installation_id bytea NOT NULL REFERENCES installation,
    attempt_id bytea NOT NULL CHECK (length(attempt_id) = 16),
    purpose integer NOT NULL,
    source_digest bytea NOT NULL CHECK (length(source_digest) = 32),
    account_digest bytea NOT NULL CHECK (length(account_digest) = 32),
    accepted boolean NOT NULL,
    stamp timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, attempt_id)
);
CREATE INDEX identity_attempt_source ON identity_attempts (installation_id, source_digest, stamp);
CREATE INDEX identity_attempt_account ON identity_attempts (installation_id, account_digest, stamp);

CREATE TABLE recovery_control (
    installation_id bytea NOT NULL REFERENCES installation,
    recovery_epoch bigint NOT NULL CHECK (recovery_epoch > 0),
    namespace bytea NOT NULL CHECK (length(namespace) = 16),
    verifier bytea NOT NULL CHECK (length(verifier) = 32),
    approved_target bytea NOT NULL CHECK (length(approved_target) = 32),
    expires_at timestamptz NOT NULL,
    local_was_disabled boolean NOT NULL,
    permanent bytea CHECK (length(permanent) = 16),
    confirmed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (installation_id, recovery_epoch),
    UNIQUE (installation_id, namespace),
    FOREIGN KEY (installation_id, permanent) REFERENCES identity_versions
);
CREATE TABLE quarantined_requests (
    installation_id bytea NOT NULL REFERENCES installation,
    recovery_epoch bigint NOT NULL,
    kind text NOT NULL CHECK (kind IN ('replace_pin','collect','site_import')),
    request_digest bytea NOT NULL CHECK (length(request_digest) = 32),
    PRIMARY KEY (installation_id, recovery_epoch, kind, request_digest)
);

CREATE FUNCTION identity_bounds() RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    tx_ms integer;
    statement_ms integer;
    lock_ms integer;
BEGIN
    SELECT setting::integer INTO STRICT tx_ms FROM pg_settings WHERE name = 'transaction_timeout';
    SELECT setting::integer INTO STRICT statement_ms FROM pg_settings WHERE name = 'statement_timeout';
    SELECT setting::integer INTO STRICT lock_ms FROM pg_settings WHERE name = 'lock_timeout';
    IF pg_is_in_recovery() OR current_setting('fsync') <> 'on'
       OR current_setting('synchronous_commit') <> 'on'
       OR current_setting('transaction_isolation') <> 'read committed'
       OR current_setting('max_prepared_transactions')::integer <> 0
       OR tx_ms NOT BETWEEN 1 AND 2000 OR statement_ms NOT BETWEEN 1 AND 1500
       OR lock_ms NOT BETWEEN 1 AND 500 OR statement_ms >= tx_ms OR lock_ms >= statement_ms THEN
        RAISE EXCEPTION 'identity transaction unavailable' USING ERRCODE = '42501';
    END IF;
END $$;

CREATE FUNCTION identity_lock(expected installation) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    actual installation;
BEGIN
    PERFORM identity_bounds();
    SELECT * INTO actual FROM installation WHERE installation_id = (expected).installation_id FOR UPDATE;
    IF NOT FOUND OR session_user <> 'rsim_authority' OR actual IS DISTINCT FROM expected
       OR actual.lifecycle = 'blocked' OR actual.schema_version <> (SELECT max(version) FROM schema_migrations) THEN
        RAISE EXCEPTION 'identity unavailable' USING ERRCODE = '42501';
    END IF;
END $$;

-- The initial tuple and the signed empty roots are already pinned by the independent journal.
CREATE FUNCTION provision_site(site bytea, primary_instance bytea, writer bytea,
    setup_verifier bytea, initial_digest bytea, owner_public bytea, descriptor_bytes bytea,
    registry_bytes bytea, index_hash bytea, activity bigint, denial bigint,
    key_ids bytea[], versions bigint[], purposes integer[], recipients bytea[], receipts bytea[])
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    n integer := cardinality(key_ids);
    issued timestamptz := clock_timestamp();
BEGIN
    PERFORM identity_bounds();
    LOCK TABLE installation IN EXCLUSIVE MODE;
    IF session_user <> 'rsim_grant_admin' OR EXISTS (SELECT FROM installation)
       OR EXISTS (SELECT FROM users) OR EXISTS (SELECT FROM credentials) OR EXISTS (SELECT FROM devices)
       OR EXISTS (SELECT FROM scenarios) OR EXISTS (SELECT FROM github_sources)
       OR NOT EXISTS (SELECT FROM inventory_version WHERE only_row AND version = 0)
       OR n IS NULL OR n NOT BETWEEN 1 AND 256
       OR cardinality(versions) IS DISTINCT FROM n OR cardinality(purposes) IS DISTINCT FROM n
       OR cardinality(recipients) IS DISTINCT FROM n OR cardinality(receipts) IS DISTINCT FROM n
       OR NOT (purposes @> ARRAY[1,9,12,13,14])
       OR length(descriptor_bytes) NOT BETWEEN 65 AND 4096 OR length(registry_bytes) NOT BETWEEN 65 AND 4096
       OR activity < 2 OR denial < 1 THEN
        RAISE EXCEPTION 'installation denied' USING ERRCODE = '42501';
    END IF;
    INSERT INTO installation VALUES (site,primary_instance,writer,1,1,'enrolling',false,0,initial_digest,
        0,sha256(descriptor_bytes),1,0,(SELECT max(version) FROM schema_migrations),1);
    INSERT INTO registry_versions VALUES (site,1,sha256(registry_bytes),registry_bytes);
    INSERT INTO publications VALUES (site,0,NULL,sha256(descriptor_bytes),descriptor_bytes,
        1,index_hash,NULL,NULL,0,1,false,NULL);
    INSERT INTO installation_policy VALUES (site,owner_public);
    INSERT INTO enrollment VALUES (site,setup_verifier,issued,issued + interval '15 minutes');
    INSERT INTO audit_cursors (installation_id,stream,capacity,last_confirmed)
        VALUES (site,'activity',activity,issued), (site,'denial',denial,issued);
    INSERT INTO key_versions SELECT site,k.id,k.version,k.purpose,k.recipient,'active',k.receipt
        FROM unnest(key_ids,versions,purposes,recipients,receipts) k(id,version,purpose,recipient,receipt);
END $$;

-- Count outstanding checks too. A successful transition retires its own attempt.
CREATE FUNCTION identity_attempt(expected installation, attempt bytea, action_code integer,
    source_hash bytea, account_name text, proof bytea, isolation bytea, allow_local boolean)
    RETURNS TABLE (status integer, actor bytea, verifier_hash text) LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    account_hash bytea := sha256(convert_to(account_name,'UTF8'));
    allowed boolean := false;
BEGIN
    PERFORM identity_lock(expected);
    IF action_code IS NULL OR action_code NOT IN (10,11,12,15,16)
       OR ((expected).lifecycle = 'recovery') <> (action_code IN (15,16))
       OR ((expected).lifecycle = 'enrolling') <> (action_code = 10)
       OR account_name IS NULL OR octet_length(account_name) > 256 THEN
        RAISE EXCEPTION 'identity action denied' USING ERRCODE = '42501';
    END IF;
    DELETE FROM identity_attempts WHERE installation_id = site
        AND stamp <= clock_timestamp() - interval '15 minutes';
    IF (SELECT count(*) FROM identity_attempts WHERE installation_id = site AND source_digest = source_hash) >= 5
       OR (SELECT count(*) FROM identity_attempts WHERE installation_id = site AND account_digest = account_hash) >= 5 THEN
        status := 429;
        RETURN NEXT;
        RETURN;
    END IF;
    IF action_code = 10 THEN
        allowed := EXISTS (SELECT FROM enrollment WHERE installation_id = site AND verifier = proof
             AND issued_at <= clock_timestamp() AND expires_at > clock_timestamp() + interval '2 seconds');
    ELSIF action_code = 12 THEN
        SELECT subject_id INTO actor FROM access_verifiers WHERE installation_id = site
            AND kind = 'session' AND verifier = proof;
        allowed := FOUND;
    ELSIF action_code = 15 THEN
        SELECT u.subject_id INTO actor FROM recovery_identity r
            JOIN recovery_control c USING (installation_id)
            JOIN identity_versions u USING (installation_id) JOIN users a ON a.id = u.user_id
            JOIN access_tiers t ON t.id = a.tier_id
            WHERE r.installation_id = site AND c.namespace = isolation AND c.recovery_epoch = (expected).recovery_epoch
              AND a.name = account_name AND a.auth_source = 'local' AND t.name = 'admin' AND t.built_in
              AND a.disabled AND NOT u.enabled AND NOT r.consumed AND c.permanent IS NULL
              AND (NOT c.local_was_disabled OR allow_local IS TRUE)
              AND r.verifier = proof AND r.issued_at <= clock_timestamp()
              AND r.expires_at > clock_timestamp() + interval '2 seconds';
        allowed := FOUND;
    ELSE
        SELECT u.subject_id, a.password_hash INTO actor, verifier_hash FROM users a
            JOIN identity_versions u ON u.user_id = a.id JOIN auth_settings s ON s.id = 1
            WHERE u.installation_id = site AND a.name = account_name AND a.auth_source = 'local'
              AND NOT a.disabled AND u.enabled AND s.local_enabled
              AND EXISTS (SELECT FROM authenticators f WHERE f.installation_id = site
                    AND f.subject_id = u.subject_id AND f.kind = 'password' AND NOT f.revoked)
              AND (action_code = 11 OR EXISTS (SELECT FROM recovery_control c
                    WHERE c.installation_id = site AND c.namespace = isolation
                      AND c.recovery_epoch = (expected).recovery_epoch AND c.permanent = u.subject_id
                      AND NOT c.confirmed));
        allowed := FOUND;
    END IF;
    INSERT INTO identity_attempts (installation_id,attempt_id,purpose,source_digest,account_digest,accepted)
        VALUES (site,attempt,action_code,source_hash,account_hash,allowed);
    status := CASE WHEN allowed THEN 200 ELSE 401 END;
    RETURN NEXT;
END $$;

CREATE FUNCTION consume_attempt(site bytea, op bytea, action_code integer, account_name text)
    RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM identity_attempts WHERE installation_id = site AND attempt_id = op AND accepted
      AND purpose = action_code AND account_digest = sha256(convert_to(account_name,'UTF8'))
      AND stamp BETWEEN clock_timestamp() - interval '5 minutes' AND clock_timestamp();
    IF NOT FOUND THEN RAISE EXCEPTION 'attempt unavailable' USING ERRCODE = '42501'; END IF;
END $$;

CREATE FUNCTION record_identity(expected installation, op bytea, actor bytea, action_code integer,
    change_hash bytea, outcome_event bytea) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    successor_row installation := expected;
    category text;
BEGIN
    category := CASE action_code WHEN 10 THEN 'close_enrollment' WHEN 12 THEN 'denial'
                    WHEN 14 THEN 'recovery' ELSE 'grant' END;
    IF (expected).lifecycle <> 'recovery' THEN
        IF NOT EXISTS (SELECT FROM audit_reservations a WHERE a.installation_id = site AND a.operation_id = op
           AND a.actor_id = actor AND a.resource_digest = change_hash AND a.stream = 'activity'
           AND a.service = session_user AND a.remaining = 1 AND a.budget = 1 AND a.operation_code = 100 + action_code
           AND a.epoch = (expected).recovery_epoch AND a.authorization_revision = (expected).authorization_revision
           AND a.issued_xid <> pg_current_xact_id()) THEN
            RAISE EXCEPTION 'decision unavailable' USING ERRCODE = '42501';
        END IF;
        PERFORM finish_once(site, op, outcome_event, 'completed', 0);
    END IF;
    successor_row.authorization_revision := (expected).authorization_revision + 1;
    successor_row.authorization_digest := sha256('rsim.authority-chain.v2'::bytea || decode('00','hex')
        || (expected).authorization_digest || int8send(successor_row.authorization_revision) || change_hash);
    IF action_code = 10 THEN
        successor_row.lifecycle := 'empty';
        successor_row.enrollment_closed := true;
    END IF;
    INSERT INTO authority_history (installation_id,operation_id,predecessor,successor,kind,actor_id,
        target_digest,change_digest,decision,outcome) VALUES (site,op,expected,successor_row,category,actor,
        sha256(actor),change_hash,'allow','committed');
    UPDATE installation SET authorization_revision = successor_row.authorization_revision,
        authorization_digest = successor_row.authorization_digest, lifecycle = successor_row.lifecycle,
        enrollment_closed = successor_row.enrollment_closed WHERE installation_id = site;
END $$;

CREATE FUNCTION local_identity(expected installation, op bytea, actor bytea, action_code integer,
    account_name text, password_phc text, proof bytea, token bytea, change_hash bytea, outcome_event bytea)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    uid bigint;
    issued timestamptz := clock_timestamp();
BEGIN
    PERFORM identity_lock(expected);
    IF action_code IS NULL OR action_code NOT IN (10,11,12,13)
       OR ((expected).lifecycle = 'enrolling') <> (action_code IN (10,13))
       OR (expected).lifecycle = 'recovery' THEN
        RAISE EXCEPTION 'local identity denied' USING ERRCODE = '42501';
    END IF;
    IF action_code = 13 THEN
        UPDATE enrollment SET verifier = token, issued_at = issued, expires_at = issued + interval '15 minutes'
         WHERE installation_id = site AND verifier <> token
           AND EXISTS (SELECT FROM installation_policy WHERE installation_id = site AND owner_key = proof);
        IF NOT FOUND THEN RAISE EXCEPTION 'setup closed' USING ERRCODE = '42501'; END IF;
    ELSIF action_code = 10 THEN
        PERFORM consume_attempt(site,op,action_code,account_name);
        DELETE FROM enrollment WHERE installation_id = site AND verifier = proof
           AND issued_at <= issued AND expires_at > clock_timestamp() + interval '2 seconds';
        IF NOT FOUND OR EXISTS (SELECT FROM users) THEN
            RAISE EXCEPTION 'setup closed' USING ERRCODE = '42501';
        END IF;
        INSERT INTO users (name, tier_id, password_hash) SELECT account_name, id, password_phc
            FROM access_tiers WHERE built_in AND name = 'admin' RETURNING id INTO STRICT uid;
        INSERT INTO identity_versions (installation_id,subject_id,user_id,revision,enabled)
            VALUES (site,actor,uid,1,true);
        INSERT INTO authenticators VALUES (site,actor,op,'password',convert_to(password_phc,'UTF8'),1,false);
    ELSIF action_code = 11 THEN
        PERFORM consume_attempt(site,op,action_code,account_name);
        SELECT a.id INTO uid FROM users a JOIN identity_versions u ON a.id = u.user_id
            JOIN auth_settings s ON s.id = 1 WHERE u.installation_id = site AND u.subject_id = actor
            AND a.name = account_name AND NOT a.disabled AND u.enabled AND s.local_enabled
            AND a.auth_source = 'local' AND sha256(convert_to(a.password_hash,'UTF8')) = proof FOR UPDATE OF a,u;
        IF NOT FOUND THEN RAISE EXCEPTION 'login refused' USING ERRCODE = '42501'; END IF;
        UPDATE users SET password_hash = password_phc WHERE id = uid;
        UPDATE authenticators SET verifier = convert_to(password_phc,'UTF8')
            WHERE installation_id = site AND subject_id = actor AND kind = 'password' AND NOT revoked;
        IF NOT FOUND THEN RAISE EXCEPTION 'factor unavailable' USING ERRCODE = '42501'; END IF;
        DELETE FROM access_verifiers WHERE installation_id = site AND subject_id = actor AND kind = 'session';
        INSERT INTO access_verifiers (installation_id,subject_id,revision,verifier,kind,
            issued_at,expires_at,last_used_at,issued_scopes,allowed_tables)
            SELECT site,actor,u.revision,token,'session',issued,
            issued + interval '168 hours',issued,t.scopes,t.allowed_tables
            FROM identity_versions u JOIN users a ON a.id = u.user_id JOIN access_tiers t ON t.id = a.tier_id
            WHERE u.installation_id = site AND u.subject_id = actor;
    ELSE
        PERFORM consume_attempt(site,op,action_code,account_name);
        DELETE FROM access_verifiers WHERE installation_id = site AND subject_id = actor
            AND verifier = token AND kind = 'session';
        IF NOT FOUND THEN RAISE EXCEPTION 'session unavailable' USING ERRCODE = '42501'; END IF;
    END IF;
    PERFORM record_identity(expected,op,actor,action_code,change_hash,outcome_event);
END $$;

CREATE FUNCTION session_check(expected installation, lease bytea, holder bytea, boot bytea, key_id bytea,
    version_no bigint, token bytea, action_code integer, reservation bytea)
    RETURNS TABLE (actor bytea, permitted boolean, remaining_us bigint) LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    observed timestamptz;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_api',holder,boot,1,key_id,version_no,holder,false);
    observed := clock_timestamp();
    SELECT v.subject_id, action_code IN (120,121)
           AND 'rsim.twin.query' = ANY(t.scopes) AND 'rsim.twin.query' = ANY(v.issued_scopes)
           AND t.allowed_tables IS NULL AND v.allowed_tables IS NULL,
           floor(extract(epoch FROM least(v.expires_at,v.last_used_at + interval '12 hours') - observed)*1000000)::bigint
        INTO actor, permitted, remaining_us
        FROM access_verifiers v JOIN identity_versions u USING (installation_id,subject_id)
        JOIN users a ON a.id = u.user_id JOIN access_tiers t ON t.id = a.tier_id
        JOIN auth_settings s ON s.id = 1
        WHERE v.installation_id = site AND v.verifier = token AND v.kind = 'session'
          AND v.revision = u.revision AND u.enabled AND NOT a.disabled AND a.auth_source = 'local'
          AND s.local_enabled AND v.last_used_at <= observed AND v.expires_at > observed
          AND v.last_used_at > observed - interval '12 hours' FOR SHARE OF u,a,t,s;
    IF NOT FOUND THEN RETURN; END IF;
    IF permitted AND reservation IS NOT NULL THEN
        IF NOT EXISTS (SELECT FROM audit_reservations a WHERE a.installation_id = site
           AND a.operation_id = reservation AND a.actor_id = actor AND a.operation_code = action_code
           AND a.service = session_user AND a.issued_xid <> pg_current_xact_id()
           AND a.stream = 'activity' AND a.permission_code = 1 AND a.remaining > 0
           AND a.epoch = (expected).recovery_epoch AND a.authorization_revision = (expected).authorization_revision) THEN
            RAISE EXCEPTION 'session decision unavailable' USING ERRCODE = '42501';
        END IF;
        UPDATE access_verifiers SET last_used_at = observed WHERE installation_id = site AND verifier = token;
    END IF;
    PERFORM guard_mutation(expected,lease,'rsim_api',holder,boot,1,key_id,version_no,holder,false);
    RETURN NEXT;
END $$;

-- Only the isolated authority can reset identity. Its offline journal remains
-- available when the restored audit queue has exhausted its capacity.
CREATE FUNCTION reset_identity(expected installation, op bytea, actor bytea, isolation bytea,
    owner_public bytea, emergency bytea, verifier_hash bytea, target bytea, change_hash bytea)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    epoch bigint := (expected).recovery_epoch;
    issued timestamptz := clock_timestamp();
BEGIN
    PERFORM identity_lock(expected);
    IF (expected).lifecycle <> 'recovery' OR NOT (expected).enrollment_closed
       OR NOT EXISTS (SELECT FROM installation_policy WHERE installation_id = site AND owner_key = owner_public)
       OR EXISTS (SELECT FROM recovery_control WHERE installation_id = site AND recovery_epoch >= epoch) THEN
        RAISE EXCEPTION 'recovery denied' USING ERRCODE = '42501';
    END IF;
    INSERT INTO recovery_control (installation_id,recovery_epoch,namespace,verifier,approved_target,
        expires_at,local_was_disabled) SELECT site,epoch,isolation,verifier_hash,target,
            issued + interval '15 minutes',NOT local_enabled FROM auth_settings WHERE id = 1;
    IF NOT FOUND THEN RAISE EXCEPTION 'local policy unavailable' USING ERRCODE = '42501'; END IF;
    DELETE FROM enrollment WHERE installation_id = site;
    DELETE FROM recovery_identity WHERE installation_id = site;
    DELETE FROM authority_approvals WHERE installation_id = site AND consumed_at IS NULL;
    DELETE FROM identity_attempts WHERE installation_id = site;
    DELETE FROM access_verifiers WHERE installation_id = site;
    DELETE FROM sessions;
    UPDATE api_tokens SET revoked = true WHERE NOT revoked;
    UPDATE users SET disabled = true, password_hash = CASE WHEN auth_source = 'local'
        THEN '$argon2id$revoked' ELSE NULL END, manage_own_api_keys = false, sso_groups = ARRAY[]::text[];
    UPDATE identity_versions SET enabled = false, revision = revision + 1,
        validated_at = NULL, valid_until = NULL WHERE installation_id = site;
    DELETE FROM authenticators WHERE installation_id = site;
    DELETE FROM service_leases WHERE installation_id = site;
    UPDATE service_grants SET revoked = true WHERE installation_id = site;
    UPDATE sso_providers SET enabled = false, sealed = NULL, secret_key_id = NULL;
    UPDATE group_mappings SET enabled = false;
    UPDATE integration_approvals SET enabled = false WHERE installation_id = site;
    UPDATE github_sources SET token_sealed = NULL, token_key_id = NULL,
        webhook_secret_sealed = NULL, webhook_key_id = NULL, poll_seconds = 0;
    DELETE FROM query_references WHERE installation_id = site;
    DELETE FROM subject_quotas WHERE installation_id = site;
    UPDATE query_quotas SET entries = 0, total_bytes = 0 WHERE installation_id = site;
    DELETE FROM long_queries;
    UPDATE service_jobs SET state = 'quarantined', quarantine_reason = 1
        WHERE installation_id = site AND state IN ('queued','claimed','retry','in_flight');
    WITH old AS (DELETE FROM collection_requests AS q RETURNING q.device,q.actor,q.requested_at)
        INSERT INTO quarantined_requests SELECT site,epoch,'collect',sha256(record_send(old)) FROM old;
    WITH old AS (DELETE FROM pin_replacement_requests AS q RETURNING q.device,q.actor,q.requested_at)
        INSERT INTO quarantined_requests SELECT site,epoch,'replace_pin',sha256(record_send(old)) FROM old;
    WITH old AS (DELETE FROM site_import_requests AS q RETURNING q.device,q.actor,q.requested_at)
        INSERT INTO quarantined_requests SELECT site,epoch,'site_import',sha256(record_send(old)) FROM old;
    INSERT INTO recovery_identity VALUES (site,op,emergency,issued,issued + interval '15 minutes',false);
    PERFORM record_identity(expected,op,actor,14,change_hash,NULL);
END $$;

CREATE FUNCTION recover_local(expected installation, op bytea, actor bytea, action_code integer,
    isolation bytea, account_name text, password_phc text, proof bytea, owner_public bytea,
    allow_local boolean, change_hash bytea) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    ctl recovery_control;
    uid bigint;
BEGIN
    PERFORM identity_lock(expected);
    SELECT * INTO ctl FROM recovery_control WHERE installation_id = site AND namespace = isolation
        AND recovery_epoch = (expected).recovery_epoch AND NOT confirmed FOR UPDATE;
    IF NOT FOUND OR (expected).lifecycle <> 'recovery' OR action_code IS NULL OR action_code NOT IN (15,16)
       OR NOT EXISTS (SELECT FROM installation_policy WHERE installation_id = site AND owner_key = owner_public) THEN
        RAISE EXCEPTION 'recovery denied' USING ERRCODE = '42501';
    END IF;
    PERFORM consume_attempt(site,op,action_code,account_name);
    SELECT a.id INTO uid FROM users a JOIN identity_versions u ON u.user_id = a.id
        JOIN access_tiers t ON a.tier_id = t.id
        WHERE u.installation_id = site AND u.subject_id = actor AND a.name = account_name
          AND a.auth_source = 'local' AND t.built_in AND t.name = 'admin' FOR UPDATE OF a,u;
    IF NOT FOUND THEN RAISE EXCEPTION 'owner unavailable' USING ERRCODE = '42501'; END IF;
    IF action_code = 15 THEN
        IF ctl.permanent IS NOT NULL OR (ctl.local_was_disabled AND allow_local IS DISTINCT FROM true) THEN
            RAISE EXCEPTION 'local policy denied' USING ERRCODE = '42501';
        END IF;
        UPDATE recovery_identity SET consumed = true WHERE installation_id = site AND NOT consumed
           AND verifier = proof AND issued_at <= clock_timestamp()
           AND expires_at > clock_timestamp() + interval '2 seconds';
        IF NOT FOUND THEN RAISE EXCEPTION 'recovery credential unavailable' USING ERRCODE = '42501'; END IF;
        IF ctl.local_was_disabled THEN UPDATE auth_settings SET local_enabled = true WHERE id = 1; END IF;
        UPDATE users SET password_hash = password_phc, disabled = false WHERE id = uid;
        UPDATE identity_versions SET enabled = true, revision = revision + 1
            WHERE installation_id = site AND subject_id = actor;
        INSERT INTO authenticators SELECT site,actor,op,'password',convert_to(password_phc,'UTF8'),revision,false
            FROM identity_versions WHERE installation_id = site AND subject_id = actor;
        UPDATE recovery_control SET permanent = actor WHERE installation_id = site AND namespace = isolation;
    ELSE
        IF ctl.permanent IS DISTINCT FROM actor OR NOT EXISTS (SELECT FROM users WHERE id = uid AND NOT disabled
             AND sha256(convert_to(password_hash,'UTF8')) = proof) THEN
            RAISE EXCEPTION 'local proof unavailable' USING ERRCODE = '42501';
        END IF;
        DELETE FROM recovery_identity WHERE installation_id = site AND consumed;
        IF NOT FOUND THEN RAISE EXCEPTION 'incomplete recovery' USING ERRCODE = '42501'; END IF;
        UPDATE recovery_control SET confirmed = true WHERE installation_id = site AND namespace = isolation;
    END IF;
    PERFORM record_identity(expected,op,actor,action_code,change_hash,NULL);
END $$;

CREATE FUNCTION check_recovery(expected installation, isolation bytea, verifier_hash bytea, target bytea)
    RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    micros bigint;
BEGIN
    PERFORM identity_lock(expected);
    SELECT floor(extract(epoch FROM (expires_at - clock_timestamp()))*1000000)::bigint INTO micros
        FROM recovery_control WHERE installation_id = (expected).installation_id
          AND recovery_epoch = (expected).recovery_epoch AND namespace = isolation
          AND verifier = verifier_hash AND approved_target = target AND NOT confirmed;
    IF NOT FOUND OR micros <= 0 OR (expected).lifecycle <> 'recovery' THEN
        RAISE EXCEPTION 'verification denied' USING ERRCODE = '42501';
    END IF;
    RETURN micros;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO publication_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service, p.procedures ||
        CASE p.service WHEN 'rsim_grant_admin' THEN ARRAY['provision_site']::name[]
          WHEN 'rsim_authority' THEN ARRAY['identity_attempt','local_identity','reset_identity',
               'recover_local','check_recovery']::name[]
          WHEN 'rsim_api' THEN ARRAY['session_check']::name[] ELSE ARRAY[]::name[] END
    FROM publication_permissions() p
$$;

DO $$
DECLARE
    profile record;
    allowed name;
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC', current_schema());
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM PUBLIC', current_schema());
    IF current_schema() <> 'public' THEN RETURN; END IF;
    IF current_user <> 'rsim_owner' THEN
        RAISE EXCEPTION 'installation owner required' USING ERRCODE = '42501';
    END IF;
    FOR profile IN SELECT * FROM runtime_permissions() LOOP
        FOREACH allowed IN ARRAY profile.procedures LOOP
            IF allowed IN ('provision_site','identity_attempt','local_identity','reset_identity',
                           'recover_local','check_recovery','session_check') THEN
                EXECUTE format('ALTER FUNCTION %I SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp', allowed);
                EXECUTE format('GRANT EXECUTE ON FUNCTION %I TO %I', allowed, profile.service);
            END IF;
        END LOOP;
    END LOOP;
    PERFORM verify_runtime_grants();
END $$;
