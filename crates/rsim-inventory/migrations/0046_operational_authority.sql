-- Preserve the private authority transaction and its cryptographic preview.
-- Codes 44-46 require an interactive administrator and the offline owner.
ALTER TABLE workspace_objects ADD COLUMN endpoint_digest bytea CHECK(length(endpoint_digest)=32),
    ADD COLUMN service_payload bytea CHECK(length(service_payload) BETWEEN 1 AND 1048576),
    ADD COLUMN callback_payload bytea CHECK(length(callback_payload) BETWEEN 1 AND 1048576);
ALTER TABLE integration_approvals ADD COLUMN object_revision bigint CHECK(object_revision>0);
ALTER TABLE service_jobs ADD COLUMN integration_source bytea CHECK(length(integration_source)=16),
    ADD COLUMN sealed_request bytea CHECK(length(sealed_request) BETWEEN 1 AND 1048576),
    ADD COLUMN due_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN claim_instance bytea CHECK(length(claim_instance)=16),
    ADD COLUMN claim_boot bytea CHECK(length(claim_boot)=16),
    ADD COLUMN claim_lease bytea CHECK(length(claim_lease)=16),
    ADD COLUMN subject_revision bigint CHECK(subject_revision>0);
CREATE INDEX due_jobs ON service_jobs(installation_id,service,state,due_at);
ALTER TABLE inventory_version ADD COLUMN sealed bytea CHECK(length(sealed) BETWEEN 41 AND 33554472),
    ADD COLUMN owner_site bytea CHECK(length(owner_site)=16),
    ADD COLUMN recorded timestamptz;

CREATE OR REPLACE FUNCTION apply_access(expected installation, op bytea, actor bytea, code integer, request_digest bytea,
    session_hash bytea, data jsonb, change_hash bytea, outcome_event bytea, preview boolean)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    spec jsonb:=data->'intent';
    token_hash bytea:=decode(data->>'verifier','hex');
    factor bytea:=decode(data->>'factor','hex');
    new_key jsonb:=data->'registration';
    issued timestamptz:=clock_timestamp();
    profile installation_policy;
    principal record;
    current_scopes text[];
    current_tables text[];
    uid bigint;
    account_source text;
    rev bigint;
    started timestamptz;
    days integer;
    requested text[];
    table_filter text[];
BEGIN
    PERFORM identity_lock(expected);
    DELETE FROM identity_attempts WHERE installation_id=site AND attempt_id=op AND purpose=code AND accepted
      AND revision=(expected).authorization_revision AND operation_digest=request_digest
      AND presented IS NOT DISTINCT FROM session_hash AND subject_id=actor AND consumed
      AND stamp BETWEEN issued-interval '298 seconds' AND issued RETURNING stamp INTO started;
    IF NOT FOUND OR preview IS NULL OR (expected).lifecycle NOT IN ('empty','serving')
      OR EXISTS(SELECT FROM authority_history WHERE installation_id=site AND operation_id=op)
    THEN RAISE EXCEPTION 'expired or consumed' USING ERRCODE='42501'; END IF;
    SELECT * INTO STRICT profile FROM installation_policy WHERE installation_id=site;
    SELECT i.revision,a.id,a.auth_source,g.scopes,g.allowed_tables
      INTO STRICT rev,uid,account_source,current_scopes,current_tables
      FROM identity_versions i JOIN users a ON a.id=i.user_id CROSS JOIN LATERAL effective_rights(a.id) g
      WHERE i.installation_id=site AND i.subject_id=actor AND i.enabled AND NOT a.disabled
      FOR UPDATE OF i,a;
    IF code<>31 THEN
        SELECT * INTO STRICT principal FROM active_access(site,session_hash,issued);
        IF principal.kind<>'session' OR principal.actor<>actor OR principal.until_at<=issued+interval '2 seconds'
          OR (code NOT IN (32,33,35,36,42) AND NOT ('rsim.admin'=ANY(principal.scopes))) THEN
            RAISE EXCEPTION 'session unavailable' USING ERRCODE='42501';
        END IF;
        current_scopes:=principal.scopes;
        current_tables:=principal.tables;
    END IF;
    IF (code IN (32,33,34,37,38,39,40,43,44,45,46) AND
         profile.owner_key IS DISTINCT FROM decode(data->>'approved_by','hex'))
       OR (profile.web_origin IS NOT NULL AND profile.web_origin IS DISTINCT FROM data->>'origin')
       OR ((profile.enterprise AND 'rsim.admin'=ANY(current_scopes) OR (account_source<>'local' AND code<>32)
             OR (code<>31 AND EXISTS (SELECT FROM authenticators WHERE installation_id=site
              AND subject_id=actor AND kind='webauthn' AND NOT revoked))) AND factor IS NULL)
    THEN RAISE EXCEPTION 'fresh approval required' USING ERRCODE='42501'; END IF;
    IF factor IS NOT NULL THEN
        UPDATE authenticators SET verifier=convert_to((data->'advanced')::text,'UTF8')
            WHERE installation_id=site AND subject_id=actor AND factor_id=factor AND kind='webauthn'
              AND NOT revoked AND convert_from(verifier,'UTF8')::jsonb=data->'previous';
        IF NOT FOUND THEN RAISE EXCEPTION 'factor changed' USING ERRCODE='42501'; END IF;
    END IF;
    IF code=31 THEN
        IF account_source<>'local' OR NOT (SELECT local_enabled FROM auth_settings WHERE id=1) OR
          NOT EXISTS (SELECT FROM users WHERE id=uid AND name=spec->>'account'
            AND sha256(convert_to(password_hash,'UTF8'))=decode(data->>'password_version','hex'))
        THEN RAISE EXCEPTION 'account changed' USING ERRCODE='42501'; END IF;
        UPDATE users SET password_hash=data->>'password_phc' WHERE id=uid;
        UPDATE authenticators SET verifier=convert_to(data->>'password_phc','UTF8')
            WHERE installation_id=site AND subject_id=actor AND kind='password' AND NOT revoked;
        IF NOT FOUND THEN RAISE EXCEPTION 'password unavailable' USING ERRCODE='42501'; END IF;
        DELETE FROM access_verifiers WHERE installation_id=site AND subject_id=actor AND kind='session';
        INSERT INTO access_verifiers(installation_id,subject_id,revision,verifier,kind,issued_at,expires_at,
            last_used_at,issued_scopes,allowed_tables,handle,login_factor)
          VALUES(site,actor,rev,token_hash,'session',issued,issued+interval '168 hours',issued,
            current_scopes,current_tables,op,factor);
    ELSIF code=32 THEN
        IF (SELECT count(*) FROM authenticators WHERE installation_id=site AND subject_id=actor AND kind='webauthn'
            AND NOT revoked)>=8 THEN RAISE EXCEPTION 'factor limit' USING ERRCODE='42501'; END IF;
        UPDATE installation_policy SET web_origin=data->>'origin' WHERE installation_id=site;
        INSERT INTO authenticators(installation_id,subject_id,factor_id,kind,verifier,revision,device_hash,credential_hash)
          VALUES(site,actor,op,'webauthn',convert_to(new_key::text,'UTF8'),rev,
              sha256(convert_to((new_key->'public_key')::text,'UTF8')),sha256(convert_to(new_key->>'id','UTF8')));
        DELETE FROM access_verifiers WHERE installation_id=site AND subject_id=actor;
    ELSIF code=33 THEN
        UPDATE authenticators SET revoked=true WHERE installation_id=site AND subject_id=actor AND kind='webauthn'
            AND factor_id=decode(spec->>'handle','hex') AND NOT revoked;
        IF NOT FOUND THEN RAISE EXCEPTION 'factor unavailable' USING ERRCODE='42501'; END IF;
        PERFORM invalidate_subject(site,actor);
    ELSIF code=34 THEN
        UPDATE installation_policy SET enterprise=true WHERE installation_id=site
            AND web_origin=data->>'origin' AND NOT enterprise;
        IF NOT FOUND OR factor IS NULL THEN RAISE EXCEPTION 'activation refused' USING ERRCODE='42501'; END IF;
        DELETE FROM access_verifiers WHERE installation_id=site;
    ELSIF code=35 THEN
        days:=(spec->>'days')::integer;
        requested:=ARRAY(SELECT jsonb_array_elements_text(spec->'scopes'));
        table_filter:=ARRAY(SELECT jsonb_array_elements_text(spec->'tables'));
        IF NOT ('rsim.tokens.own'=ANY(current_scopes)) OR days NOT BETWEEN 1 AND 90
           OR (account_source<>'local' AND days>(SELECT sso_token_max_days FROM auth_settings WHERE id=1))
           OR NOT requested <@ current_scopes OR (current_tables IS NOT NULL AND NOT table_filter <@ current_tables)
           OR (SELECT count(*) FROM access_verifiers WHERE installation_id=site AND subject_id=actor
                AND kind='token' AND expires_at>issued)>=64
        THEN RAISE EXCEPTION 'token unavailable' USING ERRCODE='42501'; END IF;
        INSERT INTO access_verifiers(installation_id,subject_id,revision,verifier,kind,issued_at,expires_at,
            last_used_at,issued_scopes,allowed_tables,handle,label)
          VALUES(site,actor,rev,token_hash,'token',issued,issued+make_interval(hours=>days*24),
            issued,requested,table_filter,op,spec->>'name');
    ELSIF code=36 THEN
        DELETE FROM access_verifiers WHERE installation_id=site AND subject_id=actor AND kind='token'
            AND handle=decode(spec->>'handle','hex');
        IF NOT FOUND THEN RAISE EXCEPTION 'token unavailable' USING ERRCODE='42501'; END IF;
    ELSIF code BETWEEN 37 AND 39 THEN
        PERFORM change_membership(site,actor,op,code,data);
    ELSIF code=40 THEN
        PERFORM set_federation(site,spec->'provider',(expected).authorization_revision+1,data->>'origin');
    ELSIF code=44 AND spec->>'operation'='approve' THEN
        IF (spec->>'target') IS NULL OR (spec->>'target')!~'^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'invalid target' USING ERRCODE='42501';
        END IF;
        INSERT INTO identity_attempts(installation_id,attempt_id,purpose,source_digest,account_digest,
            accepted,stamp,operation_digest,subject_id,presented,revision,consumed,release_target)
        VALUES(site,op,44,request_digest,sha256(actor),true,started,request_digest,actor,session_hash,
            (expected).authorization_revision+1,true,decode(spec->>'target','hex'));
    ELSIF code=45 AND spec->>'operation'='share' THEN
        IF NOT EXISTS(SELECT FROM workspace_objects w JOIN identity_versions u ON u.installation_id=w.installation_id
              AND u.subject_id=decode(spec->>'subject','hex') AND u.enabled AND u.subject_id<>actor
            WHERE w.installation_id=site AND w.object_id=decode(spec->>'object','hex') AND w.owner_id=actor
              AND w.kind IN ('scenario','suite','saved_query') AND NOT w.retired
              AND w.revision=(spec->>'revision')::bigint
              AND workspace_scope(current_scopes,w.kind,true) FOR SHARE OF w,u)
        THEN RAISE EXCEPTION 'not shareable' USING ERRCODE='42501'; END IF;
        IF (spec->>'enabled')::boolean THEN
            INSERT INTO workspace_rights VALUES(site,decode(spec->>'object','hex'),decode(spec->>'subject','hex'),
                (spec->>'write')::boolean,(expected).authorization_revision+1)
              ON CONFLICT(installation_id,object_id,subject_id) DO UPDATE SET
                 can_write=EXCLUDED.can_write,approval_revision=EXCLUDED.approval_revision;
        ELSE
            DELETE FROM workspace_rights g WHERE g.installation_id=site AND g.object_id=decode(spec->>'object','hex')
                AND g.subject_id=decode(spec->>'subject','hex');
        END IF;
    ELSIF code=46 AND spec->>'operation'='integration' THEN
        IF NOT EXISTS (SELECT FROM workspace_objects w WHERE w.installation_id=site AND w.owner_id=actor
            AND w.object_id=decode(spec->>'object','hex') AND w.kind='git_source' AND NOT w.retired
            AND w.revision=(spec->>'revision')::bigint AND w.endpoint_digest=decode(spec->>'target','hex')
            AND workspace_scope(current_scopes,w.kind,true) FOR UPDATE)
            OR to_timestamp((spec->>'expires')::bigint) NOT BETWEEN issued AND issued+interval '90 days'
        THEN RAISE EXCEPTION 'integration refused' USING ERRCODE='42501'; END IF;
    ELSIF code=42 AND 'rsim.twin.config'=ANY(current_scopes) THEN
        INSERT INTO identity_attempts(installation_id,attempt_id,purpose,source_digest,account_digest,
            accepted,stamp,operation_digest,subject_id,presented,revision,consumed,release_target)
        VALUES(site,op,42,request_digest,sha256(actor),true,started,request_digest,actor,session_hash,
            (expected).authorization_revision+1,true,decode(spec->>'target','hex'));
    ELSIF code=43 THEN
        PERFORM set_service(site,actor,spec);
    ELSE
        RAISE EXCEPTION 'unknown operation' USING ERRCODE='42501';
    END IF;
    IF NOT protected_admins(site) THEN RAISE EXCEPTION 'custody requirement' USING ERRCODE='42501'; END IF;
    IF preview THEN RAISE EXCEPTION 'validated' USING ERRCODE='P3801'; END IF;
    PERFORM record_identity(expected,op,actor,code,change_hash,outcome_event);
    IF code=46 THEN
        INSERT INTO integration_approvals(installation_id,object_id,operation_id,source_epoch,endpoint_digest,expires_at,enabled,object_revision)
        VALUES(site,decode(spec->>'object','hex'),op,(expected).recovery_epoch,decode(spec->>'target','hex'),
            to_timestamp((spec->>'expires')::bigint),(spec->>'enabled')::boolean,(spec->>'revision')::bigint)
        ON CONFLICT(installation_id,object_id) DO UPDATE SET operation_id=op,
            source_epoch=EXCLUDED.source_epoch,endpoint_digest=EXCLUDED.endpoint_digest,
            expires_at=EXCLUDED.expires_at,enabled=EXCLUDED.enabled,object_revision=EXCLUDED.object_revision;
        UPDATE service_jobs SET state='quarantined',quarantine_reason=46
            WHERE installation_id=site AND integration_source=decode(spec->>'object','hex')
            AND state IN ('queued','claimed','retry','in_flight');
    END IF;
END $$;

DO $$
BEGIN
    IF current_schema()='public' THEN
        ALTER FUNCTION apply_access SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    END IF;
END $$;

CREATE FUNCTION consume_approval(expected installation, lease bytea, holder bytea,
    boot bytea, key_id bytea, version_no bigint, token bytea, reservation bytea)
  RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    p record;
    requested bytea;
    instant timestamptz;
BEGIN
    IF reservation IS NULL THEN RETURN false; END IF;
    SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,key_id,version_no,
        token,123,reservation);
    IF p.delegation IS NOT NULL OR ('rsim.admin'=ANY(p.scopes)) IS NOT TRUE OR p.remaining_us<=2000000
        THEN RETURN false; END IF;
    SELECT resource_digest INTO STRICT requested FROM audit_reservations
        WHERE installation_id=site AND operation_id=reservation AND remaining=2 AND actor_id=p.actor
        FOR UPDATE;
    instant:=clock_timestamp();
    UPDATE identity_attempts SET release_target=NULL
        WHERE installation_id=site AND purpose=44 AND subject_id=p.actor AND presented=token
         AND release_target=requested AND accepted AND consumed
         AND revision=(expected).authorization_revision
         AND stamp>instant-interval '5 minutes' AND stamp<=instant;
    RETURN FOUND;
END $$;
ALTER FUNCTION runtime_permissions() RENAME TO pre_operational_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_api' THEN ARRAY['consume_approval']::name[]
        ELSE ARRAY[]::name[] END FROM pre_operational_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION consume_approval SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION consume_approval TO rsim_api;
    PERFORM verify_runtime_grants();
END $$;
