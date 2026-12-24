-- Only the isolated authority can attest the fresh local factor and the
-- independent signatures. All grants are insert-only, bound to this head.
CREATE FUNCTION approve_pilot(expected installation, op bytea, actor bytea, account_name text,
    proof bytea, owner_public bytea, issued bigint, expires bigint, change_hash bytea, outcome_event bytea,
    service_login text, instance bytea, root_id bytea, version_no bigint, purpose_code integer,
    job bytea, target bytea, idem bytea, approver bytea, preview boolean)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    now_at timestamptz := clock_timestamp();
    deadline timestamptz := to_timestamp(expires);
    subject_revision_no bigint;
    rev bigint := (expected).authorization_revision+1;
    auth_digest bytea;
    task text;
    code integer;
    zero bytea := decode(repeat('00',16),'hex');
BEGIN
    PERFORM identity_lock(expected);
    IF (expected).lifecycle NOT IN ('empty','serving') OR NOT (expected).enrollment_closed
       OR issued IS NULL OR expires IS NULL OR preview IS NULL
       OR to_timestamp(issued) NOT BETWEEN now_at - interval '5 minutes' AND now_at
       OR deadline <= now_at + interval '2 seconds'
       OR NOT EXISTS (SELECT FROM installation_policy WHERE installation_id=site AND owner_key=owner_public)
       OR EXISTS (SELECT FROM authority_history WHERE installation_id=site AND operation_id=op)
    THEN RAISE EXCEPTION 'approval unavailable' USING ERRCODE='42501'; END IF;
    SELECT i.revision INTO STRICT subject_revision_no
      FROM identity_versions i JOIN users a ON i.user_id=a.id JOIN access_tiers t ON t.id=a.tier_id
      JOIN auth_settings s ON s.id=1
      WHERE i.installation_id=site AND i.subject_id=actor AND i.enabled AND i.issuer_digest IS NULL
        AND NOT a.disabled AND a.auth_source='local' AND a.name=account_name AND s.local_enabled
        AND sha256(convert_to(a.password_hash,'UTF8'))=proof AND t.name='admin' AND t.built_in
      FOR SHARE OF i,a,t,s;
    PERFORM consume_attempt(site,op,11,account_name);
    IF service_login IS NOT NULL THEN
        IF job IS NOT NULL OR deadline>now_at+interval '90 days' OR purpose_code IS NULL OR
            NOT (CASE service_login
              WHEN 'rsim_api' THEN purpose_code BETWEEN 1 AND 4
              WHEN 'rsim_collector' THEN purpose_code IN (1,2,3,4,5,13)
              WHEN 'rsim_rotation' THEN purpose_code IN (1,2,3,4,13,14)
              WHEN 'rsim_backup' THEN purpose_code IN (10,15)
              WHEN 'rsim_audit' THEN purpose_code=9
              ELSE false END)
            OR NOT EXISTS (SELECT FROM key_versions k WHERE k.installation_id=site AND k.key_id=root_id
              AND k.key_version=version_no AND k.recipient_id=instance AND k.purpose=purpose_code AND k.status='active')
        THEN RAISE EXCEPTION 'service grant denied' USING ERRCODE='42501'; END IF;
        IF EXISTS (SELECT FROM service_grants WHERE installation_id=site AND instance_id=instance AND revoked)
        THEN RAISE EXCEPTION 'retired instance' USING ERRCODE='42501'; END IF;
        INSERT INTO service_grants VALUES(site,service_login::name,instance,actor,instance,purpose_code,
            root_id,version_no,deadline,false);
    ELSE
        IF purpose_code IS NULL OR purpose_code NOT IN (10,12) OR job IS NULL OR job=op
            OR deadline>to_timestamp(issued)+interval '5 minutes' OR target IS NULL OR idem IS NULL
        THEN RAISE EXCEPTION 'job denied' USING ERRCODE='42501'; END IF;
        code := purpose_code;
        task := CASE code WHEN 10 THEN 'collect' ELSE 'replace_pin' END;
        INSERT INTO service_jobs VALUES(site,job,actor,NULL,task,'rsim_collector',
            (expected).recovery_epoch,rev,target,idem,deadline,'queued',NULL);
        INSERT INTO collection_approvals VALUES(site,job,actor,subject_revision_no,(expected).trust_revision,
            (expected).policy_version,sha256(site || job || actor || zero || int4send(code) || target || idem ||
            int8send((expected).recovery_epoch) || int8send(rev)),NULL,NULL,NULL);
        IF code=12 THEN
            IF approver IS NULL OR approver=actor OR approver=(expected).writer_id
                OR NOT EXISTS (SELECT FROM identity_versions u JOIN users a ON a.id=u.user_id
                    JOIN access_tiers t ON t.id=a.tier_id WHERE u.installation_id=site AND u.subject_id=approver
                    AND u.enabled AND NOT a.disabled AND 'rsim.inventory.pins'=ANY(t.scopes)
                    AND (u.valid_until IS NULL OR u.valid_until>=deadline))
            THEN RAISE EXCEPTION 'second approver unavailable' USING ERRCODE='42501'; END IF;
            auth_digest := sha256('rsim.authority-chain.v2'::bytea || decode('00','hex')
                || (expected).authorization_digest || int8send(rev) || change_hash);
            INSERT INTO authority_approvals VALUES(site,job,approver,
                sha256('rsim.trust-change.v2'::bytea || decode('00','hex') || site || job ||
                actor || zero || target || idem || int8send(rev) || auth_digest),rev,to_timestamp(issued),deadline,NULL);
        END IF;
    END IF;
    IF preview THEN RAISE EXCEPTION 'validated' USING ERRCODE='P3801'; END IF;
    PERFORM record_identity(expected,op,actor,19,change_hash,outcome_event);
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_pilot_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_authority' THEN ARRAY['approve_pilot']::name[] ELSE ARRAY[]::name[] END
    FROM pre_pilot_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION approve_pilot SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION approve_pilot TO rsim_authority;
    PERFORM verify_runtime_grants();
END $$;
