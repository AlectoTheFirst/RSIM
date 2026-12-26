-- A pending sign-out must still identify the same session after a restart.
-- The attempt stores a second digest, never the presented session verifier.
ALTER TABLE identity_attempts ADD COLUMN logout_event bytea
    CHECK (logout_event IS NULL OR (purpose=12 AND accepted AND length(logout_event)=16
        AND subject_id IS NOT NULL AND revision IS NOT NULL));

ALTER FUNCTION identity_attempt RENAME TO account_attempt;
CREATE FUNCTION identity_attempt(expected installation, attempt bytea, action_code integer,
    source_hash bytea, account_name text, proof bytea, isolation bytea, allow_local boolean,
    event_id bytea DEFAULT NULL)
    RETURNS TABLE (status integer, actor bytea, verifier_hash text) LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    selector bytea;
BEGIN
    IF action_code IS DISTINCT FROM 12 THEN
        RETURN QUERY SELECT * FROM account_attempt(expected,attempt,action_code,source_hash,
            account_name,proof,isolation,allow_local);
        RETURN;
    END IF;
    PERFORM identity_lock(expected);
    IF (expected).lifecycle NOT IN ('empty','serving') OR account_name IS DISTINCT FROM ''
        OR isolation IS NOT NULL OR allow_local IS DISTINCT FROM false
        OR length(proof) IS DISTINCT FROM 32 OR length(event_id) IS DISTINCT FROM 16 THEN
        RAISE EXCEPTION 'sign out unavailable' USING ERRCODE='42501';
    END IF;
    selector := sha256('rsim.logout.v1'::bytea || decode('00','hex') || proof);
    DELETE FROM identity_attempts WHERE installation_id=site AND stamp<=clock_timestamp()-interval '15 minutes';
    IF (SELECT count(*) FROM identity_attempts WHERE installation_id=site AND source_digest=source_hash)>=5
       OR (SELECT count(*) FROM identity_attempts WHERE installation_id=site AND account_digest=selector)>=5 THEN
        status := 429;
        RETURN NEXT;
        RETURN;
    END IF;
    SELECT v.subject_id INTO actor FROM access_verifiers v
        WHERE v.installation_id=site AND v.kind='session' AND v.verifier=proof;
    INSERT INTO identity_attempts(installation_id,attempt_id,purpose,source_digest,account_digest,
        accepted,subject_id,revision,logout_event)
        VALUES (site,attempt,12,source_hash,selector,actor IS NOT NULL,actor,
            (expected).authorization_revision,CASE WHEN actor IS NOT NULL THEN event_id END);
    status := CASE WHEN actor IS NULL THEN 401 ELSE 200 END;
    RETURN NEXT;
END $$;

ALTER FUNCTION local_identity RENAME TO apply_account;
CREATE FUNCTION local_identity(expected installation, op bytea, actor bytea, action_code integer,
    account_name text, password_phc text, proof bytea, token bytea, change_hash bytea, outcome_event bytea)
    RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF action_code=12 THEN
        RAISE EXCEPTION 'sign out requires its own reservation' USING ERRCODE='42501';
    END IF;
    PERFORM apply_account(expected,op,actor,action_code,account_name,password_phc,proof,token,
        change_hash,outcome_event);
END $$;

CREATE FUNCTION complete_logout(expected installation, op bytea, change_hash bytea)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    ticket identity_attempts;
    removed bytea;
BEGIN
    PERFORM identity_lock(expected);
    IF (expected).lifecycle NOT IN ('empty','serving')
       OR EXISTS (SELECT FROM authority_history WHERE installation_id=site AND operation_id=op) THEN
        RAISE EXCEPTION 'sign out unavailable' USING ERRCODE='42501';
    END IF;
    -- The signed preparation can outlive an interactive challenge. It can
    -- only withdraw the original session at the original authority revision.
    DELETE FROM identity_attempts WHERE installation_id=site AND attempt_id=op AND purpose=12
        AND accepted AND NOT consumed AND logout_event IS NOT NULL
        AND revision=(expected).authorization_revision RETURNING * INTO ticket;
    IF NOT FOUND OR change_hash IS DISTINCT FROM sha256('rsim.identity.v2'::bytea || decode('00','hex')
        || site || (expected).primary_id || int8send((expected).recovery_epoch) || op || ticket.subject_id
        || int2send(12::smallint) || ticket.logout_event || sha256(int8send(32::bigint) || ticket.account_digest)) THEN
        RAISE EXCEPTION 'sign out request unavailable' USING ERRCODE='42501';
    END IF;
    DELETE FROM access_verifiers WHERE installation_id=site AND subject_id=ticket.subject_id
        AND kind='session' AND sha256('rsim.logout.v1'::bytea || decode('00','hex') || verifier)=ticket.account_digest
        RETURNING subject_id INTO STRICT removed;
    PERFORM record_identity(expected,op,removed,12,change_hash,ticket.logout_event);
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_logout_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_authority' THEN ARRAY['complete_logout']::name[]
        ELSE ARRAY[]::name[] END FROM pre_logout_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    REVOKE EXECUTE ON FUNCTION account_attempt,apply_account FROM rsim_authority;
    ALTER FUNCTION identity_attempt SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp;
    ALTER FUNCTION local_identity SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp;
    ALTER FUNCTION complete_logout SECURITY DEFINER SET search_path=pg_catalog,public,pg_temp;
    GRANT EXECUTE ON FUNCTION identity_attempt,local_identity,complete_logout TO rsim_authority;
    PERFORM verify_runtime_grants();
END $$;
