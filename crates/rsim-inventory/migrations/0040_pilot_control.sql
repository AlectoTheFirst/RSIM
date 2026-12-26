-- The independent authority checks the exact signatures before the database
-- accepts an approver, key receipt, writer change or archive review.
ALTER TABLE authenticators DROP CONSTRAINT authenticators_kind_check,
    ADD CONSTRAINT authenticators_kind_check CHECK (kind IN ('password','webauthn','federation','approval_key'));

CREATE FUNCTION pilot_signer(expected installation, signer bytea, verification_key bytea)
    RETURNS boolean LANGUAGE sql STABLE STRICT AS $$
    SELECT session_user='rsim_authority' AND EXISTS (
        SELECT FROM verify_authority((expected).installation_id) h
            JOIN identity_versions i USING (installation_id)
            JOIN users u ON i.user_id=u.id JOIN access_tiers t ON u.tier_id=t.id
            JOIN authenticators f USING (installation_id,subject_id)
        WHERE h=expected AND i.subject_id=signer AND i.enabled AND NOT u.disabled
            AND t.name='pilot-approver' AND t.scopes=ARRAY['rsim.inventory.pins','rsim.admin']
            AND f.kind='approval_key' AND f.verifier=verification_key AND NOT f.revoked AND i.revision=f.revision
    )
$$;

CREATE FUNCTION pilot_control(expected installation, op bytea, actor bytea, account_name text,
    proof bytea, owner_public bytea, issued bigint, expires bigint, change_hash bytea, outcome_event bytea,
    action_name text, second_name text, number_value bigint, purpose_code integer, fields bytea[], preview boolean)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    rev bigint := (expected).authorization_revision+1;
    auth_digest bytea;
    change_commitment bytea;
    tier bigint;
    uid bigint;
    zero bytea := decode(repeat('00',16),'hex');
    prior text;
BEGIN
    PERFORM identity_lock(expected);
    IF session_user<>'rsim_authority' OR (expected).lifecycle NOT IN ('empty','serving')
       OR NOT (expected).enrollment_closed OR preview IS NULL OR issued IS NULL OR expires IS NULL
       OR to_timestamp(issued) NOT BETWEEN clock_timestamp()-interval '5 minutes' AND clock_timestamp()
       OR to_timestamp(expires)<=clock_timestamp()+interval '2 seconds' OR expires>issued+300
       OR NOT EXISTS (SELECT FROM installation_policy WHERE installation_id=site AND owner_key=owner_public)
       OR EXISTS (SELECT FROM authority_history WHERE installation_id=site AND operation_id=op)
       OR fields IS NULL OR array_ndims(fields) IS DISTINCT FROM 1 OR array_lower(fields,1)<>1
       OR EXISTS (SELECT FROM unnest(fields) AS f(v) WHERE v IS NULL OR length(v) NOT IN (16,32)
           OR v=zero OR v=zero||zero)
    THEN RAISE EXCEPTION 'approval unavailable' USING ERRCODE='42501'; END IF;
    PERFORM 1 FROM identity_versions i JOIN users a ON i.user_id=a.id JOIN access_tiers t ON t.id=a.tier_id
        JOIN auth_settings s ON s.id=1 WHERE i.installation_id=site AND i.subject_id=actor AND i.enabled
        AND i.issuer_digest IS NULL AND NOT a.disabled AND a.auth_source='local' AND a.name=account_name
        AND s.local_enabled AND sha256(convert_to(a.password_hash,'UTF8'))=proof AND t.name='admin' AND t.built_in
        FOR SHARE OF i,a,t,s;
    IF NOT FOUND THEN RAISE EXCEPTION 'owner unavailable' USING ERRCODE='42501'; END IF;
    PERFORM consume_attempt(site,op,11,account_name);
    IF action_name='approver' AND cardinality(fields)=2 AND length(fields[1])=16 AND length(fields[2])=32
          AND fields[1]<>actor AND fields[1]<>(expected).writer_id AND fields[2]<>owner_public THEN
        -- A signing identity has no password authenticator or token privileges.
        SELECT id INTO tier FROM access_tiers WHERE name='pilot-approver'
            AND NOT built_in AND scopes=ARRAY['rsim.inventory.pins','rsim.admin']
            AND NOT default_own_tokens AND allowed_tables IS NULL;
        IF NOT FOUND THEN
            INSERT INTO access_tiers(name,scopes) VALUES
                ('pilot-approver',ARRAY['rsim.inventory.pins','rsim.admin']) RETURNING id INTO tier;
        END IF;
        IF EXISTS (SELECT FROM users WHERE name=second_name) THEN
            UPDATE identity_versions i SET revision=revision+1,enabled=true FROM users u
                WHERE i.installation_id=site AND i.subject_id=fields[1] AND NOT i.enabled
                AND i.user_id=u.id AND u.name=second_name AND u.tier_id=tier AND u.disabled
                AND u.auth_source='local' AND u.password_hash='$argon2id$revoked'
                AND NOT EXISTS (SELECT FROM authenticators WHERE installation_id=site AND subject_id=fields[1])
                RETURNING u.id INTO STRICT uid;
            UPDATE users SET disabled=false WHERE id=uid;
        ELSE
            INSERT INTO users(name,tier_id,password_hash) VALUES(second_name,tier,'$argon2id$revoked')
                RETURNING id INTO STRICT uid;
            INSERT INTO identity_versions(installation_id,subject_id,user_id,revision,enabled)
                VALUES(site,fields[1],uid,1,true);
        END IF;
        INSERT INTO authenticators SELECT site,fields[1],op,'approval_key',fields[2],i.revision,false
            FROM identity_versions i WHERE i.installation_id=site AND i.subject_id=fields[1];
    ELSIF action_name='register' AND cardinality(fields)=3 AND number_value>0
        AND purpose_code IN (1,2,3,4,5,9,10,13,14,15) THEN
        INSERT INTO key_versions(installation_id,key_id,key_version,purpose,recipient_id,status,escrow_receipt)
            VALUES(site,fields[2],number_value,purpose_code,fields[1],'active',fields[3]);
    ELSIF action_name='transfer' AND cardinality(fields)=5 AND length(fields[3])=32
        AND length(fields[4])=16 AND length(fields[5])=16 AND fields[4]<>fields[5]
        AND fields[1]<>op AND fields[2]<>actor AND fields[2]<>(expected).writer_id THEN
        IF NOT EXISTS (SELECT FROM identity_versions i JOIN users u ON i.user_id=u.id
              JOIN access_tiers t ON u.tier_id=t.id WHERE i.installation_id=site AND i.subject_id=fields[2]
              AND i.enabled AND NOT u.disabled AND 'rsim.admin'=ANY(t.scopes))
        THEN RAISE EXCEPTION 'approver unavailable' USING ERRCODE='42501'; END IF;
        auth_digest := sha256('rsim.authority-chain.v2'::bytea || decode('00','hex')
            || (expected).authorization_digest || int8send(rev) || change_hash);
        change_commitment := sha256('rsim.writer-change.v2'::bytea || decode('00','hex')
            || fields[1] || fields[3] || fields[4] || fields[5] || int8send(rev) || auth_digest);
        INSERT INTO authority_approvals VALUES(site,fields[1],fields[2],change_commitment,rev,
            to_timestamp(issued),to_timestamp(expires),NULL);
    ELSIF action_name IN ('integrity_checked','restore_verified','quarantined')
        AND cardinality(fields)=(CASE WHEN action_name='restore_verified' THEN 5 ELSE 4 END) THEN
        SELECT b.state INTO STRICT prior FROM backup_sets b JOIN backup_exports e USING(installation_id,set_sequence)
            WHERE b.installation_id=site AND b.set_sequence=number_value AND e.marker_digest=fields[1]
              AND b.envelope_digest=fields[2] AND b.receipt_digest=fields[3] FOR UPDATE OF b;
        IF NOT ((prior='copied' AND action_name='integrity_checked')
            OR (prior='integrity_checked' AND action_name='restore_verified')
            OR (prior IN ('copied','integrity_checked','restore_verified') AND action_name='quarantined'))
        THEN RAISE EXCEPTION 'invalid review' USING ERRCODE='42501'; END IF;
        INSERT INTO backup_reviews(installation_id,set_sequence,operation_id,decision,marker_digest,
            envelope_digest,receipt_digest,evidence_digest,drill_id)
            VALUES(site,number_value,op,action_name,fields[1],fields[2],fields[3],fields[4],fields[5]);
        UPDATE backup_sets SET state=action_name,
            restore_proof=CASE WHEN action_name='restore_verified' THEN fields[4] ELSE restore_proof END
            WHERE installation_id=site AND set_sequence=number_value;
    ELSE
        RAISE EXCEPTION 'control unavailable' USING ERRCODE='42501';
    END IF;
    IF preview THEN RAISE EXCEPTION 'validated' USING ERRCODE='P3801'; END IF;
    PERFORM record_identity(expected,op,actor,19,change_hash,outcome_event);
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_control_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_authority' THEN ARRAY['pilot_control','pilot_signer']::name[] ELSE ARRAY[]::name[] END
    FROM pre_control_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION pilot_signer SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION pilot_control SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION pilot_control,pilot_signer TO rsim_authority;
    PERFORM verify_runtime_grants();
END $$;
