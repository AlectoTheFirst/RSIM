-- Only the isolated authority can finish a replacement. Grants stay revoked.
CREATE FUNCTION activate_replacement(expected installation, op bytea, restore_op bytea, isolation bytea,
    owner_public bytea, change_hash bytea, has_snapshot boolean, deadline bigint)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    successor_row installation := expected;
    actor bytea;
BEGIN
    PERFORM identity_lock(expected);
    IF session_user <> 'rsim_authority' OR (expected).lifecycle <> 'recovery'
       OR NOT (expected).enrollment_closed OR deadline IS NULL
       OR to_timestamp(deadline) <= clock_timestamp() + interval '2 seconds'
       OR NOT EXISTS (SELECT FROM installation_policy WHERE installation_id=site AND owner_key=owner_public)
       OR EXISTS (SELECT FROM recovery_identity WHERE installation_id=site)
       OR NOT EXISTS (SELECT FROM publications p WHERE p.installation_id=site
           AND p.counter=(expected).publication_counter AND p.digest=(expected).publication_digest
           AND p.writer_epoch=(expected).writer_epoch AND (p.cycle IS NOT NULL)=has_snapshot)
       OR NOT EXISTS (SELECT FROM restore_targets t WHERE t.operation_id=restore_op
           AND t.installation_id=site AND t.writer_id=(expected).writer_id
           AND t.recovery_epoch=(expected).recovery_epoch AND t.successor_graph=(expected).publication_digest
           AND t.imported_at IS NOT NULL AND t.expires_at>=to_timestamp(deadline)) THEN
        RAISE EXCEPTION 'replacement unavailable' USING ERRCODE='42501';
    END IF;
    PERFORM restored_inventory(site,(expected).recovery_epoch,restore_op);
    SELECT c.permanent INTO STRICT actor FROM recovery_control c
        JOIN identity_versions i ON i.installation_id=c.installation_id AND i.subject_id=c.permanent
        JOIN users u ON u.id=i.user_id JOIN access_tiers t ON t.id=u.tier_id
        WHERE c.installation_id=site AND c.recovery_epoch=(expected).recovery_epoch
          AND c.namespace=isolation AND c.confirmed AND c.expires_at='epoch'
          AND c.verifier=decode(repeat('00',32),'hex') AND c.approved_target=decode(repeat('00',32),'hex')
          AND i.enabled AND NOT u.disabled AND u.auth_source='local' AND t.name='admin' AND t.built_in
          AND EXISTS (SELECT FROM auth_settings WHERE id=1 AND local_enabled)
          AND EXISTS (SELECT FROM authenticators f WHERE f.installation_id=site
            AND f.subject_id=c.permanent AND f.kind='password' AND NOT f.revoked)
        FOR SHARE OF c,i,u,t;
    successor_row.lifecycle := CASE WHEN has_snapshot THEN 'serving' ELSE 'empty' END;
    successor_row.authorization_revision := (expected).authorization_revision+1;
    successor_row.authorization_digest := sha256('rsim.authority-chain.v2'::bytea || decode('00','hex')
        || (expected).authorization_digest || int8send(successor_row.authorization_revision) || change_hash);
    INSERT INTO authority_history (installation_id,operation_id,predecessor,successor,kind,actor_id,
        target_digest,change_digest,decision,outcome) VALUES
        (site,op,expected,successor_row,'recovery',actor,sha256(actor),change_hash,'allow','committed');
    UPDATE installation SET authorization_revision=successor_row.authorization_revision,
        authorization_digest=successor_row.authorization_digest,lifecycle=successor_row.lifecycle
        WHERE installation_id=site;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_replacement_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_authority' THEN ARRAY['activate_replacement']::name[] ELSE ARRAY[]::name[] END
    FROM pre_replacement_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION activate_replacement SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION activate_replacement TO rsim_authority;
    PERFORM verify_runtime_grants();
END $$;
