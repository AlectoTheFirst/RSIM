-- Close only the scoped verifier. The permanent administrator can still use
-- the separately issued emergency credential within its original deadline.
CREATE FUNCTION retire_verifier(expected installation, op bytea, actor bytea, isolation bytea,
    verifier_hash bytea, target bytea, change_hash bytea) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    PERFORM identity_lock(expected);
    IF (expected).lifecycle <> 'recovery' OR NOT (expected).enrollment_closed
       OR (expected).primary_id IS DISTINCT FROM actor THEN
        RAISE EXCEPTION 'verification unavailable' USING ERRCODE = '42501';
    END IF;
    UPDATE recovery_control
       SET verifier = decode(repeat('00',32),'hex'),
           approved_target = decode(repeat('00',32),'hex'), expires_at = 'epoch'
     WHERE installation_id = (expected).installation_id AND recovery_epoch = (expected).recovery_epoch
       AND namespace = isolation AND verifier = verifier_hash AND approved_target = target
       AND expires_at > clock_timestamp() AND NOT confirmed;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'verification unavailable' USING ERRCODE = '42501';
    END IF;
    PERFORM record_identity(expected,op,actor,18,change_hash,NULL);
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_verifier_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_authority' THEN ARRAY['retire_verifier']::name[] ELSE ARRAY[]::name[] END
    FROM pre_verifier_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION retire_verifier SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION retire_verifier TO rsim_authority;
    PERFORM verify_runtime_grants();
END $$;
