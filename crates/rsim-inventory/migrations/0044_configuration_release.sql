-- One successful interactive proof authorizes just one release of the
-- exact requested span from the same signed publication and session.
CREATE FUNCTION consume_configuration(expected installation, lease bytea, holder bytea,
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
    IF p.delegation IS NOT NULL OR (p.scopes @> ARRAY['rsim.twin.config','rsim.twin.sources']) IS NOT TRUE
       OR p.remaining_us<=2000000 THEN RETURN false; END IF;
    SELECT resource_digest INTO STRICT requested FROM audit_reservations
        WHERE installation_id=site AND operation_id=reservation AND remaining=2 AND actor_id=p.actor
        FOR UPDATE;
    instant:=clock_timestamp();
    UPDATE identity_attempts SET release_target=NULL
        WHERE installation_id=site AND purpose=42 AND subject_id=p.actor AND presented=token
         AND release_target=requested AND accepted AND consumed
         AND revision=(expected).authorization_revision
         AND stamp>instant-interval '5 minutes' AND stamp<=instant;
    RETURN FOUND;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_configuration_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_api' THEN ARRAY['consume_configuration']::name[]
        ELSE ARRAY[]::name[] END FROM pre_configuration_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION consume_configuration SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION consume_configuration TO rsim_api;
    PERFORM verify_runtime_grants();
END $$;
