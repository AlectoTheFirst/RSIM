-- The installed inventory is a single versioned encrypted value. Transport
-- credentials inside it have independent, worker-specific HPKE envelopes.
CREATE FUNCTION operational_action(site bytea, reservation bytea)
RETURNS integer LANGUAGE sql STABLE AS $$
    SELECT e.reason_code FROM audit_events e JOIN audit_reservations a USING(installation_id,operation_id)
      WHERE e.installation_id=site AND e.operation_id=reservation AND e.kind='allow'
      AND a.remaining=2 AND a.service=session_user AND a.operation_code=123
$$;
CREATE FUNCTION inventory_frame(expected installation, lease bytea, holder bytea,
    boot bytea, key_id bytea, version_no bigint, token bytea, reservation bytea)
RETURNS TABLE(revision bigint, envelope bytea, observed text)
LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    p record;
    code integer;
BEGIN
    IF session_user='rsim_collector' THEN
        PERFORM guard_mutation(expected,lease,'rsim_collector',holder,boot,1,key_id,version_no,holder,true);
    ELSE
        IF reservation IS NULL THEN RAISE EXCEPTION 'missing reservation' USING ERRCODE='42501'; END IF;
        SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,key_id,version_no,token,123,reservation);
        code:=operational_action(site,reservation);
        IF (CASE WHEN code IN (1018,1019,1014,1015,1021,1133,1023,1025,1028,1103,1104,1100,1101,1102,1106,1062,1108,1109,1111) THEN 'rsim.inventory.write'=ANY(p.scopes)
            WHEN code IN (1007,1008,1064) THEN 'rsim.inventory.collect'=ANY(p.scopes)
            WHEN code=1118 THEN 'rsim.inventory.pins'=ANY(p.scopes)
            WHEN code IN (1048,1067,1069,1040,1072,1065,1043,1077,1046,1078,1079,1080,1055,1083,1084,1092) THEN 'rsim.inventory.read'=ANY(p.scopes)
            ELSE false END) IS NOT TRUE THEN RAISE EXCEPTION 'unavailable' USING ERRCODE='42501'; END IF;
    END IF;
    RETURN QUERY SELECT i.version,i.sealed,to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"')
        FROM inventory_version i WHERE i.only_row AND ((i.version=0 AND i.sealed IS NULL)
            OR (i.owner_site=site AND i.sealed IS NOT NULL));
END $$;

CREATE FUNCTION verify_business_mutation(expected installation, original bytea, mutation bytea, actor bytea,
    client bytea, action integer) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM audit_reservations a JOIN audit_reservations b
            ON a.installation_id=b.installation_id AND b.operation_id=original
            WHERE a.installation_id=(expected).installation_id AND a.operation_id=mutation AND a.actor_id=actor
              AND a.service=session_user AND a.delegation_id IS NOT DISTINCT FROM client
              AND a.operation_code=action AND a.permission_code=1 AND a.remaining=1 AND a.budget=1
              AND a.stream='activity' AND a.issued_xid<>pg_current_xact_id()
              AND a.epoch=(expected).recovery_epoch AND a.authorization_revision=(expected).authorization_revision
              AND a.resource_digest=b.resource_digest AND b.remaining=2)
    THEN RAISE EXCEPTION 'decision unavailable' USING ERRCODE='42501'; END IF;
END $$;

CREATE FUNCTION inventory_commit(expected installation, lease bytea, holder bytea,
    boot bytea, key_id bytea, version_no bigint, token bytea, reservation bytea, mutation bytea,
    prior bigint, payload bytea, destination bytea, recipient_key bytea, recipient_version bigint, dependency bytea)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    p record;
    code integer;
BEGIN
    IF reservation IS NULL OR payload IS NULL OR prior IS NULL THEN RETURN false; END IF;
    SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,key_id,version_no,token,123,reservation);
    code:=operational_action(site,reservation);
    IF code IS NULL OR code NOT IN (1018,1019,1014,1015,1021,1133,1023,1025,1028,1103,1104,1100,1101,1102,1106,1062,1108,1109,1111) OR p.remaining_us<=2000000
        OR ('rsim.inventory.write'=ANY(p.scopes)) IS NOT TRUE THEN RETURN false; END IF;
    PERFORM verify_business_mutation(expected,reservation,mutation,p.actor,p.delegation,125);
    IF code IN (1101,1014) THEN
        IF NOT consume_approval(expected,lease,holder,boot,key_id,version_no,token,reservation) THEN RETURN false; END IF;
        IF code=1101 THEN
            IF NOT EXISTS(SELECT FROM key_versions k JOIN service_grants g USING(installation_id,key_id,key_version,purpose)
                WHERE k.installation_id=site AND k.key_id=recipient_key AND k.key_version=recipient_version
                   AND g.service='rsim_collector' AND k.purpose=5 AND k.status='active'
                   AND g.instance_id=destination AND k.recipient_id=destination AND NOT g.revoked
                   AND g.expires_at>clock_timestamp()) OR dependency IS NULL THEN RETURN false; END IF;
        END IF;
    END IF;
    UPDATE inventory_version SET sealed=payload,owner_site=site,version=version+1,recorded=clock_timestamp()
        WHERE only_row AND version=prior AND (owner_site=site OR (prior=0 AND owner_site IS NULL));
    IF NOT FOUND THEN RETURN false; END IF;
    IF code=1101 THEN
        INSERT INTO key_dependencies VALUES(site,recipient_key,recipient_version,'wrap',dependency) ON CONFLICT DO NOTHING;
    END IF;
    RETURN true;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_catalogue_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_api' THEN ARRAY['inventory_frame','inventory_commit']::name[]
        WHEN 'rsim_collector' THEN ARRAY['inventory_frame']::name[]
        ELSE ARRAY[]::name[] END FROM pre_catalogue_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION inventory_frame SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION inventory_commit SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION inventory_frame,inventory_commit TO rsim_api;
    ALTER FUNCTION inventory_frame SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION inventory_frame TO rsim_collector;
    PERFORM verify_runtime_grants();
END $$;
