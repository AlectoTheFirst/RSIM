-- The original REST hash cache is never consulted by an installed reader.
-- The transient budget counts the canonical argument bytes. The nonce and
-- authentication tag are stored separately and do not reduce the 1 MiB cap.
-- Any pre-installation rows lack authenticated envelopes and cannot be replayed.
DELETE FROM query_references;
UPDATE query_quotas SET entries=0, total_bytes=0;
UPDATE subject_quotas SET entries=0, total_bytes=0;
ALTER TABLE query_references ADD COLUMN envelope bytea NOT NULL CHECK(length(envelope)=40);
CREATE INDEX expiry_reference ON query_references(installation_id,created_at);

CREATE FUNCTION release_reference_quota() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE query_quotas SET entries=entries-1,total_bytes=total_bytes-length(OLD.arguments)
        WHERE installation_id=OLD.installation_id;
    UPDATE subject_quotas SET entries=entries-1,total_bytes=total_bytes-length(OLD.arguments)
        WHERE installation_id=OLD.installation_id AND subject_id=OLD.subject_id;
    RETURN NULL;
END $$;
CREATE TRIGGER release_reference AFTER DELETE ON query_references
    FOR EACH ROW EXECUTE FUNCTION release_reference_quota();

CREATE FUNCTION purge_references() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM 1 FROM query_quotas WHERE installation_id=OLD.installation_id FOR UPDATE;
    IF TG_TABLE_NAME='identity_versions' THEN
        DELETE FROM query_references WHERE installation_id=OLD.installation_id AND subject_id=OLD.subject_id;
    ELSIF OLD.kind='token' THEN
        DELETE FROM query_references WHERE installation_id=OLD.installation_id AND subject_id=OLD.subject_id
            AND client_id=OLD.handle;
    ELSE
        DELETE FROM query_references WHERE installation_id=OLD.installation_id AND subject_id=OLD.subject_id
            AND client_id IS NULL;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER purge_identity_references AFTER UPDATE OF revision,enabled ON identity_versions
    FOR EACH ROW WHEN (NOT NEW.enabled OR NEW.revision<>OLD.revision) EXECUTE FUNCTION purge_references();
CREATE TRIGGER purge_client_references AFTER DELETE ON access_verifiers
    FOR EACH ROW EXECUTE FUNCTION purge_references();

CREATE FUNCTION private_reference(expected installation, lease bytea, holder bytea, boot bytea, key_id bytea,
    version_no bigint, token bytea, action_code integer, reservation bytea,
    selector bytea, lookup bytea, payload bytea, seal bytea, original timestamptz)
    RETURNS TABLE(ref bytea, secret bytea, overhead bytea, created timestamptz) LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    p record;
    quota query_quotas;
    sub subject_quotas;
    instant timestamptz;
    amount integer:=length(payload);
    ordering bigint;
BEGIN
    IF reservation IS NULL OR action_code IS DISTINCT FROM 123 THEN
        RAISE EXCEPTION 'query reservation required' USING ERRCODE='42501';
    END IF;
    SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,key_id,version_no,token,
        action_code,reservation);
    IF ('rsim.twin.query'=ANY(p.scopes)) IS NOT TRUE OR p.remaining_us<=2000000
        OR (lookup IS NOT NULL AND length(lookup)<>32) OR (selector IS NOT NULL AND length(selector)<>24)
        OR (lookup IS NULL AND (selector IS NULL OR payload IS NOT NULL)) THEN
        RAISE EXCEPTION 'query reference unavailable' USING ERRCODE='42501';
    END IF;
    -- All sessions of a subject, including delegated clients, share one
    -- quota. One global row linearizes deduplication and both evictions.
    INSERT INTO query_quotas(installation_id) VALUES(site) ON CONFLICT DO NOTHING;
    SELECT * INTO STRICT quota FROM query_quotas WHERE installation_id=site FOR UPDATE;
    instant:=clock_timestamp();
    DELETE FROM query_references q WHERE q.installation_id=site
        AND q.created_at<=instant-interval '24 hours';
    IF lookup IS NULL THEN
        RETURN QUERY SELECT q.reference,q.arguments,q.envelope,q.created_at FROM query_references q
            WHERE q.installation_id=site AND q.subject_id=p.actor AND q.client_id IS NOT DISTINCT FROM p.delegation
             AND q.reference=selector AND q.created_at<=instant;
        RETURN;
    END IF;
    IF payload IS NULL THEN
        RETURN QUERY SELECT q.reference,q.arguments,q.envelope,q.created_at FROM query_references q
          WHERE q.installation_id=site AND q.subject_id=p.actor AND q.client_id IS NOT DISTINCT FROM p.delegation
            AND q.lookup_key=lookup ORDER BY q.insertion_order;
        IF NOT FOUND THEN
            created:=instant;
            RETURN NEXT;
        END IF;
        RETURN;
    END IF;
    IF selector IS NULL OR amount NOT BETWEEN 1 AND 1048576 OR seal IS NULL OR length(seal)<>40
       OR original IS NULL OR original NOT BETWEEN instant-interval '2 seconds' AND instant
       OR EXISTS(SELECT FROM query_references q WHERE q.installation_id=site AND q.subject_id=p.actor
          AND q.client_id IS NOT DISTINCT FROM p.delegation AND q.lookup_key=lookup)
    THEN RAISE EXCEPTION 'invalid reference' USING ERRCODE='23514'; END IF;
    INSERT INTO subject_quotas(installation_id,subject_id) VALUES(site,p.actor) ON CONFLICT DO NOTHING;
    SELECT * INTO STRICT sub FROM subject_quotas WHERE installation_id=site AND subject_id=p.actor FOR UPDATE;
    IF sub.entries>=1024 OR sub.total_bytes+amount>8388608 THEN
        WITH oldest AS (SELECT q.reference, row_number() OVER w AS n,
            sum(length(q.arguments)) OVER w-length(q.arguments) AS removed
            FROM query_references q WHERE q.installation_id=site AND q.subject_id=p.actor
            WINDOW w AS (ORDER BY q.insertion_order))
        DELETE FROM query_references q USING oldest r WHERE q.installation_id=site AND q.reference=r.reference
           AND (r.n<=sub.entries+1-1024 OR r.removed<sub.total_bytes+amount-8388608);
    END IF;
    SELECT * INTO STRICT quota FROM query_quotas WHERE installation_id=site;
    IF quota.entries>=16384 OR quota.total_bytes+amount>67108864 THEN
        WITH oldest AS (SELECT q.reference, row_number() OVER w AS n,
            sum(length(q.arguments)) OVER w-length(q.arguments) AS removed
            FROM query_references q WHERE q.installation_id=site WINDOW w AS (ORDER BY q.insertion_order))
        DELETE FROM query_references q USING oldest r WHERE q.installation_id=site AND q.reference=r.reference
           AND (r.n<=quota.entries+1-16384 OR r.removed<quota.total_bytes+amount-67108864);
    END IF;
    UPDATE query_quotas SET entries=entries+1,total_bytes=total_bytes+amount,insertion_order=insertion_order+1
        WHERE installation_id=site RETURNING insertion_order INTO STRICT ordering;
    UPDATE subject_quotas SET entries=entries+1,total_bytes=total_bytes+amount
        WHERE installation_id=site AND subject_id=p.actor;
    INSERT INTO query_references(installation_id,subject_id,client_id,reference,lookup_key,arguments,
         insertion_order,created_at,envelope)
    VALUES(site,p.actor,p.delegation,selector,lookup,payload,ordering,original,seal);
    ref:=selector;created:=original;
    RETURN NEXT;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_references_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_api' THEN ARRAY['private_reference']::name[]
        ELSE ARRAY[]::name[] END FROM pre_references_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION private_reference SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION private_reference TO rsim_api;
    PERFORM verify_runtime_grants();
END $$;
