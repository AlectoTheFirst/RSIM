-- Only the owner, or a separately approved member, can address a
-- workspace record. There is deliberately no sharing path for drafts.
ALTER TABLE workspace_objects ADD COLUMN private_name bytea CHECK(length(private_name)=32),
    ADD COLUMN sealed bytea CHECK(length(sealed) BETWEEN 41 AND 8388648),
    ADD COLUMN changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD COLUMN expires_at timestamptz,
    ADD COLUMN retired boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT sealed_workspace CHECK((private_name IS NULL)=(sealed IS NULL)
        AND (sealed IS NULL OR body_digest=sha256(sealed)));
CREATE UNIQUE INDEX private_names ON workspace_objects(installation_id,kind,owner_id,private_name)
    WHERE NOT retired AND private_name IS NOT NULL;
CREATE INDEX draft_expiry ON workspace_objects(installation_id,expires_at) WHERE NOT retired AND expires_at IS NOT NULL;

CREATE FUNCTION workspace_scope(rights text[], category text, writing boolean)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
    SELECT coalesce(
      CASE category
        WHEN 'scenario' THEN 'rsim.whatif.read'=ANY(rights)
        WHEN 'draft' THEN 'rsim.whatif.read'=ANY(rights)
        WHEN 'saved_query' THEN rights @> ARRAY['rsim.whatif.read','rsim.twin.query']
        WHEN 'suite' THEN 'rsim.twin.claims'=ANY(rights)
        WHEN 'git_source' THEN 'rsim.whatif.read'=ANY(rights)
              AND (NOT writing OR 'rsim.admin'=ANY(rights))
        ELSE false
      END AND (NOT writing OR rights @> ARRAY['rsim.whatif.write','rsim.whatif.read']),false)
$$;

CREATE FUNCTION workspace_read(expected installation, lease bytea, holder bytea,
    boot bytea, key_id bytea, version_no bigint, token bytea, reservation bytea,
    category text, wanted bytea[])
RETURNS TABLE(handle bytea, owner bytea, version bigint, label bytea, envelope bytea, writable boolean)
LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    p record;
    instant timestamptz;
    bytes bigint:=0;
    n int:=0;
BEGIN
    IF reservation IS NULL THEN RAISE EXCEPTION 'missing reservation' USING ERRCODE='42501'; END IF;
    SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,key_id,version_no,token,123,reservation);
    IF NOT workspace_scope(p.scopes,category,false) OR cardinality(wanted)>512 THEN
        RAISE EXCEPTION 'unavailable' USING ERRCODE='42501';
    END IF;
    instant:=clock_timestamp();
    FOR handle,owner,version,label,envelope,writable IN
        SELECT w.object_id,w.owner_id,w.revision,w.private_name,w.sealed,
            (w.owner_id=p.actor OR coalesce(g.can_write,false)) AND workspace_scope(p.scopes,category,true)
        FROM workspace_objects w LEFT JOIN workspace_rights g
          ON g.installation_id=w.installation_id AND g.object_id=w.object_id AND g.subject_id=p.actor
             AND g.approval_revision<=(expected).authorization_revision AND w.kind<>'draft'
        WHERE w.installation_id=site AND w.kind=category AND NOT w.retired AND w.sealed IS NOT NULL
          AND (w.owner_id=p.actor OR g.subject_id IS NOT NULL)
          AND (w.expires_at IS NULL OR w.expires_at>instant)
          AND (wanted IS NULL OR w.private_name=ANY(wanted))
        ORDER BY w.object_id LIMIT 513
    LOOP
        n:=n+1; bytes:=bytes+length(envelope);
        IF n>512 OR bytes>33554432 THEN RAISE EXCEPTION 'workspace limit' USING ERRCODE='54000'; END IF;
        RETURN NEXT;
    END LOOP;
END $$;

CREATE FUNCTION workspace_write(expected installation, lease bytea, holder bytea,
    boot bytea, key_id bytea, version_no bigint, token bytea, reservation bytea,
    mutation bytea, category text, object_key bytea, owner_key bytea,
    prior bigint, label bytea, envelope bytea, removing boolean)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    p record;
    instant timestamptz;
    expires timestamptz;
    current_row workspace_objects;
BEGIN
    IF reservation IS NULL OR mutation IS NULL THEN RAISE EXCEPTION 'missing reservation' USING ERRCODE='42501'; END IF;
    SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,key_id,version_no,token,123,reservation);
    IF p.remaining_us<2000000 OR NOT workspace_scope(p.scopes,category,true)
       OR length(object_key)<>16 OR length(label)<>32 OR prior<0 OR removing IS NULL OR envelope IS NULL
       OR NOT EXISTS(SELECT FROM audit_reservations a JOIN audit_reservations b
            ON a.installation_id=b.installation_id AND b.operation_id=reservation
            WHERE a.installation_id=site AND a.operation_id=mutation AND a.actor_id=p.actor
              AND a.service=session_user AND a.delegation_id IS NOT DISTINCT FROM p.delegation
              AND a.operation_code=124 AND a.permission_code=1 AND a.remaining=1 AND a.budget=1
              AND a.stream='activity' AND a.issued_xid<>pg_current_xact_id()
              AND a.epoch=(expected).recovery_epoch AND a.authorization_revision=(expected).authorization_revision
              AND a.resource_digest=b.resource_digest AND b.remaining=2)
    THEN RAISE EXCEPTION 'unavailable' USING ERRCODE='42501'; END IF;
    instant:=clock_timestamp();
    IF category='draft' THEN
        expires:=instant+interval '24 hours';
        UPDATE workspace_objects SET retired=true,sealed=NULL,private_name=NULL WHERE installation_id=site
            AND kind='draft' AND owner_id=p.actor AND expires_at<=instant AND NOT retired;
    END IF;
    IF prior=0 AND category='draft' THEN
        PERFORM 1 FROM identity_versions WHERE installation_id=site AND subject_id=p.actor FOR UPDATE;
        IF (SELECT count(*) FROM workspace_objects w WHERE w.installation_id=site
            AND w.owner_id=p.actor AND w.kind='draft' AND NOT w.retired)>=8 THEN RETURN false; END IF;
    END IF;
    IF prior=0 THEN
        IF owner_key IS DISTINCT FROM p.actor OR removing THEN RETURN false; END IF;
        INSERT INTO workspace_objects(installation_id,object_id,owner_id,kind,revision,body_digest,private_name,sealed,changed_at,expires_at)
          VALUES(site,object_key,p.actor,category,1,sha256(envelope),label,envelope,instant,expires)
          ON CONFLICT DO NOTHING;
        RETURN FOUND;
    END IF;
    SELECT w.* INTO current_row FROM workspace_objects w WHERE w.installation_id=site AND w.object_id=object_key
        AND w.owner_id=owner_key AND (w.kind=category OR (category='scenario' AND w.kind='draft'
            AND w.owner_id=p.actor AND NOT removing))
        AND w.revision=prior AND NOT w.retired
        AND w.sealed IS NOT NULL AND (w.expires_at IS NULL OR w.expires_at>instant)
        AND (w.owner_id=p.actor OR (category<>'draft' AND EXISTS(
          SELECT FROM workspace_rights g WHERE g.installation_id=site AND g.object_id=w.object_id
          AND g.subject_id=p.actor AND g.can_write AND g.approval_revision<=(expected).authorization_revision)))
        FOR UPDATE;
    IF NOT FOUND THEN RETURN false; END IF;
    IF current_row.kind='draft' AND category='scenario' THEN
        DELETE FROM workspace_rights WHERE installation_id=site AND object_id=object_key;
    END IF;
    UPDATE workspace_objects SET kind=category,revision=prior+1,body_digest=sha256(envelope),private_name=label,sealed=envelope,
            changed_at=instant,expires_at=expires,retired=removing
        WHERE installation_id=site AND object_id=object_key AND revision=prior;
    RETURN FOUND;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_workspace_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_api' THEN ARRAY['workspace_read','workspace_write']::name[]
        ELSE ARRAY[]::name[] END FROM pre_workspace_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION workspace_read SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION workspace_write SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION workspace_read,workspace_write TO rsim_api;
    PERFORM verify_runtime_grants();
END $$;
