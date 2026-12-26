-- Conversion has exactly one starting point and cannot replace a live graph.
ALTER TABLE installation_policy
  ADD COLUMN import_set bytea CHECK(length(import_set)=32),
  ADD COLUMN import_phase text CHECK(import_phase IN ('readers','writer','released','hold')),
  ADD COLUMN import_started timestamptz,
  ADD COLUMN first_write timestamptz,
  ADD COLUMN fresh_required boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT import_position CHECK ((import_set IS NULL)=(import_phase IS NULL)
    AND (import_started IS NULL)=(import_phase IS NULL));

CREATE FUNCTION restrict_conversion_lease() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE phase text;
BEGIN
    SELECT import_phase INTO phase FROM installation_policy WHERE installation_id=NEW.installation_id;
    IF phase IN ('readers','writer','hold') AND NEW.service<>'rsim_audit' AND
      NOT (phase IN ('readers','writer') AND NEW.service='rsim_api'
        OR phase='writer' AND NEW.service IN ('rsim_collector','rsim_backup')) THEN
        RAISE EXCEPTION 'installation in maintenance' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER conversion_lease BEFORE INSERT OR UPDATE ON service_leases
    FOR EACH ROW EXECUTE FUNCTION restrict_conversion_lease();

-- A database restore is a separate, authenticated operation. An import or
-- ordinary change in a live database cannot clear the first-write marker.
CREATE FUNCTION observe_conversion_write() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE status installation_policy;
BEGIN
    IF session_user='rsim_restore' THEN RETURN NULL; END IF;
    SELECT * INTO status FROM installation_policy WHERE import_set IS NOT NULL;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF status.import_phase IN ('readers','hold') THEN
        RAISE EXCEPTION 'installation in maintenance' USING ERRCODE='42501';
    END IF;
    IF status.first_write IS NULL THEN
        UPDATE installation_policy SET first_write=clock_timestamp()
        WHERE installation_id=status.installation_id AND first_write IS NULL;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER converted_workspace AFTER INSERT OR UPDATE OR DELETE ON workspace_objects
    FOR EACH ROW EXECUTE FUNCTION observe_conversion_write();
CREATE TRIGGER converted_inventory AFTER UPDATE ON inventory_version
    FOR EACH ROW EXECUTE FUNCTION observe_conversion_write();
CREATE TRIGGER converted_publication AFTER INSERT ON publications
    FOR EACH ROW EXECUTE FUNCTION observe_conversion_write();
CREATE TRIGGER converted_work AFTER INSERT ON service_jobs
    FOR EACH ROW EXECUTE FUNCTION observe_conversion_write();

CREATE FUNCTION promote_conversion(expected installation,op bytea,owner_public bytea,packet bytea,
    review bytea,change_hash bytea,outcome_event bytea,deadline bigint)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    writer bytea:=(expected).writer_id;
    successor installation:=expected;
    data jsonb;
    entry jsonb;
    graph bytea;
    parent publications;
    body bytea;
    digest bytea:=sha256(packet);
    actor bytea;
    category text;
    expiry timestamptz;
    observed timestamptz:=clock_timestamp();
    target bytea;
BEGIN
    PERFORM identity_lock(expected);
    SELECT * INTO STRICT parent FROM publications WHERE installation_id=site AND counter=0 FOR SHARE;
    IF expected IS NULL OR (expected).lifecycle<>'empty' OR NOT (expected).enrollment_closed
      OR (expected).publication_counter<>0 OR (expected).publication_digest<>parent.digest
      OR (expected).registry_revision<>1 OR (expected).writer_epoch<>1 OR (expected).recovery_epoch<>1
      OR NOT EXISTS (SELECT FROM installation_policy WHERE installation_id=site AND owner_key=owner_public AND import_set IS NULL)
      OR EXISTS(SELECT FROM workspace_objects) OR EXISTS(SELECT FROM service_jobs)
      OR EXISTS(SELECT FROM service_leases WHERE expires_at>observed)
      OR EXISTS(SELECT FROM access_verifiers) OR EXISTS(SELECT FROM query_references)
      OR EXISTS(SELECT FROM graph_pins)
      OR packet IS NULL OR length(packet) NOT BETWEEN 1 AND 67108864
      OR deadline IS NULL OR to_timestamp(deadline)<=observed OR to_timestamp(deadline)>observed+interval '15 minutes'
      OR review IS NULL OR length(review)<>32
      OR change_hash IS DISTINCT FROM sha256('rsim.import.v1'::bytea||decode('00','hex')||site||writer||op||
          parent.digest||digest||review||outcome_event)
      OR NOT EXISTS(SELECT FROM audit_reservations a WHERE a.installation_id=site AND a.operation_id=op
            AND a.actor_id=writer AND a.resource_digest=change_hash AND a.stream='activity'
            AND a.service=session_user AND a.remaining=1 AND a.budget=1 AND a.operation_code=160
            AND a.permission_code=1 AND a.epoch=(expected).recovery_epoch
            AND a.authorization_revision=(expected).authorization_revision AND a.issued_xid<>pg_current_xact_id())
      THEN RAISE EXCEPTION 'conversion unavailable' USING ERRCODE='42501'; END IF;
    data:=convert_from(packet,'UTF8')::jsonb;
    body:=decode(data->>'descriptor','base64');
    graph:=sha256(body);
    IF (data->>'version')::integer IS DISTINCT FROM 1 OR decode(data->>'site','hex') IS DISTINCT FROM site
      OR decode(data->>'baseline','hex') IS DISTINCT FROM parent.digest
      OR decode(data->>'graph','hex') IS DISTINCT FROM graph OR graph IS NULL OR graph=parent.digest
      OR length(body) NOT BETWEEN 65 AND 4096 OR NOT EXISTS(SELECT FROM registry_versions r
          WHERE r.installation_id=site AND r.revision=1 AND r.digest=sha256(decode(data->>'registry','base64')))
      OR jsonb_typeof(data->'objects') IS DISTINCT FROM 'array' OR jsonb_array_length(data->'objects')>65536
      OR jsonb_typeof(data->'dependencies') IS DISTINCT FROM 'array'
      OR (data->>'inventory_version')::bigint<1 OR (data->>'cycle') IS NULL OR (data->>'snapshot_inventory') IS NULL
      OR decode(data->>'inventory','base64') IS NULL
      THEN RAISE EXCEPTION 'invalid transfer' USING ERRCODE='42501'; END IF;
    FOR entry IN SELECT value FROM jsonb_array_elements(data->'objects') LOOP
       actor:=decode(entry->>'subject','hex');
       category:=entry->>'kind';
       expiry:=to_timestamp((entry->>'expires')::bigint);
       body:=decode(entry->>'sealed','base64');
       IF category NOT IN ('scenario','draft','suite','saved_query') OR body IS NULL
           OR (entry->>'name') IS NULL OR (category='draft')<>(expiry IS NOT NULL)
           OR (expiry IS NOT NULL AND (expiry<=observed OR expiry>observed+interval '1 day'
               OR 8 <= (SELECT count(*) FROM workspace_objects w WHERE w.installation_id=site AND w.owner_id=actor AND w.kind='draft')))
           OR NOT EXISTS(SELECT FROM identity_versions i WHERE i.installation_id=site AND i.subject_id=actor
              AND i.enabled AND i.revision=(entry->>'identity_revision')::bigint
              AND (i.valid_until IS NULL OR i.valid_until>observed)) THEN
           RAISE EXCEPTION 'owner unavailable' USING ERRCODE='42501';
       END IF;
       INSERT INTO workspace_objects(installation_id,object_id,owner_id,kind,revision,body_digest,private_name,sealed,expires_at)
       VALUES(site,decode(entry->>'object','hex'),actor,category,1,sha256(body),decode(entry->>'name','hex'),body,expiry);
    END LOOP;
    FOR entry IN SELECT value FROM jsonb_array_elements(data->'dependencies') LOOP
       target:=decode(entry->>'key','hex');
       IF NOT EXISTS(SELECT FROM key_versions k WHERE k.installation_id=site AND k.key_id=target
           AND k.key_version=(entry->>'version')::bigint AND k.status='active' AND k.purpose=5
           AND k.recipient_id=decode(entry->>'recipient','hex')) THEN
           RAISE EXCEPTION 'replacement unavailable' USING ERRCODE='42501';
       END IF;
       INSERT INTO key_dependencies VALUES(site,target,(entry->>'version')::bigint,'wrap',
           decode(entry->>'digest','hex'));
    END LOOP;
    UPDATE inventory_version SET sealed=decode(data->>'inventory','base64'),owner_site=site,
        version=(data->>'inventory_version')::bigint,recorded=observed
        WHERE only_row AND version=0 AND sealed IS NULL AND schedule_owner IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'nonempty inventory' USING ERRCODE='42501'; END IF;
    INSERT INTO publications(installation_id,counter,parent_digest,digest,descriptor,
        registry_revision,index_digest,cycle,snapshot_time_ms,inventory_version,writer_epoch,checkpoint,snapshot_inventory)
    VALUES(site,1,parent.digest,graph,decode(data->>'descriptor','base64'),1,decode(data->>'index','hex'),
        (data->>'cycle')::bigint,(data->>'time_ms')::bigint,(data->>'snapshot_inventory')::bigint,
        1,(data->>'checkpoint')::boolean,(data->>'snapshot_inventory')::bigint);
    INSERT INTO graph_retention(installation_id,graph_digest,retained_until)
        VALUES(site,parent.digest,'-infinity'),(site,graph,'-infinity') ON CONFLICT DO NOTHING;
    successor.publication_counter:=1;
    successor.publication_digest:=graph;
    successor.lifecycle:='serving';
    INSERT INTO authority_history(installation_id,operation_id,predecessor,successor,kind,
        actor_id,target_digest,change_digest,decision,outcome)
        VALUES(site,op,expected,successor,'publish',writer,graph,change_hash,'allow','committed');
    PERFORM finish_once(site,op,outcome_event,'completed',0);
    UPDATE installation_policy SET import_set=digest,import_phase='readers',import_started=observed,
        fresh_required=(data->>'requires_collection')::boolean WHERE installation_id=site;
    UPDATE installation SET publication_counter=1,publication_digest=graph,lifecycle='serving'
        WHERE installation_id=site;
END $$;

CREATE FUNCTION advance_conversion(expected installation,op bytea,code integer,owner_public bytea,
    packet_hash bytea,change_hash bytea,outcome_event bytea,deadline bigint)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    status installation_policy;
    phase text;
BEGIN
    PERFORM identity_lock(expected);
    SELECT * INTO STRICT status FROM installation_policy WHERE installation_id=site
        AND owner_key=owner_public AND import_set=packet_hash FOR UPDATE;
    IF (expected).lifecycle<>'serving' OR deadline IS NULL OR to_timestamp(deadline)<=clock_timestamp()
       OR to_timestamp(deadline)>clock_timestamp()+interval '15 minutes' THEN
        RAISE EXCEPTION 'conversion expired' USING ERRCODE='42501';
    END IF;
    IF code=61 AND status.import_phase='readers' THEN
        phase:='writer';
    ELSIF code=62 AND status.import_phase='writer'
        AND (NOT status.fresh_required OR (expected).publication_counter>1)
        AND EXISTS(SELECT FROM backup_sets s JOIN recovery_markers m USING(installation_id,set_sequence)
           WHERE m.installation_id=site AND s.state='restore_verified' AND m.cut_at>=status.import_started
           AND m.graph_digest=(expected).publication_digest AND m.inventory_at_cut=(SELECT version FROM inventory_version WHERE only_row))
        THEN phase:='released';
    ELSIF code=63 AND status.import_phase IN ('readers','writer','released') THEN
        phase:='hold';
    ELSE RAISE EXCEPTION 'conversion out of order' USING ERRCODE='42501';
    END IF;
    PERFORM record_identity(expected,op,(expected).writer_id,code,change_hash,outcome_event);
    UPDATE installation_policy SET import_phase=phase WHERE installation_id=site;
END $$;
-- Re-read the first business write from the authoritative installation. A
-- pre-import failure is assessable only for an empty, already enrolled site.
CREATE FUNCTION assess_conversion(expected installation,owner_public bytea,packet_hash bytea,deadline bigint)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE status installation_policy;
BEGIN
 PERFORM identity_lock(expected);
 SELECT * INTO STRICT status FROM installation_policy WHERE installation_id=(expected).installation_id
  AND owner_key=owner_public AND (import_phase='hold' AND import_set=packet_hash
   OR import_phase IS NULL AND (expected).lifecycle='empty' AND (expected).publication_counter=0)
 FOR UPDATE;
 IF NOT (expected).enrollment_closed OR deadline IS NULL OR to_timestamp(deadline)<=clock_timestamp()
  OR to_timestamp(deadline)>clock_timestamp()+interval '15 minutes'
  OR EXISTS(SELECT FROM service_leases WHERE service<>'rsim_audit' AND expires_at>clock_timestamp()) THEN
    RAISE EXCEPTION 'fence required' USING ERRCODE='42501';
 END IF;
 RETURN status.first_write IS NOT NULL;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_conversion_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_authority' THEN ARRAY['promote_conversion','advance_conversion','assess_conversion']::name[]
        ELSE ARRAY[]::name[] END FROM pre_conversion_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION promote_conversion SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION advance_conversion SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION assess_conversion SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
GRANT EXECUTE ON FUNCTION promote_conversion,advance_conversion,assess_conversion TO rsim_authority;
    ALTER FUNCTION restrict_conversion_lease SET search_path=pg_catalog,public,pg_temp;
    ALTER FUNCTION observe_conversion_write SET search_path=pg_catalog,public,pg_temp;
    PERFORM verify_runtime_grants();
END $$;
