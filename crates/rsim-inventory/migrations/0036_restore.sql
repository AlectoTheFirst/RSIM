-- The recovery supervisor authorizes one isolated destination before login.
-- No runtime service can insert a row or renew its expiry.
CREATE TABLE restore_targets (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    installation_id bytea NOT NULL CHECK (length(installation_id)=16),
    operation_id bytea NOT NULL CHECK (length(operation_id)=16),
    primary_id bytea NOT NULL CHECK (length(primary_id)=16),
    writer_id bytea NOT NULL CHECK (length(writer_id)=16),
    recovery_epoch bigint NOT NULL CHECK (recovery_epoch>1),
    writer_epoch bigint NOT NULL CHECK (writer_epoch>1),
    set_sequence bigint NOT NULL CHECK (set_sequence>0),
    marker bytea NOT NULL CHECK (length(marker)=32),
    dump_digest bytea NOT NULL CHECK (length(dump_digest)=32),
    prior_graph bytea NOT NULL CHECK (length(prior_graph)=32),
    successor_graph bytea NOT NULL CHECK (length(successor_graph)=32),
    registry_revision bigint NOT NULL CHECK (registry_revision>0),
    registry_digest bytea NOT NULL CHECK (length(registry_digest)=32),
    index_digest bytea NOT NULL CHECK (length(index_digest)=32),
    owner_key bytea NOT NULL CHECK (length(owner_key)=32),
    expires_at timestamptz NOT NULL,
    imported_at timestamptz
);

-- The order follows the application foreign keys. The installation pointer is deferred.
CREATE FUNCTION restore_relations() RETURNS text[] LANGUAGE sql IMMUTABLE AS $$
    SELECT ARRAY[
      'installation','installation_policy','authority_history','authority_approvals',
      'registry_versions','publications','key_versions','key_dependencies','writer_tenure',
      'graph_pins','graph_retention','inventory_version','collection_settings','credentials',
      'jump_hosts','routes','route_jumps','device_groups','devices','fabric_port_bindings',
      'edge_device_bindings','audit_log','sites','ignored_devices','collection_requests',
      'pin_replacement_requests','site_import_requests','auth_settings','access_tiers',
      'sso_providers','group_mappings','users','sessions','api_tokens','auth_events',
      'login_failures','saml_seen_assertions','github_sources','scenarios','suites','long_queries',
      'identity_versions','authenticators','access_verifiers','identity_attempts','enrollment',
      'recovery_identity','recovery_control','service_grants','service_jobs','collection_approvals',
      'device_trust','trust_evidence','trust_rotations','audit_cursors','audit_reservations','audit_events',
      'audit_receipts','query_quotas','subject_quotas','query_references','workspace_objects',
      'workspace_rights','integration_approvals','recovery_markers','backup_sets','backup_exports',
      'backup_reviews','backup_inventory','quarantined_requests','service_leases','lease_guard',
      'restore_targets'
    ]
$$;

CREATE FUNCTION restore_start(op bytea, marker_hash bytea, dump_hash bytea, graph bytea, seq bigint)
    RETURNS TABLE (relation text, header text) LANGUAGE plpgsql AS $$
DECLARE
    rel text;
    names text[] := restore_relations();
    present boolean;
BEGIN
    IF session_user<>'rsim_restore' OR current_user<>'rsim_owner'
        OR NOT has_database_privilege(current_user,current_database(),'TEMP')
        OR pg_is_in_recovery() OR current_setting('fsync')<>'on'
        OR current_setting('synchronous_commit')<>'on'
        OR current_setting('temp_tablespaces')<>'' OR current_setting('session_replication_role')<>'origin'
        OR current_setting('server_version_num')::integer / 10000 <> 17
        OR NOT pg_try_advisory_xact_lock(8247051261118606966::bigint)
        OR NOT pg_try_advisory_xact_lock(8247051261118606967::bigint) THEN
        RAISE EXCEPTION 'restore unavailable' USING ERRCODE='42501';
    END IF;
    PERFORM verify_runtime_grants();
    PERFORM FROM restore_targets WHERE operation_id=op AND marker=marker_hash
        AND set_sequence=seq AND dump_digest=dump_hash AND successor_graph=graph AND expires_at>clock_timestamp()
        AND imported_at IS NULL FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'restore approval unavailable' USING ERRCODE='42501'; END IF;
    LOCK TABLE installation IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT FROM pg_class c WHERE c.relnamespace='public'::regnamespace
        AND c.relkind IN ('r','p','v','m','f') AND (c.relowner<>'rsim_owner'::regrole
            OR NOT ((c.relkind='r' AND c.relname::text=ANY(names || ARRAY['schema_migrations']))
                OR (c.relkind='v' AND c.relname='current_trust_evidence'))))
       OR EXISTS (SELECT FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
           WHERE c.relnamespace='public'::regnamespace AND t.tgenabled NOT IN ('O','A'))
       OR EXISTS (SELECT FROM pg_constraint c WHERE c.connamespace='public'::regnamespace
           AND NOT c.convalidated AND c.conname<>'snapshot_inventory_bound') THEN
        RAISE EXCEPTION 'restore schema mismatch' USING ERRCODE='23514';
    END IF;
    FOREACH rel IN ARRAY names LOOP
        IF rel NOT IN ('inventory_version','collection_settings','auth_settings','access_tiers','restore_targets') THEN
            EXECUTE format('SELECT EXISTS (SELECT FROM public.%I)',rel) INTO present;
            IF present THEN RAISE EXCEPTION 'destination occupied' USING ERRCODE='23514'; END IF;
        END IF;
        EXECUTE format('CREATE TEMPORARY TABLE %I (LIKE public.%I INCLUDING CONSTRAINTS) ON COMMIT DROP',
            'incoming_' || rel,rel);
        EXECUTE format('GRANT INSERT ON pg_temp.%I TO rsim_restore','incoming_' || rel);
        relation := rel;
        SELECT format('COPY public.%I (%s) FROM stdin;',rel,
                      string_agg(quote_ident(a.attname),', ' ORDER BY a.attnum))
            INTO header FROM pg_attribute a WHERE a.attrelid=format('public.%I',rel)::regclass
              AND a.attnum>0 AND NOT a.attisdropped;
        RETURN NEXT;
    END LOOP;
END $$;

-- RESTART WITH rolls back together with the imported records.
CREATE FUNCTION restore_sequences(positions bigint[], called boolean[]) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    tables text[] := ARRAY['access_tiers','api_tokens','audit_log','auth_events',
        'group_mappings','login_failures','sso_providers','users'];
    highest bigint;
    sequence_name text;
    next_id bigint;
BEGIN
    IF cardinality(positions) IS DISTINCT FROM cardinality(tables)
       OR cardinality(called) IS DISTINCT FROM cardinality(tables)
       OR (SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind='S')
          <>cardinality(tables) THEN
        RAISE EXCEPTION 'sequence inventory mismatch' USING ERRCODE='23514';
    END IF;
    FOR n IN 1..cardinality(tables) LOOP
        sequence_name := tables[n] || '_id_seq';
        EXECUTE format('SELECT coalesce(max(id),0) FROM public.%I',tables[n]) INTO highest;
        next_id := positions[n]+called[n]::integer;
        IF positions[n] IS NULL OR positions[n]<1 OR next_id IS NULL OR next_id<=highest
           OR NOT EXISTS (SELECT FROM pg_sequence s
                WHERE s.seqrelid=pg_get_serial_sequence('public.' || tables[n],'id')::regclass
                  AND s.seqrelid=format('public.%I',sequence_name)::regclass
                  AND s.seqincrement=1 AND NOT s.seqcycle AND next_id<=s.seqmax) THEN
            RAISE EXCEPTION 'sequence mismatch' USING ERRCODE='23514';
        END IF;
        EXECUTE format('ALTER SEQUENCE public.%I RESTART WITH %s',sequence_name,next_id);
    END LOOP;
END $$;

CREATE FUNCTION restore_marker(target restore_targets, before_row installation) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    m recovery_markers;
    fingerprint bytea;
    trust bytea;
BEGIN
    SELECT * INTO STRICT m FROM recovery_markers WHERE installation_id=target.installation_id
        AND set_sequence=target.set_sequence;
    SELECT sha256(coalesce(string_agg(device_id || int4send(length(transport)) ||
        convert_to(transport,'UTF8') || int8send(revision) || approved_pin || endpoint_digest ||
        policy_digest || operation_id,''::bytea ORDER BY device_id,transport,revision),''::bytea))
        INTO trust FROM device_trust WHERE installation_id=m.installation_id;
    fingerprint := sha256('rsim.recovery-marker.v2'::bytea || m.installation_id ||
        int8send(m.set_sequence) || m.operation_id || m.graph_digest || int8send(m.registry_revision)
        || int8send(m.inventory_at_cut) || int8send(m.inventory_at_collection)
        || int8send(m.authorization_revision) || m.authorization_digest || int8send(m.trust_revision)
        || trust || int8send(m.activity_position) || int8send(m.denial_position)
        || timestamptz_send(m.cut_at) || int8send(before_row.recovery_epoch) || int8send(before_row.writer_epoch));
    IF fingerprint IS DISTINCT FROM target.marker OR trust<>m.trust_digest
       OR (SELECT max(set_sequence) FROM recovery_markers)<>m.set_sequence
       OR m.graph_digest<>target.prior_graph OR m.graph_digest<>before_row.publication_digest
       OR m.registry_revision<>before_row.registry_revision OR m.trust_revision<>before_row.trust_revision
       OR m.authorization_revision<>before_row.authorization_revision
       OR m.authorization_digest<>before_row.authorization_digest
       OR m.inventory_at_cut IS DISTINCT FROM (SELECT version FROM inventory_version WHERE only_row)
       OR m.activity_position IS DISTINCT FROM (SELECT tail FROM audit_cursors WHERE stream='activity')
       OR m.denial_position IS DISTINCT FROM (SELECT tail FROM audit_cursors WHERE stream='denial')
       OR EXISTS (SELECT FROM audit_cursors c WHERE
            c.tail-c.reclaimed<>(SELECT count(*) FROM audit_events e WHERE e.stream=c.stream
                AND e.position>c.reclaimed AND e.position<=c.tail)
            OR c.reserved<>(SELECT coalesce(sum(r.remaining),0) FROM audit_reservations r WHERE r.stream=c.stream))
       OR NOT EXISTS (SELECT FROM backup_exports e JOIN backup_sets b USING(installation_id,set_sequence)
            JOIN graph_pins g USING(installation_id,pin_id)
            JOIN publications p ON p.installation_id=g.installation_id AND p.digest=g.graph_digest
            WHERE e.installation_id=m.installation_id AND e.set_sequence=m.set_sequence
              AND e.marker_digest=fingerprint AND b.state='copying' AND g.kind='backup'
              AND g.service='rsim_backup' AND g.holder_id=e.holder_id AND g.graph_digest=m.graph_digest
              AND coalesce(p.snapshot_inventory,0)=m.inventory_at_collection
              AND p.counter=before_row.publication_counter AND p.registry_revision=m.registry_revision) THEN
        RAISE EXCEPTION 'restored cut mismatch' USING ERRCODE='23514';
    END IF;
END $$;

CREATE FUNCTION restore_finish(op bytea, descriptor_bytes bytea, registry_bytes bytea,
    positions bigint[], called boolean[]) RETURNS installation LANGUAGE plpgsql AS $$
DECLARE
    t restore_targets;
    rel text;
    original installation;
    updated installation;
    change_hash bytea;
    zero bytea := decode(repeat('00',16),'hex');
BEGIN
    SELECT * INTO STRICT t FROM restore_targets WHERE operation_id=op AND imported_at IS NULL FOR UPDATE;
    IF session_user<>'rsim_restore' OR current_user<>'rsim_owner'
       OR current_setting('synchronous_commit')<>'on' OR current_setting('fsync')<>'on'
       OR t.expires_at<=clock_timestamp() OR t.primary_id IN (zero,t.writer_id)
       OR t.writer_id=zero OR op=zero OR t.owner_key=zero||zero
       OR t.successor_graph IS DISTINCT FROM sha256(descriptor_bytes)
       OR t.registry_digest IS DISTINCT FROM sha256(registry_bytes)
       OR EXISTS (SELECT FROM installation)
       OR NOT EXISTS (SELECT FROM pg_class WHERE relnamespace=pg_my_temp_schema()
            AND relname='incoming_installation' AND relowner='rsim_owner'::regrole)
       OR EXISTS (SELECT FROM access_tiers WHERE NOT built_in)
       OR (SELECT version FROM inventory_version WHERE only_row) IS DISTINCT FROM 0 THEN
        RAISE EXCEPTION 'restore not approved' USING ERRCODE='42501';
    END IF;
    SELECT * INTO STRICT original FROM pg_temp.incoming_installation;
    IF original.installation_id<>t.installation_id OR original.lifecycle NOT IN ('empty','serving')
       OR NOT original.enrollment_closed OR original.schema_version<>(SELECT max(version) FROM schema_migrations)
       OR t.primary_id IN (original.primary_id,original.writer_id)
       OR t.writer_id IN (original.primary_id,original.writer_id)
       OR t.recovery_epoch<=original.recovery_epoch OR t.writer_epoch<=original.writer_epoch
       OR t.registry_revision NOT BETWEEN original.registry_revision AND original.registry_revision+1
       OR NOT EXISTS (SELECT FROM pg_temp.incoming_installation_policy WHERE owner_key=t.owner_key
           AND installation_id=t.installation_id)
       OR EXISTS (SELECT FROM pg_temp.incoming_enrollment)
       OR EXISTS (SELECT FROM pg_temp.incoming_recovery_identity)
       OR EXISTS (SELECT FROM pg_temp.incoming_recovery_control WHERE NOT confirmed)
       OR EXISTS (SELECT FROM pg_temp.incoming_recovery_control WHERE recovery_epoch>=t.recovery_epoch)
       OR EXISTS (SELECT FROM pg_temp.incoming_service_leases l FULL JOIN pg_temp.incoming_lease_guard g
            USING (installation_id,lease_id) WHERE l.lease_id IS NULL OR g.lease_id IS NULL
            OR l.installation_id<>t.installation_id) THEN
        RAISE EXCEPTION 'restored identity mismatch' USING ERRCODE='23514';
    END IF;
    DELETE FROM access_tiers;
    DELETE FROM auth_settings;
    DELETE FROM collection_settings;
    DELETE FROM inventory_version;
    FOREACH rel IN ARRAY restore_relations() LOOP
        -- A source authorization or lease never becomes a destination authorization or lease.
        IF rel NOT IN ('restore_targets','service_leases','lease_guard') THEN
            EXECUTE format('INSERT INTO public.%I SELECT * FROM pg_temp.%I',rel,'incoming_' || rel);
        END IF;
    END LOOP;
    SET CONSTRAINTS ALL IMMEDIATE;
    PERFORM restore_marker(t,original);
    PERFORM restore_sequences(positions,called);
    IF t.registry_revision>original.registry_revision THEN
        INSERT INTO registry_versions VALUES(t.installation_id,t.registry_revision,t.registry_digest,registry_bytes);
    ELSIF NOT EXISTS (SELECT FROM registry_versions WHERE installation_id=t.installation_id
           AND revision=t.registry_revision AND digest=t.registry_digest) THEN
        RAISE EXCEPTION 'registry mismatch' USING ERRCODE='23514';
    END IF;
    INSERT INTO publications (installation_id,counter,parent_digest,digest,descriptor,
        registry_revision,index_digest,cycle,snapshot_time_ms,inventory_version,writer_epoch,
        checkpoint,snapshot_inventory)
      SELECT t.installation_id,p.counter+1,p.digest,t.successor_graph,descriptor_bytes,t.registry_revision,
        t.index_digest,p.cycle,p.snapshot_time_ms,p.inventory_version,t.writer_epoch,p.checkpoint,p.snapshot_inventory
        FROM publications p WHERE p.installation_id=t.installation_id AND p.digest=t.prior_graph;
    IF NOT FOUND THEN RAISE EXCEPTION 'parent unavailable' USING ERRCODE='23514'; END IF;

    -- Record the former epoch. An uncertain external action needs reconciliation before reissue.
    DELETE FROM collection_approvals;
    DELETE FROM workspace_rights;
    UPDATE service_jobs SET quarantine_reason=CASE WHEN state IN ('unknown','in_flight') THEN 2 ELSE 1 END,
        state='quarantined' WHERE state IN ('queued','claimed','retry','in_flight','unknown');
    WITH old AS (DELETE FROM collection_requests RETURNING device,actor,requested_at)
        INSERT INTO quarantined_requests SELECT t.installation_id,original.recovery_epoch,'collect',
            sha256(record_send(old)) FROM old;
    WITH old AS (DELETE FROM pin_replacement_requests RETURNING device,actor,requested_at)
        INSERT INTO quarantined_requests SELECT t.installation_id,original.recovery_epoch,'replace_pin',
            sha256(record_send(old)) FROM old;
    WITH old AS (DELETE FROM site_import_requests RETURNING device,actor,requested_at)
        INSERT INTO quarantined_requests SELECT t.installation_id,original.recovery_epoch,'site_import',
            sha256(record_send(old)) FROM old;
    UPDATE backup_sets SET state='quarantined' WHERE state='copying';
    UPDATE integration_approvals SET enabled=false WHERE enabled;
    UPDATE service_grants SET revoked=true WHERE NOT revoked;
    change_hash := sha256('rsim.import.v2'::bytea || t.installation_id || op || t.primary_id || t.writer_id
        || int8send(t.recovery_epoch) || int8send(t.writer_epoch) || t.marker || t.dump_digest
        || t.successor_graph || t.registry_digest || t.owner_key);
    UPDATE installation SET primary_id=t.primary_id,writer_id=t.writer_id,
        recovery_epoch=t.recovery_epoch,writer_epoch=t.writer_epoch,lifecycle='recovery',
        authorization_revision=authorization_revision+1,
        authorization_digest=sha256('rsim.authority-chain.v2'::bytea || decode('00','hex')
            || authorization_digest || int8send(authorization_revision+1) || change_hash),
        publication_counter=publication_counter+1,publication_digest=t.successor_graph,
        registry_revision=t.registry_revision
        WHERE installation_id=t.installation_id RETURNING * INTO STRICT updated;
    INSERT INTO authority_history (installation_id,operation_id,predecessor,successor,kind,actor_id,
        target_digest,change_digest,decision,outcome) VALUES
        (t.installation_id,op,original,updated,'recovery',t.primary_id,t.marker,change_hash,'allow','committed');
    UPDATE restore_targets SET imported_at=clock_timestamp()
        WHERE operation_id=op AND imported_at IS NULL AND expires_at>clock_timestamp();
    IF NOT FOUND THEN RAISE EXCEPTION 'target expired' USING ERRCODE='42501'; END IF;
    PERFORM verify_runtime_grants();
    RETURN updated;
END $$;

CREATE FUNCTION restored_inventory(site bytea, epoch bigint, op bytea)
    RETURNS TABLE (quarantined bigint, uncertain bigint, requests bigint, pending_audit bigint)
    LANGUAGE plpgsql AS $$
BEGIN
    IF session_user<>'rsim_authority' OR NOT EXISTS (
        SELECT FROM installation i JOIN restore_targets t USING (installation_id,primary_id,writer_id,
            recovery_epoch,writer_epoch) JOIN recovery_control c USING (installation_id,recovery_epoch)
            WHERE i.installation_id=site AND i.recovery_epoch=epoch AND i.lifecycle='recovery'
              AND i.enrollment_closed AND t.operation_id=op AND t.imported_at IS NOT NULL)
       OR EXISTS (SELECT FROM service_leases) OR EXISTS (SELECT FROM service_grants WHERE NOT revoked)
       OR EXISTS (SELECT FROM access_verifiers) OR EXISTS (SELECT FROM sessions)
       OR EXISTS (SELECT FROM api_tokens WHERE NOT revoked) OR EXISTS (SELECT FROM enrollment)
       OR EXISTS (SELECT FROM authority_approvals WHERE consumed_at IS NULL)
       OR EXISTS (SELECT FROM sso_providers WHERE enabled OR sealed IS NOT NULL)
       OR EXISTS (SELECT FROM group_mappings WHERE enabled) OR EXISTS (SELECT FROM collection_approvals)
       OR EXISTS (SELECT FROM integration_approvals WHERE enabled)
       OR EXISTS (SELECT FROM github_sources WHERE token_sealed IS NOT NULL
            OR webhook_secret_sealed IS NOT NULL OR poll_seconds<>0)
       OR EXISTS (SELECT FROM service_jobs WHERE state NOT IN ('completed','failed','quarantined'))
       OR EXISTS (SELECT FROM collection_requests) OR EXISTS (SELECT FROM pin_replacement_requests)
       OR EXISTS (SELECT FROM site_import_requests)
       OR EXISTS (SELECT FROM users a LEFT JOIN identity_versions u ON u.user_id=a.id
            WHERE (NOT a.disabled OR u.enabled OR a.manage_own_api_keys) AND NOT EXISTS
                (SELECT FROM recovery_control c WHERE c.permanent=u.subject_id AND c.recovery_epoch=epoch))
       OR EXISTS (SELECT FROM authenticators f WHERE NOT EXISTS (SELECT FROM recovery_control c
            WHERE c.permanent=f.subject_id AND c.recovery_epoch=epoch)) THEN
        RAISE EXCEPTION 'recovery not isolated' USING ERRCODE='42501';
    END IF;
    RETURN QUERY SELECT (SELECT count(*) FROM service_jobs WHERE state='quarantined'),
        (SELECT count(*) FROM service_jobs WHERE state='quarantined' AND quarantine_reason=2),
        (SELECT count(*) FROM quarantined_requests),
        (SELECT count(*) FROM audit_events e JOIN audit_cursors c USING(installation_id,stream)
            WHERE e.position>c.acknowledged);
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_restore_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_restore' THEN ARRAY['restore_start','restore_finish']::name[]
        WHEN 'rsim_authority' THEN ARRAY['restored_inventory']::name[] ELSE ARRAY[]::name[] END
    FROM pre_restore_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    EXECUTE format('REVOKE ALL ON TABLE %I.restore_targets FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    CREATE TRIGGER backup_fence BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.restore_targets
        FOR EACH STATEMENT EXECUTE FUNCTION check_backup_fence();
    ALTER FUNCTION restore_start SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION restore_finish SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION restored_inventory SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT SELECT (name,version) ON schema_migrations TO rsim_restore;
    GRANT EXECUTE ON FUNCTION restore_start,restore_finish TO rsim_restore;
    GRANT EXECUTE ON FUNCTION restored_inventory TO rsim_authority;
    PERFORM verify_runtime_grants();
END $$;
