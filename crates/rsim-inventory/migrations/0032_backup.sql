-- A session holds the writer fence just until the read-only snapshot is fixed.
-- Dropping the dedicated connection releases both the writer and schema locks.
CREATE TABLE backup_exports (
    installation_id bytea NOT NULL,
    set_sequence bigint NOT NULL,
    pin_id bytea NOT NULL,
    holder_id bytea NOT NULL CHECK (length(holder_id)=16),
    exporter_pid integer NOT NULL,
    marker_digest bytea NOT NULL CHECK (length(marker_digest)=32),
    PRIMARY KEY (installation_id,set_sequence),
    UNIQUE (installation_id,pin_id),
    FOREIGN KEY (installation_id,set_sequence) REFERENCES recovery_markers,
    FOREIGN KEY (installation_id,pin_id) REFERENCES graph_pins
);

CREATE FUNCTION check_backup_fence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT pg_try_advisory_xact_lock_shared(8247051261118606967::bigint) THEN
        RAISE EXCEPTION 'backup cut in progress' USING ERRCODE = '40001';
    END IF;
    RETURN NULL;
END $$;

CREATE FUNCTION cut_backup(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, pin bytea, op bytea,
    decision bytea, completion bytea)
    RETURNS TABLE (seq bigint, marker bytea) LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    graph bytea := (expected).publication_digest;
    n bigint;
    live bigint;
    collected bigint;
    trust bytea;
    activity bigint;
    denial bigint;
    stamp timestamptz;
    fingerprint bytea;
BEGIN
    PERFORM guard_mutation(expected, lease, 'rsim_backup',holder,boot,10,root_id,version_no,holder,false);
    IF NOT pg_try_advisory_lock_shared(8247051261118606966::bigint)
        OR NOT pg_try_advisory_lock(8247051261118606967::bigint) THEN
        RAISE EXCEPTION 'writers busy' USING ERRCODE = '40001';
    END IF;
    SELECT coalesce(p.snapshot_inventory,0) INTO STRICT collected
        FROM publications p JOIN graph_pins g ON p.installation_id=g.installation_id AND p.digest=g.graph_digest
        WHERE p.installation_id=site AND p.digest=graph AND g.holder_id=holder AND g.pin_id=pin
        AND g.issued_xid<>pg_current_xact_id() AND g.service=session_user AND g.kind='backup'
        AND p.counter=(expected).publication_counter AND p.registry_revision=(expected).registry_revision;
    SELECT version INTO STRICT live FROM inventory_version WHERE only_row;
    SELECT sha256(coalesce(string_agg(device_id || int4send(length(transport)) ||
        convert_to(transport,'UTF8') || int8send(revision) || approved_pin || endpoint_digest ||
        policy_digest || operation_id,''::bytea ORDER BY device_id,transport,revision),''::bytea))
        INTO trust FROM device_trust WHERE installation_id=site;
    SELECT coalesce(max(set_sequence),0)+1 INTO n FROM recovery_markers WHERE installation_id=site;
    PERFORM reserve_key_audit(site,op,decision,holder,NULL,graph,130,1,'allow',0,1,10,version_no);
    PERFORM finish_once(site,op,completion,'completed',0);
    SELECT tail INTO STRICT activity FROM audit_cursors WHERE installation_id=site AND stream='activity';
    SELECT tail INTO STRICT denial FROM audit_cursors WHERE installation_id=site AND stream='denial';
    stamp := clock_timestamp();
    fingerprint := sha256('rsim.recovery-marker.v2'::bytea || site || int8send(n) || op ||
        graph || int8send((expected).registry_revision) || int8send(live) || int8send(collected) ||
        int8send((expected).authorization_revision) || (expected).authorization_digest ||
        int8send((expected).trust_revision) || trust || int8send(activity) || int8send(denial) ||
        timestamptz_send(stamp) || int8send((expected).recovery_epoch) || int8send((expected).writer_epoch));
    INSERT INTO recovery_markers VALUES (site,n,op,graph,(expected).registry_revision,live,collected,
        (expected).authorization_revision,(expected).authorization_digest,(expected).trust_revision,
        trust,activity,denial,stamp);
    INSERT INTO backup_sets (installation_id,set_sequence,state) VALUES (site,n,'copying');
    INSERT INTO backup_exports VALUES (site,n,pin,holder,pg_backend_pid(),fingerprint);
    PERFORM guard_mutation(expected,lease,'rsim_backup',holder,boot,10,root_id,version_no,holder,false);
    RETURN QUERY SELECT n,fingerprint;
END $$;

CREATE FUNCTION snapshot_marker(site bytea, seq bigint, pin bytea)
    RETURNS bytea LANGUAGE sql STABLE STRICT AS $$
    SELECT e.marker_digest FROM backup_exports e JOIN recovery_markers m USING (installation_id,set_sequence)
        JOIN installation i USING (installation_id)
        JOIN graph_pins g ON g.installation_id=e.installation_id AND g.pin_id=e.pin_id
        JOIN backup_sets b ON b.installation_id=e.installation_id AND b.set_sequence=e.set_sequence
        JOIN inventory_version v ON v.only_row
    WHERE e.installation_id=site AND e.set_sequence=seq AND e.pin_id=pin AND e.exporter_pid=pg_backend_pid()
        AND session_user='rsim_backup' AND g.kind='backup' AND g.holder_id=e.holder_id
        AND g.graph_digest=m.graph_digest AND i.publication_digest=m.graph_digest AND b.state='copying'
        AND i.authorization_revision=m.authorization_revision AND i.authorization_digest=m.authorization_digest
        AND i.registry_revision=m.registry_revision AND i.trust_revision=m.trust_revision
        AND v.version=m.inventory_at_cut
        AND m.activity_position=(SELECT tail FROM audit_cursors WHERE installation_id=site AND stream='activity')
        AND m.denial_position=(SELECT tail FROM audit_cursors WHERE installation_id=site AND stream='denial')
        AND current_setting('transaction_isolation')='repeatable read' AND current_setting('transaction_read_only')='on'
        AND NOT pg_is_in_recovery() AND current_setting('fsync')='on'
$$;

CREATE FUNCTION record_copy(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea,version_no bigint,seq bigint,pin bytea,marker bytea,envelope bytea,receipt bytea)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_backup',holder,boot,10,root_id,version_no,holder,false);
    UPDATE backup_sets b SET state='copied', envelope_digest=envelope, receipt_digest=receipt
        FROM backup_exports e WHERE e.installation_id=site AND e.set_sequence=seq AND e.holder_id=holder
        AND e.pin_id=pin AND e.marker_digest=marker AND b.installation_id=site AND b.set_sequence=seq
        AND b.state='copying' AND length(envelope)=32 AND length(receipt)=32;
    IF NOT FOUND THEN RAISE EXCEPTION 'copy unavailable' USING ERRCODE = '42501'; END IF;
    PERFORM guard_mutation(expected,lease,'rsim_backup',holder,boot,10,root_id,version_no,holder,false);
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO job_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT a.service,a.procedures || CASE WHEN a.service='rsim_backup'
        THEN ARRAY['cut_backup','snapshot_marker','record_copy']::name[] ELSE ARRAY[]::name[] END
    FROM job_permissions() a
$$;
DO $$
DECLARE
    rel name;
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    EXECUTE format('REVOKE ALL ON TABLE %I.backup_exports FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN
        RAISE EXCEPTION 'installation owner required' USING ERRCODE='42501';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='rsim_dump'
        AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit)
        AND rolconnlimit=1)
        OR EXISTS (SELECT FROM pg_auth_members WHERE member='rsim_dump'::regrole)
    THEN RAISE EXCEPTION 'invalid dump role' USING ERRCODE='42501'; END IF;
    GRANT SELECT ON ALL TABLES IN SCHEMA public TO rsim_dump;
    REVOKE SELECT ON TABLE schema_migrations FROM rsim_dump;
    GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO rsim_dump;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO rsim_dump;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO rsim_dump;
    ALTER FUNCTION check_backup_fence SET search_path = pg_catalog, public, pg_temp;
    FOR rel IN SELECT relname FROM pg_class WHERE relnamespace='public'::regnamespace
        AND relkind='r' AND relowner='rsim_owner'::regrole LOOP
        EXECUTE format('CREATE TRIGGER backup_fence BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.%I
            FOR EACH STATEMENT EXECUTE FUNCTION check_backup_fence()',rel);
    END LOOP;
    ALTER FUNCTION cut_backup SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION snapshot_marker SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION record_copy SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION cut_backup,snapshot_marker,record_copy TO rsim_backup;
    PERFORM verify_runtime_grants();
END $$;
