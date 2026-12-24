-- The snapshot retains its collection inventory across registry changes.
ALTER TABLE publications ADD COLUMN snapshot_inventory bigint;
ALTER TABLE publications ADD CONSTRAINT snapshot_inventory_bound
    CHECK ((cycle IS NULL) = (snapshot_inventory IS NULL)
        AND snapshot_inventory BETWEEN 0 AND inventory_version) NOT VALID;

-- Registry reads belong to the transaction that pinned the descriptor.
-- A publication requires both its pin and decision in prior commits.
ALTER TABLE graph_pins ADD COLUMN issued_xid xid8;
ALTER TABLE graph_pins ALTER COLUMN issued_xid SET DEFAULT pg_current_xact_id();
ALTER TABLE audit_reservations ADD COLUMN issued_xid xid8;
ALTER TABLE audit_reservations ALTER COLUMN issued_xid SET DEFAULT pg_current_xact_id();

CREATE FUNCTION pinned_registry(site bytea, holder bytea, pin bytea)
    RETURNS bytea LANGUAGE plpgsql AS $$
DECLARE
    payload bytea;
BEGIN
    SELECT r.signed_reference INTO payload
        FROM graph_pins g JOIN publications p
          ON p.installation_id = g.installation_id AND p.digest = g.graph_digest
        JOIN registry_versions r
          ON r.installation_id = p.installation_id AND r.revision = p.registry_revision
        WHERE g.installation_id = site AND g.holder_id = holder AND g.pin_id = pin
          AND g.service = session_user AND g.issued_xid = pg_current_xact_id_if_assigned();
    IF NOT FOUND THEN
        RAISE EXCEPTION 'pin unavailable' USING ERRCODE = '42501';
    END IF;
    RETURN payload;
END $$;

CREATE FUNCTION pinned_successors(site bytea, holder bytea, pin bytea)
    RETURNS SETOF bytea LANGUAGE plpgsql AS $$
DECLARE
    first_counter bigint;
    last_counter bigint;
    fetched bigint;
BEGIN
    SELECT p.counter, i.publication_counter INTO first_counter, last_counter
        FROM graph_pins g JOIN publications p
          ON p.installation_id = g.installation_id AND p.digest = g.graph_digest
        JOIN installation i ON i.installation_id = g.installation_id
        WHERE g.installation_id = site AND g.holder_id = holder AND g.pin_id = pin
          AND g.service = session_user AND g.issued_xid = pg_current_xact_id_if_assigned();
    IF NOT FOUND OR last_counter - first_counter NOT BETWEEN 0 AND 128 THEN
        RAISE EXCEPTION 'pin unavailable' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT p.descriptor FROM publications p
        WHERE p.installation_id = site AND p.counter > first_counter
          AND p.counter <= last_counter AND length(p.descriptor) <= 4096
        ORDER BY p.counter DESC;
    GET DIAGNOSTICS fetched = ROW_COUNT;
    IF fetched <> last_counter - first_counter THEN
        RAISE EXCEPTION 'incomplete publication chain' USING ERRCODE = '23514';
    END IF;
END $$;

-- Existing history follows the latest cycle time. A hold can extend that window.
CREATE FUNCTION retained_graph(site bytea, graph bytea) RETURNS boolean
    LANGUAGE sql VOLATILE AS $$
    SELECT EXISTS (
        SELECT FROM installation i JOIN publications h
          ON h.installation_id = i.installation_id AND h.counter = i.publication_counter
        JOIN publications p ON p.installation_id = i.installation_id AND p.digest = graph
        JOIN collection_settings c ON c.id
        LEFT JOIN graph_retention r ON r.installation_id = i.installation_id AND r.graph_digest = p.digest
        WHERE i.installation_id = site AND (i.publication_digest = p.digest
          OR r.protected_hold OR r.retained_until > clock_timestamp()
          OR p.snapshot_time_ms >= h.snapshot_time_ms - c.history_days * 86400000::bigint)
    )
$$;

CREATE OR REPLACE FUNCTION insert_graph_pin(site bytea, lease bytea, holder bytea, pin bytea,
    graph bytea, pin_kind text) RETURNS bytea LANGUAGE plpgsql AS $$
DECLARE
    payload bytea;
BEGIN
    -- pin_publication holds the installation lock and checks the lease on both sides.
    IF pin_kind IS NULL OR NOT (CASE session_user
              WHEN 'rsim_api' THEN pin_kind IN ('read','build')
              WHEN 'rsim_collector' THEN pin_kind IN ('read','publish')
              WHEN 'rsim_backup' THEN pin_kind = 'backup'
              WHEN 'rsim_rotation' THEN pin_kind = 'rotation'
              ELSE false END)
       OR NOT retained_graph(site, graph)
       OR EXISTS (SELECT FROM graph_retention WHERE installation_id = site
                    AND graph_digest = graph AND marked_at IS NOT NULL)
       OR (pin_kind IN ('publish','rotation') AND NOT EXISTS (
            SELECT FROM installation WHERE installation_id = site AND publication_digest = graph)) THEN
        RAISE EXCEPTION 'pin denied' USING ERRCODE = '42501';
    END IF;
    SELECT descriptor INTO STRICT payload FROM publications
        WHERE installation_id = site AND digest = graph;
    INSERT INTO graph_pins (installation_id, graph_digest, holder_id, pin_id, kind, service)
        VALUES (site, graph, holder, pin, pin_kind, session_user);
    RETURN payload;
END $$;

CREATE FUNCTION guard_publisher(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, recipient bytea, publication_signing_lease bytea,
    registry_signing_lease bytea) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    signing record;
BEGIN
    PERFORM guard_mutation(expected, lease, session_user, holder, boot, 1, root_id, version_no, recipient, true);
    IF publication_signing_lease IS NULL OR
       (session_user = 'rsim_rotation') <> (registry_signing_lease IS NOT NULL) THEN
        RAISE EXCEPTION 'signing grant required' USING ERRCODE = '42501';
    END IF;
    FOR signing IN SELECT s.id, s.purpose, l.key_id, l.key_version
        FROM (VALUES (publication_signing_lease,13),(registry_signing_lease,14)) s(id,purpose)
        LEFT JOIN service_leases l ON l.installation_id = (expected).installation_id AND l.lease_id = s.id
        WHERE s.id IS NOT NULL
    LOOP
        PERFORM guard_mutation(expected, signing.id, session_user, holder, boot, signing.purpose,
            signing.key_id, signing.key_version, recipient, true);
    END LOOP;
END $$;

-- The publisher verifies both signatures and the referenced files before prepare.
-- The primary binds the exact signed bytes and audit reservation to one parent.
CREATE FUNCTION commit_publication(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, recipient bytea, pin bytea, op bytea,
    change_hash bytea, outcome_event bytea, signed_descriptor bytea,
    registry_no bigint, signed_registry bytea, index_hash bytea, cycle_no bigint,
    time_ms bigint, snapshot_inventory bigint, inventory_no bigint, is_checkpoint boolean,
    publication_signing_lease bytea, registry_signing_lease bytea)
    RETURNS bytea LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    graph bytea := sha256(signed_descriptor);
    parent publications;
    next_state installation;
    live_inventory bigint;
    decision_event bytea;
    rotating boolean := session_user = 'rsim_rotation';
BEGIN
    PERFORM guard_publisher(expected, lease, holder, boot, root_id, version_no, recipient,
        publication_signing_lease, registry_signing_lease);
    SELECT p.* INTO parent FROM publications p
        JOIN graph_pins g ON g.installation_id = p.installation_id AND g.graph_digest = p.digest
        WHERE p.installation_id = site AND p.digest = (expected).publication_digest
          AND p.counter = (expected).publication_counter AND p.registry_revision = (expected).registry_revision
          AND g.holder_id = holder AND g.pin_id = pin AND g.service = session_user
          AND g.kind = CASE WHEN rotating THEN 'rotation' ELSE 'publish' END
          AND g.issued_xid <> pg_current_xact_id()
        FOR SHARE OF p, g;
    IF NOT FOUND OR (parent.cycle IS NULL) <> ((expected).lifecycle = 'empty')
       OR (parent.cycle IS NULL) <> (parent.snapshot_inventory IS NULL)
       OR (rotating AND parent.writer_epoch >= (expected).writer_epoch) THEN
        RAISE EXCEPTION 'parent unavailable' USING ERRCODE = '42501';
    END IF;
    SELECT version INTO live_inventory FROM inventory_version WHERE only_row FOR SHARE;
    IF NOT FOUND OR inventory_no IS DISTINCT FROM live_inventory OR inventory_no < parent.inventory_version THEN
        RAISE EXCEPTION 'inventory changed' USING ERRCODE = '40001';
    END IF;
    IF signed_descriptor IS NULL OR length(signed_descriptor) NOT BETWEEN 65 AND 4096
       OR signed_registry IS NULL OR length(signed_registry) > 4096
       OR registry_no IS NULL OR is_checkpoint IS NULL OR index_hash IS NULL OR length(index_hash) <> 32
       OR change_hash IS NULL OR length(change_hash) <> 32 OR change_hash = decode(repeat('00',32),'hex')
       OR graph = parent.digest OR index_hash = decode(repeat('00',32),'hex') THEN
        RAISE EXCEPTION 'invalid publication' USING ERRCODE = '23514';
    END IF;
    IF rotating THEN
        IF cycle_no IS DISTINCT FROM parent.cycle OR time_ms IS DISTINCT FROM parent.snapshot_time_ms
           OR snapshot_inventory IS DISTINCT FROM parent.snapshot_inventory
           OR is_checkpoint <> parent.checkpoint OR registry_no <> parent.registry_revision + 1
           OR length(signed_registry) <= 64 THEN
            RAISE EXCEPTION 'invalid rotation' USING ERRCODE = '23514';
        END IF;
    ELSE
        IF cycle_no IS DISTINCT FROM coalesce(parent.cycle + 1, 0)
           OR time_ms IS NULL OR time_ms < 0 OR time_ms / 1000 <= parent.snapshot_time_ms / 1000
           OR snapshot_inventory IS DISTINCT FROM inventory_no OR (cycle_no % 60 = 0 AND NOT is_checkpoint) THEN
            RAISE EXCEPTION 'invalid collection' USING ERRCODE = '23514';
        END IF;
        IF registry_no <> parent.registry_revision OR NOT EXISTS (
            SELECT FROM registry_versions WHERE installation_id = site AND revision = registry_no
              AND signed_reference = signed_registry) THEN
            RAISE EXCEPTION 'registry unavailable' USING ERRCODE = '42501';
        END IF;
    END IF;

    PERFORM FROM audit_cursors WHERE installation_id = site AND stream = 'activity' FOR UPDATE;
    SELECT e.event_id INTO decision_event FROM audit_reservations a
        JOIN audit_events e USING (installation_id, operation_id, stream)
        WHERE e.kind = 'allow' AND e.reason_code = 0 AND a.installation_id = site AND a.operation_id = op AND a.service = session_user
          AND a.stream = 'activity' AND a.epoch = (expected).recovery_epoch
          AND a.authorization_revision = (expected).authorization_revision
          AND a.actor_id = holder AND a.delegation_id IS NULL AND a.resource_digest = graph
          AND a.operation_code = 2 AND a.permission_code = 1 AND a.budget = 1 AND a.remaining = 1
          AND a.issued_xid <> pg_current_xact_id() FOR UPDATE OF a;
    IF NOT FOUND OR change_hash IS DISTINCT FROM sha256(
        'rsim.publish.v2'::bytea || decode('00','hex') || site || holder ||
        int8send((expected).writer_epoch) || parent.digest || op || graph || decision_event ||
        outcome_event || pin || lease || publication_signing_lease ||
        coalesce(registry_signing_lease, decode(repeat('00',16),'hex'))
    ) THEN
        RAISE EXCEPTION 'publication decision unavailable' USING ERRCODE = '42501';
    END IF;
    IF rotating THEN
        INSERT INTO registry_versions VALUES (site,registry_no,sha256(signed_registry),signed_registry);
    END IF;
    next_state := expected;
    next_state.publication_counter := parent.counter + 1;
    next_state.publication_digest := graph;
    next_state.registry_revision := registry_no;
    next_state.lifecycle := CASE WHEN cycle_no IS NULL THEN 'empty' ELSE 'serving' END;
    INSERT INTO publications (installation_id, counter, parent_digest, digest, descriptor,
        registry_revision, index_digest, cycle, snapshot_time_ms, inventory_version,
        writer_epoch, checkpoint, snapshot_inventory)
        VALUES (site, next_state.publication_counter, parent.digest, graph, signed_descriptor,
            registry_no, index_hash, cycle_no, time_ms, inventory_no,
            next_state.writer_epoch, is_checkpoint, snapshot_inventory);
    INSERT INTO graph_retention (installation_id, graph_digest, retained_until)
        VALUES (site, parent.digest, '-infinity'), (site, graph, '-infinity') ON CONFLICT DO NOTHING;
    INSERT INTO authority_history (installation_id, operation_id, predecessor, successor, kind,
        actor_id, target_digest, change_digest, decision, outcome)
        VALUES (site, op, expected, next_state, 'publish', holder, graph,
            change_hash, 'allow', 'committed');
    PERFORM finish_once(site, op, outcome_event, 'completed', 0);
    PERFORM guard_publisher(expected, lease, holder, boot, root_id, version_no, recipient,
        publication_signing_lease, registry_signing_lease);
    UPDATE installation SET publication_counter = next_state.publication_counter,
        publication_digest = graph, registry_revision = registry_no, lifecycle = next_state.lifecycle
        WHERE installation_id = site;
    RETURN graph;
END $$;

-- A mark withdraws eligibility for new pins. It removes no data.
ALTER TABLE graph_retention ADD COLUMN marked_xid xid8;
CREATE FUNCTION mark_graph(expected installation, graph bytea, recheck boolean)
    RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    state installation;
    candidate graph_retention;
    protected boolean;
    tx_ms integer;
    statement_ms integer;
    lock_ms integer;
BEGIN
    SELECT setting::integer INTO STRICT tx_ms FROM pg_settings WHERE name = 'transaction_timeout';
    SELECT setting::integer INTO STRICT statement_ms FROM pg_settings WHERE name = 'statement_timeout';
    SELECT setting::integer INTO STRICT lock_ms FROM pg_settings WHERE name = 'lock_timeout';
    IF session_user <> 'rsim_prune' OR recheck IS NULL
       OR tx_ms NOT BETWEEN 1 AND 2000 OR statement_ms NOT BETWEEN 1 AND 1500
       OR lock_ms NOT BETWEEN 1 AND 500 OR statement_ms >= tx_ms OR lock_ms >= statement_ms THEN
        RAISE EXCEPTION 'mark denied' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO state FROM installation WHERE installation_id = (expected).installation_id FOR UPDATE;
    IF NOT FOUND OR state IS DISTINCT FROM expected OR state.lifecycle <> 'serving'
       OR NOT EXISTS (SELECT FROM verify_authority(state.installation_id)) THEN
        RAISE EXCEPTION 'authority unavailable' USING ERRCODE = '42501';
    END IF;
    PERFORM FROM collection_settings WHERE id FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'missing retention policy' USING ERRCODE = '55000'; END IF;
    SELECT * INTO candidate FROM graph_retention
        WHERE installation_id = state.installation_id AND graph_digest = graph FOR UPDATE;
    IF NOT FOUND OR (recheck AND (candidate.marked_at IS NULL OR candidate.marked_xid IS NULL
            OR candidate.marked_xid = pg_current_xact_id())) THEN
        RETURN false;
    END IF;
    -- Follow incremental dependencies forward until a self-contained checkpoint.
    WITH RECURSIVE dependents(digest, checkpoint) AS (
        SELECT p.digest, p.checkpoint FROM publications p
            WHERE p.installation_id = state.installation_id AND p.digest = graph
        UNION
        SELECT p.digest, p.checkpoint FROM publications p JOIN dependents d ON p.parent_digest = d.digest
            WHERE p.installation_id = state.installation_id AND NOT p.checkpoint
    )
    SELECT EXISTS (
        SELECT FROM dependents d WHERE d.checkpoint OR retained_graph(state.installation_id, d.digest)
           OR EXISTS (SELECT FROM graph_pins g WHERE g.installation_id = state.installation_id
                      AND g.graph_digest = d.digest)
           OR EXISTS (SELECT FROM recovery_markers m LEFT JOIN backup_sets b
                      USING (installation_id, set_sequence)
                      WHERE m.installation_id = state.installation_id AND m.graph_digest = d.digest
                        AND b.state IS DISTINCT FROM 'expired')
           OR EXISTS (SELECT FROM service_jobs j WHERE j.installation_id = state.installation_id
                      AND j.target_digest = d.digest AND j.state NOT IN ('completed','failed'))
    ) OR EXISTS (
        SELECT FROM audit_reservations a WHERE a.installation_id = state.installation_id
           AND a.service IN ('rsim_collector','rsim_rotation') AND a.operation_code = 2 AND a.remaining > 0
    ) INTO protected;
    IF protected THEN RETURN false; END IF;
    IF NOT recheck AND candidate.marked_at IS NULL THEN
        UPDATE graph_retention SET marked_at = clock_timestamp(), marked_xid = pg_current_xact_id()
            WHERE installation_id = state.installation_id AND graph_digest = graph;
    END IF;
    RETURN true;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO audit_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT a.service, a.procedures ||
        CASE WHEN 'pin_publication' = ANY(a.procedures) THEN ARRAY['pinned_registry','pinned_successors']::name[]
             ELSE ARRAY[]::name[] END ||
        CASE WHEN a.service IN ('rsim_collector','rsim_rotation') THEN ARRAY['commit_publication']::name[]
             WHEN a.service = 'rsim_prune' THEN ARRAY['mark_graph']::name[]
             ELSE ARRAY[]::name[] END
    FROM audit_permissions() a
$$;

DO $$
DECLARE
    profile record;
    allowed name;
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC', current_schema());
    IF current_schema() <> 'public' THEN RETURN; END IF;
    IF current_user <> 'rsim_owner' THEN
        RAISE EXCEPTION 'installation owner required' USING ERRCODE = '42501';
    END IF;
    ALTER FUNCTION insert_graph_pin SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION retained_graph SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION guard_publisher SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION pinned_registry SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION pinned_successors SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION commit_publication SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION mark_graph SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    FOR profile IN SELECT * FROM runtime_permissions() LOOP
        FOREACH allowed IN ARRAY profile.procedures LOOP
            IF allowed IN ('pinned_registry','pinned_successors','commit_publication','mark_graph') THEN
                EXECUTE format('GRANT EXECUTE ON FUNCTION %I TO %I', allowed, profile.service);
            END IF;
        END LOOP;
    END LOOP;
    PERFORM verify_runtime_grants();
END $$;
