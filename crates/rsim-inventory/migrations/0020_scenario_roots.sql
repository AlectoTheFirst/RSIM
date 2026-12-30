-- Additive migration. Existing bodies remain version-1 files until a
-- compatible edit or explicit conversion under the scenarios table lock.
ALTER TABLE scenarios
    ADD COLUMN scenario_id bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    ADD COLUMN mutation_version bigint NOT NULL DEFAULT 1 CHECK (mutation_version > 0);

CREATE TABLE scenario_history_mode (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT true
);
INSERT INTO scenario_history_mode DEFAULT VALUES;

CREATE TABLE scenario_entries (
    scenario_id bigint NOT NULL REFERENCES scenarios(scenario_id) ON DELETE CASCADE,
    key text NOT NULL,
    entry jsonb NOT NULL,
    PRIMARY KEY (scenario_id, key)
);

CREATE TABLE scenario_nodes (
    scenario_id bigint NOT NULL REFERENCES scenarios(scenario_id) ON DELETE CASCADE,
    node text NOT NULL,
    l text,
    r text,
    slot_position bigint,
    entry text,
    enabled boolean,
    PRIMARY KEY (scenario_id, node),
    FOREIGN KEY (scenario_id, l) REFERENCES scenario_nodes DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (scenario_id, r) REFERENCES scenario_nodes DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (scenario_id, entry) REFERENCES scenario_entries DEFERRABLE INITIALLY DEFERRED,
    CHECK ((l IS NOT NULL AND r IS NOT NULL AND entry IS NULL AND slot_position IS NULL AND enabled IS NULL)
        OR (l IS NULL AND r IS NULL AND entry IS NOT NULL AND slot_position IS NOT NULL AND slot_position >= 0 AND enabled IS NOT NULL))
);

CREATE TABLE scenario_revisions (
    scenario_id bigint NOT NULL REFERENCES scenarios(scenario_id) ON DELETE CASCADE,
    number integer NOT NULL CHECK (number > 0),
    parent integer GENERATED ALWAYS AS (nullif(number - 1, 0)) STORED,
    root text,
    slots integer NOT NULL CHECK (slots >= 0 AND (slots = 0) = (root IS NULL)),
    header jsonb NOT NULL,
    hash text NOT NULL CHECK (hash ~ '^[0-9a-f]{12}$'),
    PRIMARY KEY (scenario_id, number),
    FOREIGN KEY (scenario_id, parent) REFERENCES scenario_revisions DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (scenario_id, root) REFERENCES scenario_nodes DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE scenario_replays (
    scenario_id bigint NOT NULL REFERENCES scenarios(scenario_id) ON DELETE CASCADE,
    key text NOT NULL,
    request text NOT NULL,
    number integer NOT NULL,
    PRIMARY KEY (scenario_id, key),
    FOREIGN KEY (scenario_id, number) REFERENCES scenario_revisions DEFERRABLE INITIALLY DEFERRED
);

-- A read's renewal of expires_at alone does not invalidate a write.
CREATE FUNCTION scenario_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.scenario_id <> NEW.scenario_id THEN
        RAISE EXCEPTION 'scenario identity is immutable';
    END IF;
    NEW.mutation_version := OLD.mutation_version + 1;
    IF OLD.name <> NEW.name THEN
        DELETE FROM scenario_replays WHERE scenario_id=OLD.scenario_id;
    END IF;
    IF OLD.body->>'format'='roots-v1' AND NEW.body->>'format' IS DISTINCT FROM 'roots-v1' THEN
        DELETE FROM scenario_replays WHERE scenario_id=OLD.scenario_id;
        DELETE FROM scenario_revisions WHERE scenario_id=OLD.scenario_id;
        DELETE FROM scenario_nodes WHERE scenario_id=OLD.scenario_id;
        DELETE FROM scenario_entries WHERE scenario_id=OLD.scenario_id;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER scenario_changed BEFORE UPDATE OF
    scenario_id, mutation_version, name, origin, owner_user_id, owner_session,
    description, suites, body, source_slug, source_path, source_ref, source_sha,
    pr_number, pr_url, sync_error, created_at, updated_at, updated_by
    ON scenarios FOR EACH ROW EXECUTE FUNCTION scenario_changed();

-- The trie uses at most 63 position bits. Its internal addresses are
-- independent of the positional labels used for the twin.
CREATE FUNCTION scenario_slots(sid bigint, root_id text)
RETURNS TABLE(slot_position bigint, entry text, enabled boolean)
LANGUAGE sql STABLE AS $$
    WITH RECURSIVE tree AS (
        SELECT n.*,0 AS depth FROM scenario_nodes n
        WHERE n.scenario_id=sid AND n.node=root_id
        UNION ALL
        SELECT n.*,t.depth+1 FROM tree t
        CROSS JOIN LATERAL (VALUES (t.l), (t.r)) AS child(id)
        JOIN scenario_nodes n ON n.scenario_id=sid AND n.node=child.id
        WHERE t.depth < 63
    )
    SELECT t.slot_position,t.entry,t.enabled FROM tree t WHERE t.entry IS NOT NULL
$$;

-- Interchange, old inventory clients and rollback materialize every root.
-- The ordinary read and edit paths select one root separately.
CREATE FUNCTION scenario_file(sid bigint, manifest jsonb) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN manifest->>'format'='roots-v1' THEN
        (manifest-'format'-'head') || jsonb_build_object(
            'pool',coalesce((SELECT jsonb_object_agg(e.key,e.entry)
                FROM scenario_entries e WHERE e.scenario_id=sid),'{}'::jsonb),
            'revisions',(
                -- Traverse all requested roots together. There is one
                -- branch per pair of children, so traversal visits fewer
                -- than two nodes per emitted slot, including reverts.
                WITH RECURSIVE tree AS (
                    SELECT h.number, n.l, n.r, n.slot_position, n.entry, n.enabled, 0 AS depth
                    FROM scenario_revisions h
                    JOIN scenario_nodes n ON n.scenario_id=sid AND n.node=h.root
                    WHERE h.scenario_id=sid
                    UNION ALL
                    SELECT t.number, n.l, n.r, n.slot_position, n.entry, n.enabled, t.depth+1
                    FROM tree t
                    CROSS JOIN LATERAL (VALUES (t.l), (t.r)) AS child(id)
                    JOIN scenario_nodes n ON n.scenario_id=sid AND n.node=child.id
                    WHERE t.depth < 63 AND t.entry IS NULL
                ), layers AS (
                    SELECT number,jsonb_agg(jsonb_build_object('key',entry,'enabled',enabled)
                        ORDER BY slot_position) AS slots
                    FROM tree WHERE entry IS NOT NULL GROUP BY number
                )
                SELECT jsonb_agg(h.header || jsonb_build_object(
                    'layers',coalesce(a.slots,'[]'::jsonb)) ORDER BY h.number)
                FROM scenario_revisions h LEFT JOIN layers a USING(number)
                WHERE h.scenario_id=sid))
        || coalesce((SELECT jsonb_build_object('keys',jsonb_object_agg(k.key,
            jsonb_build_object('request',k.request,'revision',k.number-1)))
            FROM scenario_replays k WHERE k.scenario_id=sid HAVING count(*)>0),'{}'::jsonb)
        ELSE manifest END
$$;

CREATE FUNCTION scenario_selection(sid bigint, manifest jsonb, selected integer, skip_slots boolean)
RETURNS jsonb LANGUAGE sql STABLE AS $$
    WITH chosen AS (
        SELECT * FROM scenario_revisions
        WHERE scenario_id=sid AND number=selected
    ), active AS MATERIALIZED (
        SELECT s.* FROM chosen c CROSS JOIN LATERAL scenario_slots(sid,c.root) s
        WHERE NOT skip_slots
    )
    SELECT jsonb_build_object(
        'root',c.root,'slots',c.slots,'positions',coalesce((SELECT jsonb_agg(a.slot_position ORDER BY a.slot_position)
            FROM active a),'[]'::jsonb),
        'file',(manifest-'format'-'head') || jsonb_build_object(
            'pool',coalesce((SELECT jsonb_object_agg(e.key,e.entry)
                FROM (SELECT DISTINCT entry FROM active) a JOIN scenario_entries e
                    ON e.scenario_id=sid AND e.key=a.entry),'{}'::jsonb),
            'revisions',jsonb_build_array(c.header || jsonb_build_object(
                'layers',coalesce((SELECT jsonb_agg(jsonb_build_object('key',a.entry,'enabled',a.enabled)
                    ORDER BY a.slot_position) FROM active a),'[]'::jsonb)))))
    FROM chosen c
$$;

-- Complete exports through the service fetch each distinct record once.
-- Expansion of the potentially much larger version-1 file happens after
-- releasing the database connection.
CREATE FUNCTION scenario_archive(sid bigint, manifest jsonb) RETURNS jsonb
LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN manifest->>'format'='roots-v1' THEN jsonb_build_object(
        'manifest',manifest,
        'entries',coalesce((SELECT jsonb_object_agg(e.key,e.entry)
            FROM scenario_entries e WHERE e.scenario_id=sid),'{}'::jsonb),
        'nodes',coalesce((SELECT jsonb_object_agg(n.node,
            CASE WHEN n.entry IS NULL THEN jsonb_build_object('l',n.l,'r',n.r)
            ELSE jsonb_build_object('position',n.slot_position,'entry',n.entry,'enabled',n.enabled) END)
            FROM scenario_nodes n WHERE n.scenario_id=sid),'{}'::jsonb),
        'revisions',(SELECT jsonb_agg(jsonb_build_object('number',r.number,'root',r.root,
            'header',r.header,'slots',r.slots,'hash',r.hash) ORDER BY r.number)
            FROM scenario_revisions r WHERE r.scenario_id=sid),
        'keys',coalesce((SELECT jsonb_object_agg(k.key,
            jsonb_build_object('request',k.request,'revision',k.number-1))
            FROM scenario_replays k WHERE k.scenario_id=sid),'{}'::jsonb))
        ELSE manifest END
$$;
