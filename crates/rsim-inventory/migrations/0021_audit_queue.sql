-- Counters advance under the stream lock in the transaction that appends the event.
CREATE TABLE audit_cursors (
    installation_id bytea NOT NULL REFERENCES installation,
    stream text NOT NULL CHECK (stream IN ('activity','denial')),
    capacity bigint NOT NULL CHECK (capacity > 0),
    tail bigint NOT NULL DEFAULT 0,
    acknowledged bigint NOT NULL DEFAULT 0,
    reclaimed bigint NOT NULL DEFAULT 0,
    reserved bigint NOT NULL DEFAULT 0 CHECK (reserved >= 0),
    last_confirmed timestamptz NOT NULL,
    heartbeat bigint NOT NULL DEFAULT 0 CHECK (heartbeat >= 0),
    confirmed_heartbeat bigint NOT NULL DEFAULT 0 CHECK (confirmed_heartbeat BETWEEN 0 AND heartbeat),
    challenge bytea CHECK (length(challenge) = 32),
    challenged_at timestamptz,
    heartbeat_receipt bytea CHECK (length(heartbeat_receipt) = 32),
    CHECK ((challenge IS NULL) = (challenged_at IS NULL)),
    PRIMARY KEY (installation_id, stream),
    CHECK (0 <= reclaimed AND reclaimed <= acknowledged AND acknowledged <= tail),
    CHECK (tail - reclaimed + reserved <= capacity)
);

CREATE TABLE audit_reservations (
    installation_id bytea NOT NULL,
    operation_id bytea NOT NULL CHECK (length(operation_id) = 16),
    service name NOT NULL,
    stream text NOT NULL,
    epoch bigint NOT NULL CHECK (epoch > 0),
    authorization_revision bigint NOT NULL CHECK (authorization_revision >= 0),
    actor_id bytea NOT NULL CHECK (length(actor_id) = 16),
    delegation_id bytea CHECK (length(delegation_id) = 16),
    resource_digest bytea NOT NULL CHECK (length(resource_digest) = 32),
    operation_code integer NOT NULL CHECK (operation_code > 0),
    permission_code integer NOT NULL CHECK (permission_code >= 0),
    budget integer NOT NULL CHECK (budget BETWEEN 0 AND 64),
    remaining integer NOT NULL CHECK (remaining BETWEEN 0 AND budget),
    key_purpose integer,
    key_version bigint,
    PRIMARY KEY (installation_id, operation_id),
    UNIQUE (installation_id, operation_id, stream),
    FOREIGN KEY (installation_id, stream) REFERENCES audit_cursors,
    CHECK ((stream = 'denial') = (budget = 0)),
    CHECK ((key_purpose IS NULL) = (key_version IS NULL))
);

CREATE TABLE audit_events (
    installation_id bytea NOT NULL,
    operation_id bytea NOT NULL,
    stream text NOT NULL,
    position bigint NOT NULL CHECK (position > 0),
    event_id bytea NOT NULL CHECK (length(event_id) = 16),
    kind text NOT NULL CHECK (kind IN ('allow','deny','completed','interrupted','failed',
        'release','intent','unknown')),
    reason_code integer NOT NULL CHECK (reason_code >= 0),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, stream, position),
    UNIQUE (installation_id, event_id),
    FOREIGN KEY (installation_id, operation_id, stream)
        REFERENCES audit_reservations (installation_id, operation_id, stream)
);
CREATE INDEX audit_events_operation ON audit_events (installation_id, operation_id);
CREATE UNIQUE INDEX one_decision ON audit_events (installation_id, operation_id)
    WHERE kind IN ('allow','deny');

CREATE TABLE audit_receipts (
    installation_id bytea NOT NULL,
    stream text NOT NULL,
    position bigint NOT NULL CHECK (position > 0),
    event_id bytea NOT NULL CHECK (length(event_id) = 16),
    operation_id bytea NOT NULL CHECK (length(operation_id) = 16),
    receipt_digest bytea NOT NULL CHECK (length(receipt_digest) = 32),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id, stream, position),
    UNIQUE (installation_id, event_id),
    FOREIGN KEY (installation_id, stream) REFERENCES audit_cursors
);

CREATE INDEX audit_receipts_operation ON audit_receipts (installation_id, operation_id);

CREATE FUNCTION reserve_audit(site bytea, op bytea, event bytea, actor bytea, delegation bytea,
    resource bytea, action_code integer, permission integer, decision text, reason integer,
    outcomes integer) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    state installation;
    queue audit_cursors;
    lane text := CASE WHEN decision = 'allow' THEN 'activity' ELSE 'denial' END;
    previous bigint;
BEGIN
    SELECT * INTO STRICT state FROM installation WHERE installation_id = site FOR SHARE;
    IF state.lifecycle NOT IN ('empty','serving','enrolling')
       OR decision IS NULL OR decision NOT IN ('allow','deny')
       OR current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') <> 'on' THEN
        RAISE EXCEPTION 'audit admission denied' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO STRICT queue FROM audit_cursors
        WHERE installation_id = site AND stream = lane FOR UPDATE;
    IF lane = 'activity' AND (queue.last_confirmed > clock_timestamp()
            OR queue.last_confirmed <= clock_timestamp() - interval '1 hour') THEN
        RAISE EXCEPTION 'audit delivery overdue' USING ERRCODE = '55000';
    END IF;
    SELECT e.position INTO previous FROM audit_events e
        JOIN audit_reservations r USING (installation_id, operation_id, stream)
        WHERE e.installation_id = site AND e.operation_id = op AND e.event_id = event
          AND r.service = session_user AND r.actor_id = actor
          AND r.delegation_id IS NOT DISTINCT FROM delegation AND r.resource_digest = resource
          AND r.operation_code = action_code AND r.permission_code = permission
          AND r.epoch = state.recovery_epoch AND r.authorization_revision = state.authorization_revision
          AND r.budget = outcomes AND e.kind = decision AND e.reason_code = reason;
    IF FOUND THEN RETURN previous; END IF;
    IF EXISTS (SELECT FROM audit_receipts WHERE installation_id = site
            AND (operation_id = op OR event_id = event)) THEN
        RAISE EXCEPTION 'duplicate audit decision' USING ERRCODE = '23505';
    END IF;
    IF queue.tail - queue.reclaimed + queue.reserved + 1 + outcomes > queue.capacity THEN
        RAISE EXCEPTION 'audit stream is full' USING ERRCODE = '53000';
    END IF;
    INSERT INTO audit_reservations (installation_id, operation_id, service, stream, epoch,
        authorization_revision, actor_id, delegation_id, resource_digest, operation_code,
        permission_code, budget, remaining)
        VALUES (site, op, session_user, lane, state.recovery_epoch, state.authorization_revision,
            actor, delegation, resource, action_code, permission, outcomes, outcomes);
    UPDATE audit_cursors SET tail = tail + 1, reserved = reserved + outcomes
        WHERE installation_id = site AND stream = lane;
    INSERT INTO audit_events (installation_id, operation_id, stream, position, event_id, kind, reason_code)
        VALUES (site, op, lane, queue.tail + 1, event, decision, reason);
    RETURN queue.tail + 1;
END $$;

CREATE FUNCTION finish_action(site bytea, op bytea, event bytea, outcome text, reason integer)
    RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    state installation;
    queue audit_cursors;
    item audit_reservations;
    previous bigint;
BEGIN
    SELECT * INTO STRICT state FROM installation WHERE installation_id = site FOR SHARE;
    SELECT * INTO STRICT queue FROM audit_cursors
        WHERE installation_id = site AND stream = 'activity' FOR UPDATE;
    SELECT * INTO STRICT item FROM audit_reservations
        WHERE installation_id = site AND operation_id = op AND service = session_user
          AND stream = 'activity' FOR UPDATE;
    IF current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') <> 'on'
       OR outcome IN ('allow','deny') THEN
        RAISE EXCEPTION 'invalid audit completion' USING ERRCODE = '42501';
    END IF;
    SELECT position INTO previous FROM audit_events
        WHERE installation_id = site AND operation_id = op AND event_id = event
          AND kind = outcome AND reason_code = reason;
    IF FOUND THEN RETURN previous; END IF;
    IF EXISTS (SELECT FROM audit_receipts WHERE installation_id = site AND event_id = event) THEN
        RAISE EXCEPTION 'duplicate audit event' USING ERRCODE = '23505';
    END IF;
    IF item.remaining = 0 OR (outcome IN ('release','intent') AND
        (state.lifecycle NOT IN ('empty','serving','enrolling')
         OR state.recovery_epoch <> item.epoch OR state.authorization_revision <> item.authorization_revision
         OR queue.last_confirmed > clock_timestamp()
         OR queue.last_confirmed <= clock_timestamp() - interval '1 hour')) THEN
        RAISE EXCEPTION 'audit reservation unavailable' USING ERRCODE = '55000';
    END IF;
    UPDATE audit_cursors SET tail = tail + 1, reserved = reserved - 1
        WHERE installation_id = site AND stream = 'activity';
    UPDATE audit_reservations SET remaining = remaining - 1 WHERE installation_id = site AND operation_id = op;
    INSERT INTO audit_events (installation_id, operation_id, stream, position, event_id, kind, reason_code)
        VALUES (site, op, 'activity', queue.tail + 1, event, outcome, reason);
    RETURN queue.tail + 1;
END $$;

CREATE FUNCTION next_audit_batch(site bytea, lane text, batch_limit integer)
    RETURNS TABLE ("position" bigint, event_id bytea, operation_id bytea, kind text,
        reason_code integer, recorded_at timestamptz, service name, epoch bigint,
        actor_id bytea, delegation_id bytea, resource_digest bytea, operation_code integer,
        permission_code integer, key_purpose integer, key_version bigint)
    LANGUAGE sql STABLE STRICT AS $$
    SELECT e.position, e.event_id, e.operation_id, e.kind, e.reason_code, e.recorded_at,
           r.service, r.epoch, r.actor_id, r.delegation_id, r.resource_digest,
           r.operation_code, r.permission_code, r.key_purpose, r.key_version
    FROM audit_cursors c
    JOIN audit_events e USING (installation_id, stream)
    JOIN audit_reservations r USING (installation_id, stream, operation_id)
    WHERE c.installation_id = site AND c.stream = lane AND e.position > c.acknowledged
      AND session_user = 'rsim_audit' AND batch_limit BETWEEN 1 AND 256
    ORDER BY e.position LIMIT batch_limit
$$;

CREATE FUNCTION acknowledge_audit(site bytea, lane text, pos bigint, event bytea, receipt bytea)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    queue audit_cursors;
BEGIN
    IF session_user <> 'rsim_audit' OR current_setting('fsync') <> 'on'
        OR current_setting('synchronous_commit') <> 'on' THEN
        RAISE EXCEPTION 'audit acknowledgment denied' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO STRICT queue FROM audit_cursors
        WHERE installation_id = site AND stream = lane FOR UPDATE;
    IF EXISTS (SELECT FROM audit_receipts WHERE installation_id = site AND stream = lane
         AND position = pos AND event_id = event AND receipt_digest = receipt) THEN
        RETURN;
    END IF;
    IF pos <> queue.acknowledged + 1 OR NOT EXISTS (SELECT FROM audit_events
           WHERE installation_id = site AND stream = lane AND position = pos AND event_id = event) THEN
        RAISE EXCEPTION 'audit receipt mismatch' USING ERRCODE = '23514';
    END IF;
    INSERT INTO audit_receipts (installation_id, stream, position, event_id, operation_id, receipt_digest)
        SELECT site, lane, pos, event, operation_id, receipt FROM audit_events
            WHERE installation_id = site AND stream = lane AND position = pos AND event_id = event;
    UPDATE audit_cursors c SET acknowledged = pos,
        last_confirmed = CASE WHEN c.tail = pos THEN clock_timestamp()
                              ELSE greatest(c.last_confirmed, e.recorded_at) END,
        challenge = NULL, challenged_at = NULL
        FROM audit_events e WHERE c.installation_id = site AND c.stream = lane
          AND e.installation_id = site AND e.stream = lane AND e.position = pos;
END $$;

-- The receiver signs the sequence number, position and challenge. Only the
-- delivery service can record a verified receipt on an idle stream.
CREATE FUNCTION begin_audit_heartbeat(site bytea, lane text, nonce bytea)
    RETURNS TABLE (sequence_no bigint, tail_position bigint) LANGUAGE plpgsql AS $$
BEGIN
    IF session_user <> 'rsim_audit' OR length(nonce) IS DISTINCT FROM 32
        OR current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') <> 'on' THEN
        RAISE EXCEPTION 'heartbeat denied' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY UPDATE audit_cursors
        SET heartbeat = heartbeat + 1, challenge = nonce, challenged_at = clock_timestamp()
        WHERE installation_id = site AND stream = lane AND tail = acknowledged
          AND (challenge IS NULL OR challenged_at <= clock_timestamp() - interval '30 seconds')
        RETURNING heartbeat, tail;
END $$;

CREATE FUNCTION acknowledge_audit_heartbeat(site bytea, lane text, seq bigint, pos bigint,
    nonce bytea, receipt bytea) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    queue audit_cursors;
BEGIN
    IF session_user <> 'rsim_audit' OR length(receipt) IS DISTINCT FROM 32
        OR current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') <> 'on' THEN
        RAISE EXCEPTION 'heartbeat denied' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO STRICT queue FROM audit_cursors
        WHERE installation_id = site AND stream = lane FOR UPDATE;
    IF queue.heartbeat IS DISTINCT FROM seq OR queue.tail IS DISTINCT FROM pos
        OR queue.acknowledged <> queue.tail OR queue.challenge IS NULL
        OR queue.challenge IS DISTINCT FROM nonce OR queue.challenged_at > clock_timestamp()
        OR queue.challenged_at <= clock_timestamp() - interval '30 seconds' THEN
        RAISE EXCEPTION 'stale heartbeat' USING ERRCODE = '23514';
    END IF;
    UPDATE audit_cursors SET heartbeat_receipt = receipt, confirmed_heartbeat = seq,
        challenge = NULL, challenged_at = NULL, last_confirmed = queue.challenged_at
        WHERE installation_id = site AND stream = lane;
END $$;

-- Keep the compact receipt index for event and operation deduplication.
-- Reclaim the contiguous prefix only. An unfinished operation holds its decision.
CREATE FUNCTION reclaim_audit(site bytea, lane text, expected_reclaimed bigint, batch_limit integer)
    RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    queue audit_cursors;
    item record;
    through bigint;
BEGIN
    IF session_user <> 'rsim_prune' OR batch_limit IS NULL OR batch_limit NOT BETWEEN 1 AND 256
        OR current_setting('fsync') <> 'on' OR current_setting('synchronous_commit') <> 'on' THEN
        RAISE EXCEPTION 'audit retention denied' USING ERRCODE = '42501';
    END IF;
    SELECT * INTO STRICT queue FROM audit_cursors
        WHERE installation_id = site AND stream = lane FOR UPDATE;
    IF queue.reclaimed IS DISTINCT FROM expected_reclaimed THEN
        RAISE EXCEPTION 'stale retention cursor' USING ERRCODE = '40001';
    END IF;
    through := queue.reclaimed;
    FOR item IN
        SELECT e.position, e.operation_id, r.remaining FROM audit_events e
        JOIN audit_reservations r USING (installation_id, stream, operation_id)
        JOIN audit_receipts a USING (installation_id, stream, position, event_id, operation_id)
        WHERE e.installation_id = site AND e.stream = lane
          AND e.position > queue.reclaimed AND e.position <= queue.acknowledged
        ORDER BY e.position LIMIT batch_limit
    LOOP
        EXIT WHEN item.position <> through + 1 OR item.remaining > 0 OR EXISTS (
            SELECT FROM audit_events WHERE installation_id = site AND operation_id = item.operation_id
                AND position > queue.acknowledged);
        through := item.position;
    END LOOP;
    WITH retired AS (
        DELETE FROM audit_events WHERE installation_id = site AND stream = lane
            AND position > queue.reclaimed AND position <= through RETURNING operation_id
    )
    DELETE FROM audit_reservations r WHERE r.installation_id = site AND r.stream = lane
        AND r.remaining = 0 AND r.operation_id IN (SELECT operation_id FROM retired)
        AND NOT EXISTS (SELECT FROM audit_events e WHERE e.installation_id = site
                        AND e.operation_id = r.operation_id AND e.position > through);
    UPDATE audit_cursors SET reclaimed = through WHERE installation_id = site AND stream = lane;
    RETURN through;
END $$;
