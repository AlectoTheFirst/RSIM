-- Full approved policies are sealed outside PostgreSQL. History and the
-- recovery marker bind the exact ciphertext to the authorized transition.
CREATE TABLE trust_evidence (
    installation_id bytea NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    operation_id bytea NOT NULL,
    approver_id bytea NOT NULL,
    inventory_revision bigint NOT NULL CHECK (inventory_revision >= 0),
    history_digest bytea NOT NULL CHECK (length(history_digest)=32),
    body_reference bytea NOT NULL CHECK (length(body_reference) BETWEEN 1 AND 512),
    ciphertext bytea NOT NULL CHECK (length(ciphertext) BETWEEN 103 AND 16777318),
    wrapped_dek bytea NOT NULL CHECK (length(wrapped_dek)=198),
    PRIMARY KEY (installation_id,revision),
    UNIQUE (installation_id,operation_id),
    FOREIGN KEY (installation_id,operation_id,approver_id) REFERENCES authority_approvals,
    FOREIGN KEY (installation_id,operation_id) REFERENCES authority_history
);
CREATE UNIQUE INDEX one_trust_transition ON device_trust (installation_id,revision);

CREATE FUNCTION read_device_trust(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, device bytea, protocol text,
    endpoint bytea, policy bytea)
    RETURNS TABLE (approved bytea, body bytea, payload bytea, wrapped bytea, pin_map bytea, live_version bigint)
    LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_collector',holder,boot,1,root_id,version_no,holder,true);
    RETURN QUERY
        WITH latest AS (
            SELECT DISTINCT ON (p.device_id,p.transport) p.device_id,p.transport,p.endpoint_digest,p.approved_pin
            FROM device_trust p WHERE p.installation_id=site AND p.revision <= (expected).trust_revision
            ORDER BY p.device_id,p.transport,p.revision DESC
        )
        SELECT current_pin.approved_pin,e.body_reference,e.ciphertext,e.wrapped_dek,
            (SELECT sha256(string_agg(l.device_id || convert_to(l.transport,'UTF8') ||
                l.endpoint_digest || l.approved_pin,''::bytea ORDER BY l.device_id,l.transport COLLATE "C"))
                FROM latest l),
            (SELECT version FROM inventory_version WHERE only_row)
        FROM (SELECT * FROM device_trust d WHERE d.installation_id=site AND d.device_id=device
            AND d.transport=protocol AND d.revision <= (expected).trust_revision
            ORDER BY d.revision DESC LIMIT 1) current_pin
        JOIN device_trust d ON d.installation_id=site AND d.revision=(expected).trust_revision
        JOIN trust_evidence e ON e.installation_id=d.installation_id AND e.operation_id=d.operation_id
            AND e.revision=d.revision
        JOIN authority_history h ON h.installation_id=d.installation_id AND h.operation_id=d.operation_id
        JOIN authority_approvals a ON a.installation_id=e.installation_id AND a.operation_id=e.operation_id
            AND a.approver_id=e.approver_id AND a.change_digest=h.change_digest AND a.consumed_at IS NOT NULL
        WHERE current_pin.endpoint_digest=endpoint AND d.policy_digest=policy
          AND h.kind='trust' AND h.outcome='committed' AND h.decision='allow'
          AND (h.successor).trust_revision=d.revision;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'approved identity unavailable' USING ERRCODE='42501';
    END IF;
    PERFORM guard_mutation(expected,lease,'rsim_collector',holder,boot,1,root_id,version_no,holder,true);
END $$;

CREATE FUNCTION change_device_trust(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, op bytea, actor bytea,
    client bytea, idempotency bytea, device bytea, protocol text, inventory_no bigint,
    prior_pin bytea, next_pin bytea, endpoint bytea, prior_policy bytea, next_policy bytea,
    history bytea, approver bytea, body bytea, payload bytea, wrapped bytea,
    completion bytea, preflight boolean) RETURNS bytea LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    zero bytea := decode(repeat('00',32),'hex');
    target bytea;
    change_hash bytea;
    current_pin device_trust;
    current_policy bytea;
    deadline timestamptz;
    after_row installation;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_collector',holder,boot,1,root_id,version_no,holder,true);
    IF preflight IS NULL OR length(op)<>16 OR length(actor)<>16 OR length(client)<>16
       OR length(idempotency)<>32 OR length(approver)<>16 OR approver=decode(repeat('00',16),'hex')
       OR length(next_pin)<>32 OR length(next_policy)<>32 OR length(history)<>32 OR length(endpoint)<>32
       OR protocol IS NULL OR protocol NOT IN ('ssh','tls') OR actor IS NULL OR approver IS NULL
       OR approver=actor OR approver=client OR approver=holder
       OR device IS NULL OR length(device)<>16 OR device=decode(repeat('00',16),'hex')
       OR next_pin IS NULL OR next_pin=zero OR next_pin=prior_pin
       OR next_policy IS NULL OR next_policy=zero OR next_policy=prior_policy
       OR endpoint IS NULL OR endpoint=zero OR history IS NULL OR history=zero
       OR body IS NULL OR length(body) NOT BETWEEN 1 AND 512
       OR payload IS NULL OR length(payload) NOT BETWEEN 103 AND 16777318
       OR wrapped IS NULL OR length(wrapped)<>198
       OR substring(payload FROM 1 FOR 6)<>decode('525342320108','hex')
       OR substring(wrapped FROM 1 FOR 6)<>decode('525357320108','hex')
       OR substring(payload FROM 7 FOR 16)<>site
       OR substring(wrapped FROM 7 FOR 48)<>substring(payload FROM 7 FOR 48)
       OR substring(wrapped FROM 95 FOR 32)<>sha256(payload) THEN
        RAISE EXCEPTION 'invalid approved identity' USING ERRCODE='42501';
    END IF;
    PERFORM FROM inventory_version WHERE only_row AND version=inventory_no FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'inventory changed' USING ERRCODE='40001'; END IF;
    SELECT * INTO current_pin FROM device_trust d WHERE d.installation_id=site
        AND d.device_id=device AND d.transport=protocol ORDER BY d.revision DESC LIMIT 1 FOR SHARE;
    SELECT d.policy_digest INTO current_policy FROM device_trust d WHERE d.installation_id=site
        AND d.revision=(expected).trust_revision FOR SHARE;
    IF (expected).trust_revision>0 AND current_policy IS NULL
        OR current_policy IS DISTINCT FROM prior_policy OR current_pin.approved_pin IS DISTINCT FROM prior_pin
        OR (prior_pin IS NOT NULL AND current_pin.endpoint_digest IS DISTINCT FROM endpoint) THEN
        RAISE EXCEPTION 'identity changed' USING ERRCODE='42501';
    END IF;
    target := sha256('rsim.trust-target.v2'::bytea || decode('00','hex') || site ||
        int8send((expected).trust_revision) || device || convert_to(protocol,'UTF8') ||
        int8send(inventory_no) || coalesce(prior_pin,zero) || next_pin || endpoint ||
        coalesce(prior_policy,zero) || next_policy || history || approver ||
        sha256(body) || sha256(payload) || sha256(wrapped));
    change_hash := sha256('rsim.trust-change.v2'::bytea || decode('00','hex') || site ||
        op || actor || coalesce(client,decode(repeat('00',16),'hex')) || target ||
        idempotency || int8send((expected).authorization_revision) || (expected).authorization_digest);
    -- The initiator and the independent approver must still be authorized.
    PERFORM FROM identity_versions u JOIN users a ON a.id=u.user_id JOIN access_tiers t ON t.id=a.tier_id
        WHERE u.installation_id=site AND u.subject_id=actor AND u.enabled AND NOT a.disabled
          AND 'rsim.inventory.pins'=ANY(t.scopes) FOR SHARE OF u,a,t;
    IF NOT FOUND THEN RAISE EXCEPTION 'approval unavailable' USING ERRCODE='42501'; END IF;
    SELECT least(p.expires_at,u.valid_until) INTO deadline
        FROM authority_approvals p JOIN identity_versions u
        ON u.installation_id=p.installation_id AND u.subject_id=p.approver_id
        JOIN users a ON a.id=u.user_id JOIN access_tiers t ON t.id=a.tier_id
        WHERE p.installation_id=site AND p.operation_id=op AND p.approver_id=approver
          AND p.change_digest=change_hash AND p.authorization_revision=(expected).authorization_revision
          AND p.issued_at<=clock_timestamp() AND p.consumed_at IS NULL
          AND u.enabled AND NOT a.disabled AND 'rsim.inventory.pins'=ANY(t.scopes)
          AND (u.validated_at IS NULL OR u.validated_at<=clock_timestamp())
        FOR UPDATE OF p FOR SHARE OF u,a,t;
    IF deadline IS NULL OR deadline<=clock_timestamp()+interval '2 seconds' OR NOT EXISTS (
        SELECT FROM audit_reservations a WHERE a.installation_id=site AND a.operation_id=op
            AND a.stream='activity' AND a.service=session_user AND a.operation_code=12
            AND a.remaining=1 AND a.resource_digest=target AND a.actor_id=actor
            AND a.issued_xid<>pg_current_xact_id()
    ) THEN RAISE EXCEPTION 'approval unavailable' USING ERRCODE='42501'; END IF;
    after_row := expected;
    after_row.trust_revision := after_row.trust_revision + 1;
    after_row.authorization_revision := after_row.authorization_revision + 1;
    after_row.authorization_digest := sha256('rsim.authority-chain.v2'::bytea || decode('00','hex')
        || (expected).authorization_digest || int8send(after_row.authorization_revision) || change_hash);
    -- A denied preflight must not leave the independent journal pending.
    -- The final call repeats every check after prepare under fresh locks.
    IF preflight THEN RETURN after_row.authorization_digest; END IF;
    INSERT INTO authority_history (installation_id,operation_id,predecessor,successor,kind,
        actor_id,target_digest,change_digest,decision,outcome)
        VALUES (site,op,expected,after_row,'trust',actor,target,change_hash,'allow','committed');
    INSERT INTO device_trust VALUES (site,device,protocol,after_row.trust_revision,prior_pin,next_pin,endpoint,next_policy,op);
    INSERT INTO trust_evidence VALUES (site,after_row.trust_revision,op,approver,inventory_no,history,body,payload,wrapped);
    UPDATE authority_approvals SET consumed_at=clock_timestamp()
        WHERE installation_id=site AND operation_id=op AND approver_id=approver AND consumed_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'approval unavailable' USING ERRCODE='42501'; END IF;
    -- The one approved job, final audit event and successor share this transaction.
    PERFORM collection_step(expected,lease,holder,boot,root_id,version_no,op,actor,client,
        'replace_pin',target,idempotency,'completed',completion);
    PERFORM guard_mutation(expected,lease,'rsim_collector',holder,boot,1,root_id,version_no,holder,true);
    IF deadline<=clock_timestamp()+interval '2 seconds' THEN
        RAISE EXCEPTION 'approval expired' USING ERRCODE='42501';
    END IF;
    UPDATE installation SET authorization_revision=after_row.authorization_revision,
        authorization_digest=after_row.authorization_digest, trust_revision=after_row.trust_revision
        WHERE installation_id=site;
    RETURN after_row.authorization_digest;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO backup_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT a.service,a.procedures || CASE WHEN a.service='rsim_collector'
        THEN ARRAY['read_device_trust','change_device_trust']::name[] ELSE ARRAY[]::name[] END
    FROM backup_permissions() a
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    EXECUTE format('REVOKE ALL ON TABLE %I.trust_evidence FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'installation owner required' USING ERRCODE='42501'; END IF;
    CREATE TRIGGER backup_fence BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.trust_evidence
        FOR EACH STATEMENT EXECUTE FUNCTION check_backup_fence();
    ALTER FUNCTION read_device_trust SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION change_device_trust SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION read_device_trust,change_device_trust TO rsim_collector;
    PERFORM verify_runtime_grants();
END $$;
