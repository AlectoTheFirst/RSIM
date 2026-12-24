-- A writer epoch belongs to one login. A maintenance and a collector process
-- may share a signing recipient while their service and boot grants stay separate.
CREATE TABLE writer_tenure (
    installation_id bytea NOT NULL REFERENCES installation,
    writer_epoch bigint NOT NULL CHECK (writer_epoch>0),
    writer_id bytea NOT NULL CHECK (length(writer_id)=16),
    service name NOT NULL CHECK (service IN ('rsim_collector','rsim_rotation')),
    previous_key bytea,
    previous_version bigint,
    prior_graph bytea NOT NULL,
    operation_id bytea,
    PRIMARY KEY (installation_id,writer_epoch),
    FOREIGN KEY (installation_id,previous_key,previous_version) REFERENCES key_versions,
    FOREIGN KEY (installation_id,prior_graph) REFERENCES publications (installation_id,digest),
    FOREIGN KEY (installation_id,operation_id) REFERENCES authority_history,
    CHECK ((previous_key IS NULL)=(previous_version IS NULL))
);

CREATE FUNCTION bind_writer_role() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    state installation;
BEGIN
    IF NEW.service NOT IN ('rsim_collector','rsim_rotation') THEN RETURN NEW; END IF;
    SELECT * INTO STRICT state FROM installation WHERE installation_id=NEW.installation_id FOR UPDATE;
    IF NEW.writer_epoch<>state.writer_epoch OR NEW.instance_id<>state.writer_id THEN
        RAISE EXCEPTION 'wrong writer' USING ERRCODE='42501';
    END IF;
    -- The initial epoch is assigned to the collector. A separately provisioned
    -- maintenance writer must be the exclusive grantee after an epoch change.
    IF NOT EXISTS (SELECT FROM writer_tenure WHERE installation_id=NEW.installation_id
            AND writer_epoch=NEW.writer_epoch) THEN
        IF NEW.service='rsim_rotation' AND (EXISTS (SELECT FROM service_grants WHERE
              installation_id=NEW.installation_id AND service='rsim_collector'
              AND instance_id=NEW.instance_id AND NOT revoked)
            OR NOT EXISTS (SELECT FROM publications WHERE installation_id=NEW.installation_id
              AND digest=state.publication_digest AND writer_epoch<NEW.writer_epoch)) THEN
            RAISE EXCEPTION 'writer transfer required' USING ERRCODE='42501';
        END IF;
        INSERT INTO writer_tenure VALUES (NEW.installation_id,NEW.writer_epoch,NEW.instance_id,
            NEW.service,NULL,NULL,state.publication_digest,NULL);
    END IF;
    IF NOT EXISTS (SELECT FROM writer_tenure t WHERE t.installation_id=NEW.installation_id
        AND t.writer_epoch=NEW.writer_epoch AND t.writer_id=NEW.instance_id AND t.service=NEW.service) THEN
        RAISE EXCEPTION 'writer role unavailable' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER writer_role BEFORE INSERT ON service_leases FOR EACH ROW EXECUTE FUNCTION bind_writer_role();

CREATE FUNCTION transfer_writer(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, op bytea, destination bytea, next_key bytea,
    next_version bigint, approver bytea, evidence bytea, decision_id bytea, outcome_id bytea,
    preflight boolean) RETURNS bytea LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    target_role name := CASE session_user WHEN 'rsim_collector' THEN 'rsim_rotation'
        WHEN 'rsim_rotation' THEN 'rsim_collector' END;
    tenure writer_tenure;
    successor installation;
    change_hash bytea;
    target bytea;
    deadline timestamptz;
    approval_limit timestamptz;
    zero bytea := decode(repeat('00',16),'hex');
BEGIN
    PERFORM guard_mutation(expected,lease,session_user,holder,boot,1,root_id,version_no,holder,true);
    SELECT * INTO STRICT tenure FROM writer_tenure t WHERE t.installation_id=site
        AND t.writer_epoch=(expected).writer_epoch AND t.service=session_user AND t.writer_id=holder FOR SHARE;
    IF target_role IS NULL OR preflight IS NULL OR destination IS NULL OR destination=zero
        OR length(destination)<>16 OR approver IS NULL OR approver IN (holder,destination,zero)
        OR op IS NULL OR op=zero OR length(op)<>16
        OR decision_id IS NULL OR decision_id=zero OR length(decision_id)<>16
        OR outcome_id IS NULL OR outcome_id=zero OR length(outcome_id)<>16 OR outcome_id=decision_id
        OR evidence IS NULL OR length(evidence)<>32 OR evidence=zero||zero
        OR next_key IS NULL OR next_version IS NULL THEN
        RAISE EXCEPTION 'invalid transfer' USING ERRCODE='42501';
    END IF;
    SELECT least(g.expires_at,u.valid_until) INTO deadline FROM service_grants g
        JOIN key_versions k USING(installation_id,key_id,key_version,purpose)
        JOIN identity_versions u ON u.installation_id=g.installation_id AND u.subject_id=g.owner_id
        JOIN users a ON a.id=u.user_id
        WHERE g.installation_id=site AND g.service=target_role AND g.instance_id=destination
        AND g.purpose=1 AND g.key_id=next_key AND g.key_version=next_version AND NOT g.revoked
        AND k.status='active' AND k.recipient_id=destination AND k.escrow_receipt<>zero||zero
        AND u.enabled AND u.subject_id<>approver AND NOT a.disabled
        AND (u.validated_at IS NULL OR u.validated_at<=clock_timestamp())
        FOR SHARE OF g,k,u,a;
    IF deadline IS NULL OR deadline<=clock_timestamp()+interval '2 seconds' THEN
        RAISE EXCEPTION 'destination unavailable' USING ERRCODE='42501';
    END IF;
    IF target_role='rsim_collector' THEN
        IF tenure.previous_key IS NULL OR tenure.prior_graph=(expected).publication_digest OR
           NOT EXISTS (SELECT FROM publications p JOIN publications prior ON
               p.installation_id=prior.installation_id AND prior.digest=tenure.prior_graph
               WHERE p.installation_id=site AND p.digest=(expected).publication_digest
                 AND p.parent_digest=prior.digest AND p.registry_revision=prior.registry_revision+1
                 AND p.writer_epoch=(expected).writer_epoch AND p.cycle IS NOT DISTINCT FROM prior.cycle)
           OR EXISTS (SELECT FROM graph_pins p WHERE p.installation_id=site
               AND p.graph_digest<>(expected).publication_digest AND p.kind<>'backup')
           OR EXISTS (SELECT FROM graph_retention r WHERE r.installation_id=site
               AND r.graph_digest<>(expected).publication_digest
               AND (r.protected_hold OR r.retained_until>clock_timestamp()))
           OR EXISTS (SELECT FROM key_dependencies d WHERE d.installation_id=site
               AND d.key_id=tenure.previous_key AND d.key_version=tenure.previous_version
               AND d.kind IN ('graph','pin')) THEN
            RAISE EXCEPTION 'old dependencies remain' USING ERRCODE='42501';
        END IF;
    END IF;
    target := sha256('rsim.writer-target.v2'::bytea || decode('00','hex') || site || holder ||
        int8send((expected).writer_epoch) || (expected).publication_digest ||
        convert_to(target_role::text,'UTF8') || destination || root_id || int8send(version_no) ||
        next_key || int8send(next_version) || approver || evidence);
    change_hash := sha256('rsim.writer-change.v2'::bytea || decode('00','hex') || op ||
        target || decision_id || outcome_id || int8send((expected).authorization_revision) ||
        (expected).authorization_digest);
    SELECT least(p.expires_at,u.valid_until) INTO approval_limit
        FROM authority_approvals p JOIN identity_versions u
        ON u.installation_id=p.installation_id AND u.subject_id=p.approver_id
        JOIN users a ON a.id=u.user_id JOIN access_tiers t ON t.id=a.tier_id
        WHERE p.installation_id=site AND p.operation_id=op AND p.approver_id=approver
          AND p.change_digest=change_hash AND p.authorization_revision=(expected).authorization_revision
          AND p.issued_at<=clock_timestamp() AND p.consumed_at IS NULL
          AND u.enabled AND NOT a.disabled AND 'rsim.admin'=ANY(t.scopes)
          AND (u.validated_at IS NULL OR u.validated_at<=clock_timestamp())
          AND NOT EXISTS (SELECT FROM lease_guard l WHERE l.installation_id=site
             AND l.lease_id=lease AND l.owner_id=approver)
        FOR UPDATE OF p FOR SHARE OF u,a,t;
    IF approval_limit IS NULL OR approval_limit<=clock_timestamp()+interval '2 seconds' THEN
        RAISE EXCEPTION 'approval unavailable' USING ERRCODE='42501';
    END IF;
    successor := expected;
    successor.writer_id := destination;
    successor.writer_epoch := successor.writer_epoch+1;
    successor.authorization_revision := successor.authorization_revision+1;
    successor.authorization_digest := sha256('rsim.authority-chain.v2'::bytea || decode('00','hex') ||
        (expected).authorization_digest || int8send(successor.authorization_revision) || change_hash);
    IF preflight THEN RETURN successor.authorization_digest; END IF;
    PERFORM reserve_key_audit(site,op,decision_id,holder,NULL,target,170,1,'allow',0,1,1,version_no);
    INSERT INTO authority_history (installation_id,operation_id,predecessor,successor,kind,
        actor_id,target_digest,change_digest,decision,outcome)
        VALUES (site,op,expected,successor,'maintenance',holder,target,change_hash,'allow','committed');
    INSERT INTO writer_tenure VALUES (site,successor.writer_epoch,destination,target_role,
        root_id,version_no,(expected).publication_digest,op);
    UPDATE authority_approvals SET consumed_at=clock_timestamp()
        WHERE installation_id=site AND operation_id=op AND approver_id=approver AND consumed_at IS NULL;
    IF NOT FOUND THEN RAISE EXCEPTION 'approval unavailable' USING ERRCODE='42501'; END IF;
    PERFORM finish_once(site,op,outcome_id,'completed',0);
    PERFORM guard_mutation(expected,lease,session_user,holder,boot,1,root_id,version_no,holder,true);
    IF target_role='rsim_collector' AND (tenure.previous_key<>next_key OR tenure.previous_version<>next_version) THEN
        UPDATE service_grants SET revoked=true WHERE installation_id=site
            AND key_id=tenure.previous_key AND key_version=tenure.previous_version;
        UPDATE key_versions SET status='recovery_only' WHERE installation_id=site
            AND key_id=tenure.previous_key AND key_version=tenure.previous_version AND status='active';
        IF NOT FOUND THEN RAISE EXCEPTION 'source key changed' USING ERRCODE='42501'; END IF;
    END IF;
    IF least(approval_limit,deadline)<=clock_timestamp()+interval '2 seconds' THEN
        RAISE EXCEPTION 'transfer expired' USING ERRCODE='42501';
    END IF;
    UPDATE installation SET writer_id=destination,writer_epoch=successor.writer_epoch,
        authorization_revision=successor.authorization_revision,
        authorization_digest=successor.authorization_digest WHERE installation_id=site;
    RETURN successor.authorization_digest;
END $$;

-- A staged wrap is inert until its exact signed proposal commits. Keep
-- original wraps for retained sets. Each operation reads one bounded record.
CREATE TABLE trust_rotations (
    installation_id bytea NOT NULL,
    revision bigint NOT NULL,
    writer_epoch bigint NOT NULL CHECK (writer_epoch>0),
    graph bytea NOT NULL CHECK (length(graph)=32),
    parent_graph bytea NOT NULL,
    prior_digest bytea NOT NULL CHECK (length(prior_digest)=32),
    body_reference bytea NOT NULL CHECK (length(body_reference) BETWEEN 1 AND 512),
    wrapped_dek bytea NOT NULL CHECK (length(wrapped_dek)=198),
    issued_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    PRIMARY KEY (installation_id,writer_epoch,graph,revision),
    FOREIGN KEY (installation_id,revision) REFERENCES trust_evidence,
    FOREIGN KEY (installation_id,parent_graph) REFERENCES publications (installation_id,digest)
);

CREATE INDEX trust_rotation_history ON trust_rotations (installation_id,revision,writer_epoch DESC);

CREATE VIEW current_trust_evidence AS
    SELECT e.installation_id,e.revision,e.operation_id,e.ciphertext,
        coalesce(latest.body_reference,e.body_reference) AS body_reference,
        coalesce(latest.wrapped_dek,e.wrapped_dek) AS wrapped_dek
    FROM trust_evidence e LEFT JOIN LATERAL (
        SELECT r.body_reference,r.wrapped_dek FROM trust_rotations r
            JOIN publications p ON p.installation_id=r.installation_id AND p.digest=r.graph
                AND p.writer_epoch=r.writer_epoch AND p.parent_digest=r.parent_graph
        WHERE r.installation_id=e.installation_id AND r.revision=e.revision
        ORDER BY r.writer_epoch DESC LIMIT 1
    ) latest ON true;

ALTER FUNCTION read_device_trust RENAME TO read_device_trust_original;
ALTER FUNCTION read_device_trust_original SECURITY INVOKER;
CREATE FUNCTION read_device_trust(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, device bytea, protocol text,
    endpoint bytea, policy bytea)
    RETURNS TABLE (approved bytea, body bytea, payload bytea, wrapped bytea, pin_map bytea, live_version bigint)
    LANGUAGE plpgsql AS $$
DECLARE
    a record;
BEGIN
    SELECT * INTO STRICT a FROM read_device_trust_original(expected,lease,holder,boot,root_id,
        version_no,device,protocol,endpoint,policy);
    RETURN QUERY SELECT a.approved,e.body_reference,a.payload,e.wrapped_dek,a.pin_map,a.live_version
        FROM current_trust_evidence e WHERE e.installation_id=(expected).installation_id
            AND e.revision=(expected).trust_revision;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'approved identity unavailable' USING ERRCODE='42501';
    END IF;
END $$;

CREATE FUNCTION check_trust_rotation(site bytea, expected_count bigint, epoch bigint, parent bytea,
    proposal bytea) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF expected_count<>(SELECT count(*) FROM trust_rotations r JOIN current_trust_evidence e
         ON r.installation_id=e.installation_id AND r.revision=e.revision
        WHERE r.installation_id=site AND r.writer_epoch=epoch AND r.graph=proposal
          AND r.parent_graph=parent AND r.prior_digest=sha256(e.body_reference)
          AND r.issued_xid<>pg_current_xact_id()) THEN
        RAISE EXCEPTION 'incomplete trust migration' USING ERRCODE='42501';
    END IF;
END $$;

CREATE FUNCTION require_trust_rotation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF session_user='rsim_rotation' THEN
        PERFORM check_trust_rotation(NEW.installation_id,
            (SELECT trust_revision FROM installation WHERE installation_id=NEW.installation_id),
            NEW.writer_epoch,NEW.parent_digest,NEW.digest);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER maintenance_trust BEFORE INSERT ON publications FOR EACH ROW EXECUTE FUNCTION require_trust_rotation();

CREATE FUNCTION read_rotation_trust(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, revision_no bigint, proposal bytea)
    RETURNS TABLE (policy bytea, body bytea, payload bytea, wrapped bytea, staged bytea, staged_wrap bytea)
    LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_rotation',holder,boot,1,root_id,version_no,holder,true);
    IF revision_no=0 THEN
        PERFORM check_trust_rotation(site,(expected).trust_revision,(expected).writer_epoch,
            (expected).publication_digest,proposal);
        RETURN QUERY SELECT NULL::bytea,NULL::bytea,NULL::bytea,NULL::bytea,NULL::bytea,NULL::bytea;
    ELSE
        RETURN QUERY SELECT d.policy_digest,e.body_reference,e.ciphertext,e.wrapped_dek,r.body_reference,r.wrapped_dek
            FROM current_trust_evidence e JOIN device_trust d USING (installation_id,revision,operation_id)
            LEFT JOIN trust_rotations r ON r.installation_id=site AND r.revision=e.revision
                AND r.writer_epoch=(expected).writer_epoch AND r.graph=proposal
                AND r.parent_graph=(expected).publication_digest AND r.prior_digest=sha256(e.body_reference)
            WHERE e.installation_id=site AND e.revision=revision_no AND revision_no<=(expected).trust_revision;
    END IF;
    PERFORM guard_mutation(expected,lease,'rsim_rotation',holder,boot,1,root_id,version_no,holder,true);
END $$;

CREATE FUNCTION stage_rotation_trust(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, revision_no bigint, proposal bytea, prior bytea,
    body bytea, wrapped bytea) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_rotation',holder,boot,1,root_id,version_no,holder,true);
    INSERT INTO trust_rotations (installation_id,revision,writer_epoch,graph,parent_graph,prior_digest,
        body_reference,wrapped_dek)
        SELECT site,revision_no,(expected).writer_epoch,proposal,(expected).publication_digest,prior,body,wrapped
        FROM current_trust_evidence e WHERE e.installation_id=site AND e.revision=revision_no
          AND revision_no<=(expected).trust_revision AND proposal<>(expected).publication_digest
          AND sha256(e.body_reference)=prior AND length(wrapped)=198
          AND substring(wrapped FROM 1 FOR 54)=substring(e.wrapped_dek FROM 1 FOR 54)
          AND substring(wrapped FROM 95 FOR 32)=sha256(e.ciphertext)
          AND NOT EXISTS (SELECT FROM publications p WHERE p.installation_id=site AND p.digest=proposal);
    IF NOT FOUND THEN RAISE EXCEPTION 'unmatched trust wrap' USING ERRCODE='42501'; END IF;
    PERFORM guard_mutation(expected,lease,'rsim_rotation',holder,boot,1,root_id,version_no,holder,true);
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO pre_rotation_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE(service name,procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT a.service,a.procedures || CASE WHEN a.service IN ('rsim_collector','rsim_rotation')
        THEN ARRAY['transfer_writer']::name[] ELSE ARRAY[]::name[] END ||
        CASE WHEN a.service='rsim_rotation' THEN ARRAY['read_rotation_trust','stage_rotation_trust']::name[]
          ELSE ARRAY[]::name[] END FROM pre_rotation_permissions() a
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    EXECUTE format('REVOKE ALL ON TABLE %I.writer_tenure FROM PUBLIC',current_schema());
    EXECUTE format('REVOKE ALL ON TABLE %I.trust_rotations,%I.current_trust_evidence FROM PUBLIC',
        current_schema(),current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'installation owner required' USING ERRCODE='42501'; END IF;
    CREATE TRIGGER backup_fence BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.writer_tenure
        FOR EACH STATEMENT EXECUTE FUNCTION check_backup_fence();
    CREATE TRIGGER backup_fence BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.trust_rotations
        FOR EACH STATEMENT EXECUTE FUNCTION check_backup_fence();
    REVOKE EXECUTE ON FUNCTION read_device_trust_original FROM rsim_collector;
    ALTER FUNCTION check_trust_rotation SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION require_trust_rotation SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION read_device_trust SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION read_rotation_trust SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION stage_rotation_trust SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION read_rotation_trust,stage_rotation_trust TO rsim_rotation;
    GRANT EXECUTE ON FUNCTION read_device_trust TO rsim_collector;
    ALTER FUNCTION bind_writer_role SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION transfer_writer SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION transfer_writer TO rsim_collector,rsim_rotation;
    PERFORM verify_runtime_grants();
END $$;
