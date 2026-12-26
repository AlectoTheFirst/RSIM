-- The verified installation, inventory revision, active trust policy and
-- publication are all part of a collection request. The active collector
-- later resolves the authorized selection to the transport digest.
ALTER TABLE service_jobs ADD COLUMN request_digest bytea CHECK(length(request_digest)=32),
    ADD COLUMN parent_digest bytea CHECK(length(parent_digest)=32),
    ADD COLUMN request_trust bigint CHECK(request_trust>=0),
    ADD COLUMN authorized_target bytea CHECK(length(authorized_target)=32);
ALTER TABLE inventory_version ADD COLUMN schedule_owner bytea CHECK(length(schedule_owner)=16),
    ADD COLUMN schedule_epoch bigint, ADD COLUMN schedule_until timestamptz,
    ADD COLUMN schedule_revision bigint, ADD COLUMN schedule_identity bigint, ADD COLUMN schedule_trust bigint,
    ADD COLUMN interval_seconds integer CHECK(interval_seconds BETWEEN 10 AND 86400),
    ADD COLUMN next_cycle timestamptz;

CREATE FUNCTION bind_dispatch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF session_user='rsim_api' AND NEW.service='rsim_collector' THEN
        SELECT publication_digest,trust_revision INTO STRICT NEW.parent_digest,NEW.request_trust
            FROM installation WHERE installation_id=NEW.installation_id;
        NEW.request_digest:=NEW.target_digest;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER bind_dispatch BEFORE INSERT ON service_jobs FOR EACH ROW EXECUTE FUNCTION bind_dispatch();

-- Control operations use a fresh, owner-witnessed administration exchange.
-- Pin changes additionally require a different active pins administrator.
CREATE FUNCTION collector_control(expected installation,actor bytea,spec jsonb,applied boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    approved bytea;
    subject_rev bigint;
    live installation;
    j service_jobs;
BEGIN
    IF spec->>'operation'='schedule' THEN
        SELECT u.revision INTO STRICT subject_rev FROM identity_versions u
            CROSS JOIN LATERAL effective_rights(u.user_id) rights
            WHERE u.installation_id=site AND u.subject_id=actor AND u.enabled AND 'rsim.inventory.collect'=ANY(rights.scopes);
        IF (spec->>'enabled')::boolean THEN
            IF NOT EXISTS (SELECT FROM device_trust d WHERE d.installation_id=site
                AND d.revision=(expected).trust_revision AND d.policy_digest=decode(spec->>'policy','hex'))
                OR to_timestamp((spec->>'expires')::bigint) NOT BETWEEN clock_timestamp() AND clock_timestamp()+interval '90 days'
                THEN RAISE EXCEPTION 'schedule unavailable' USING ERRCODE='42501'; END IF;
        END IF;
        IF applied THEN RETURN; END IF;
        UPDATE inventory_version SET schedule_owner=actor,schedule_epoch=(expected).recovery_epoch,
            schedule_revision=version,schedule_identity=subject_rev,schedule_trust=(expected).trust_revision,
            schedule_until=CASE WHEN (spec->>'enabled')::boolean THEN to_timestamp((spec->>'expires')::bigint) END,
            interval_seconds=(spec->>'interval_seconds')::integer,next_cycle=clock_timestamp()
            WHERE only_row AND owner_site=site AND version=(spec->>'version')::bigint;
        IF NOT FOUND THEN RAISE EXCEPTION 'inventory changed' USING ERRCODE='42501'; END IF;
        UPDATE service_jobs SET state='quarantined',quarantine_reason=CASE WHEN state='in_flight' THEN 2 ELSE 1 END
            WHERE installation_id=site AND purpose='schedule' AND state IN ('queued','claimed','retry','in_flight');
    ELSIF spec->>'operation'='confirm_pin' THEN
        approved:=decode(spec->>'target','hex');
        SELECT * INTO STRICT j FROM service_jobs WHERE installation_id=site AND job_id=decode(spec->>'job','hex')
            AND state='queued' AND source_epoch=(expected).recovery_epoch AND request_trust=(expected).trust_revision
            AND parent_digest=(expected).publication_digest AND subject_id<>actor AND delegation_id IS NULL
            AND service='rsim_collector' AND purpose='replace_pin' AND authorized_target IS NULL
            AND request_digest=decode(spec->>'request','hex') AND expires_at>clock_timestamp()+interval '2 seconds'
            FOR UPDATE;
        IF NOT EXISTS(SELECT FROM identity_versions u JOIN users a ON a.id=u.user_id JOIN access_tiers t ON t.id=a.tier_id
            WHERE u.installation_id=site AND u.subject_id=actor AND u.enabled AND NOT a.disabled
              AND 'rsim.inventory.pins'=ANY(t.scopes))
            THEN RAISE EXCEPTION 'pin approval unavailable' USING ERRCODE='42501'; END IF;
        IF NOT applied THEN RETURN; END IF;
        SELECT * INTO STRICT live FROM installation WHERE installation_id=site;
        INSERT INTO authority_approvals(installation_id,operation_id,approver_id,change_digest,authorization_revision,
            issued_at,expires_at) VALUES(site,j.job_id,actor,sha256('rsim.trust-change.v2'::bytea || decode('00','hex')
            || site || j.job_id || j.subject_id || decode(repeat('00',16),'hex') || approved || j.idempotency_key
            || int8send(live.authorization_revision) || live.authorization_digest),live.authorization_revision,
            statement_timestamp(),least(j.expires_at,statement_timestamp()+interval '5 minutes'));
        UPDATE service_jobs SET approval_revision=live.authorization_revision,authorized_target=approved
            WHERE installation_id=site AND job_id=j.job_id;
    ELSE RAISE EXCEPTION 'unknown control' USING ERRCODE='42501';
    END IF;
END $$;

CREATE FUNCTION eligible_dispatch(expected installation,work service_jobs) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    needed text[];
BEGIN
    IF work.service<>'rsim_collector' OR work.source_epoch<>(expected).recovery_epoch OR
        work.approval_revision<>(expected).authorization_revision OR work.parent_digest IS DISTINCT FROM (expected).publication_digest
        OR work.request_trust IS DISTINCT FROM (expected).trust_revision OR work.expires_at<=statement_timestamp()+interval '2 seconds'
        OR NOT EXISTS(SELECT FROM inventory_version WHERE only_row AND owner_site=work.installation_id AND version=work.source_revision)
        THEN RETURN false; END IF;
    IF work.purpose='schedule' THEN
        RETURN EXISTS (SELECT FROM inventory_version v JOIN identity_versions u ON u.subject_id=v.schedule_owner
            AND u.installation_id=v.owner_site JOIN users a ON a.id=u.user_id CROSS JOIN LATERAL effective_rights(u.user_id) r
            WHERE v.only_row AND v.schedule_owner=work.subject_id AND v.schedule_epoch=work.source_epoch
            AND v.schedule_revision=v.version AND v.schedule_identity=u.revision AND work.subject_revision=u.revision
            AND v.schedule_trust=work.request_trust AND v.schedule_until>statement_timestamp()+interval '2 seconds'
            AND u.enabled AND NOT a.disabled AND 'rsim.inventory.collect'=ANY(r.scopes)
            AND ((a.auth_source='local' AND (SELECT local_enabled FROM auth_settings WHERE id=1)) OR
                (u.validated_at<=statement_timestamp() AND u.valid_until>statement_timestamp()+interval '2 seconds'
                 AND a.evidence_until>statement_timestamp()+interval '2 seconds')));
    END IF;
    needed:=CASE work.purpose WHEN 'collect' THEN ARRAY['rsim.inventory.collect']
        WHEN 'site_import' THEN ARRAY['rsim.inventory.collect','rsim.inventory.write']
        WHEN 'replace_pin' THEN ARRAY['rsim.inventory.write','rsim.inventory.pins'] END;
    RETURN needed IS NOT NULL AND work.credential_binding IS NOT NULL AND ready_job(expected,work,needed)
        AND (work.purpose<>'replace_pin' OR (work.authorized_target IS NOT NULL AND EXISTS(
            SELECT FROM authority_approvals a WHERE a.installation_id=work.installation_id AND a.operation_id=work.job_id
            AND a.authorization_revision=work.approval_revision AND a.consumed_at IS NULL
            AND a.expires_at>statement_timestamp()+interval '2 seconds')));
END $$;


CREATE FUNCTION pending_collection(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, scheduled_job bytea)
RETURNS TABLE(job bytea,actor bytea,client bytea,task text,idem bytea,revision bigint,
    request_key bytea,payload bytea,device bytea,transport text,endpoint bytea,policy bytea,approved bytea)
LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    v inventory_version;
    dedup bytea;
    intent bytea;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_collector',holder,boot,1,root_id,version_no,holder,true);
    UPDATE service_jobs x SET state=CASE WHEN x.state='in_flight' THEN 'unknown' ELSE 'quarantined' END,
      quarantine_reason=CASE WHEN x.state='in_flight' THEN NULL ELSE 1 END,finished_at=clock_timestamp()
      WHERE x.installation_id=site AND x.service=session_user AND x.request_digest IS NOT NULL
        AND x.state IN ('queued','claimed','retry','in_flight') AND (x.expires_at<=clock_timestamp()+interval '2 seconds'
        OR x.source_epoch<>(expected).recovery_epoch OR x.parent_digest<>(expected).publication_digest
        OR x.request_trust<>(expected).trust_revision
        OR x.source_revision<>(SELECT version FROM inventory_version WHERE only_row)
        OR (x.approval_revision<>(expected).authorization_revision AND NOT (x.purpose='replace_pin' AND x.authorized_target IS NULL))
        OR (x.state IN ('claimed','in_flight') AND NOT EXISTS(SELECT FROM collection_approvals a JOIN service_leases l
            USING(installation_id,lease_id) WHERE a.installation_id=site AND a.job_id=x.job_id AND l.expires_at>clock_timestamp())));
    SELECT * INTO v FROM inventory_version WHERE only_row AND owner_site=site AND schedule_epoch=(expected).recovery_epoch
        AND schedule_until>statement_timestamp()+interval '65 seconds' AND schedule_revision=version
        AND schedule_trust=(expected).trust_revision AND next_cycle<=statement_timestamp() FOR UPDATE;
    IF FOUND AND NOT EXISTS(SELECT FROM service_jobs x WHERE x.installation_id=site AND x.service=session_user
        AND x.state IN ('queued','claimed','in_flight') AND x.purpose='schedule') THEN
        dedup:=sha256(site || int8send(v.schedule_epoch) || int8send(v.version) || timestamptz_send(v.next_cycle));
        intent:=sha256(dedup || (expected).publication_digest || int8send(v.schedule_trust));
        INSERT INTO service_jobs(installation_id,job_id,subject_id,purpose,service,source_epoch,approval_revision,
            target_digest,idempotency_key,expires_at,state,subject_revision,source_revision,request_digest,parent_digest,request_trust)
            VALUES(site,scheduled_job,v.schedule_owner,'schedule',session_user,v.schedule_epoch,(expected).authorization_revision,
                intent,dedup,least(v.schedule_until,statement_timestamp()+interval '5 minutes'),'queued',v.schedule_identity,
                v.version,intent,(expected).publication_digest,v.schedule_trust) ON CONFLICT DO NOTHING;
        UPDATE inventory_version SET next_cycle=clock_timestamp()+make_interval(secs=>v.interval_seconds) WHERE only_row;
    END IF;
    RETURN QUERY SELECT x.job_id,x.subject_id,x.delegation_id,x.purpose,x.idempotency_key,x.source_revision,
        x.request_digest,x.sealed_request,d.device_id,d.transport,d.endpoint_digest,d.policy_digest,x.authorized_target
        FROM service_jobs x LEFT JOIN device_trust d ON d.installation_id=x.installation_id AND d.revision=x.request_trust
        WHERE x.installation_id=site AND x.service=session_user AND x.state='queued' AND x.request_digest IS NOT NULL
          AND eligible_dispatch(expected,x) AND x.due_at<=statement_timestamp()
        ORDER BY x.due_at,x.job_id LIMIT 1;
END $$;

CREATE FUNCTION prepare_collection(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, job bytea, original bytea, target bytea) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    j service_jobs;
    code integer;
    approved bytea;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_collector',holder,boot,1,root_id,version_no,holder,true);
    SELECT * INTO STRICT j FROM service_jobs WHERE installation_id=site AND job_id=job AND state='queued'
        AND request_digest=original AND service=session_user FOR UPDATE;
    code:=CASE j.purpose WHEN 'collect' THEN 10 WHEN 'schedule' THEN 11 WHEN 'replace_pin' THEN 12 WHEN 'site_import' THEN 13 END;
    IF code IS NULL OR target IS NULL OR NOT eligible_dispatch(expected,j)
       OR (code=12 AND j.authorized_target IS DISTINCT FROM target)
       OR (code=13 AND original IS DISTINCT FROM target) THEN RETURN false; END IF;
    approved:=sha256(site||job||j.subject_id||coalesce(j.delegation_id,decode(repeat('00',16),'hex'))
        ||int4send(code)||target||j.idempotency_key||int8send(j.source_epoch)||int8send(j.approval_revision));
    INSERT INTO collection_approvals(installation_id,job_id,subject_id,subject_revision,trust_revision,policy_version,approved_digest)
        VALUES(site,job,j.subject_id,j.subject_revision,j.request_trust,(expected).policy_version,approved)
        ON CONFLICT DO NOTHING;
    IF NOT EXISTS(SELECT FROM collection_approvals a WHERE a.installation_id=site AND a.job_id=job
        AND a.claimant IS NULL AND a.approved_digest=approved) THEN RETURN false; END IF;
    UPDATE service_jobs SET target_digest=target WHERE installation_id=site AND job_id=job;
    RETURN true;
END $$;

CREATE FUNCTION verify_collection_step() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE current_row installation;
BEGIN
    IF OLD.request_digest IS NOT NULL AND NEW.service='rsim_collector' AND NEW.state<>OLD.state
        AND NEW.state IN ('claimed','in_flight','completed') THEN
        SELECT * INTO STRICT current_row FROM installation WHERE installation_id=NEW.installation_id;
        IF NOT eligible_dispatch(current_row,NEW) THEN RAISE EXCEPTION 'stale collection' USING ERRCODE='42501'; END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER verify_collection_step BEFORE UPDATE ON service_jobs FOR EACH ROW EXECUTE FUNCTION verify_collection_step();

CREATE FUNCTION install_sites(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, job bytea, event bytea, value bytea)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    j service_jobs;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_collector',holder,boot,1,root_id,version_no,holder,true);
    SELECT * INTO STRICT j FROM service_jobs WHERE installation_id=site AND job_id=job AND state='in_flight'
        AND purpose='site_import' AND service=session_user FOR UPDATE;
    PERFORM collection_step(expected,lease,holder,boot,root_id,version_no,job,j.subject_id,j.delegation_id,j.purpose,
        j.target_digest,j.idempotency_key,'completed',event);
    IF value IS NOT NULL THEN
        UPDATE inventory_version SET sealed=value,version=version+1,recorded=clock_timestamp()
            WHERE only_row AND owner_site=site AND version=j.source_revision;
        IF NOT FOUND THEN RAISE EXCEPTION 'stale inventory' USING ERRCODE='42501'; END IF;
    END IF;
    RETURN true;
END $$;

-- The directory exposes stable subject and credential handles. Never return
-- an external assertion, group history, step-up material or a verifier.
CREATE FUNCTION directory_page(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, token bytea, reservation bytea,
    page_start integer, page_size integer)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    p record;
    code integer:=operational_action(site,reservation);
    answer jsonb;
BEGIN
    IF code IS NULL OR reservation IS NULL OR page_start NOT BETWEEN 0 AND 1000000
        OR page_size NOT BETWEEN 1 AND 200 OR page_start IS NULL OR page_size IS NULL
        THEN RAISE EXCEPTION 'directory unavailable' USING ERRCODE='42501'; END IF;
    SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,root_id,version_no,token,123,reservation);
    IF (CASE WHEN code=1089 THEN p.delegation IS NULL AND 'rsim.tokens.own'=ANY(p.scopes)
        WHEN code=1084 THEN 'rsim.inventory.read'=ANY(p.scopes)
        ELSE 'rsim.admin'=ANY(p.scopes) END) IS NOT TRUE THEN
        RAISE EXCEPTION 'directory unavailable' USING ERRCODE='42501'; END IF;
    CASE
    WHEN code=1039 THEN
        SELECT jsonb_build_object('local_enabled',a.local_enabled,'sso_token_max_days',a.sso_token_max_days,
            'enterprise',i.enterprise,'origin',i.web_origin) INTO STRICT answer
            FROM auth_settings a CROSS JOIN installation_policy i WHERE a.id=1 AND i.installation_id=site;
    WHEN code=1091 THEN
        SELECT jsonb_agg(r) INTO answer FROM (SELECT encode(u.subject_id,'hex') subject,a.name,a.auth_source,
            t.name tier,a.manage_own_api_keys,(u.enabled AND NOT a.disabled) enabled,u.revision,u.valid_until,
            (SELECT count(*) FROM authenticators f WHERE f.installation_id=site AND f.subject_id=u.subject_id
                AND NOT f.revoked AND f.kind='webauthn') factors
            FROM users a JOIN identity_versions u ON u.user_id=a.id LEFT JOIN access_tiers t ON t.id=a.tier_id
            WHERE u.installation_id=site ORDER BY a.name LIMIT page_size OFFSET page_start) r;
    WHEN code=1088 THEN
        SELECT jsonb_agg(r) INTO answer FROM (SELECT name,built_in,scopes,allowed_tables,default_own_tokens
            FROM access_tiers WHERE name<>'pilot-approver' ORDER BY name LIMIT page_size OFFSET page_start) r;
    WHEN code=1076 THEN
        SELECT jsonb_agg(r) INTO answer FROM (SELECT s.slug provider,g.external_group,t.name tier,
            g.enabled,g.manage_own_api_keys FROM group_mappings g JOIN access_tiers t ON t.id=g.tier_id
            JOIN sso_providers s ON s.id=g.provider_id ORDER BY g.id LIMIT page_size OFFSET page_start) r;
    WHEN code=1085 THEN
        SELECT jsonb_agg(r) INTO answer FROM (SELECT slug,display_name,protocol,enabled,policy_revision,
            policy->>'issuer' issuer,policy->>'propagation_seconds' propagation_seconds
            FROM sso_providers ORDER BY slug LIMIT page_size OFFSET page_start) r;
    WHEN code IN (1066,1089) THEN
        SELECT jsonb_agg(r) INTO answer FROM (SELECT encode(v.handle,'hex') handle,encode(v.subject_id,'hex') subject,
            v.label,v.issued_at,v.expires_at,v.last_used_at,v.issued_scopes scopes,v.allowed_tables
            FROM access_verifiers v WHERE v.installation_id=site AND v.kind='token'
            AND (code=1066 OR v.subject_id=p.actor) AND v.expires_at>statement_timestamp()
            ORDER BY v.issued_at DESC,v.handle LIMIT page_size OFFSET page_start) r;
    WHEN code=1068 THEN
        SELECT jsonb_agg(r) INTO answer FROM (SELECT e.recorded_at,e.position,e.stream,e.kind,e.reason_code,
            a.operation_code,encode(a.actor_id,'hex') subject,encode(a.delegation_id,'hex') delegation,
            encode(a.operation_id,'hex') operation FROM audit_events e JOIN audit_reservations a
            USING(installation_id,operation_id) WHERE e.installation_id=site AND a.operation_code BETWEEN 20 AND 49
            ORDER BY e.recorded_at DESC,e.stream,e.position LIMIT page_size OFFSET page_start) r;
    WHEN code=1084 THEN
        SELECT jsonb_agg(r) INTO answer FROM (SELECT DISTINCT ON (t.device_id) encode(t.device_id,'hex') device,
            t.revision,encode(t.endpoint_digest,'hex') endpoint,encode(t.approved_pin,'hex') fingerprint
            FROM device_trust t WHERE t.installation_id=site AND t.transport='ssh'
              AND t.revision<=(expected).trust_revision ORDER BY t.device_id,t.revision DESC
              LIMIT page_size OFFSET page_start) r;
    ELSE RAISE EXCEPTION 'directory unavailable' USING ERRCODE='42501';
    END CASE;
    PERFORM guard_mutation(expected,lease,'rsim_api',holder,boot,1,root_id,version_no,holder,false);
    RETURN coalesce(answer,'[]')::text;
END $$;

-- Removing access preserves stable subjects, draft custody and audit history.
CREATE FUNCTION administer_directory(site bytea,actor bytea,spec jsonb) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    op text:=spec->>'operation';
    who bytea;
    target bigint;
    prior jsonb:=controlled_rights(site,actor);
    local_now boolean;
    days integer;
BEGIN
    CASE op
    WHEN 'disable_user' THEN
        who:=decode(spec->>'subject','hex');
        UPDATE identity_versions SET enabled=false WHERE installation_id=site AND subject_id=who AND subject_id<>actor
            RETURNING user_id INTO STRICT target;
        UPDATE users SET disabled=true WHERE id=target;
        PERFORM invalidate_subject(site,who);
    WHEN 'retire_tier' THEN
        DELETE FROM access_tiers WHERE name=spec->>'name' AND NOT built_in AND name<>'pilot-approver';
        IF NOT FOUND THEN RAISE EXCEPTION 'tier unavailable' USING ERRCODE='42501'; END IF;
    WHEN 'retire_provider' THEN
        UPDATE sso_providers SET enabled=false, policy_revision=policy_revision+1,
            policy=jsonb_set(policy,'{enabled}','false') WHERE slug=spec->>'provider' RETURNING id INTO STRICT target;
        UPDATE group_mappings SET enabled=false WHERE provider_id=target;
        FOR who IN SELECT i.subject_id FROM identity_versions i JOIN users a ON a.id=i.user_id
            WHERE i.installation_id=site AND a.provider_id=target LOOP
            PERFORM invalidate_subject(site,who);
            UPDATE identity_versions SET enabled=false,validated_at=NULL,valid_until=NULL
                WHERE installation_id=site AND subject_id=who;
        END LOOP;
    WHEN 'retire_mapping' THEN
        SELECT id INTO STRICT target FROM sso_providers WHERE slug=spec->>'provider';
        DELETE FROM group_mappings WHERE provider_id=target AND external_group=spec->>'group'
            AND tier_id=(SELECT id FROM access_tiers WHERE name=spec->>'tier');
        IF NOT FOUND THEN RAISE EXCEPTION 'mapping unavailable' USING ERRCODE='42501'; END IF;
        FOR who IN SELECT i.subject_id FROM identity_versions i JOIN users a ON i.user_id=a.id
            WHERE i.installation_id=site AND a.provider_id=target AND spec->>'group'=ANY(a.sso_groups) LOOP
            PERFORM invalidate_subject(site,who);
        END LOOP;
    WHEN 'revoke_delegation' THEN
        DELETE FROM access_verifiers WHERE installation_id=site AND kind='token'
            AND subject_id=decode(spec->>'subject','hex') AND handle=decode(spec->>'handle','hex');
        IF NOT FOUND THEN RAISE EXCEPTION 'token unavailable' USING ERRCODE='42501'; END IF;
    WHEN 'settings' THEN
        local_now:=(spec->>'local_enabled')::boolean;
        days:=(spec->>'sso_token_max_days')::integer;
        IF local_now IS NULL OR days IS NULL OR days NOT BETWEEN 1 AND 90 OR (NOT local_now AND NOT EXISTS(
            SELECT FROM users a JOIN sso_providers s ON a.provider_id=s.id AND s.enabled
            JOIN identity_versions i ON i.user_id=a.id CROSS JOIN LATERAL effective_rights(a.id) g
            WHERE i.installation_id=site AND i.enabled AND NOT a.disabled AND i.valid_until>clock_timestamp()
              AND a.evidence_until>clock_timestamp() AND 'rsim.admin'=ANY(g.scopes)))
            THEN RAISE EXCEPTION 'no alternate administrator' USING ERRCODE='42501'; END IF;
        UPDATE auth_settings SET local_enabled=local_now,sso_token_max_days=days WHERE id=1;
        DELETE FROM access_verifiers v USING identity_versions i,users a WHERE
            v.installation_id=site AND i.installation_id=site AND i.subject_id=v.subject_id AND i.user_id=a.id
              AND ((a.auth_source='local' AND NOT local_now) OR
                (a.auth_source<>'local' AND v.kind='token' AND v.expires_at>v.issued_at+make_interval(days=>days)));
    ELSE RAISE EXCEPTION 'unknown administration' USING ERRCODE='42501';
    END CASE;
    IF EXISTS (SELECT FROM jsonb_each(controlled_rights(site,actor)) AS x(k,v) WHERE NOT (prior ? k)
           OR NOT ((prior->k->'scopes') @> (v->'scopes'))
           OR (prior->k->'tables'<>'null' AND NOT ((prior->k->'tables') @> (v->'tables')))) THEN
        RAISE EXCEPTION 'privilege change refused' USING ERRCODE='42501';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION apply_access(expected installation, op bytea, actor bytea, code integer, request_digest bytea,
    session_hash bytea, data jsonb, change_hash bytea, outcome_event bytea, preview boolean)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    spec jsonb:=data->'intent';
    token_hash bytea:=decode(data->>'verifier','hex');
    factor bytea:=decode(data->>'factor','hex');
    new_key jsonb:=data->'registration';
    issued timestamptz:=clock_timestamp();
    profile installation_policy;
    principal record;
    current_scopes text[];
    current_tables text[];
    uid bigint;
    account_source text;
    rev bigint;
    started timestamptz;
    days integer;
    requested text[];
    table_filter text[];
BEGIN
    PERFORM identity_lock(expected);
    DELETE FROM identity_attempts WHERE installation_id=site AND attempt_id=op AND purpose=code AND accepted
      AND revision=(expected).authorization_revision AND operation_digest=request_digest
      AND presented IS NOT DISTINCT FROM session_hash AND subject_id=actor AND consumed
      AND stamp BETWEEN issued-interval '298 seconds' AND issued RETURNING stamp INTO started;
    IF NOT FOUND OR preview IS NULL OR (expected).lifecycle NOT IN ('empty','serving')
      OR EXISTS(SELECT FROM authority_history WHERE installation_id=site AND operation_id=op)
    THEN RAISE EXCEPTION 'expired or consumed' USING ERRCODE='42501'; END IF;
    SELECT * INTO STRICT profile FROM installation_policy WHERE installation_id=site;
    SELECT i.revision,a.id,a.auth_source,g.scopes,g.allowed_tables
      INTO STRICT rev,uid,account_source,current_scopes,current_tables
      FROM identity_versions i JOIN users a ON a.id=i.user_id CROSS JOIN LATERAL effective_rights(a.id) g
      WHERE i.installation_id=site AND i.subject_id=actor AND i.enabled AND NOT a.disabled
      FOR UPDATE OF i,a;
    IF code<>31 THEN
        SELECT * INTO STRICT principal FROM active_access(site,session_hash,issued);
        IF principal.kind<>'session' OR principal.actor<>actor OR principal.until_at<=issued+interval '2 seconds'
          OR (code NOT IN (32,33,35,36,42) AND NOT ('rsim.admin'=ANY(principal.scopes))) THEN
            RAISE EXCEPTION 'session unavailable' USING ERRCODE='42501';
        END IF;
        current_scopes:=principal.scopes;
        current_tables:=principal.tables;
    END IF;
    IF (code IN (32,33,34,37,38,39,40,41,43,44,45,46) AND
         profile.owner_key IS DISTINCT FROM decode(data->>'approved_by','hex'))
       OR (profile.web_origin IS NOT NULL AND profile.web_origin IS DISTINCT FROM data->>'origin')
       OR ((profile.enterprise AND 'rsim.admin'=ANY(current_scopes) OR (account_source<>'local' AND code<>32)
             OR (code<>31 AND EXISTS (SELECT FROM authenticators WHERE installation_id=site
              AND subject_id=actor AND kind='webauthn' AND NOT revoked))) AND factor IS NULL)
    THEN RAISE EXCEPTION 'fresh approval required' USING ERRCODE='42501'; END IF;
    IF factor IS NOT NULL THEN
        UPDATE authenticators SET verifier=convert_to((data->'advanced')::text,'UTF8')
            WHERE installation_id=site AND subject_id=actor AND factor_id=factor AND kind='webauthn'
              AND NOT revoked AND convert_from(verifier,'UTF8')::jsonb=data->'previous';
        IF NOT FOUND THEN RAISE EXCEPTION 'factor changed' USING ERRCODE='42501'; END IF;
    END IF;
    IF code=31 THEN
        IF account_source<>'local' OR NOT (SELECT local_enabled FROM auth_settings WHERE id=1) OR
          NOT EXISTS (SELECT FROM users WHERE id=uid AND name=spec->>'account'
            AND sha256(convert_to(password_hash,'UTF8'))=decode(data->>'password_version','hex'))
        THEN RAISE EXCEPTION 'account changed' USING ERRCODE='42501'; END IF;
        UPDATE users SET password_hash=data->>'password_phc' WHERE id=uid;
        UPDATE authenticators SET verifier=convert_to(data->>'password_phc','UTF8')
            WHERE installation_id=site AND subject_id=actor AND kind='password' AND NOT revoked;
        IF NOT FOUND THEN RAISE EXCEPTION 'password unavailable' USING ERRCODE='42501'; END IF;
        DELETE FROM access_verifiers WHERE installation_id=site AND subject_id=actor AND kind='session';
        INSERT INTO access_verifiers(installation_id,subject_id,revision,verifier,kind,issued_at,expires_at,
            last_used_at,issued_scopes,allowed_tables,handle,login_factor)
          VALUES(site,actor,rev,token_hash,'session',issued,issued+interval '168 hours',issued,
            current_scopes,current_tables,op,factor);
    ELSIF code=32 THEN
        IF (SELECT count(*) FROM authenticators WHERE installation_id=site AND subject_id=actor AND kind='webauthn'
            AND NOT revoked)>=8 THEN RAISE EXCEPTION 'factor limit' USING ERRCODE='42501'; END IF;
        UPDATE installation_policy SET web_origin=data->>'origin' WHERE installation_id=site;
        INSERT INTO authenticators(installation_id,subject_id,factor_id,kind,verifier,revision,device_hash,credential_hash)
          VALUES(site,actor,op,'webauthn',convert_to(new_key::text,'UTF8'),rev,
              sha256(convert_to((new_key->'public_key')::text,'UTF8')),sha256(convert_to(new_key->>'id','UTF8')));
        DELETE FROM access_verifiers WHERE installation_id=site AND subject_id=actor;
    ELSIF code=33 THEN
        UPDATE authenticators SET revoked=true WHERE installation_id=site AND subject_id=actor AND kind='webauthn'
            AND factor_id=decode(spec->>'handle','hex') AND NOT revoked;
        IF NOT FOUND THEN RAISE EXCEPTION 'factor unavailable' USING ERRCODE='42501'; END IF;
        PERFORM invalidate_subject(site,actor);
    ELSIF code=34 THEN
        UPDATE installation_policy SET enterprise=true WHERE installation_id=site
            AND web_origin=data->>'origin' AND NOT enterprise;
        IF NOT FOUND OR factor IS NULL THEN RAISE EXCEPTION 'activation refused' USING ERRCODE='42501'; END IF;
        DELETE FROM access_verifiers WHERE installation_id=site;
    ELSIF code=35 THEN
        days:=(spec->>'days')::integer;
        requested:=ARRAY(SELECT jsonb_array_elements_text(spec->'scopes'));
        table_filter:=ARRAY(SELECT jsonb_array_elements_text(spec->'tables'));
        IF NOT ('rsim.tokens.own'=ANY(current_scopes)) OR days NOT BETWEEN 1 AND 90
           OR (account_source<>'local' AND days>(SELECT sso_token_max_days FROM auth_settings WHERE id=1))
           OR NOT requested <@ current_scopes OR (current_tables IS NOT NULL AND NOT table_filter <@ current_tables)
           OR (SELECT count(*) FROM access_verifiers WHERE installation_id=site AND subject_id=actor
                AND kind='token' AND expires_at>issued)>=64
        THEN RAISE EXCEPTION 'token unavailable' USING ERRCODE='42501'; END IF;
        INSERT INTO access_verifiers(installation_id,subject_id,revision,verifier,kind,issued_at,expires_at,
            last_used_at,issued_scopes,allowed_tables,handle,label)
          VALUES(site,actor,rev,token_hash,'token',issued,issued+make_interval(hours=>days*24),
            issued,requested,table_filter,op,spec->>'name');
    ELSIF code=36 THEN
        DELETE FROM access_verifiers WHERE installation_id=site AND subject_id=actor AND kind='token'
            AND handle=decode(spec->>'handle','hex');
        IF NOT FOUND THEN RAISE EXCEPTION 'token unavailable' USING ERRCODE='42501'; END IF;
    ELSIF code BETWEEN 37 AND 39 THEN
        PERFORM change_membership(site,actor,op,code,data);
    ELSIF code=40 THEN
        PERFORM set_federation(site,spec->'provider',(expected).authorization_revision+1,data->>'origin');
    ELSIF code=41 THEN
        IF spec->>'operation' IN ('schedule','confirm_pin') THEN
            PERFORM collector_control(expected,actor,spec,false);
        ELSE
            PERFORM administer_directory(site,actor,spec);
        END IF;
    ELSIF code=44 AND spec->>'operation'='approve' THEN
        IF (spec->>'target') IS NULL OR (spec->>'target')!~'^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'invalid target' USING ERRCODE='42501';
        END IF;
        INSERT INTO identity_attempts(installation_id,attempt_id,purpose,source_digest,account_digest,
            accepted,stamp,operation_digest,subject_id,presented,revision,consumed,release_target)
        VALUES(site,op,44,request_digest,sha256(actor),true,started,request_digest,actor,session_hash,
            (expected).authorization_revision+1,true,decode(spec->>'target','hex'));
    ELSIF code=45 AND spec->>'operation'='share' THEN
        IF NOT EXISTS(SELECT FROM workspace_objects w JOIN identity_versions u ON u.installation_id=w.installation_id
              AND u.subject_id=decode(spec->>'subject','hex') AND u.enabled AND u.subject_id<>actor
            WHERE w.installation_id=site AND w.object_id=decode(spec->>'object','hex') AND w.owner_id=actor
              AND w.kind IN ('scenario','suite','saved_query') AND NOT w.retired
              AND w.revision=(spec->>'revision')::bigint
              AND workspace_scope(current_scopes,w.kind,true) FOR SHARE OF w,u)
        THEN RAISE EXCEPTION 'not shareable' USING ERRCODE='42501'; END IF;
        IF (spec->>'enabled')::boolean THEN
            INSERT INTO workspace_rights VALUES(site,decode(spec->>'object','hex'),decode(spec->>'subject','hex'),
                (spec->>'write')::boolean,(expected).authorization_revision+1)
              ON CONFLICT(installation_id,object_id,subject_id) DO UPDATE SET
                 can_write=EXCLUDED.can_write,approval_revision=EXCLUDED.approval_revision;
        ELSE
            DELETE FROM workspace_rights g WHERE g.installation_id=site AND g.object_id=decode(spec->>'object','hex')
                AND g.subject_id=decode(spec->>'subject','hex');
        END IF;
    ELSIF code=46 AND spec->>'operation'='integration' THEN
        IF NOT EXISTS (SELECT FROM workspace_objects w WHERE w.installation_id=site AND w.owner_id=actor
            AND w.object_id=decode(spec->>'object','hex') AND w.kind='git_source' AND NOT w.retired
            AND w.revision=(spec->>'revision')::bigint AND w.endpoint_digest=decode(spec->>'target','hex')
            AND workspace_scope(current_scopes,w.kind,true) FOR UPDATE)
            OR to_timestamp((spec->>'expires')::bigint) NOT BETWEEN issued AND issued+interval '90 days'
        THEN RAISE EXCEPTION 'integration refused' USING ERRCODE='42501'; END IF;
    ELSIF code=42 AND 'rsim.twin.config'=ANY(current_scopes) THEN
        INSERT INTO identity_attempts(installation_id,attempt_id,purpose,source_digest,account_digest,
            accepted,stamp,operation_digest,subject_id,presented,revision,consumed,release_target)
        VALUES(site,op,42,request_digest,sha256(actor),true,started,request_digest,actor,session_hash,
            (expected).authorization_revision+1,true,decode(spec->>'target','hex'));
    ELSIF code=43 THEN
        PERFORM set_service(site,actor,spec);
    ELSE
        RAISE EXCEPTION 'unknown operation' USING ERRCODE='42501';
    END IF;
    IF NOT protected_admins(site) THEN RAISE EXCEPTION 'custody requirement' USING ERRCODE='42501'; END IF;
    IF preview THEN RAISE EXCEPTION 'validated' USING ERRCODE='P3801'; END IF;
    PERFORM record_identity(expected,op,actor,code,change_hash,outcome_event);
    IF code=41 AND spec->>'operation'='confirm_pin' THEN
        PERFORM collector_control(expected,actor,spec,true);
    END IF;
    IF code=46 THEN
        INSERT INTO integration_approvals(installation_id,object_id,operation_id,source_epoch,endpoint_digest,expires_at,enabled,object_revision)
        VALUES(site,decode(spec->>'object','hex'),op,(expected).recovery_epoch,decode(spec->>'target','hex'),
            to_timestamp((spec->>'expires')::bigint),(spec->>'enabled')::boolean,(spec->>'revision')::bigint)
        ON CONFLICT(installation_id,object_id) DO UPDATE SET operation_id=op,
            source_epoch=EXCLUDED.source_epoch,endpoint_digest=EXCLUDED.endpoint_digest,
            expires_at=EXCLUDED.expires_at,enabled=EXCLUDED.enabled,object_revision=EXCLUDED.object_revision;
        UPDATE service_jobs SET state='quarantined',quarantine_reason=CASE WHEN state='in_flight' THEN 2 ELSE 46 END
            WHERE installation_id=site AND integration_source=decode(spec->>'object','hex')
            AND state IN ('queued','claimed','retry','in_flight');
    END IF;
END $$;

DO $$
BEGIN
    IF current_schema()='public' THEN
        ALTER FUNCTION apply_access SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    END IF;
END $$;

-- Reclamation has no plaintext output. It is an atomic local action
-- under the live API lease and cannot run in an isolated restoration.
CREATE FUNCTION expire_drafts(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, op bytea, decision bytea, outcome bytea)
RETURNS integer LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    items bytea[];
    actor bytea;
    n integer;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_api',holder,boot,1,root_id,version_no,holder,false);
    items:=ARRAY(SELECT object_id FROM workspace_objects WHERE installation_id=site AND kind='draft'
        AND NOT retired AND expires_at<=statement_timestamp() ORDER BY expires_at,object_id LIMIT 128 FOR UPDATE SKIP LOCKED);
    IF cardinality(items)=0 THEN RETURN 0; END IF;
    SELECT owner_id INTO STRICT actor FROM service_grants WHERE installation_id=site AND instance_id=holder
        AND service=session_user AND purpose=1 AND key_id=root_id AND key_version=version_no AND NOT revoked;
    PERFORM reserve_key_audit(site,op,decision,actor,NULL,sha256(array_send(items)),129,1,'allow',0,1,1,version_no);
    UPDATE workspace_objects SET retired=true,sealed=NULL,private_name=NULL WHERE installation_id=site
        AND object_id=ANY(items) AND kind='draft' AND NOT retired AND expires_at<=statement_timestamp();
    GET DIAGNOSTICS n=ROW_COUNT;
    IF n<>cardinality(items) THEN RAISE EXCEPTION 'collection changed' USING ERRCODE='42501'; END IF;
    PERFORM finish_once(site,op,outcome,'completed',n);
    PERFORM guard_mutation(expected,lease,'rsim_api',holder,boot,1,root_id,version_no,holder,false);
    RETURN n;
END $$;
ALTER FUNCTION runtime_permissions() RENAME TO pre_directory_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_api' THEN ARRAY['directory_page','expire_drafts']::name[]
        WHEN 'rsim_collector' THEN ARRAY['pending_collection','prepare_collection','install_sites']::name[]
        ELSE ARRAY[]::name[] END FROM pre_directory_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION directory_page SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION expire_drafts SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION directory_page,expire_drafts TO rsim_api;
    ALTER FUNCTION pending_collection SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION prepare_collection SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION install_sites SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION pending_collection,prepare_collection,install_sites TO rsim_collector;
    PERFORM verify_runtime_grants();
END $$;
