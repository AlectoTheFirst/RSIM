-- Workers receive one protected source at a time. No worker has a reader
-- key, application credential, or table privilege. Only the API sees the
-- owner-encrypted description and can consume an encrypted import.
ALTER TABLE workspace_objects ADD COLUMN poll_seconds integer NOT NULL DEFAULT 0
      CHECK (poll_seconds=0 OR poll_seconds BETWEEN 30 AND 86400),
    ADD COLUMN next_poll timestamptz, ADD COLUMN sealed_epoch bigint CHECK(sealed_epoch>0),
    ADD COLUMN git_key bytea CHECK(length(git_key)=32), ADD COLUMN git_version bigint,
    ADD COLUMN hook_key bytea CHECK(length(hook_key)=32), ADD COLUMN hook_version bigint,
    ADD COLUMN import_job bytea CHECK(length(import_job)=16),
    ADD COLUMN import_body bytea CHECK(length(import_body) BETWEEN 41 AND 8388648),
    ADD COLUMN import_version bigint NOT NULL DEFAULT 0 CHECK(import_version>=0);
ALTER TABLE service_jobs ADD COLUMN credential_binding bytea CHECK(length(credential_binding)=32),
    ADD COLUMN source_revision bigint CHECK(source_revision>0),
    ADD COLUMN started_at timestamptz, ADD COLUMN finished_at timestamptz;
CREATE INDEX source_work ON service_jobs (installation_id,integration_source,state);
CREATE INDEX credentials_for_work ON access_verifiers(installation_id,subject_id,sha256(verifier));

-- A generic workspace update must never bypass the witness or retain
-- authorization across a change to the destination or its credentials.
ALTER FUNCTION workspace_write RENAME TO private_workspace_write;
CREATE FUNCTION workspace_write(expected installation, lease bytea, holder bytea,
    boot bytea, key_id bytea, version_no bigint, token bytea, reservation bytea,
    mutation bytea, category text, object_key bytea, owner_key bytea,
    prior bigint, label bytea, envelope bytea, removing boolean)
RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
    IF category='git_source' THEN RETURN false; END IF;
    RETURN private_workspace_write(expected,lease,holder,boot,key_id,version_no,token,reservation,
        mutation,category,object_key,owner_key,prior,label,envelope,removing);
END $$;

CREATE FUNCTION approved_recipient(site bytea, holder name, purpose_no integer,
        recipient bytea, kid bytea, v bigint) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS(SELECT FROM key_versions k JOIN service_grants g USING(installation_id,key_id,key_version,purpose)
        WHERE k.installation_id=site AND k.key_id=kid AND k.key_version=v AND k.purpose=purpose_no
          AND g.service=holder AND g.instance_id=recipient AND k.recipient_id=recipient AND k.status='active'
          AND NOT g.revoked AND g.expires_at>statement_timestamp())
$$;

CREATE FUNCTION configure_source(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, token bytea, reservation bytea,
    mutation bytea, object_key bytea, prior bigint, label bytea, envelope bytea, removing boolean,
    endpoint bytea, seconds integer, git bytea, git_recipient bytea, git_id bytea, git_rev bigint,
    hook bytea, hook_recipient bytea, hook_id bytea, hook_rev bigint)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    p record;
BEGIN
    IF reservation IS NULL OR removing IS NULL OR operational_action(site,reservation)
        IS DISTINCT FROM (CASE WHEN removing THEN 1020 ELSE 1105 END) THEN RETURN false; END IF;
    SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,root_id,version_no,token,123,reservation);
    IF NOT removing AND (git IS NULL OR endpoint IS NULL OR seconds IS NULL OR
        NOT approved_recipient(site,'rsim_git',7,git_recipient,git_id,git_rev) OR
        (hook IS NOT NULL AND NOT approved_recipient(site,'rsim_webhook',8,hook_recipient,hook_id,hook_rev)))
        THEN RETURN false; END IF;
    IF NOT consume_approval(expected,lease,holder,boot,root_id,version_no,token,reservation)
       OR NOT private_workspace_write(expected,lease,holder,boot,root_id,version_no,token,reservation,mutation,
            'git_source',object_key,p.actor,prior,label,envelope,removing)
       THEN RETURN false; END IF;
    UPDATE workspace_objects SET endpoint_digest=endpoint, service_payload=git, callback_payload=hook,
        poll_seconds=seconds, next_poll=NULL, sealed_epoch=(expected).recovery_epoch,
        git_key=git_id,git_version=git_rev,hook_key=hook_id,hook_version=hook_rev,
        import_job=NULL,import_body=NULL,import_version=0
        WHERE installation_id=site AND object_id=object_key AND owner_id=p.actor AND revision=prior+1;
    IF NOT FOUND THEN RETURN false; END IF;
    UPDATE integration_approvals SET enabled=false WHERE installation_id=site AND object_id=object_key;
    UPDATE service_jobs SET state='quarantined',quarantine_reason=CASE WHEN state='in_flight' THEN 2 ELSE 1 END
        WHERE installation_id=site AND integration_source=object_key AND state IN ('queued','retry','claimed','in_flight');
    IF NOT removing THEN
        INSERT INTO key_dependencies VALUES(site,git_id,git_rev,'wrap',sha256(git)) ON CONFLICT DO NOTHING;
        IF hook IS NOT NULL THEN
            INSERT INTO key_dependencies VALUES(site,hook_id,hook_rev,'wrap',sha256(hook)) ON CONFLICT DO NOTHING;
        END IF;
    END IF;
    RETURN true;
END $$;

CREATE FUNCTION approved_source(expected installation, source_key bytea)
RETURNS SETOF workspace_objects LANGUAGE sql STABLE AS $$
    SELECT w.* FROM workspace_objects w JOIN integration_approvals a USING(installation_id,object_id)
    JOIN identity_versions u ON u.installation_id=w.installation_id AND u.subject_id=w.owner_id
    JOIN users owner ON owner.id=u.user_id CROSS JOIN LATERAL effective_rights(owner.id) rights
    WHERE w.installation_id=(expected).installation_id AND w.object_id=source_key AND w.kind='git_source'
        AND NOT w.retired AND w.sealed_epoch=(expected).recovery_epoch AND w.service_payload IS NOT NULL
        AND a.enabled AND a.source_epoch=w.sealed_epoch AND a.object_revision=w.revision
        AND a.endpoint_digest=w.endpoint_digest AND a.expires_at>statement_timestamp()+interval '2 seconds'
        AND u.enabled AND NOT owner.disabled AND workspace_scope(rights.scopes,'git_source',true)
        AND ((owner.auth_source='local' AND u.issuer_digest IS NULL AND (SELECT local_enabled FROM auth_settings WHERE id=1))
            OR (u.issuer_digest IS NOT NULL AND u.validated_at<=statement_timestamp()
            AND least(u.valid_until,owner.evidence_until)>statement_timestamp()+interval '2 seconds'
            AND u.valid_until IS NOT NULL AND owner.evidence_until IS NOT NULL))
$$;

CREATE FUNCTION source_imports(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, token bytea, reservation bytea)
RETURNS TABLE(source_id bytea, owner_key bytea, rev bigint, job bytea, version bigint, data bytea)
LANGUAGE plpgsql AS $$
DECLARE
    p record;
    size_bytes bigint:=0;
    count_rows integer:=0;
BEGIN
    IF reservation IS NULL THEN RAISE EXCEPTION 'authorization required' USING ERRCODE='42501'; END IF;
    SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,root_id,version_no,token,123,reservation);
    IF NOT workspace_scope(p.scopes,'git_source',false) THEN RETURN; END IF;
    FOR source_id,owner_key,rev,job,version,data IN
        SELECT w.object_id,w.owner_id,w.revision,w.import_job,w.import_version,w.import_body
        FROM workspace_objects w WHERE w.installation_id=(expected).installation_id AND w.kind='git_source'
        AND NOT w.retired AND w.import_body IS NOT NULL AND (w.owner_id=p.actor OR EXISTS(
            SELECT FROM workspace_rights g WHERE g.installation_id=w.installation_id AND g.object_id=w.object_id
            AND g.subject_id=p.actor AND g.approval_revision<=(expected).authorization_revision))
    LOOP
        size_bytes:=size_bytes+length(data);
        count_rows:=count_rows+1;
        IF size_bytes>33554432 OR count_rows>128 THEN RAISE EXCEPTION 'workspace limit' USING ERRCODE='54000'; END IF;
        RETURN NEXT;
    END LOOP;
END $$;

-- An explicit request ID is scoped to the caller and source epoch. A
-- redelivery may observe the same job, never replace its inputs or state.
CREATE FUNCTION ready_job(expected installation, work service_jobs, required text[])
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT coalesce(work.source_epoch=(expected).recovery_epoch
        AND work.approval_revision=(expected).authorization_revision
        AND work.expires_at>statement_timestamp()+interval '2 seconds'
        AND work.due_at<=statement_timestamp()
        AND EXISTS(SELECT FROM identity_versions u JOIN users a ON a.id=u.user_id
            CROSS JOIN LATERAL effective_rights(a.id) rights
            WHERE u.installation_id=(expected).installation_id AND u.subject_id=work.subject_id
            AND u.revision=work.subject_revision AND u.enabled AND NOT a.disabled
            AND rights.scopes @> required AND ((a.auth_source='local' AND u.issuer_digest IS NULL AND
                (SELECT local_enabled FROM auth_settings WHERE id=1)) OR (u.issuer_digest IS NOT NULL AND
                u.validated_at<=statement_timestamp() AND u.valid_until>statement_timestamp()+interval '2 seconds'
                AND a.evidence_until>statement_timestamp()+interval '2 seconds')))
        AND ((work.credential_binding IS NULL AND work.delegation_id IS NULL AND work.integration_source IS NOT NULL)
          OR EXISTS(SELECT FROM access_verifiers v
            CROSS JOIN LATERAL active_access(v.installation_id,v.verifier,statement_timestamp()) x
            WHERE v.installation_id=work.installation_id AND v.subject_id=work.subject_id
                AND sha256(v.verifier)=work.credential_binding AND x.scopes @> required
                AND x.until_at>statement_timestamp()+interval '2 seconds'
                AND (CASE WHEN x.kind='token' THEN x.handle END) IS NOT DISTINCT FROM work.delegation_id)),false)
$$;

CREATE FUNCTION enqueue_work(expected installation, lease bytea, holder bytea,
    boot bytea, root_id bytea, version_no bigint, token bytea, reservation bytea,
    mutation bytea, job bytea, idem bytea, target bytea, object_key bytea, prior bigint, payload bytea)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    p record;
    code integer:=operational_action(site,reservation);
    task text:=CASE code WHEN 1136 THEN 'git_poll' WHEN 1007 THEN 'collect' WHEN 1008 THEN 'collect'
        WHEN 1064 THEN 'site_import' WHEN 1118 THEN 'replace_pin' END;
    needed text[]:=CASE task WHEN 'git_poll' THEN ARRAY['rsim.whatif.read','rsim.whatif.write']
        WHEN 'site_import' THEN ARRAY['rsim.inventory.collect','rsim.inventory.write']
        WHEN 'replace_pin' THEN ARRAY['rsim.inventory.pins','rsim.inventory.write']
        ELSE ARRAY['rsim.inventory.collect'] END;
    rev bigint;
    work service_jobs;
BEGIN
    IF reservation IS NULL OR task IS NULL OR prior IS NULL OR job IS NULL OR idem IS NULL OR target IS NULL
        OR length(job)<>16 OR length(idem)<>32 OR length(target)<>32 THEN RETURN false; END IF;
    SELECT * INTO STRICT p FROM principal_check(expected,lease,holder,boot,root_id,version_no,token,123,reservation);
    IF p.remaining_us<=2000000 OR NOT p.scopes @> needed THEN RETURN false; END IF;
    PERFORM verify_business_mutation(expected,reservation,mutation,p.actor,p.delegation,126);
    SELECT * INTO work FROM service_jobs WHERE installation_id=site AND idempotency_key=idem;
    IF FOUND THEN RETURN work.job_id=job AND work.target_digest=target AND work.purpose=task AND work.subject_id=p.actor
        AND work.delegation_id IS NOT DISTINCT FROM p.delegation AND work.source_epoch=(expected).recovery_epoch
        AND work.integration_source IS NOT DISTINCT FROM object_key AND work.source_revision=prior
        AND work.state NOT IN ('failed','quarantined','unknown'); END IF;
    IF (SELECT count(*) FROM service_jobs WHERE installation_id=site AND subject_id=p.actor
        AND state IN ('queued','claimed','retry','in_flight'))>=64 THEN RETURN false; END IF;
    IF task='git_poll' THEN
        IF NOT EXISTS (SELECT FROM approved_source(expected,object_key) w WHERE w.revision=prior
            AND w.endpoint_digest=target AND w.owner_id=p.actor)
            OR payload IS NOT NULL THEN RETURN false; END IF;
    ELSE
        IF object_key IS NOT NULL OR payload IS NULL OR prior<1 OR NOT EXISTS(
            SELECT FROM inventory_version WHERE only_row AND version=prior AND owner_site=site)
            OR (task='replace_pin' AND NOT consume_approval(expected,lease,holder,boot,root_id,version_no,token,reservation))
            THEN RETURN false; END IF;
    END IF;
    SELECT revision INTO STRICT rev FROM identity_versions WHERE installation_id=site AND subject_id=p.actor AND enabled;
    INSERT INTO service_jobs(installation_id,job_id,subject_id,delegation_id,purpose,service,source_epoch,
        approval_revision,target_digest,idempotency_key,expires_at,state,integration_source,source_revision,
        sealed_request,subject_revision,credential_binding)
        VALUES(site,job,p.actor,p.delegation,task,CASE WHEN task='git_poll' THEN 'rsim_git' ELSE 'rsim_collector' END,
            (expected).recovery_epoch,(expected).authorization_revision,target,idem,
            statement_timestamp()+least(interval '10 minutes',p.remaining_us*interval '1 microsecond'),'queued',
            object_key,prior,payload,rev,sha256(token));
    RETURN true;
END $$;

-- Polls and signed events can only schedule an existing, separately authorized
-- read. The job carries neither a token nor a remote URL. Deduplication is on
-- the signed content, independent of the delivery header.
CREATE FUNCTION schedule_source(expected installation, source_row workspace_objects,
    job bytea, event_digest bytea) RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    idem bytea;
    n bigint;
BEGIN
    IF job IS NULL OR length(job)<>16 OR event_digest IS NULL OR length(event_digest)<>32
        OR source_row.installation_id IS DISTINCT FROM site THEN RETURN false; END IF;
    idem:=sha256(site || source_row.object_id || int8send(source_row.revision)
            || int8send((expected).recovery_epoch) || event_digest);
    IF EXISTS(SELECT FROM service_jobs WHERE installation_id=site AND idempotency_key=idem)
        OR (SELECT count(*) FROM service_jobs WHERE installation_id=site AND integration_source=source_row.object_id
        AND state IN ('queued','claimed','in_flight','retry'))>=8 THEN RETURN false; END IF;
    SELECT revision INTO STRICT n FROM identity_versions
        WHERE installation_id=site AND subject_id=source_row.owner_id AND enabled;
    INSERT INTO service_jobs(installation_id,job_id,subject_id,purpose,service,source_epoch,
        approval_revision,target_digest,idempotency_key,expires_at,state,integration_source,source_revision,subject_revision)
        VALUES(site,job,source_row.owner_id,CASE WHEN session_user='rsim_webhook' THEN 'webhook' ELSE 'git_poll' END,
            'rsim_git',(expected).recovery_epoch,(expected).authorization_revision,source_row.endpoint_digest,
            idem,statement_timestamp()+interval '10 minutes','queued',source_row.object_id,source_row.revision,n);
    RETURN true;
END $$;

CREATE FUNCTION hook_material(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, source_key bytea, attempt bytea, event bytea, body_hash bytea)
RETURNS TABLE(rev bigint, endpoint bytea, material bytea) LANGUAGE plpgsql AS $$
DECLARE
    w workspace_objects;
    site bytea:=(expected).installation_id;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_webhook',holder,boot,8,root_id,version_no,holder,false);
    SELECT * INTO w FROM approved_source(expected,source_key) s WHERE s.callback_payload IS NOT NULL
        AND s.hook_key=root_id AND s.hook_version=version_no;
    IF NOT FOUND THEN
        PERFORM reserve_key_audit(site,attempt,event,holder,NULL,body_hash,127,0,'deny',403,0,8,version_no);
        RETURN;
    END IF;
    PERFORM reserve_key_audit(site,attempt,event,w.owner_id,NULL,
        sha256(source_key || int8send(w.revision) || w.endpoint_digest || body_hash),127,1,'allow',0,1,8,version_no);
    RETURN QUERY SELECT w.revision,w.endpoint_digest,w.callback_payload;
END $$;

CREATE FUNCTION hook_result(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, source_key bytea, attempt bytea, event bytea,
    body_hash bytea, valid boolean, job bytea)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    w workspace_objects;
    site bytea:=(expected).installation_id;
    queued boolean:=false;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_webhook',holder,boot,8,root_id,version_no,holder,false);
    SELECT * INTO STRICT w FROM approved_source(expected,source_key) s WHERE s.callback_payload IS NOT NULL
        AND s.hook_key=root_id AND s.hook_version=version_no;
    IF NOT EXISTS (SELECT FROM audit_reservations a WHERE a.installation_id=site AND a.operation_id=attempt
            AND a.service=session_user AND a.remaining=1 AND a.actor_id=w.owner_id AND a.operation_code=127
            AND a.resource_digest=sha256(source_key || int8send(w.revision) || w.endpoint_digest || body_hash)
            AND a.issued_xid<>pg_current_xact_id() AND a.epoch=(expected).recovery_epoch
            AND a.authorization_revision=(expected).authorization_revision)
        THEN RAISE EXCEPTION 'missing callback receipt' USING ERRCODE='42501'; END IF;
    IF valid THEN queued:=schedule_source(expected,w,job,body_hash); END IF;
    PERFORM finish_once(site,attempt,event,CASE WHEN queued THEN 'completed' ELSE 'failed' END,
        CASE WHEN queued THEN 202 WHEN valid THEN 409 ELSE 403 END);
    RETURN queued;
END $$;

CREATE FUNCTION git_claim(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, poll_job bytea, event bytea)
RETURNS TABLE(job bytea, source_key bytea, rev bigint, endpoint bytea, material bytea,
    previous_job bytea, previous_version bigint, previous_body bytea) LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    w workspace_objects;
    j service_jobs;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_git',holder,boot,7,root_id,version_no,holder,false);
    -- A lost worker never causes a retry of the old intent. Keep that
    -- operation and its reservation for explicit reconciliation.
    UPDATE service_jobs x SET state=CASE WHEN x.state='in_flight' THEN 'unknown' ELSE 'quarantined' END,
        quarantine_reason=CASE WHEN x.state='in_flight' THEN NULL ELSE 1 END,finished_at=clock_timestamp()
        WHERE x.installation_id=site AND x.service=session_user AND x.state IN ('queued','claimed','in_flight','retry')
        AND (x.expires_at<=clock_timestamp()+interval '2 seconds' OR x.source_epoch<>(expected).recovery_epoch
          OR x.approval_revision<>(expected).authorization_revision OR (x.state IN ('claimed','in_flight')
           AND NOT EXISTS(SELECT FROM service_leases l WHERE l.installation_id=site AND l.lease_id=x.claim_lease
            AND l.instance_id=x.claim_instance AND l.boot_id=x.claim_boot AND l.expires_at>clock_timestamp())));
    SELECT s.* INTO w FROM workspace_objects t CROSS JOIN LATERAL approved_source(expected,t.object_id) s
        WHERE t.installation_id=site AND s.git_key=root_id AND s.git_version=version_no
          AND s.poll_seconds>0 AND (s.next_poll IS NULL OR s.next_poll<=statement_timestamp())
          AND NOT EXISTS(SELECT FROM service_jobs x WHERE x.installation_id=site AND x.integration_source=s.object_id
              AND x.state IN ('queued','claimed','in_flight','retry'))
        ORDER BY s.next_poll NULLS FIRST, s.object_id LIMIT 1;
    IF FOUND THEN
        IF schedule_source(expected,w,poll_job,sha256('poll'::bytea || timestamptz_send(coalesce(w.next_poll,w.changed_at)))) THEN
            UPDATE workspace_objects SET next_poll=clock_timestamp()+make_interval(secs=>w.poll_seconds)
                WHERE installation_id=site AND object_id=w.object_id;
        END IF;
    END IF;
    SELECT x.* INTO j FROM service_jobs x CROSS JOIN LATERAL approved_source(expected,x.integration_source) s
        WHERE x.installation_id=site AND x.service=session_user AND x.purpose IN ('git_poll','webhook')
          AND x.state='queued' AND s.git_key=root_id AND s.git_version=version_no
          AND x.subject_id=s.owner_id AND x.target_digest=s.endpoint_digest AND s.revision=x.source_revision
          AND ready_job(expected,x,ARRAY['rsim.whatif.read','rsim.whatif.write'])
          AND NOT EXISTS (SELECT FROM service_jobs busy WHERE busy.installation_id=site
              AND busy.integration_source=x.integration_source AND busy.state IN ('claimed','in_flight'))
        ORDER BY x.due_at,x.job_id LIMIT 1 FOR UPDATE OF x SKIP LOCKED;
    IF NOT FOUND THEN RETURN; END IF;
    SELECT * INTO STRICT w FROM approved_source(expected,j.integration_source);
    PERFORM reserve_key_audit(site,j.job_id,event,j.subject_id,j.delegation_id,j.target_digest,128,1,'allow',0,2,7,version_no);
    UPDATE service_jobs SET state='claimed',claim_instance=holder,claim_boot=boot,claim_lease=lease
        WHERE installation_id=site AND job_id=j.job_id;
    RETURN QUERY SELECT j.job_id,w.object_id,w.revision,w.endpoint_digest,w.service_payload,
        w.import_job,w.import_version,w.import_body;
END $$;

CREATE FUNCTION git_step(expected installation, lease bytea, holder bytea, boot bytea,
    root_id bytea, version_no bigint, job bytea, event bytea, step text, output bytea)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    j service_jobs;
    w workspace_objects;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_git',holder,boot,7,root_id,version_no,holder,false);
    SELECT x.* INTO STRICT j FROM service_jobs x WHERE x.installation_id=site AND x.job_id=job AND x.service=session_user
        AND x.claim_instance=holder AND x.claim_boot=boot AND x.claim_lease=lease AND x.purpose IN ('git_poll','webhook')
        AND x.state=CASE WHEN step='intent' THEN 'claimed' ELSE 'in_flight' END FOR UPDATE;
    IF step IS NULL OR step NOT IN ('intent','check','completed','failed','unknown')
       OR (step='completed')<>(output IS NOT NULL)
       OR NOT ready_job(expected,j,ARRAY['rsim.whatif.read','rsim.whatif.write']) THEN RETURN false; END IF;
    SELECT * INTO STRICT w FROM approved_source(expected,j.integration_source) s WHERE s.owner_id=j.subject_id
        AND s.endpoint_digest=j.target_digest AND s.revision=j.source_revision AND s.git_key=root_id
        AND s.git_version=version_no;
    IF step='check' THEN RETURN true; END IF;
    PERFORM finish_once(site,job,event,step,0);
    IF step='completed' THEN
        UPDATE workspace_objects SET import_job=job,import_version=import_version+1,import_body=output
            WHERE installation_id=site AND object_id=w.object_id AND revision=w.revision;
        IF NOT FOUND THEN RAISE EXCEPTION 'source changed' USING ERRCODE='42501'; END IF;
    END IF;
    UPDATE service_jobs SET state=CASE WHEN step='intent' THEN 'in_flight' ELSE step END,
        started_at=coalesce(started_at,clock_timestamp()),
        finished_at=CASE WHEN step<>'intent' THEN clock_timestamp() END
        WHERE installation_id=site AND job_id=job;
    PERFORM guard_mutation(expected,lease,'rsim_git',holder,boot,7,root_id,version_no,holder,false);
    RETURN true;
END $$;

CREATE FUNCTION check_source_epoch() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.enabled AND NOT EXISTS (SELECT FROM workspace_objects w JOIN installation i USING(installation_id)
        WHERE w.installation_id=NEW.installation_id AND w.object_id=NEW.object_id
        AND w.kind='git_source' AND NOT w.retired AND w.sealed_epoch=i.recovery_epoch
        AND w.sealed_epoch=NEW.source_epoch AND w.endpoint_digest=NEW.endpoint_digest
        AND w.revision=NEW.object_revision AND w.service_payload IS NOT NULL)
        THEN RAISE EXCEPTION 'new source credentials required' USING ERRCODE='42501'; END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER require_new_source_keys BEFORE INSERT OR UPDATE ON integration_approvals
    FOR EACH ROW EXECUTE FUNCTION check_source_epoch();

ALTER FUNCTION runtime_permissions() RENAME TO pre_dispatch_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_api' THEN ARRAY['configure_source','source_imports','enqueue_work']::name[]
        WHEN 'rsim_git' THEN ARRAY['git_claim','git_step']::name[]
        WHEN 'rsim_webhook' THEN ARRAY['hook_material','hook_result']::name[]
        ELSE ARRAY[]::name[] END FROM pre_dispatch_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    REVOKE ALL ON FUNCTION private_workspace_write FROM rsim_api;
    ALTER FUNCTION workspace_write SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION workspace_write TO rsim_api;
    ALTER FUNCTION configure_source SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION source_imports SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION enqueue_work SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION configure_source,source_imports,enqueue_work TO rsim_api;
    ALTER FUNCTION git_claim SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION git_step SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION git_claim,git_step TO rsim_git;
    ALTER FUNCTION hook_material SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION hook_result SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION hook_material,hook_result TO rsim_webhook;
    PERFORM verify_runtime_grants();
END $$;
