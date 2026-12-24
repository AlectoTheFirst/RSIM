-- An owner-approved job is useful only at the identity, policy, trust and
-- installation revision at which it was approved. Restored queues lack a live epoch.
CREATE TABLE collection_approvals (
    installation_id bytea NOT NULL,
    job_id bytea NOT NULL,
    subject_id bytea NOT NULL,
    subject_revision bigint NOT NULL CHECK (subject_revision > 0),
    trust_revision bigint NOT NULL CHECK (trust_revision >= 0),
    policy_version bigint NOT NULL CHECK (policy_version > 0),
    approved_digest bytea NOT NULL CHECK (length(approved_digest) = 32),
    claimant bytea CHECK (length(claimant) = 16),
    boot bytea CHECK (length(boot) = 16),
    lease_id bytea CHECK (length(lease_id) = 16),
    PRIMARY KEY (installation_id, job_id),
    FOREIGN KEY (installation_id, job_id) REFERENCES service_jobs,
    FOREIGN KEY (installation_id, subject_id) REFERENCES identity_versions,
    CHECK ((claimant IS NULL) = (boot IS NULL) AND (boot IS NULL) = (lease_id IS NULL))
);

CREATE FUNCTION collection_step(expected installation, lease bytea, holder bytea,
    boot_id bytea, root_id bytea, version_no bigint, job bytea, actor bytea,
    client bytea, task text, target bytea, idempotency bytea, step text, event bytea)
    RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    current_job service_jobs;
    approved collection_approvals;
    deadline timestamptz;
    pos bigint;
    required text;
    code integer;
BEGIN
    PERFORM guard_mutation(expected, lease, 'rsim_collector', holder, boot_id,
        1, root_id, version_no, holder, true);
    SELECT * INTO STRICT current_job FROM service_jobs
        WHERE installation_id = site AND job_id = job FOR UPDATE;
    SELECT * INTO STRICT approved FROM collection_approvals
        WHERE installation_id = site AND job_id = job FOR UPDATE;
    code := CASE task WHEN 'collect' THEN 10 WHEN 'schedule' THEN 11
        WHEN 'replace_pin' THEN 12 WHEN 'site_import' THEN 13 ELSE NULL END;
    required := CASE step WHEN 'claimed' THEN 'queued' WHEN 'in_flight' THEN 'claimed'
        WHEN 'completed' THEN 'in_flight' WHEN 'unknown' THEN 'in_flight'
        WHEN 'failed' THEN 'in_flight' ELSE NULL END;
    IF required IS NULL OR code IS NULL OR current_job.state <> required
        OR current_job.service <> session_user OR current_job.purpose <> task
        OR current_job.source_epoch <> (expected).recovery_epoch
        OR current_job.approval_revision <> (expected).authorization_revision
        OR current_job.target_digest IS DISTINCT FROM target
        OR current_job.idempotency_key IS DISTINCT FROM idempotency
        OR current_job.subject_id IS DISTINCT FROM actor
        OR current_job.delegation_id IS DISTINCT FROM client
        OR approved.subject_id IS DISTINCT FROM actor
        OR approved.trust_revision <> (expected).trust_revision
        OR approved.policy_version <> (expected).policy_version
        OR approved.approved_digest IS DISTINCT FROM sha256(site || job || actor ||
            coalesce(client,decode(repeat('00',16),'hex')) || int4send(code) || target || idempotency ||
            int8send(current_job.source_epoch) || int8send(current_job.approval_revision))
        OR (step = 'claimed' AND approved.claimant IS NOT NULL)
        OR (step <> 'claimed' AND (approved.claimant IS DISTINCT FROM holder
            OR approved.boot IS DISTINCT FROM boot_id OR approved.lease_id IS DISTINCT FROM lease)) THEN
        RAISE EXCEPTION 'collection job unavailable' USING ERRCODE = '42501';
    END IF;
    SELECT l.expires_at INTO deadline FROM service_leases l
        JOIN identity_versions u ON u.installation_id = l.installation_id AND u.subject_id = actor
        JOIN users account ON account.id = u.user_id
        WHERE l.installation_id = site AND l.lease_id = lease
          AND u.enabled AND NOT account.disabled AND u.revision = approved.subject_revision
          AND (u.validated_at IS NULL OR u.validated_at <= clock_timestamp())
          AND (u.valid_until IS NULL OR u.valid_until >= l.expires_at)
          AND current_job.expires_at >= l.expires_at FOR SHARE OF l,u,account;
    IF deadline IS NULL THEN
        RAISE EXCEPTION 'collection approval expired' USING ERRCODE = '42501';
    END IF;
    IF step = 'claimed' THEN
        pos := reserve_key_audit(site, job, event, actor, client, target, code, 1, 'allow', 0, 2, 1, version_no);
        UPDATE collection_approvals SET claimant = holder, boot = boot_id, lease_id = lease
            WHERE installation_id = site AND job_id = job;
    ELSE
        pos := finish_once(site, job, event, CASE WHEN step = 'in_flight' THEN 'intent' ELSE step END, 0);
    END IF;
    UPDATE service_jobs SET state = step WHERE installation_id = site AND job_id = job;
    PERFORM guard_mutation(expected, lease, 'rsim_collector', holder, boot_id,
        1, root_id, version_no, holder, true);
    RETURN pos;
END $$;

ALTER FUNCTION runtime_permissions() RENAME TO installation_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT a.service, a.procedures || CASE WHEN a.service = 'rsim_collector'
        THEN ARRAY['collection_step']::name[] ELSE ARRAY[]::name[] END
    FROM installation_permissions() a
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC', current_schema());
    EXECUTE format('REVOKE ALL ON TABLE %I.collection_approvals FROM PUBLIC', current_schema());
    IF current_schema() <> 'public' THEN RETURN; END IF;
    IF current_user <> 'rsim_owner' THEN
        RAISE EXCEPTION 'installation owner required' USING ERRCODE = '42501';
    END IF;
    ALTER FUNCTION collection_step SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION collection_step TO rsim_collector;
    PERFORM verify_runtime_grants();
END $$;
