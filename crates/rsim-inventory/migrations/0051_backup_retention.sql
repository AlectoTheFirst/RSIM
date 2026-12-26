-- A backup pin belongs to its exact export. Keep the original marker, holder
-- and id after closing it. No archive or recovery key is deleted here.
ALTER TABLE backup_exports
    ADD COLUMN retired_pin bytea CHECK (length(retired_pin)=16),
    ADD COLUMN released_at timestamptz,
    ADD COLUMN released_by bytea CHECK (length(released_by)=16),
    ADD COLUMN disposition bytea CHECK (length(disposition)=32),
    ALTER COLUMN pin_id DROP NOT NULL,
    ADD CHECK ((pin_id IS NOT NULL AND num_nonnulls(retired_pin,released_at,released_by,disposition)=0)
        OR (pin_id IS NULL AND num_nonnulls(retired_pin,released_at,released_by,disposition)=4));
ALTER TABLE backup_sets
    ADD COLUMN hold_until timestamptz,
    ADD COLUMN hold_evidence bytea CHECK (length(hold_evidence)=32),
    ADD CHECK ((hold_until IS NULL)=(hold_evidence IS NULL));

-- Revocation also removes the lease rows. Wait out the longest possible
-- issued lease before accepting a release, even if a holder was paused.
ALTER TABLE service_grants ADD COLUMN revoked_at timestamptz;
UPDATE service_grants SET revoked_at=clock_timestamp()
    WHERE revoked;
CREATE FUNCTION stamp_service_fence() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.revoked_at:=clock_timestamp();
    RETURN NEW;
END $$;
CREATE TRIGGER service_revocation BEFORE UPDATE OF revoked ON service_grants
    FOR EACH ROW WHEN (NEW.revoked AND NOT OLD.revoked)
    EXECUTE FUNCTION stamp_service_fence();

-- All dates here are UTC. A replacement must itself have a matching drill
-- and still be the subject of a retained, pinned export.
CREATE FUNCTION check_backup_successor(site bytea, prior_seq bigint, issued timestamptz,
    next_seq bigint, proof bytea, observed timestamptz) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    verified_at timestamptz;
    replacement timestamptz;
    stamp timestamp:=issued AT TIME ZONE 'UTC';
    today timestamp:=observed AT TIME ZONE 'UTC';
BEGIN
    SELECT r.reviewed_at INTO STRICT verified_at
        FROM backup_reviews r JOIN backup_sets s USING(installation_id,set_sequence)
        JOIN backup_exports e USING(installation_id,set_sequence)
        WHERE s.installation_id=site AND s.set_sequence=prior_seq AND r.decision='restore_verified'
          AND r.marker_digest=e.marker_digest AND r.envelope_digest=s.envelope_digest
          AND r.receipt_digest=s.receipt_digest AND r.evidence_digest=s.restore_proof AND r.drill_id IS NOT NULL;
    SELECT m.cut_at INTO STRICT replacement FROM backup_sets s
        JOIN backup_exports e USING(installation_id,set_sequence)
        JOIN recovery_markers m USING(installation_id,set_sequence)
        JOIN backup_reviews r USING(installation_id,set_sequence)
        JOIN graph_pins p ON p.installation_id=e.installation_id AND p.pin_id=e.pin_id
        WHERE s.installation_id=site AND s.set_sequence=next_seq AND next_seq>prior_seq
          AND s.state='restore_verified' AND s.restore_proof=proof
          AND r.decision='restore_verified' AND r.evidence_digest=proof AND r.drill_id IS NOT NULL
          AND r.marker_digest=e.marker_digest AND r.envelope_digest=s.envelope_digest
          AND r.receipt_digest=s.receipt_digest AND r.reviewed_at BETWEEN m.cut_at AND observed
          AND p.kind='backup' AND p.service='rsim_backup' AND p.holder_id=e.holder_id
          AND p.graph_digest=m.graph_digest AND m.cut_at>issued FOR SHARE OF s,e,p;
    -- Keep every verified cut for 48 hours after verification. Preserve the
    -- last eligible cut of each day for 30 days and month for 12 months.
    IF verified_at<issued OR verified_at>observed-interval '48 hours'
       OR (stamp>=today-interval '30 days'
           AND date_trunc('day',stamp)<>date_trunc('day',replacement AT TIME ZONE 'UTC'))
       OR (stamp>=today-interval '12 months'
           AND date_trunc('month',stamp)<>date_trunc('month',replacement AT TIME ZONE 'UTC'))
    THEN RAISE EXCEPTION 'backup retention active' USING ERRCODE='42501'; END IF;
END $$;

-- Invoked under the installation lock in both preview and commit. The
-- administrator and the independent owner approve exactly this intent.
CREATE FUNCTION control_backup_pin(site bytea, actor bytea, spec jsonb) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    action text:=spec->>'operation';
    seq bigint:=(spec->>'sequence')::bigint;
    digest bytea:=decode(spec->>'marker','hex');
    proof bytea:=decode(spec->>'evidence','hex');
    holder bytea:=decode(spec->>'holder','hex');
    pin bytea:=decode(spec->>'pin','hex');
    requested timestamptz:=to_timestamp((spec->>'until')::bigint);
    observed timestamptz:=clock_timestamp();
    graph bytea;
    chosen record;
BEGIN
    PERFORM FROM installation WHERE installation_id=site AND lifecycle IN ('serving','empty') FOR UPDATE;
    IF NOT FOUND OR actor IS NULL OR length(actor)<>16 OR proof IS NULL OR length(proof)<>32
        OR proof=decode(repeat('00',32),'hex') THEN
        RAISE EXCEPTION 'invalid backup control' USING ERRCODE='42501';
    END IF;
    IF action='abandon_backup_pin' THEN
        graph:=decode(spec->>'graph','hex');
        IF EXISTS(SELECT FROM backup_exports x WHERE x.installation_id=site
            AND (x.pin_id=pin OR x.retired_pin=pin)) THEN
            RAISE EXCEPTION 'pin attached to a cut' USING ERRCODE='42501';
        END IF;
    ELSE
        SELECT b.state,b.restore_proof,b.hold_until,e.holder_id,e.pin_id,m.cut_at,m.graph_digest,
               b.envelope_digest,b.receipt_digest
          INTO STRICT chosen FROM backup_sets b JOIN backup_exports e USING(installation_id,set_sequence)
          JOIN recovery_markers m USING(installation_id,set_sequence)
          WHERE b.installation_id=site AND b.set_sequence=seq AND e.marker_digest=digest
            AND b.state<>'expired' AND e.pin_id IS NOT NULL FOR UPDATE OF b,e;
        IF action='review_backup' THEN
            IF chosen.envelope_digest IS NULL OR chosen.receipt_digest IS NULL
               OR chosen.envelope_digest IS DISTINCT FROM decode(spec->>'envelope','hex')
               OR chosen.receipt_digest IS DISTINCT FROM decode(spec->>'receipt','hex')
               OR NOT ((chosen.state='copied' AND spec->>'decision'='integrity_checked')
                   OR (chosen.state='integrity_checked' AND spec->>'decision'='restore_verified')
                   OR (chosen.state IN ('copied','integrity_checked','restore_verified')
                       AND spec->>'decision'='quarantined'))
            THEN RAISE EXCEPTION 'invalid review' USING ERRCODE='42501'; END IF;
            INSERT INTO backup_reviews(installation_id,set_sequence,operation_id,decision,marker_digest,
                envelope_digest,receipt_digest,evidence_digest,drill_id)
              VALUES(site,seq,decode(spec->>'review_operation','hex'),spec->>'decision',digest,
                chosen.envelope_digest,chosen.receipt_digest,proof,decode(spec->>'drill','hex'));
            UPDATE backup_sets SET state=spec->>'decision',
                restore_proof=CASE WHEN spec->>'decision'='restore_verified' THEN proof ELSE restore_proof END
                WHERE installation_id=site AND set_sequence=seq;
            RETURN;
        END IF;
        IF action='hold_backup' THEN
            IF requested IS NULL OR requested<=observed OR requested<=chosen.hold_until THEN
                RAISE EXCEPTION 'hold must extend retention' USING ERRCODE='42501';
            END IF;
            UPDATE backup_sets SET hold_until=requested,hold_evidence=proof
                WHERE installation_id=site AND set_sequence=seq;
            RETURN;
        END IF;
        IF chosen.hold_until>observed OR chosen.cut_at>observed
          OR chosen.state IS DISTINCT FROM spec->>'state'
          OR chosen.holder_id IS DISTINCT FROM holder OR chosen.pin_id IS DISTINCT FROM pin THEN
            RAISE EXCEPTION 'backup changed or held' USING ERRCODE='42501';
        END IF;
        graph:=chosen.graph_digest;
        IF action='expire_backup' AND chosen.state IN ('restore_verified','quarantined')
           AND chosen.restore_proof IS NOT NULL THEN
            PERFORM check_backup_successor(site,seq,chosen.cut_at,(spec->>'successor')::bigint,
                decode(spec->>'proof','hex'),observed);
        ELSIF action='abandon_backup' AND chosen.state IN ('copying','copied','integrity_checked','quarantined')
              AND chosen.restore_proof IS NULL AND NOT EXISTS(SELECT FROM backup_reviews
                  WHERE installation_id=site AND set_sequence=seq AND decision='restore_verified') THEN
            NULL;
        ELSE
            RAISE EXCEPTION 'ineligible backup disposition' USING ERRCODE='42501';
        END IF;
    END IF;
    -- A disconnected exporter or an expired lease alone is not a fence.
    -- Require permanent retirement of this service instance and drain its
    -- leases. Other pins on the same graph retain their own protections.
    IF NOT EXISTS(SELECT FROM service_grants WHERE installation_id=site AND service='rsim_backup'
                  AND instance_id=holder AND revoked)
       OR EXISTS(SELECT FROM service_grants WHERE installation_id=site AND instance_id=holder
                  AND (NOT revoked OR revoked_at IS NULL OR revoked_at>observed-interval '60 seconds'))
       OR EXISTS(SELECT FROM service_leases WHERE installation_id=site AND instance_id=holder
                  AND expires_at>observed)
       OR EXISTS(SELECT FROM graph_retention WHERE installation_id=site AND graph_digest=graph AND protected_hold)
    THEN RAISE EXCEPTION 'backup holder or hold active' USING ERRCODE='42501'; END IF;
    IF action<>'abandon_backup_pin' THEN
        UPDATE backup_exports SET retired_pin=pin_id,pin_id=NULL,released_at=observed,released_by=actor,disposition=proof
            WHERE installation_id=site AND set_sequence=seq AND pin_id=pin AND holder_id=holder;
        IF NOT FOUND THEN RAISE EXCEPTION 'export changed' USING ERRCODE='42501'; END IF;
        UPDATE backup_sets SET state='expired' WHERE installation_id=site AND set_sequence=seq;
    END IF;
    DELETE FROM graph_pins WHERE installation_id=site AND graph_digest=graph AND pin_id=pin
        AND holder_id=holder AND kind='backup' AND service='rsim_backup';
    IF NOT FOUND THEN RAISE EXCEPTION 'backup pin unavailable' USING ERRCODE='42501'; END IF;
END $$;

-- A crashed reader may leave its pin behind. Only retired identities
-- qualify. Backups and conversions have separate retention procedures.
CREATE FUNCTION reclaim_service_pin(site bytea, spec jsonb) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    instance bytea:=decode(spec->>'holder','hex');
    graph bytea:=decode(spec->>'graph','hex');
    pin bytea:=decode(spec->>'pin','hex');
    role_name text:=spec->>'service';
    pin_type text:=spec->>'kind';
    observed timestamptz:=clock_timestamp();
BEGIN
    PERFORM FROM installation WHERE installation_id=site AND lifecycle IN ('serving','empty')
        AND writer_id<>instance FOR UPDATE;
    IF NOT FOUND OR (spec->>'evidence') IS NULL OR (spec->>'evidence')!~'^[0-9a-f]{64}$'
        OR (spec->>'evidence')=repeat('0',64)
        OR NOT ((role_name='rsim_api' AND pin_type IN ('read','build'))
            OR (role_name='rsim_collector' AND pin_type IN ('read','publish'))
            OR (role_name='rsim_rotation' AND pin_type='rotation'))
        OR NOT EXISTS(SELECT FROM service_grants WHERE installation_id=site AND service::text=role_name
            AND instance_id=instance AND revoked)
        OR EXISTS(SELECT FROM service_grants WHERE installation_id=site AND instance_id=instance
            AND (NOT revoked OR revoked_at IS NULL OR revoked_at>observed-interval '60 seconds'))
        OR EXISTS(SELECT FROM service_leases WHERE installation_id=site AND instance_id=instance AND expires_at>observed)
        OR EXISTS(SELECT FROM backup_exports WHERE installation_id=site AND (pin_id=pin OR retired_pin=pin))
    THEN RAISE EXCEPTION 'pin holder not retired' USING ERRCODE='42501'; END IF;
    DELETE FROM graph_pins WHERE installation_id=site AND graph_digest=graph AND pin_id=pin
        AND holder_id=instance AND kind=pin_type AND service::text=role_name;
    IF NOT FOUND THEN RAISE EXCEPTION 'pin unavailable' USING ERRCODE='42501'; END IF;
END $$;

ALTER FUNCTION administer_directory(bytea,bytea,jsonb) RENAME TO administer_accounts;
CREATE FUNCTION administer_directory(site bytea,actor bytea,spec jsonb) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF spec->>'operation' IN ('review_backup','hold_backup','abandon_backup','expire_backup','abandon_backup_pin') THEN
        PERFORM control_backup_pin(site,actor,spec);
    ELSIF spec->>'operation'='reclaim_service_pin' THEN
        PERFORM reclaim_service_pin(site,spec);
    ELSE
        PERFORM administer_accounts(site,actor,spec);
    END IF;
END $$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    PERFORM verify_runtime_grants();
END $$;
