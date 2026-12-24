-- Independent review evidence is append-only. A review has no side effects
-- on retained sets, recovery exports or graph pins.
CREATE TABLE backup_reviews (
    installation_id bytea NOT NULL,
    set_sequence bigint NOT NULL,
    operation_id bytea NOT NULL CHECK (length(operation_id)=16),
    decision text NOT NULL CHECK (decision IN
        ('integrity_checked','restore_verified','quarantined')),
    marker_digest bytea NOT NULL CHECK (length(marker_digest)=32),
    envelope_digest bytea CHECK (length(envelope_digest)=32),
    receipt_digest bytea CHECK (length(receipt_digest)=32),
    evidence_digest bytea NOT NULL CHECK (length(evidence_digest)=32),
    drill_id bytea CHECK (length(drill_id)=16),
    reviewed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (installation_id,operation_id),
    UNIQUE (installation_id,evidence_digest),
    UNIQUE (installation_id,drill_id),
    FOREIGN KEY (installation_id,set_sequence) REFERENCES backup_sets,
    CHECK ((decision='restore_verified')=(drill_id IS NOT NULL)),
    CHECK (decision='quarantined' OR (envelope_digest IS NOT NULL AND receipt_digest IS NOT NULL))
);
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON TABLE %I.backup_reviews FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    CREATE TRIGGER backup_fence BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON public.backup_reviews
        FOR EACH STATEMENT EXECUTE FUNCTION check_backup_fence();
    PERFORM verify_runtime_grants();
END $$;
