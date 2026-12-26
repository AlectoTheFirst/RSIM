-- Only a successful sign-in may replace a stale browser cookie. The
-- presented digest is part of both challenge phases. A live session must
-- be signed out first, including if it appeared in another tab.
CREATE FUNCTION check_login_cookie() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT FROM active_access(NEW.installation_id, NEW.presented, clock_timestamp())) THEN
        RAISE EXCEPTION 'sign out required' USING ERRCODE='P5211';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER login_cookie BEFORE INSERT OR UPDATE OF consumed ON identity_attempts
    FOR EACH ROW WHEN (NEW.purpose=31 AND NEW.presented IS NOT NULL)
    EXECUTE FUNCTION check_login_cookie();
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON FUNCTION %I.check_login_cookie() FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION check_login_cookie SET search_path = pg_catalog, public, pg_temp;
    PERFORM verify_runtime_grants();
END $$;
