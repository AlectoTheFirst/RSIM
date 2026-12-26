-- Run once as the administrator of a dedicated PostgreSQL 17 cluster.
-- Issue credentials separately. Only the migrator may assume rsim_owner.
BEGIN;
SET LOCAL search_path = pg_catalog;
CREATE ROLE rsim_key_release NOLOGIN NOINHERIT;
CREATE ROLE rsim_owner NOLOGIN NOINHERIT;
CREATE ROLE rsim_migrator NOLOGIN NOINHERIT;
GRANT rsim_owner TO rsim_migrator WITH INHERIT FALSE;
ALTER SCHEMA public OWNER TO rsim_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL ROUTINES IN SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE rsim_owner REVOKE EXECUTE ON ROUTINES FROM PUBLIC;
DO $$
DECLARE
    r text;
BEGIN
    -- Only the inventory tables may exist in the migration destination.
    FOR r IN SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace
        AND relkind IN ('r','p','v','m','f') LOOP
        IF r NOT IN (
            'schema_migrations',
            'inventory_version', 'credentials', 'jump_hosts', 'routes',
            'route_jumps', 'device_groups', 'devices', 'fabric_port_bindings',
            'edge_device_bindings', 'audit_log', 'users', 'sessions',
            'api_tokens', 'login_failures', 'auth_events', 'collection_settings',
            'collection_requests', 'access_tiers', 'sso_providers', 'group_mappings',
            'auth_settings', 'saml_seen_assertions', 'github_sources', 'scenarios',
            'suites', 'sites', 'site_import_requests', 'ignored_devices',
            'pin_replacement_requests', 'long_queries'
        ) THEN
            RAISE EXCEPTION 'unexpected relation in the destination';
        END IF;
        EXECUTE format('ALTER TABLE public.%I OWNER TO rsim_owner', r);
    END LOOP;
    IF EXISTS (SELECT FROM pg_proc WHERE pronamespace = 'public'::regnamespace)
        OR EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace
            AND relowner <> 'rsim_owner'::regrole AND relkind IN ('r','S')) THEN
        RAISE EXCEPTION 'unexpected routine or owner in the destination';
    END IF;
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    -- Named legacy grants survive a transfer of table ownership.
    IF EXISTS (
        SELECT FROM pg_class c CROSS JOIN LATERAL aclexplode(c.relacl) a
        WHERE c.relnamespace = 'public'::regnamespace AND a.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_class c JOIN pg_attribute col ON col.attrelid = c.oid
        CROSS JOIN LATERAL aclexplode(col.attacl) a
        WHERE c.relnamespace = 'public'::regnamespace AND a.grantee <> c.relowner
    ) OR EXISTS (
        SELECT FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a
        WHERE n.nspname = 'public' AND a.grantee <> n.nspowner
    ) OR EXISTS (
        SELECT FROM pg_database d CROSS JOIN LATERAL aclexplode(d.datacl) a
        WHERE d.datname = current_database() AND a.grantee <> d.datdba
    ) THEN
        RAISE EXCEPTION 'retire legacy grants before provisioning' USING ERRCODE = '42501';
    END IF;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO rsim_migrator', current_database());
    FOREACH r IN ARRAY ARRAY[
        'rsim_authority', 'rsim_grant_admin', 'rsim_api', 'rsim_collector',
        'rsim_rotation', 'rsim_git', 'rsim_webhook', 'rsim_audit', 'rsim_backup',
        'rsim_prune', 'rsim_dump', 'rsim_restore', 'rsim_verifier', 'rsim_converter'
    ] LOOP
        EXECUTE format('CREATE ROLE %I NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB
            NOCREATEROLE NOREPLICATION NOBYPASSRLS', r);
        EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), r);
        EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', r);
        EXECUTE format('ALTER ROLE %I SET search_path = public, pg_temp', r);
        EXECUTE format('ALTER ROLE %I SET synchronous_commit = on', r);
        EXECUTE format('ALTER ROLE %I SET lock_timeout = 2000', r);
        EXECUTE format('ALTER ROLE %I SET idle_in_transaction_session_timeout = 5000', r);
        IF r NOT IN ('rsim_backup', 'rsim_dump', 'rsim_restore', 'rsim_converter') THEN
            EXECUTE format('ALTER ROLE %I SET transaction_timeout = 5000', r);
        END IF;
    END LOOP;
    -- The supervisor issues a separate short-lived login only for the dump.
    ALTER ROLE rsim_dump SET default_transaction_read_only = on;
    ALTER ROLE rsim_dump CONNECTION LIMIT 1;
END $$;
COMMIT;
