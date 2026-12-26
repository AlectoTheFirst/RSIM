-- The evidence clock is independent of session activity. Keep the last
-- observation even after a refusal so a delayed older reply cannot undo it.
ALTER TABLE users
    ADD COLUMN assertion_at timestamptz,
    ADD COLUMN checked_at timestamptz,
    ADD COLUMN evidence_until timestamptz,
    ADD CONSTRAINT evidence_window CHECK (
      (checked_at IS NULL AND evidence_until IS NULL AND assertion_at IS NULL)
      OR (provider_id IS NOT NULL AND checked_at IS NOT NULL AND assertion_at IS NOT NULL
          AND assertion_at <= checked_at AND evidence_until IS NOT NULL
          AND evidence_until >= checked_at AND evidence_until <= checked_at + interval '5 minutes'
          AND (evidence_until = checked_at OR evidence_until <= assertion_at + interval '5 minutes'))
    );

UPDATE auth_settings SET sso_token_max_days = 90 WHERE sso_token_max_days > 90;
ALTER TABLE auth_settings ADD CONSTRAINT provider_expiry CHECK (sso_token_max_days <= 90);

-- No grandfathering unbounded credentials, expired grants or stored groups.
DELETE FROM sessions s USING users u WHERE s.user_id = u.id AND u.provider_id IS NOT NULL;
UPDATE users SET sso_groups = '{}' WHERE provider_id IS NOT NULL;
UPDATE api_tokens t SET revoked = true FROM users u WHERE u.id = t.user_id AND
    (u.disabled OR u.provider_id IS NOT NULL OR expires_at IS NULL OR
     expires_at > t.created_at + interval '2160 hours' OR 'rsim.twin.config' = ANY(t.scopes));
ALTER TABLE api_tokens ADD CONSTRAINT bounded_token CHECK (revoked OR
    (expires_at IS NOT NULL AND expires_at <= created_at + interval '2160 hours'
      AND NOT (scopes && ARRAY['rsim.tokens.own','rsim.twin.config'])));

-- Local or federated effective grants. A tier with no table capability
-- contributes no tables even when its own filter is unrestricted.
CREATE FUNCTION effective_rights(uid bigint)
RETURNS TABLE (tiers text[], scopes text[], allowed_tables text[]) LANGUAGE sql STABLE AS $$
  WITH account AS (
    SELECT u.* FROM users u LEFT JOIN sso_providers p ON p.id = u.provider_id
    WHERE u.id = uid AND NOT u.disabled AND (u.auth_source = 'local' OR
        (p.enabled AND p.protocol = u.auth_source AND u.checked_at <= clock_timestamp()
         AND u.evidence_until > clock_timestamp()))
  ), grants AS (
    SELECT t.name, t.scopes, t.allowed_tables,
        t.default_own_tokens OR coalesce(m.manage_own_api_keys,a.manage_own_api_keys) AS own,
        t.scopes && ARRAY['rsim.twin.tables','rsim.twin.export'] AS tab
    FROM account a LEFT JOIN group_mappings m ON a.provider_id = m.provider_id
      AND m.enabled AND m.external_group = ANY(a.sso_groups)
    JOIN access_tiers t ON t.id = CASE WHEN a.provider_id IS NULL THEN a.tier_id ELSE m.tier_id END
  )
  SELECT array_agg(DISTINCT g.name ORDER BY g.name),
    ARRAY(SELECT DISTINCT s FROM grants x, unnest(x.scopes ||
        CASE WHEN x.own THEN ARRAY['rsim.tokens.own'] ELSE '{}'::text[] END) s ORDER BY s),
    CASE WHEN bool_or(g.tab AND g.allowed_tables IS NULL) THEN NULL ELSE
        ARRAY(SELECT DISTINCT v FROM grants x, unnest(x.allowed_tables) v WHERE x.tab ORDER BY v) END
  FROM grants g HAVING count(*) > 0
$$;

-- Once removed a right may never reappear on an outstanding token.
CREATE FUNCTION narrow_credentials(uid bigint, discard boolean) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    effective record;
BEGIN
    SELECT * INTO effective FROM effective_rights(uid);
    IF discard OR NOT FOUND THEN
        DELETE FROM sessions WHERE user_id = uid;
        UPDATE api_tokens SET revoked = true WHERE user_id = uid AND NOT revoked;
    ELSE
        UPDATE api_tokens t SET
          revoked = NOT (t.scopes && effective.scopes),
          scopes = CASE WHEN t.scopes && effective.scopes THEN
              ARRAY(SELECT s FROM unnest(t.scopes) s WHERE s = ANY(effective.scopes))
              ELSE t.scopes END,
          allowed_tables = CASE
              WHEN effective.allowed_tables IS NULL THEN t.allowed_tables
              WHEN t.allowed_tables IS NULL THEN effective.allowed_tables
              ELSE ARRAY(SELECT s FROM unnest(t.allowed_tables) s WHERE s = ANY(effective.allowed_tables))
          END
        WHERE user_id = uid AND NOT revoked;
    END IF;
END $$;

CREATE FUNCTION user_credential_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.auth_source IS DISTINCT FROM NEW.auth_source
       OR OLD.provider_id IS DISTINCT FROM NEW.provider_id
       OR OLD.external_subject IS DISTINCT FROM NEW.external_subject THEN
        RAISE EXCEPTION 'immutable account binding' USING ERRCODE = '23514';
    END IF;
    IF NEW.disabled OR OLD.password_hash IS DISTINCT FROM NEW.password_hash
        OR (NEW.provider_id IS NOT NULL AND (OLD.evidence_until IS NULL
           OR OLD.evidence_until <= clock_timestamp() OR NEW.evidence_until <= clock_timestamp()
           OR NOT (OLD.sso_groups <@ NEW.sso_groups))) THEN
        PERFORM narrow_credentials(NEW.id, true);
    ELSIF (OLD.tier_id, OLD.manage_own_api_keys, OLD.sso_groups) IS DISTINCT FROM
          (NEW.tier_id, NEW.manage_own_api_keys, NEW.sso_groups) THEN
        DELETE FROM sessions WHERE user_id = NEW.id;
        PERFORM narrow_credentials(NEW.id, false);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER user_credential_change AFTER UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION user_credential_change();

CREATE FUNCTION provider_credential_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (OLD.protocol, OLD.issuer_url, OLD.idp_entity_id) IS DISTINCT FROM
        (NEW.protocol, NEW.issuer_url, NEW.idp_entity_id)
        AND EXISTS (SELECT FROM users WHERE provider_id = NEW.id) THEN
        RAISE EXCEPTION 'issuer replacement requires a new provider' USING ERRCODE = '23514';
    END IF;
    IF OLD IS DISTINCT FROM NEW THEN
        UPDATE users SET sso_groups = '{}', evidence_until = checked_at WHERE provider_id = NEW.id;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER provider_credential_change AFTER UPDATE ON sso_providers
    FOR EACH ROW EXECUTE FUNCTION provider_credential_change();

CREATE FUNCTION permission_change() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    uid bigint;
BEGIN
    IF TG_TABLE_NAME = 'access_tiers' THEN
        FOR uid IN SELECT u.id FROM users u WHERE u.tier_id = OLD.id OR EXISTS (
            SELECT FROM group_mappings m WHERE m.provider_id = u.provider_id
            AND m.tier_id = OLD.id AND m.enabled AND m.external_group = ANY(u.sso_groups))
            ORDER BY u.id FOR UPDATE LOOP
            DELETE FROM sessions WHERE user_id = uid;
            PERFORM narrow_credentials(uid, false);
        END LOOP;
    ELSE
        IF TG_OP <> 'DELETE' AND NEW.enabled THEN
            -- A new mapping requires another sign-in before gaining access.
            FOR uid IN SELECT id FROM users WHERE provider_id = NEW.provider_id
                AND NEW.external_group = ANY(sso_groups) ORDER BY id FOR UPDATE LOOP
                PERFORM narrow_credentials(uid, true);
            END LOOP;
        END IF;
        IF TG_OP <> 'INSERT' AND OLD.enabled THEN
            FOR uid IN SELECT id FROM users WHERE provider_id = OLD.provider_id
                AND OLD.external_group = ANY(sso_groups) ORDER BY id FOR UPDATE LOOP
                PERFORM narrow_credentials(uid, false);
            END LOOP;
        END IF;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER permission_change AFTER UPDATE OF scopes, allowed_tables, default_own_tokens
    ON access_tiers FOR EACH ROW EXECUTE FUNCTION permission_change();
CREATE TRIGGER mapping_change AFTER INSERT OR UPDATE OR DELETE
    ON group_mappings FOR EACH ROW EXECUTE FUNCTION permission_change();

CREATE FUNCTION settings_credential_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.local_enabled AND NOT NEW.local_enabled THEN
        DELETE FROM sessions s USING users u WHERE s.user_id = u.id AND u.auth_source = 'local';
        UPDATE api_tokens t SET revoked = true FROM users u WHERE t.user_id = u.id AND u.auth_source = 'local';
    END IF;
    IF NEW.sso_token_max_days < OLD.sso_token_max_days THEN
        UPDATE api_tokens t SET expires_at = least(t.expires_at,
            t.created_at + make_interval(hours => NEW.sso_token_max_days * 24)) FROM users u
            WHERE t.user_id = u.id AND u.provider_id IS NOT NULL AND NOT t.revoked;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER settings_credential_change AFTER UPDATE ON auth_settings
    FOR EACH ROW EXECUTE FUNCTION settings_credential_change();

REVOKE ALL ON FUNCTION settings_credential_change(), effective_rights(bigint), narrow_credentials(bigint, boolean),
    user_credential_change(), provider_credential_change(), permission_change() FROM PUBLIC;
