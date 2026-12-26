-- A credential can authorize only the intersection of its original grant
-- and the current primary record. Activity never moves a federation deadline.
ALTER TABLE installation_policy
  ADD COLUMN enterprise boolean NOT NULL DEFAULT false,
  ADD COLUMN web_origin text;
ALTER TABLE identity_versions
  ADD COLUMN controller bytea,
  ADD FOREIGN KEY (installation_id,controller) REFERENCES identity_versions,
  ADD CHECK (controller IS NULL OR controller <> subject_id);
ALTER TABLE authenticators ADD COLUMN device_hash bytea CHECK (length(device_hash)=32),
  ADD COLUMN credential_hash bytea CHECK (length(credential_hash)=32);
CREATE UNIQUE INDEX one_authenticator_key ON authenticators(installation_id,device_hash)
    WHERE device_hash IS NOT NULL;
CREATE UNIQUE INDEX one_credential_id ON authenticators(installation_id,credential_hash)
    WHERE credential_hash IS NOT NULL;
ALTER TABLE access_verifiers ADD COLUMN handle bytea CHECK (length(handle)=16),
    ADD COLUMN label text, ADD COLUMN login_factor bytea,
    ADD FOREIGN KEY (installation_id,login_factor) REFERENCES authenticators(installation_id,factor_id);
CREATE UNIQUE INDEX credential_handles ON access_verifiers(installation_id,handle)
    WHERE handle IS NOT NULL;
ALTER TABLE identity_attempts
    ADD COLUMN operation_digest bytea CHECK (length(operation_digest)=32),
    ADD COLUMN subject_id bytea CHECK (length(subject_id)=16),
    ADD COLUMN presented bytea CHECK (length(presented)=32),
    ADD COLUMN revision bigint, ADD COLUMN consumed boolean NOT NULL DEFAULT false,
    ADD COLUMN release_target bytea CHECK(length(release_target)=32);

CREATE FUNCTION active_access(site bytea, ticket bytea, observed timestamptz)
    RETURNS TABLE (actor bytea, uid bigint, account text, source text, kind text,
       scopes text[], tables text[], until_at timestamptz, handle bytea)
    LANGUAGE sql STABLE STRICT AS $$
    SELECT u.subject_id, a.id, a.name, a.auth_source, v.kind,
        ARRAY(SELECT s FROM unnest(g.scopes) s WHERE s=ANY(v.issued_scopes)
          AND (v.kind='session' OR s NOT IN ('rsim.tokens.own','rsim.twin.config'))),
        CASE WHEN v.allowed_tables IS NULL THEN g.allowed_tables
             WHEN g.allowed_tables IS NULL THEN v.allowed_tables
             ELSE ARRAY(SELECT t FROM unnest(v.allowed_tables) t WHERE t=ANY(g.allowed_tables)) END,
        least(v.expires_at,u.valid_until,a.evidence_until,
           CASE WHEN v.kind='session' THEN v.last_used_at+interval '12 hours' END),
        v.handle
    FROM access_verifiers v JOIN identity_versions u USING (installation_id,subject_id)
    JOIN users a ON a.id=u.user_id JOIN installation_policy p USING (installation_id)
    CROSS JOIN LATERAL effective_rights(a.id) g
    WHERE v.installation_id=site AND v.verifier=ticket AND v.revision=u.revision
      AND u.enabled AND NOT a.disabled AND v.last_used_at<=observed AND v.expires_at>observed
      AND (v.kind='token' OR v.last_used_at>observed-interval '12 hours')
      AND ((a.auth_source='local' AND u.issuer_digest IS NULL AND (SELECT local_enabled FROM auth_settings WHERE id=1))
          OR (a.provider_id IS NOT NULL AND u.issuer_digest IS NOT NULL AND u.validated_at<=observed
              AND u.valid_until>observed AND a.evidence_until>observed))
      AND (NOT p.enterprise OR NOT ('rsim.admin'=ANY(g.scopes)) OR
           (v.kind='session' AND EXISTS (SELECT FROM authenticators f WHERE f.installation_id=site
              AND f.subject_id=u.subject_id AND f.factor_id=v.login_factor AND f.kind='webauthn' AND NOT f.revoked)))
$$;

CREATE FUNCTION invalidate_work(site bytea, subject bytea, delegation bytea)
    RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    UPDATE service_jobs SET state='quarantined',quarantine_reason=CASE WHEN state IN ('in_flight','unknown')
        THEN 2 ELSE 1 END WHERE installation_id=site AND subject_id=subject
          AND (delegation IS NULL OR delegation_id=delegation)
          AND state NOT IN ('completed','failed','quarantined');
END $$;

CREATE FUNCTION invalidate_subject(site bytea, subject bytea) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    UPDATE identity_versions SET revision=revision+1 WHERE installation_id=site AND subject_id=subject;
    DELETE FROM access_verifiers WHERE installation_id=site AND subject_id=subject;
    UPDATE service_grants SET revoked=true WHERE installation_id=site AND owner_id=subject AND NOT revoked;
    PERFORM invalidate_work(site,subject,NULL);
END $$;

CREATE FUNCTION cancel_delegated_work() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM invalidate_work(OLD.installation_id,OLD.subject_id,OLD.handle);
    RETURN NULL;
END $$;
CREATE TRIGGER cancel_delegated_work AFTER DELETE ON access_verifiers
    FOR EACH ROW EXECUTE FUNCTION cancel_delegated_work();

-- Unattended local sign-in is unavailable after enterprise activation.
-- Keep the restricted local recovery path independent of the provider.
CREATE FUNCTION check_session_profile() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    r record;
BEGIN
    SELECT a.auth_source, g.scopes, p.enterprise, u.valid_until INTO STRICT r
      FROM identity_versions u JOIN users a ON a.id=u.user_id JOIN installation_policy p USING(installation_id)
      CROSS JOIN LATERAL effective_rights(a.id) g
      WHERE u.installation_id=NEW.installation_id AND u.subject_id=NEW.subject_id AND u.enabled;
    IF NEW.kind='session' THEN
        NEW.issued_scopes:=r.scopes;
        IF NEW.handle IS NULL THEN NEW.handle:=substring(sha256(NEW.verifier) FROM 1 FOR 16); END IF;
    END IF;
    IF r.enterprise AND 'rsim.admin'=ANY(r.scopes) AND (NEW.kind<>'session' OR NOT EXISTS (
        SELECT FROM authenticators f WHERE f.installation_id=NEW.installation_id
           AND f.factor_id=NEW.login_factor AND f.subject_id=NEW.subject_id AND f.kind='webauthn'
           AND NOT f.revoked)) THEN
        RAISE EXCEPTION 'user verification required' USING ERRCODE='42501';
    END IF;
    IF NEW.kind='token' AND (NEW.handle IS NULL OR cardinality(NEW.issued_scopes)=0
       OR NOT NEW.issued_scopes <@ r.scopes OR NEW.allowed_tables IS NULL
       OR NEW.issued_scopes && ARRAY['rsim.admin','rsim.tokens.own','rsim.twin.config']) THEN
        RAISE EXCEPTION 'token grant refused' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER check_session_profile BEFORE INSERT ON access_verifiers
    FOR EACH ROW EXECUTE FUNCTION check_session_profile();

-- Both phases use the authenticated peer, signed head, verifier and exact
-- operation digest. The second phase consumes the challenge before verification.
CREATE FUNCTION access_attempt(expected installation, attempt bytea, code integer, source_hash bytea,
    account_name text, session_hash bytea, request_digest bytea, origin text, finishing boolean)
    RETURNS TABLE(status integer, principal bytea, phc text, challenge_time bigint, factors jsonb,
      require_uv boolean, owner_key bytea, rights text[], table_filter text[], local_user boolean)
    LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    subject bytea;
    uid bigint;
    login text;
    scopes_now text[];
    account_hash bytea;
    started timestamptz;
    profile installation_policy;
    allowed boolean:=false;
BEGIN
    PERFORM identity_lock(expected);
    SELECT * INTO STRICT profile FROM installation_policy WHERE installation_id=site;
    IF (expected).lifecycle NOT IN ('empty','serving') OR NOT (expected).enrollment_closed
       OR code NOT BETWEEN 31 AND 46 OR length(request_digest)<>32 OR length(attempt)<>16
       OR length(source_hash)<>32 OR origin IS NULL OR origin NOT LIKE 'https://%'
       OR (profile.web_origin IS NOT NULL AND profile.web_origin<>origin) THEN
        RAISE EXCEPTION 'exchange unavailable' USING ERRCODE='42501';
    END IF;
    IF code=31 THEN
        SELECT u.subject_id,a.id,a.name,g.scopes,g.allowed_tables INTO subject,uid,login,scopes_now,table_filter
          FROM identity_versions u JOIN users a ON a.id=u.user_id CROSS JOIN LATERAL effective_rights(a.id) g
          WHERE u.installation_id=site AND u.enabled AND a.name=account_name AND a.auth_source='local'
            AND NOT a.disabled AND (SELECT local_enabled FROM auth_settings WHERE id=1)
            AND EXISTS (SELECT FROM authenticators f WHERE f.installation_id=site AND f.subject_id=u.subject_id
                   AND f.kind='password' AND NOT f.revoked);
    ELSE
        SELECT a.actor,a.uid,a.account,a.scopes,a.tables INTO subject,uid,login,scopes_now,table_filter
          FROM active_access(site,session_hash,clock_timestamp()) a
          WHERE a.kind='session' AND a.until_at>clock_timestamp()+interval '2 seconds';
    END IF;
    allowed:=subject IS NOT NULL AND (code IN (31,32,33,35,36,42) OR 'rsim.admin'=ANY(scopes_now));
    account_hash:=sha256(convert_to(coalesce(login,account_name,''),'UTF8'));
    IF NOT finishing THEN
        DELETE FROM identity_attempts WHERE installation_id=site AND stamp<=clock_timestamp()-interval '15 minutes';
        IF (SELECT count(*) FROM identity_attempts WHERE installation_id=site AND source_digest=source_hash)>=5
          OR (SELECT count(*) FROM identity_attempts WHERE installation_id=site AND account_digest=account_hash)>=5 THEN
            status:=429; RETURN NEXT; RETURN;
        END IF;
        INSERT INTO identity_attempts(installation_id,attempt_id,purpose,source_digest,account_digest,
            accepted,operation_digest,subject_id,presented,revision)
        VALUES(site,attempt,code,source_hash,account_hash,allowed,request_digest,subject,session_hash,
            (expected).authorization_revision) RETURNING stamp INTO started;
    ELSE
        UPDATE identity_attempts SET consumed=true WHERE installation_id=site AND attempt_id=attempt
            AND source_digest=source_hash AND account_digest=account_hash AND purpose=code AND accepted
            AND presented IS NOT DISTINCT FROM session_hash AND subject_id=subject AND NOT consumed
            AND operation_digest=request_digest AND revision=(expected).authorization_revision
            AND stamp BETWEEN clock_timestamp()-interval '298 seconds' AND clock_timestamp()
            RETURNING stamp INTO started;
        allowed:=allowed AND FOUND;
    END IF;
    IF NOT allowed THEN status:=401; RETURN NEXT; RETURN; END IF;
    SELECT a.auth_source='local',CASE WHEN finishing OR code=31 THEN a.password_hash END INTO local_user,phc FROM users a WHERE a.id=uid;
    SELECT coalesce(jsonb_agg(jsonb_build_object('handle',encode(factor_id,'hex'),
        'key',convert_from(verifier,'UTF8')::jsonb) ORDER BY factor_id),'[]') INTO factors
        FROM authenticators WHERE installation_id=site AND subject_id=subject AND kind='webauthn' AND NOT revoked;
    principal:=subject;
    require_uv:=(profile.enterprise AND 'rsim.admin'=ANY(scopes_now)) OR
        (code<>31 AND ((NOT local_user AND code<>32) OR jsonb_array_length(factors)>0));
    owner_key:=profile.owner_key;
    rights:=scopes_now;
    status:=200;
    challenge_time:=floor(extract(epoch FROM started))::bigint;
    RETURN NEXT;
END $$;

CREATE FUNCTION protected_admins(site bytea) RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (SELECT FROM identity_versions i JOIN users a ON a.id=i.user_id
         JOIN access_tiers t ON t.id=a.tier_id WHERE i.installation_id=site AND i.enabled AND NOT a.disabled
           AND a.auth_source='local' AND t.name='admin' AND t.built_in AND EXISTS
               (SELECT FROM authenticators f WHERE f.installation_id=site AND f.subject_id=i.subject_id
                   AND f.kind='password' AND NOT f.revoked))
       AND NOT EXISTS (SELECT FROM identity_versions i JOIN installation_policy p USING(installation_id)
        CROSS JOIN LATERAL effective_rights(i.user_id) g WHERE i.installation_id=site AND p.enterprise
            AND i.enabled AND 'rsim.admin'=ANY(g.scopes)
            AND EXISTS(SELECT FROM authenticators f WHERE f.installation_id=site AND f.subject_id=i.subject_id
                 AND f.kind<>'approval_key' AND NOT f.revoked)
            AND (SELECT count(*) FROM authenticators f WHERE f.installation_id=site AND f.subject_id=i.subject_id
                 AND f.kind='webauthn' AND NOT f.revoked)<2)
$$;

-- Snapshot only the rights controlled by the acting administrator. Stable
-- subjects and the controller relation survive changes in display names.
CREATE FUNCTION controlled_rights(site bytea, principal bytea) RETURNS jsonb
LANGUAGE sql STABLE AS $$
  WITH RECURSIVE tree AS (
     SELECT subject_id,user_id,enabled FROM identity_versions WHERE installation_id=site AND subject_id=principal
     UNION SELECT u.subject_id,u.user_id,u.enabled FROM identity_versions u JOIN tree t ON t.subject_id=u.controller
       WHERE u.installation_id=site
  )
  SELECT coalesce(jsonb_object_agg(encode(t.subject_id,'hex'),jsonb_build_object(
      'scopes',g.scopes,'tables',g.allowed_tables)), '{}') FROM tree t
      CROSS JOIN LATERAL effective_rights(t.user_id) g WHERE t.enabled
$$;

CREATE FUNCTION change_membership(site bytea, actor bytea, op bytea, code integer, data jsonb)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    spec jsonb:=data->'intent';
    target_name text:=spec->>'name';
    target_tier text:=spec->>'tier';
    grant_id bigint;
    uid bigint;
    subject bytea;
    target_provider bigint;
    prior jsonb:=controlled_rights(site,actor);
    enabled_now boolean:=(spec->>'enabled')::boolean;
    own boolean:=(spec->>'own_tokens')::boolean;
    password_phc text:=data->>'password_phc';
    tables text[];
BEGIN
    IF code=37 THEN
        SELECT id INTO STRICT grant_id FROM access_tiers WHERE name=target_tier AND name<>'pilot-approver';
        SELECT u.subject_id,a.id INTO subject,uid FROM users a JOIN identity_versions u ON u.user_id=a.id
          WHERE u.installation_id=site AND a.name=target_name AND a.auth_source='local' FOR UPDATE OF u,a;
        IF NOT FOUND THEN
            IF password_phc IS NULL OR enabled_now IS NOT TRUE OR NOT EXISTS (
                 SELECT FROM access_tiers t WHERE t.id=grant_id AND NOT ('rsim.admin'=ANY(t.scopes))
                 AND t.scopes <@ ARRAY(SELECT jsonb_array_elements_text(prior->encode(actor,'hex')->'scopes'))
                 AND (prior->encode(actor,'hex')->'tables'='null' OR
                     to_jsonb(t.allowed_tables) <@ (prior->encode(actor,'hex')->'tables'))
                 AND (NOT (own OR t.default_own_tokens) OR
                    (prior->encode(actor,'hex')->'scopes') ? 'rsim.tokens.own'))
            THEN RAISE EXCEPTION 'new account unavailable' USING ERRCODE='42501'; END IF;
            INSERT INTO users(name,tier_id,password_hash,manage_own_api_keys)
                VALUES(target_name,grant_id,password_phc,own) RETURNING id INTO uid;
            INSERT INTO identity_versions(installation_id,subject_id,user_id,revision,enabled,controller)
                VALUES(site,op,uid,1,true,actor);
            INSERT INTO authenticators(installation_id,subject_id,factor_id,kind,verifier,revision)
                VALUES(site,op,op,'password',convert_to(password_phc,'UTF8'),1);
            RETURN;
        END IF;
        IF actor=subject OR EXISTS(SELECT FROM authenticators f WHERE f.installation_id=site
               AND f.subject_id=subject AND f.kind='approval_key' AND NOT f.revoked)
           OR (password_phc IS NOT NULL AND NOT EXISTS (SELECT FROM identity_versions
               WHERE installation_id=site AND subject_id=subject AND controller=actor)) THEN
            RAISE EXCEPTION 'account control refused' USING ERRCODE='42501';
        END IF;
        PERFORM invalidate_subject(site,subject);
        UPDATE users SET tier_id=grant_id, disabled=NOT enabled_now, manage_own_api_keys=own,
            password_hash=coalesce(password_phc,password_hash) WHERE id=uid;
        UPDATE identity_versions SET enabled=enabled_now WHERE installation_id=site AND subject_id=subject;
        IF password_phc IS NOT NULL THEN
            UPDATE authenticators f SET verifier=convert_to(password_phc,'UTF8'),revision=i.revision
              FROM identity_versions i WHERE i.installation_id=site AND i.subject_id=subject
              AND f.installation_id=site AND f.subject_id=subject AND f.kind='password' AND NOT f.revoked;
            IF NOT FOUND THEN RAISE EXCEPTION 'account factor missing' USING ERRCODE='42501'; END IF;
        END IF;
    ELSIF code=38 THEN
        IF target_name='pilot-approver' OR EXISTS (SELECT FROM access_tiers WHERE name=target_name AND built_in)
           OR EXISTS (SELECT FROM group_mappings WHERE tier_id=(SELECT id FROM access_tiers WHERE name=target_name)
                AND enabled AND (spec->'scopes') ? 'rsim.admin')
        THEN RAISE EXCEPTION 'reserved tier' USING ERRCODE='42501'; END IF;
        IF jsonb_typeof(spec->'tables')='array' THEN tables:=ARRAY(SELECT jsonb_array_elements_text(spec->'tables')); END IF;
        INSERT INTO access_tiers(name,scopes,allowed_tables,default_own_tokens)
            VALUES(target_name,ARRAY(SELECT jsonb_array_elements_text(spec->'scopes')),tables,own)
            ON CONFLICT(name) DO UPDATE SET scopes=excluded.scopes,allowed_tables=excluded.allowed_tables,
                default_own_tokens=excluded.default_own_tokens RETURNING id INTO grant_id;
        FOR subject IN SELECT i.subject_id FROM identity_versions i JOIN users a ON i.user_id=a.id
            WHERE i.installation_id=site AND (a.tier_id=grant_id OR EXISTS (SELECT FROM group_mappings m
            WHERE m.provider_id=a.provider_id AND m.tier_id=grant_id AND m.external_group=ANY(a.sso_groups))) LOOP
            PERFORM invalidate_subject(site,subject);
        END LOOP;
    ELSIF code=39 THEN
        SELECT id INTO STRICT target_provider FROM sso_providers WHERE slug=spec->>'provider';
        SELECT id INTO STRICT grant_id FROM access_tiers WHERE name=target_tier
            AND name<>'pilot-approver' AND NOT ('rsim.admin'=ANY(scopes));
        INSERT INTO group_mappings(provider_id,external_group,tier_id,manage_own_api_keys,enabled)
            VALUES(target_provider,spec->>'group',grant_id,own,enabled_now)
            ON CONFLICT(provider_id,external_group,tier_id) DO UPDATE SET
                manage_own_api_keys=excluded.manage_own_api_keys,enabled=excluded.enabled;
        FOR subject IN SELECT i.subject_id FROM identity_versions i JOIN users a ON i.user_id=a.id
            WHERE i.installation_id=site AND a.provider_id=target_provider
              AND spec->>'group'=ANY(a.sso_groups) LOOP
            PERFORM invalidate_subject(site,subject);
        END LOOP;
    ELSE
        RAISE EXCEPTION 'unknown administration' USING ERRCODE='42501';
    END IF;
    IF NOT protected_admins(site) OR EXISTS (
        SELECT FROM jsonb_each(controlled_rights(site,actor)) AS x(k,v) WHERE NOT (prior ? k)
           OR NOT ((prior->k->'scopes') @> (v->'scopes'))
           OR (prior->k->'tables'<>'null' AND NOT ((prior->k->'tables') @> (v->'tables')))) THEN
        RAISE EXCEPTION 'privilege change refused' USING ERRCODE='42501';
    END IF;
END $$;


-- Operator approval pins the issuer, audience, verification keys, endpoints
-- and maximum propagation delay together. No inferred or shared trust.
ALTER TABLE sso_providers ADD COLUMN policy jsonb, ADD COLUMN policy_revision bigint;
CREATE FUNCTION set_federation(site bytea, spec jsonb, rev bigint, origin text)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    provider bigint;
    principal bytea;
    protocol_name text:=spec->>'protocol';
    issuer text:=spec->>'issuer';
BEGIN
    IF protocol_name NOT IN ('saml','oidc') OR (spec->>'propagation_seconds')::integer NOT BETWEEN 0 AND 60
      OR NOT EXISTS(SELECT FROM installation_policy WHERE installation_id=site
        AND (web_origin IS NULL OR web_origin=origin)) THEN
        RAISE EXCEPTION 'provider refused' USING ERRCODE='42501';
    END IF;
    UPDATE installation_policy SET web_origin=origin WHERE installation_id=site;
    INSERT INTO sso_providers(slug,display_name,protocol,enabled,issuer_url,idp_entity_id,policy,policy_revision)
      VALUES(spec->>'slug',spec->>'slug',protocol_name,(spec->>'enabled')::boolean,
          CASE WHEN protocol_name='oidc' THEN issuer END,CASE WHEN protocol_name='saml' THEN issuer END,spec,rev)
      ON CONFLICT(slug) DO UPDATE SET enabled=excluded.enabled,protocol=excluded.protocol,
        issuer_url=excluded.issuer_url,idp_entity_id=excluded.idp_entity_id,
        policy=excluded.policy,policy_revision=rev RETURNING id INTO provider;
    FOR principal IN SELECT i.subject_id FROM identity_versions i JOIN users a ON i.user_id=a.id
        WHERE i.installation_id=site AND a.provider_id=provider LOOP
        PERFORM invalidate_subject(site,principal);
        UPDATE identity_versions SET enabled=false,validated_at=NULL,valid_until=NULL
            WHERE installation_id=site AND subject_id=principal;
    END LOOP;
END $$;

CREATE FUNCTION federation_state(expected installation, origin text, provider_name text, external_id text)
    RETURNS TABLE(policy_data jsonb, revision bigint, principal bytea) LANGUAGE plpgsql AS $$
BEGIN
    PERFORM identity_lock(expected);
    IF (expected).lifecycle NOT IN ('empty','serving') OR NOT (expected).enrollment_closed THEN RETURN; END IF;
    RETURN QUERY SELECT p.policy,p.policy_revision,i.subject_id FROM sso_providers p
        JOIN installation_policy c ON c.installation_id=(expected).installation_id AND c.web_origin=origin
        LEFT JOIN users u ON u.provider_id=p.id AND u.external_subject=external_id
        LEFT JOIN identity_versions i ON i.installation_id=c.installation_id AND i.user_id=u.id
        WHERE p.slug=provider_name AND p.enabled AND p.policy IS NOT NULL AND p.policy_revision>0;
END $$;

CREATE FUNCTION apply_federation(expected installation, op bytea, principal bytea,
    data jsonb, ticket bytea, change_hash bytea, outcome_event bytea, preview boolean)
    RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    external_id text:=data->>'subject';
    provider sso_providers;
    observation timestamptz;
    previous users;
    member boolean;
    uid bigint;
    groups_now text[]:=ARRAY(SELECT DISTINCT x FROM jsonb_array_elements_text(data->'groups') x ORDER BY x);
    issued timestamptz:=to_timestamp((data->>'issued')::bigint);
    deadline timestamptz;
    issuer_hash bytea;
    subject_hash bytea;
    old_principal bytea;
    event text:=data->>'event';
    rights record;
BEGIN
    PERFORM identity_lock(expected);
    SELECT * INTO STRICT provider FROM sso_providers WHERE slug=data->>'provider'
        AND enabled AND policy_revision=(data->>'revision')::bigint AND policy IS NOT NULL FOR SHARE;
    observation:=clock_timestamp();
    deadline:=least(to_timestamp((data->>'expires')::bigint),
       issued+make_interval(secs=>300-(provider.policy->>'propagation_seconds')::integer));
    IF (expected).lifecycle NOT IN ('empty','serving') OR issued>observation OR
        deadline<=observation+interval '2 seconds' OR preview IS NULL OR external_id IS NULL OR
        length(external_id) NOT BETWEEN 1 AND 1024 OR length(principal)<>16 OR
        EXISTS(SELECT FROM authority_history WHERE installation_id=site AND operation_id=op) THEN
        RAISE EXCEPTION 'stale federation' USING ERRCODE='42501';
    END IF;
    DELETE FROM saml_seen_assertions WHERE expires_at<=observation;
    INSERT INTO saml_seen_assertions(provider_id,assertion_id,expires_at)
        VALUES(provider.id,event,observation+interval '5 minutes');
    issuer_hash:=sha256(int8send(provider.id)||convert_to(provider.policy->>'issuer','UTF8'));
    subject_hash:=sha256(convert_to(external_id,'UTF8'));
    SELECT * INTO previous FROM users WHERE provider_id=provider.id AND external_subject=external_id FOR UPDATE;
    IF FOUND THEN
        uid:=previous.id;
        SELECT subject_id INTO STRICT old_principal FROM identity_versions WHERE installation_id=site
            AND user_id=uid AND issuer_digest=issuer_hash AND subject_digest=subject_hash FOR UPDATE;
        IF old_principal<>principal OR previous.assertion_at>issued
           OR (previous.assertion_at=issued AND cardinality(groups_now)>0 AND
               (previous.evidence_until<=observation OR NOT groups_now <@ previous.sso_groups)) THEN
            RAISE EXCEPTION 'older assertion' USING ERRCODE='42501';
        END IF;
    ELSE
        -- Never link users by a mutable display name, email or username.
        INSERT INTO users(name,auth_source,provider_id,external_subject)
           VALUES('sso-'||encode(principal,'hex'),provider.protocol,provider.id,external_id) RETURNING id INTO uid;
        INSERT INTO identity_versions(installation_id,subject_id,user_id,revision,issuer_digest,subject_digest)
           VALUES(site,principal,uid,1,issuer_hash,subject_hash);
    END IF;
    member:=NOT coalesce(previous.disabled,false) AND EXISTS (
        SELECT FROM group_mappings m JOIN access_tiers t ON t.id=m.tier_id
          WHERE m.enabled AND m.provider_id=provider.id AND m.external_group=ANY(groups_now))
       AND NOT EXISTS (SELECT FROM group_mappings m JOIN access_tiers t ON t.id=m.tier_id
          WHERE m.enabled AND m.provider_id=provider.id AND m.external_group=ANY(groups_now)
           AND 'rsim.admin'=ANY(t.scopes));
    IF NOT member OR previous.evidence_until<=observation OR previous.sso_groups IS DISTINCT FROM groups_now THEN
        PERFORM invalidate_subject(site,principal);
    END IF;
    UPDATE users SET assertion_at=issued,checked_at=observation,
        evidence_until=CASE WHEN member THEN deadline ELSE observation END,
        sso_groups=CASE WHEN member THEN groups_now ELSE '{}'::text[] END WHERE id=uid;
    UPDATE identity_versions SET enabled=member,validated_at=CASE WHEN member THEN observation END,
        valid_until=CASE WHEN member THEN deadline END WHERE installation_id=site AND subject_id=principal;
    IF member THEN
        SELECT * INTO STRICT rights FROM effective_rights(uid);
        DELETE FROM access_verifiers WHERE installation_id=site AND subject_id=principal AND kind='session';
        INSERT INTO access_verifiers(installation_id,subject_id,revision,verifier,kind,issued_at,expires_at,
            last_used_at,issued_scopes,allowed_tables,handle)
        SELECT site,principal,i.revision,ticket,'session',observation,deadline,observation,rights.scopes,
            rights.allowed_tables,op FROM identity_versions i WHERE i.installation_id=site AND i.subject_id=principal;
    END IF;
    IF NOT preview THEN
        PERFORM record_identity(expected,op,principal,CASE WHEN member THEN 47 ELSE 48 END,
            change_hash,outcome_event);
    END IF;
    RETURN member;
END $$;


CREATE FUNCTION set_service(site bytea, principal bytea, spec jsonb) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    instance bytea:=decode(spec->>'instance','hex');
    holder text:=spec->>'service';
    responsible bytea:=decode(spec->>'owner','hex');
    purpose_code integer:=(spec->>'purpose')::integer;
    root_id bytea:=decode(spec->>'key','hex');
    key_no bigint:=(spec->>'version')::bigint;
    deadline timestamptz:=to_timestamp((spec->>'expires')::bigint);
    previous_instance bytea:=decode(spec->>'retiring','hex');
BEGIN
    IF previous_instance IS NOT NULL THEN
        UPDATE service_grants SET revoked=true WHERE installation_id=site AND instance_id=previous_instance
           AND service=holder::name AND owner_id=responsible AND NOT revoked;
        IF NOT FOUND THEN RAISE EXCEPTION 'workload unavailable' USING ERRCODE='42501'; END IF;
        DELETE FROM service_leases WHERE installation_id=site AND instance_id=previous_instance;
    END IF;
    IF (spec->>'enabled')::boolean IS FALSE AND previous_instance=instance THEN RETURN; END IF;
    IF instance=principal OR responsible=principal OR instance=responsible OR instance=previous_instance
        OR deadline NOT BETWEEN clock_timestamp()+interval '2 seconds' AND clock_timestamp()+interval '90 days'
        OR NOT (CASE holder
            WHEN 'rsim_api' THEN purpose_code IN (1,2,3,4,6)
            WHEN 'rsim_collector' THEN purpose_code IN (1,2,3,4,5,13)
            WHEN 'rsim_rotation' THEN purpose_code IN (1,2,3,4,13,14)
            WHEN 'rsim_backup' THEN purpose_code IN (10,15)
            WHEN 'rsim_audit' THEN purpose_code=9
            WHEN 'rsim_git' THEN purpose_code=7
            WHEN 'rsim_webhook' THEN purpose_code=8
            ELSE false END)
        OR controlled_rights(site,principal) ? encode(responsible,'hex')
        OR NOT EXISTS (SELECT FROM identity_versions i CROSS JOIN LATERAL effective_rights(i.user_id) g
              WHERE i.installation_id=site AND i.subject_id=responsible AND i.enabled
                AND i.issuer_digest IS NULL AND 'rsim.admin'=ANY(g.scopes))
        OR NOT EXISTS (SELECT FROM key_versions k WHERE k.installation_id=site AND k.key_id=root_id
              AND k.key_version=key_no AND k.recipient_id=instance AND k.purpose=purpose_code AND k.status='active')
        OR EXISTS(SELECT FROM service_grants g WHERE g.installation_id=site AND g.instance_id=instance
              AND (g.revoked OR g.service<>holder::name OR g.owner_id<>responsible OR g.purpose=purpose_code))
    THEN RAISE EXCEPTION 'workload grant refused' USING ERRCODE='42501'; END IF;
    INSERT INTO service_grants VALUES(site,holder::name,instance,responsible,instance,purpose_code,
        root_id,key_no,deadline,false);
END $$;

CREATE FUNCTION apply_access(expected installation, op bytea, actor bytea, code integer, request_digest bytea,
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
    IF (code IN (32,33,34,37,38,39,40,43,44,45,46) AND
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
END $$;

CREATE OR REPLACE FUNCTION identity_attempt(expected installation, attempt bytea, action_code integer,
    source_hash bytea, account_name text, proof bytea, isolation bytea, allow_local boolean)
    RETURNS TABLE (status integer, actor bytea, verifier_hash text) LANGUAGE plpgsql AS $$
DECLARE
    site bytea := (expected).installation_id;
    account_hash bytea := sha256(convert_to(account_name,'UTF8'));
    allowed boolean := false;
BEGIN
    PERFORM identity_lock(expected);
    IF action_code IS NULL OR action_code NOT IN (10,11,12,15,16)
       OR ((expected).lifecycle = 'recovery') <> (action_code IN (15,16))
       OR ((expected).lifecycle = 'enrolling') <> (action_code = 10)
       OR account_name IS NULL OR octet_length(account_name) > 256 THEN
        RAISE EXCEPTION 'identity action denied' USING ERRCODE = '42501';
    END IF;
    DELETE FROM identity_attempts WHERE installation_id = site
        AND stamp <= clock_timestamp() - interval '15 minutes';
    IF (SELECT count(*) FROM identity_attempts WHERE installation_id = site AND source_digest = source_hash) >= 5
       OR (SELECT count(*) FROM identity_attempts WHERE installation_id = site AND account_digest = account_hash) >= 5 THEN
        status := 429;
        RETURN NEXT;
        RETURN;
    END IF;
    IF action_code = 10 THEN
        allowed := EXISTS (SELECT FROM enrollment WHERE installation_id = site AND verifier = proof
             AND issued_at <= clock_timestamp() AND expires_at > clock_timestamp() + interval '2 seconds');
    ELSIF action_code = 12 THEN
        SELECT subject_id INTO actor FROM access_verifiers WHERE installation_id = site
            AND kind = 'session' AND verifier = proof;
        allowed := FOUND;
    ELSIF action_code = 15 THEN
        SELECT u.subject_id INTO actor FROM recovery_identity r
            JOIN recovery_control c USING (installation_id)
            JOIN identity_versions u USING (installation_id) JOIN users a ON a.id = u.user_id
            JOIN access_tiers t ON t.id = a.tier_id
            WHERE r.installation_id = site AND c.namespace = isolation AND c.recovery_epoch = (expected).recovery_epoch
              AND a.name = account_name AND a.auth_source = 'local' AND t.name = 'admin' AND t.built_in
              AND a.disabled AND NOT u.enabled AND NOT r.consumed AND c.permanent IS NULL
              AND (NOT c.local_was_disabled OR allow_local IS TRUE)
              AND r.verifier = proof AND r.issued_at <= clock_timestamp()
              AND r.expires_at > clock_timestamp() + interval '2 seconds';
        allowed := FOUND;
    ELSE
        SELECT u.subject_id, a.password_hash INTO actor, verifier_hash FROM users a
            JOIN identity_versions u ON u.user_id = a.id JOIN auth_settings s ON s.id = 1
            WHERE u.installation_id = site AND a.name = account_name AND a.auth_source = 'local'
              AND NOT a.disabled AND u.enabled AND s.local_enabled
              AND EXISTS (SELECT FROM authenticators f WHERE f.installation_id = site
                    AND f.subject_id = u.subject_id AND f.kind = 'password' AND NOT f.revoked)
              AND (action_code<>11 OR NOT EXISTS (SELECT FROM installation_policy p
                    WHERE p.installation_id=site AND p.enterprise))
              AND (action_code = 11 OR EXISTS (SELECT FROM recovery_control c
                    WHERE c.installation_id = site AND c.namespace = isolation
                      AND c.recovery_epoch = (expected).recovery_epoch AND c.permanent = u.subject_id
                      AND NOT c.confirmed));
        allowed := FOUND;
    END IF;
    INSERT INTO identity_attempts (installation_id,attempt_id,purpose,source_digest,account_digest,accepted)
        VALUES (site,attempt,action_code,source_hash,account_hash,allowed);
    status := CASE WHEN allowed THEN 200 ELSE 401 END;
    RETURN NEXT;
END $$;


CREATE FUNCTION principal_check(expected installation, lease bytea, holder bytea, boot bytea, key_id bytea,
    version_no bigint, token bytea, action_code integer, reservation bytea)
  RETURNS TABLE (actor bytea, permitted boolean, remaining_us bigint, delegation bytea, scopes text[],
     tables text[], account_id bigint, account_name text, auth_source text, tiers text[], credential_id bytea)
  LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    observed timestamptz;
    user_access record;
BEGIN
    PERFORM guard_mutation(expected,lease,'rsim_api',holder,boot,1,key_id,version_no,holder,false);
    observed:=clock_timestamp();
    SELECT * INTO user_access FROM active_access(site,token,observed);
    IF NOT FOUND THEN RETURN; END IF;
    actor:=user_access.actor;
    credential_id:=user_access.handle;
    delegation:=CASE WHEN user_access.kind='token' THEN credential_id END;
    scopes:=user_access.scopes;
    tables:=user_access.tables;
    account_id:=user_access.uid;
    account_name:=user_access.account;
    auth_source:=user_access.source;
    SELECT g.tiers INTO STRICT tiers FROM effective_rights(account_id) g;
    remaining_us:=floor(extract(epoch FROM user_access.until_at-observed)*1000000)::bigint;
    permitted:=action_code IN (120,121) AND 'rsim.twin.query'=ANY(user_access.scopes);
    IF reservation IS NOT NULL THEN
        IF NOT EXISTS (SELECT FROM audit_reservations a WHERE a.installation_id=site
            AND a.operation_id=reservation AND a.actor_id=user_access.actor
            AND a.delegation_id IS NOT DISTINCT FROM delegation
            AND a.operation_code=action_code AND a.service=session_user AND a.issued_xid<>pg_current_xact_id()
            AND a.stream='activity' AND a.permission_code=1 AND a.remaining>0
            AND a.epoch=(expected).recovery_epoch AND a.authorization_revision=(expected).authorization_revision)
        THEN RAISE EXCEPTION 'unauthorized request' USING ERRCODE='42501'; END IF;
        UPDATE access_verifiers SET last_used_at=greatest(last_used_at,observed)
            WHERE installation_id=site AND verifier=token AND expires_at>clock_timestamp();
        IF NOT FOUND THEN RETURN; END IF;
    END IF;
    PERFORM guard_mutation(expected,lease,'rsim_api',holder,boot,1,key_id,version_no,holder,false);
    IF user_access.until_at<=clock_timestamp() THEN RETURN; END IF;
    RETURN NEXT;
END $$;

-- Recovery never lowers the selected administrator assurance. The two
-- replacement devices and successful local authentication commit together.
CREATE FUNCTION recovery_profile(expected installation, isolation bytea)
  RETURNS TABLE(enterprise boolean, origin text, subject bytea) LANGUAGE plpgsql AS $$
BEGIN
    PERFORM identity_lock(expected);
    RETURN QUERY SELECT p.enterprise,p.web_origin,c.permanent FROM installation_policy p
        JOIN recovery_control c USING(installation_id) WHERE p.installation_id=(expected).installation_id
        AND (expected).lifecycle='recovery' AND c.namespace=isolation AND NOT c.confirmed
        AND c.recovery_epoch=(expected).recovery_epoch AND c.permanent IS NOT NULL;
END $$;

CREATE FUNCTION recover_factors(expected installation, isolation bytea, principal bytea, devices jsonb)
    RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    site bytea:=(expected).installation_id;
    device jsonb;
BEGIN
    PERFORM identity_lock(expected);
    IF NOT EXISTS(SELECT FROM recovery_profile(expected,isolation) f WHERE f.enterprise AND f.subject=principal)
        OR jsonb_array_length(devices) IS DISTINCT FROM 2 THEN
        RAISE EXCEPTION 'administrator verification required' USING ERRCODE='42501';
    END IF;
    FOR device IN SELECT value FROM jsonb_array_elements(devices) LOOP
        INSERT INTO authenticators(installation_id,subject_id,factor_id,kind,verifier,revision,device_hash,credential_hash)
            SELECT site,principal,substring(sha256(convert_to(device->>'id','UTF8')) FROM 1 FOR 16),
               'webauthn',convert_to(device::text,'UTF8'),revision,
               sha256(convert_to((device->'public_key')::text,'UTF8')),sha256(convert_to(device->>'id','UTF8'))
            FROM identity_versions WHERE installation_id=site AND subject_id=principal AND enabled;
    END LOOP;
END $$;

CREATE FUNCTION confirm_factors() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.confirmed AND NOT OLD.confirmed AND NOT protected_admins(NEW.installation_id) THEN
        RAISE EXCEPTION 'permanent factors unavailable' USING ERRCODE='42501';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER confirm_factors BEFORE UPDATE OF confirmed ON recovery_control
    FOR EACH ROW EXECUTE FUNCTION confirm_factors();

ALTER FUNCTION runtime_permissions() RENAME TO pre_administration_permissions;
CREATE FUNCTION runtime_permissions() RETURNS TABLE (service name, procedures name[])
    LANGUAGE sql IMMUTABLE AS $$
    SELECT p.service,p.procedures || CASE p.service
        WHEN 'rsim_authority' THEN ARRAY['access_attempt','apply_access','federation_state','apply_federation','recovery_profile','recover_factors']::name[]
        WHEN 'rsim_api' THEN ARRAY['principal_check']::name[]
        ELSE ARRAY[]::name[] END FROM pre_administration_permissions() p
$$;
DO $$
BEGIN
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM PUBLIC',current_schema());
    IF current_schema()<>'public' THEN RETURN; END IF;
    IF current_user<>'rsim_owner' THEN RAISE EXCEPTION 'owner required' USING ERRCODE='42501'; END IF;
    ALTER FUNCTION identity_attempt SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION access_attempt SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION apply_access SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION federation_state SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION apply_federation SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION recovery_profile SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    ALTER FUNCTION recover_factors SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION access_attempt,apply_access,federation_state,apply_federation,recovery_profile,recover_factors TO rsim_authority;
    ALTER FUNCTION principal_check SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp;
    GRANT EXECUTE ON FUNCTION principal_check TO rsim_api;
    PERFORM verify_runtime_grants();
END $$;
