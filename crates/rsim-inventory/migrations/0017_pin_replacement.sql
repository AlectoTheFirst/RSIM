-- The scope rsim.inventory.pins: an allowed scope of an access tier and of
-- an API token, and a scope of the access tiers admin, superuser,
-- change-assessor and sre. The requests of a pin replacement: a request
-- names a device whose SSH host key pin the collector removes at its next
-- wake.

ALTER TABLE access_tiers
    DROP CONSTRAINT access_tiers_scopes_check,
    ADD CONSTRAINT access_tiers_scopes_check CHECK (
        scopes <@ ARRAY[
            'rsim.twin.query',
            'rsim.twin.topology',
            'rsim.twin.tables',
            'rsim.twin.export',
            'rsim.twin.sources',
            'rsim.twin.config',
            'rsim.twin.coverage',
            'rsim.twin.claims',
            'rsim.whatif.read',
            'rsim.whatif.write',
            'rsim.inventory.read',
            'rsim.inventory.collect',
            'rsim.inventory.pins',
            'rsim.inventory.write',
            'rsim.mcp',
            'rsim.tokens.own',
            'rsim.admin'
        ]
    );

ALTER TABLE api_tokens
    DROP CONSTRAINT api_tokens_scopes_check,
    ADD CONSTRAINT api_tokens_scopes_check CHECK (
        cardinality(scopes) > 0
        AND scopes <@ ARRAY[
            'rsim.twin.query',
            'rsim.twin.topology',
            'rsim.twin.tables',
            'rsim.twin.export',
            'rsim.twin.sources',
            'rsim.twin.config',
            'rsim.twin.coverage',
            'rsim.twin.claims',
            'rsim.whatif.read',
            'rsim.whatif.write',
            'rsim.inventory.read',
            'rsim.inventory.collect',
            'rsim.inventory.pins',
            'rsim.inventory.write',
            'rsim.mcp',
            'rsim.admin'
        ]
    );

-- The scopes of a tier stay in the order of the list.
UPDATE access_tiers SET scopes = ARRAY(
    SELECT s FROM unnest(ARRAY[
        'rsim.twin.query',
        'rsim.twin.topology',
        'rsim.twin.tables',
        'rsim.twin.export',
        'rsim.twin.sources',
        'rsim.twin.config',
        'rsim.twin.coverage',
        'rsim.twin.claims',
        'rsim.whatif.read',
        'rsim.whatif.write',
        'rsim.inventory.read',
        'rsim.inventory.collect',
        'rsim.inventory.pins',
        'rsim.inventory.write',
        'rsim.mcp',
        'rsim.tokens.own',
        'rsim.admin'
    ]) WITH ORDINALITY AS c (s, n)
    WHERE s = ANY (access_tiers.scopes) OR s = 'rsim.inventory.pins'
    ORDER BY n
)
WHERE name IN ('admin', 'superuser', 'change-assessor', 'sre');

CREATE TABLE pin_replacement_requests (
    device text PRIMARY KEY REFERENCES devices (name) ON DELETE CASCADE ON UPDATE CASCADE,
    actor text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now()
);
