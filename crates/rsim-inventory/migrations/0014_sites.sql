-- The sites, the source of the site and the location of a device, and the
-- requests of a site import. A request names an Infrahub device whose
-- sites the collector imports at its next wake.

CREATE TABLE sites (
    name text PRIMARY KEY CHECK (name ~ '^[^/[:space:]]+$'),
    display_name text,
    region text,
    region_code text,
    country text,
    country_code text,
    timezone text,
    metro text,
    metro_code text,
    source text NOT NULL CHECK (source = 'manual' OR source ~ '^infrahub:[^/[:space:]]+$')
);

ALTER TABLE devices
    ADD COLUMN site_source text
        CHECK (site_source = 'manual' OR site_source ~ '^infrahub:[^/[:space:]]+$');

UPDATE devices SET site_source = 'manual' WHERE site IS NOT NULL OR location IS NOT NULL;

CREATE TABLE site_import_requests (
    device text PRIMARY KEY REFERENCES devices (name) ON DELETE CASCADE ON UPDATE CASCADE,
    actor text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now()
);
