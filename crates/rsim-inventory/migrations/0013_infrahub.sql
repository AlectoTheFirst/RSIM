-- The settings of an Infrahub instance: the branch, the schema profile, the
-- site filter and the site import.

ALTER TABLE device_groups
    ADD COLUMN branch text CHECK (branch ~ '^[^[:space:]]+$'),
    ADD COLUMN schema_profile text CHECK (schema_profile <> ''),
    ADD COLUMN facility_filter text CHECK (facility_filter <> ''),
    ADD COLUMN import_sites text CHECK (import_sites IN ('off', 'on'));

ALTER TABLE devices
    ADD COLUMN branch text CHECK (branch ~ '^[^[:space:]]+$'),
    ADD COLUMN schema_profile text CHECK (schema_profile <> ''),
    ADD COLUMN facility_filter text CHECK (facility_filter <> ''),
    ADD COLUMN import_sites text CHECK (import_sites IN ('off', 'on'));
