-- The other names of a device, which the link join and the search match.

ALTER TABLE devices
    ADD COLUMN other_names text[] NOT NULL DEFAULT '{}';
