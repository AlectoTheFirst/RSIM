-- The ignored devices: the names of the devices that the twin sees and that
-- the card of the seen devices leaves out, each with the user who ignored it
-- and the time.

CREATE TABLE ignored_devices (
    name text PRIMARY KEY CHECK (name ~ '^[^/[:space:]]+$'),
    actor text NOT NULL,
    ignored_at timestamptz NOT NULL DEFAULT now()
);
