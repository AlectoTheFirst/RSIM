-- The SSH reads of the nodes of a Proxmox VE device: the credential of the
-- nodes and the pairs node=host.

ALTER TABLE device_groups
    ADD COLUMN node_credential text REFERENCES credentials (name),
    ADD COLUMN node_hosts text;

ALTER TABLE devices
    ADD COLUMN node_credential text REFERENCES credentials (name),
    ADD COLUMN node_hosts text;
