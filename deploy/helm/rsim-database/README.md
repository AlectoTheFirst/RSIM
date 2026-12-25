# Isolated PostgreSQL 17 for rsim

Deploy this release separately from [the application](../rsim/README.md). It starts exactly one pre-provisioned primary. It creates a private Service, a nonprivileged workload, an immutable PostgreSQL configuration, a dedicated service account and an optional network policy. It never creates or deletes a data volume, generates credentials, initializes a database or migrates a schema.

## Prepare a site

1. Reserve the private Service address. Set the release, namespace, installation, zone, node, writer epoch and approved client release and role pairs. Use a separate primary and fresh credentials for each zone. Use `networkPolicy: platform` to delegate network policies to the platform. This setting needs no `authorityAddress` or `applicationNamespace`. The default `chart` policies use both for live and recovery installations. Conversion has no authority peer. Both modes accept a site record without `evidence.network`.
2. Provision an existing ReadWriteOncePod claim for this primary. Bind its name, UID, storage class, volume and placement in the signed site record. The controller must recheck the actual UID, attachment, mount identity and writer fence at each launch. A name match alone is insufficient. Supply a private `data` directory owned by 999 with mode 0700 containing the prepared PostgreSQL 17 cluster. Keep WAL and tablespaces local. Disable configuration overrides. The application protects its data independently of volume encryption.
3. Prepare the separate claims named `INSTALLATION-ZONE-postgres-profile`, `INSTALLATION-ZONE-postgres-proof` and `INSTALLATION-ZONE-postgres-tls`. Use the [signed launcher protocol](../../tests/security/pilot/README.md) with role `postgres`, UID 999 and no database URL. The proof claim contains the signature and host admission socket. The TLS claim contains `server.pem`, `server.key` and the trusted login CA `client-ca.pem`. Keep all private keys and identity files outside deployment values and ordinary backups.
4. Sign the profile only after checking the rendered configuration. Its settings contain numeric `data_device` and `data_inode` for the data directory as seen by the role, plus `configuration` and `access`, the SHA-256 digests of the exact ConfigMap file bytes including the final newline for `postgresql.conf` and `pg_hba.conf`. Supply the `cluster` object with `namespace`, `database`, `claim`, `claim_uid`, `class`, `database_evidence` and `storage_evidence`. Encode digests in the profile as 32-byte arrays. Match the evidence in the site record. The init container has only read access. Startup and readiness check the same binding.
5. Configure the application chart with the same database name and address, `database.release`, `database.namespace` and a certificate host of the form `RELEASE.NAMESPACE.svc.CLUSTER-DOMAIN`. Mount a separate `client.pem` and `client.key` beside each role's password and server CA bundle. Use owner-only, single-link files with mode 0400. The certificate common name must equal the PostgreSQL login. Give the backup worker a second identity for `rsim_dump` in `dump.pem` and `dump.key` beside `dump.pgpass`. Configure the authority host with `RSIM_INVENTORY_CLIENT_AUTH=required` and its own private database identity. Restart the affected role with current credentials after renewal.
6. Require the admission controller to reject unapproved label, image, claim or workload changes. Verify refusal of a database login without its matching certificate or password. Test denied second attachments on the same and a different node. Stop and fence the primary before changing the claim, configuration or node. Rotate the profile and admission evidence for each change.

For a site replacement, retire the importer after a confirmed import. Stop the primary and use a new immutable configuration for the same claim with `zone: recovery`, only the `verify-api` client and `replacementAudit: true`. Sign the new configuration and recheck the claim before restarting. The independent [recovery audit worker](../../tests/security/pilot/receivers.md) runs alongside the authority with its own `rsim_audit` login, `RSIM_INVENTORY_CLIENT_AUTH=required` and separate client identity. Release these credentials only after verification. Omit the option for a drill.

The database accepts TLS 1.3, a role-matched client certificate and SCRAM credentials. The ConfigMap derives its database allowlist from the admitted clients. Use a fresh release configuration and signed profile when the client set changes.

For admission after container creation, set `admissionWaitSeconds` to an integer from 1 to 120. Use the same [separate preflight and run directories](../rsim/README.md#admit-each-container-after-creation) on the database profile and proof claims. Verify the claim UID, primary identity and data directory on both starts. The service requires a fresh decision for its writable mount. Leave the option unset when using pre-provisioned profiles.

## Static qualification

Run these commands from the repository root. The input files use synthetic identities, private test endpoints and non-resolving image references.

```sh
helm lint --strict deploy/helm/rsim-database -f deploy/helm/rsim-database/ci/live.yaml
ruby deploy/tests/security/pilot/primary.rb
```

Rendering cannot prove live admission or exclusive attachment.
