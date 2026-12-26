---
title: Deployment
description: Qualify an installation of rsim with separate role images, a trusted authority and PostgreSQL.
---

Keep this candidate out of production until the installed clients, migration, recovery and capacity checks have passed independently on both supported deployments. A build or successful startup does not approve a cutover.

## Prepare a site

1. Verify the release manifest, exact image digests, operating system and CPU architecture. Match each role to `deploy/release/targets.json`. Retain the manifest and verification roots with the offline kit.
2. Provision PostgreSQL 17 with a separate login and credential file for each service. Pin the primary, database name, trusted CA and expected login. Disable automatic promotion. Apply the role definitions under independent database administration. Only the migration job may apply the schema. Check the effective grants and the schema version before admitting workloads.
3. Provision a separate authority with its own continuity journal and trusted time. Create the installation identity, primary identity and sole writer identity. Pin the verification keys independently of the profiles. Give each service the signed profile for its workload, executable, deployment and validity window.
4. Provision the versioned file provider and independent recovery recipients. Obtain the archive receipt for each version before first use. Separate the publication, registry, recovery, audit, backup and managed credential keys. Keep the release device outside the live installation.
5. Establish the audit receiver, test its signed receipt and reserve completion capacity. Create the empty store and bind it to the same installation, registry and primary. Record the initial signed positions before enrollment.

## Compose

Render `compose.yaml` through `deploy/compose/pilot.py` with the verified `--images` lock. Check the expanded role settings, mount identity, file ownership and private credentials on the selected Docker Compose or Podman Compose installation. Select only the required environment. The recovery and conversion jobs use separate copies. Keep every alternate writer stopped. The database may run in a separate container. Use the host’s enforced writer lock and verify a competing writer cannot publish.

## Kubernetes

Use `deploy/helm/rsim-database` for a separately administered PostgreSQL primary in the cluster or select the approved existing primary. Render `deploy/helm/rsim` with the site values. Enable the installed role images and verify every digest and admission profile before starting the jobs. The three values files in `ci` are synthetic. Check each service account, mounted key purpose, access mode, schema identity and restart policy. Transfer the writer only after the previous instance has lost its lease, login and write access.

## Enrollment and start

Start the authority, receiver and authenticated API against the verified empty state. Submit the one-use enrollment proof over the approved HTTPS origin. Confirm that enrollment closes and that a second setup request fails. Verify local recovery access. Complete both authenticator registrations before enabling enterprise administration. Confirm that an unauthenticated read fails.

Check a permitted query and a denied operation with separate users. Confirm the audit receipts for both. Start the collector last. Verify a first publication, the observed inventory version and a second collection. Make a recovery set and verify it independently. Enable each schedule and integration only with a reviewed endpoint, fresh credential and scoped grant.

Follow [Operations and recovery](/RSIM/rsim/recovery/) for renewal, incidents, conversion, restoration and return to service.
