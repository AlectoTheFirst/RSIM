---
title: Deployment
description: Container images, Compose stack and Kubernetes Helm chart deployment for rsim.
---

## Containers

The deployment manifests on this branch are for isolated qualification. They require a signed site profile, digest-pinned images containing the pilot launcher and a separately administered authority. The current application images cannot start this profile. Keep existing installations isolated until the recovery and migration checks pass.

`compose.yaml` separates the live, recovery and conversion environments. No service starts without an explicit profile. Provision PostgreSQL and the role-specific mounts before starting the services. rsim encrypts its protected data independently of disk or volume settings. Run migrations with the migrator identity. Give each service a private credential directory and a trusted database CA. Only the backup worker receives the separate read-only dump login.

See `deploy/tests/security/compose/README.md` for the host, mount and fencing requirements. Run the static checks from the repository root with `python3 -B deploy/tests/security/compose/check.py`.

## Kubernetes

The chart in `deploy/helm/rsim` connects to a separately managed PostgreSQL 17 service. Use `deploy/helm/rsim-database` for an isolated in-cluster primary on pre-provisioned storage. It separates readers, writers and maintenance jobs. The site must enforce workload admission, network isolation and exclusive writer access. The three profiles under `ci/` contain synthetic values for rendering only.

See `deploy/helm/rsim/README.md` for the prerequisites. Run `ruby deploy/tests/security/helm/check.rb` with Helm installed to lint and render the profiles and check the permitted mounts and network policies.
