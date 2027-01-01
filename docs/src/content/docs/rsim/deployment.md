---
title: Deployment
description: Container images, Compose stack and Kubernetes Helm chart deployment for rsim.
---

## Snapshot keys

Use separate keys for each instance. AES-256-GCM encrypts the snapshot files in segments. An ML-KEM-1024 envelope protects the encryption and naming keys. For an existing v0.1.23 store, follow [offline conversion](/RSIM/rsim/snapshot-management/#offline-conversion) instead of running `init-keys`.

Before the first collection or demo seed, run the following command outside the repository.

```sh
rsim-collect --data "$HOME/rsim-data" init-keys
```

This creates `$HOME/rsim-data.snapshot-keys/envelope.cms` and `$HOME/rsim-data.snapshot-keys/private.key`. It refuses to overwrite either file. The first `run` or `seed` initializes the encrypted store. For a different data folder, the default key directory is the folder path with `.snapshot-keys` appended.

To override the defaults, set both `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY` to absolute file paths outside the data folder. The collector, CLI, MCP server and API need the same two files. Give only the collector write access to the store. Give readers read-only access to the store and both key files. Restrict key files to the service account or a dedicated group. Save separate recovery copies of both files outside snapshot backups. Losing either file prevents recovery.

- <a id="offline-conversion" href="/RSIM/rsim/snapshot-management/#offline-conversion">Offline conversion</a>
- <a id="back-up-and-restore-snapshots" href="/RSIM/rsim/snapshot-management/#back-up-and-restore-snapshots">Back up and restore snapshots</a>

## Containers

The `rsim` image contains `rsim-api`, `rsim-inventory` and `rsim`. The `rsim-collect` image contains the collector and the demo estates at `/usr/share/rsim/demo` and `/usr/share/rsim/demo-global`. Compose starts PostgreSQL 17.12 and serves the API and browser UI at `http://localhost:8787/`. The `collect` profile adds the collector.

For a new instance, run these steps from the repository root with Podman Compose or Docker Compose.

1. In the local `.env` file, set `RSIM_DB_PASSWORD` to the output of `openssl rand -hex 16`. Set `RSIM_ENV_FILE` to the absolute path of a file outside the repository.
2. In that external file, set `RSIM_SECRET_KEY` to the output of `openssl rand -hex 32`. Keep this key for the life of the database. The collector also reads secrets for `env` and `env-url` credentials from this file. The API reads only `RSIM_SECRET_KEY`.
3. In `.env`, set `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY` to the absolute host paths of the [snapshot keys](#snapshot-keys). The bind mounts are read-only. Make the files readable by container UID 65532 (mode 0400) or its dedicated group 65532 (mode 0440). Account for the host ID mapping with rootless containers.
4. Run `podman compose up --build -d`. Open `http://localhost:8787/` and create the first admin on the setup page.
5. Add devices in [Inventory](/RSIM/rsim/collection/#postgresql-inventory). Run `podman compose --profile collect up --build -d`.

The volume `rsim-data` holds the encrypted store and the pins. The API mounts it read-only. The volume `rsim-db` holds the database. A new instance has no snapshot. The views Trace, Topology, Tables and Coverage show "no snapshot" until the collector writes the first snapshot, and the view Inventory works at once.

## Check the API and snapshot

`GET /healthz` checks that the API responds. `GET /readyz` also checks the inventory database when configured. Both can succeed before the first snapshot loads.

Before running a trace, request `GET /v1/twins`. In the store entry, `held` identifies the loaded snapshot and `newest` identifies the latest snapshot on disk. If `held` is null or differs from `newest`, check `reload_error` and the [snapshot control](/RSIM/rsim/browser-ui/#snapshot-control).

## Kubernetes

The Helm chart `deploy/helm/rsim` installs one instance. It creates one pod with `rsim-api` and, when `collector.enabled` is true, the collector on one volume with the data folder `/data/rsim`, plus a PostgreSQL StatefulSet for the inventory and sign-in. `rsim-api` applies the database migrations at startup, so the chart has no migration job.

For routers outside the pod's network, configure [SSH jump hosts](/RSIM/rsim/remote-collection/) in Inventory. Set [snapshot retention](/RSIM/rsim/snapshot-management/#snapshot-retention) in the same inventory.

### Keep both images on one release

For GitOps, select the API and collector together from a trusted GitHub release. Check out its tag in the source repository and run the following commands there. The GitHub CLI downloads the chart, the two image digests in `release.json` and the checksums. The Python script checks the assets against each other and the tagged commit and tree. The checksums alone cannot establish who published the release.

```sh
set -eu
tag=$(git describe --tags --exact-match HEAD)
assets=$(mktemp -d)
selected="$assets/selected.json"
gh release download "$tag" --repo AlectoTheFirst/RSIM --dir "$assets" \
  --pattern 'rsim-*.tgz' --pattern release.json --pattern SHA256SUMS
python3 deploy/helm/release_pair.py select --tag "$tag" \
  --repository AlectoTheFirst/RSIM --assets "$assets" --output "$selected"
helm template rsim "$assets/rsim-${tag#v}.tgz" -n rsim \
  --set secrets.existingSecret=rsim-db --set collector.enabled=true \
  --set-string 'api.publicOrigins[0]=http://localhost:8787' -f "$selected"
```

Render with your instance settings and the selected file last. Keep the chart archive and the complete selected values file together in one GitOps revision. Avoid any other image overrides. If an asset is missing or validation fails, keep the current revision. A retry of the release workflow accepts only identical assets.

During rollout, first compare the desired Deployment's `rsim.dev/revision` and `rsim.dev/tree` pod annotations with the selected source. Check the API and collector image digests on the running pod. For a seeded demo, check that the `seed` init container ran the selected collector image. Then check pod readiness and `GET /readyz`. To roll back, restore the previous GitOps revision with its chart and both pins and repeat these checks.

### Install with legacy image tags

For older releases without a release record, the two registry tags update separately. An interrupted publication can leave only one image available or a consumer can read tags from different releases. Keep a working pair until both tags are verified. If you expect a release record and it is missing, stop the promotion.

For a new store, use a checkout of the release that matches the images. The example uses `v0.1.29` and the release name `rsim`. The published images run on Linux AMD64. The cluster needs storage for the snapshot and database volumes.

Create a file at `$HOME/rsim-db.env` outside the repository. Set `postgres-password` to the output of `openssl rand -hex 16` and `secret-key` to the output of `openssl rand -hex 32`. Use one `key=value` per line. Keep the file and both [snapshot keys](#snapshot-keys) out of Helm values.

```sh
tag=v0.1.29
kubectl create namespace rsim
kubectl -n rsim create secret generic rsim-db --from-env-file="$HOME/rsim-db.env"
kubectl -n rsim create secret generic rsim-envelope --from-file="$HOME/rsim-data.snapshot-keys/envelope.cms"
kubectl -n rsim create secret generic rsim-private --from-file="$HOME/rsim-data.snapshot-keys/private.key"
helm install rsim deploy/helm/rsim -n rsim \
  --set secrets.existingSecret=rsim-db \
  --set image.repository=ghcr.io/alectothefirst/rsim --set-string image.tag="$tag" \
  --set collector.enabled=true \
  --set collector.image.repository=ghcr.io/alectothefirst/rsim-collect --set-string collector.image.tag="$tag" \
  --set-string 'api.publicOrigins[0]=http://localhost:8787' --wait
kubectl -n rsim port-forward svc/rsim 8787:8787
```

Open `http://localhost:8787/` and create the first admin before exposing the service. For an existing instance, preserve the database credentials, snapshot keys and volume claims. Follow [offline conversion](/RSIM/rsim/snapshot-management/#offline-conversion) for a v0.1.23 store.

| Value | Content |
|---|---|
| `image`, `collector.image` | Set each `repository` and use the GitHub release tag including `v`. A `digest` takes precedence over a tag. |
| `persistence.claimName` | Name of the snapshot volume claim the chart manages. The default is the full instance name with the suffix `-data`. For an upgrade, protect the original claim from pruning and verify the converted store on the new claim before switching. |
| `snapshotKeys.envelopeSecret`, `snapshotKeys.privateKeySecret` | Separate Secret names. Defaults append `-envelope` and `-private` to the full instance name. The API, collector and demo seed mount `envelope.cms` and `private.key` read-only with mode 0440 and the pod group. |
| `secrets.existingSecret` | A Secret with the key `postgres-password` and the optional key `secret-key`. Use hex digits only for the password, because the password goes into the database URL. `secret-key` is 64 hex digits from `openssl rand -hex 32`, passed to `rsim-api` and the collector as `RSIM_SECRET_KEY`. With no key, the API refuses managed secrets and the secrets of a GitHub source. Keep the key across upgrades. |
| `collector.enabled`, `collector.envSecret` | The collector container and the optional Secret with its env file under the key `collect.env` for `env` and `env-url` credential secrets. With no env file, the collector uses only managed credentials. |
| `collector.strictPins` | Rejects unpinned SSH host keys and unpinned certificates when using certificate pins. The default is `false`. [Replacing a router pin](/RSIM/rsim/remote-collection/#ssh-host-keys) allows the next SSH key for that route. |
| `demo.seed` | Runs an init container with the collector image to seed `/usr/share/rsim/<demo.estate>` when the store is empty |
| `demo.estate` | The folder of the demo estate in the collector image, `demo` or `demo-global`. The default is `demo` |
| `ingress.host`, `ingress.tls.secretName`, `api.trustedProxies` | The host behind the ingress. An HTTPS host needs the address of the proxy in `api.trustedProxies`. |
| `networkPolicy.apiFrom` | The peers that can reach the API port, by default the namespace `traefik` |

The chart keeps the snapshot volume claim after uninstall. The CI examples in `deploy/helm/rsim/ci/` use dummy image digests and example hosts.
