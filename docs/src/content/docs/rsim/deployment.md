---
title: Deployment
description: Container images, Compose stack and Kubernetes Helm chart deployment for rsim.
---

## Snapshot keys

Use separate keys for each instance. AES-256-GCM encrypts the snapshot files in segments. An ML-KEM-1024 envelope protects the encryption and naming keys. For an existing v0.1.23 store, follow [offline conversion](#offline-conversion) instead of running `init-keys`.

Before the first collection or demo seed, run the following command outside the repository.

```sh
rsim-collect --data "$HOME/rsim-data" init-keys
```

This creates `$HOME/rsim-data.snapshot-keys/envelope.cms` and `$HOME/rsim-data.snapshot-keys/private.key`. It refuses to overwrite either file. The first `run` or `seed` initializes the encrypted store. For a different data folder, the default key directory is the folder path with `.snapshot-keys` appended.

To override the defaults, set both `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY` to absolute file paths outside the data folder. The collector, CLI, MCP server and API need the same two files. Give only the collector write access to the store. Give readers read-only access to the store and both key files. Restrict key files to the service account or a dedicated group. Save separate recovery copies of both files outside snapshot backups. Losing either file prevents recovery.

### Offline conversion

Stop collection and pruning. Use a trusted v0.1.23 data folder with a published snapshot, its original restricted `keys` file and its `store` directory. Only `convert` reads this format. It preserves snapshot numbers, source IDs, scenario references and table bytes. It creates a fresh encryption key and separate key files for the destination.

Choose a new data folder outside the source. Its parent must exist. These examples use the default key paths.

```sh
rsim-collect --data "$HOME/rsim-new" convert --from "$HOME/rsim-old"
rsim-collect --data "$HOME/rsim-new" verify
```

The converter leaves the source untouched. Only snapshot history moves. Keep the collector's trust pins and other configuration separately. If interrupted, keep the source and retry with unused destination and key paths. Never replace a key file to clear an error.

### Back up and restore snapshots

Stop collection and pruning. Copy the complete encrypted `store/` directory, including `LOCK`, into a backup folder. Keep the envelope and private key in separate recovery locations outside the backup. To restore, recover both files at the configured paths for a **new** destination. For the example below, put them in `$HOME/rsim-restored.snapshot-keys/`.

```sh
rsim-collect --data "$HOME/rsim-restored" restore --from "$HOME/rsim-backup"
rsim-collect --data "$HOME/rsim-restored" verify
```

`restore` checks the backup and the staged copy before publishing. `verify` checks every segment, retained reference and table, including files outside the newest snapshot. A failure stops the operation. Keep readers off the destination until verification succeeds and known queries match.

Switch all readers together and start the collector last. Before the first write, rollback can use the original folder, keys and binaries. After new writes, preserve and reconcile both histories before rollback. Retire legacy copies and staging files only after a successful restore and the rollback window. Apply the site's retention policy to old backups and keep their keys until expiry.

## Containers

`Containerfile` builds 2 images: `rsim` with `rsim-api`, `rsim-inventory` and `rsim`, and `rsim-collect` with the collector, the demo estate in `/usr/share/rsim/demo` and the global demo estate in `/usr/share/rsim/demo-global`. `compose.yaml` starts a local instance with sign-in: PostgreSQL 17.12, `rsim-api` on `http://localhost:8787` and, with the profile `collect`, the collector. It works with `podman compose` and with Docker Compose.

1. Write the database password in the file `.env`, which Git ignores: `echo "RSIM_DB_PASSWORD=$(openssl rand -hex 16)" > .env`.
2. Write the key of the managed credentials in an env file outside the repository, and write the path of that file in `.env`: `echo "RSIM_SECRET_KEY=$(openssl rand -hex 32)" >> <env file>` and `echo "RSIM_ENV_FILE=<env file>" >> .env`. Keep the key, because another key cannot open the stored secrets. The same env file holds the secrets of the credentials of the source `env` or `env-url`. `rsim-api` reads only `RSIM_SECRET_KEY`.
3. Add the absolute host paths of the [snapshot keys](#snapshot-keys) to `.env` as `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY`. The bind mounts are read-only. Make the files readable by container UID 65532 (mode 0400) or its dedicated group 65532 (mode 0440). Account for the host ID mapping with rootless containers.
4. Start the instance with `podman compose up --build`.
5. Open `http://localhost:8787/` and create the first admin on the setup page.
6. Start the collector with `podman compose --profile collect up --build`. The collector reads the devices and the managed credentials from the inventory of the instance.

The volume `rsim-data` holds the encrypted store and the pins. The API mounts it read-only. The volume `rsim-db` holds the database. A new instance has no snapshot. The views Trace, Topology, Tables and Coverage show "no snapshot" until the collector writes the first snapshot, and the view Inventory works at once.

## Kubernetes

The Helm chart `deploy/helm/rsim` installs one instance. It creates one pod with `rsim-api` and, when `collector.enabled` is true, the collector on one volume with the data folder `/data/rsim`, plus a PostgreSQL StatefulSet for the inventory and sign-in. `rsim-api` applies the database migrations at startup, so the chart has no migration job.

For routers outside the pod's network, configure [SSH jump hosts](/RSIM/rsim/collection/#remote-collection-through-ssh-jump-hosts) in Inventory. Set [snapshot retention](/RSIM/rsim/collection/#snapshot-retention) in the same inventory.

Create two Secrets in the target namespace before installation. The following example uses the default [snapshot key](#snapshot-keys) paths above and the release name `rsim`. Keep the file contents out of Helm values and manifests.

```sh
kubectl create namespace rsim
kubectl -n rsim create secret generic rsim-envelope --from-file="$HOME/rsim-data.snapshot-keys/envelope.cms"
kubectl -n rsim create secret generic rsim-private --from-file="$HOME/rsim-data.snapshot-keys/private.key"
helm install rsim deploy/helm/rsim -n rsim -f <values file>
```

| Value | Content |
|---|---|
| `image`, `collector.image` | The images `rsim` and `rsim-collect`, by `digest` or `tag` |
| `persistence.claimName` | Name of the snapshot volume claim the chart manages. The default is the full instance name with the suffix `-data`. For an upgrade, protect the original claim from pruning and verify the converted store on the new claim before switching. |
| `snapshotKeys.envelopeSecret`, `snapshotKeys.privateKeySecret` | Separate Secret names. Defaults append `-envelope` and `-private` to the full instance name. The API, collector and demo seed mount `envelope.cms` and `private.key` read-only with mode 0440 and the pod group. |
| `secrets.existingSecret` | A Secret with the key `postgres-password` and the optional key `secret-key`. Use hex digits only for the password, because the password goes into the database URL. `secret-key` is 64 hex digits from `openssl rand -hex 32`, passed to `rsim-api` and the collector as `RSIM_SECRET_KEY`. With no key, the API refuses managed secrets and the secrets of a GitHub source. Keep the key across upgrades. |
| `collector.enabled`, `collector.envSecret` | The collector container and the optional Secret with its env file under the key `collect.env` for `env` and `env-url` credential secrets. With no env file, the collector uses only managed credentials. |
| `collector.strictPins` | Rejects unpinned SSH host keys and unpinned certificates when using certificate pins. The default is `false`. |
| `demo.seed` | Runs an init container with the collector image to seed `/usr/share/rsim/<demo.estate>` when the store is empty |
| `demo.estate` | The folder of the demo estate in the collector image, `demo` or `demo-global`. The default is `demo` |
| `ingress.host`, `ingress.tls.secretName`, `api.trustedProxies` | The host behind the ingress. An HTTPS host needs the address of the proxy in `api.trustedProxies`. |
| `networkPolicy.apiFrom` | The peers that can reach the API port, by default the namespace `traefik` |

`deploy/helm/rsim/ci/` has the value sets of the 3 instances `rsim`, `rsim-dev` and `rsim-demo` with example names. The volume of the data folder stays after an uninstall.
