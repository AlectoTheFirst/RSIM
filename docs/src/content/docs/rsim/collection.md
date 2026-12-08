---
title: Collection
description: Device collection with rsim-collect, vendor credentials, PostgreSQL inventory and the synthetic demo estate.
---

`rsim-collect` reads devices into a snapshot store:

```sh
rsim-collect --env <env file> --data <data folder> run --repeat
```

The env file has one `KEY=VALUE` on each line. The doc comment of `crates/rsim-collect/src/bin/rsim-collect.rs` lists each key. Keep the env file and the data folder outside the repository.

## Vendor environment keys

| Vendor | Transport | Env keys |
|---|---|---|
| VyOS, NX-OS, IOS-XR, IOS-XE | SSH | `<P>_<NAME>_IP`, `<P>_USER` with `<P>_PASS`, `<P>_KEY_FILE` or `<P>_AGENT`, optional `<P>_VIA`, `<P>_PROXY` and `<P>_CAPTURE_BGP` (`sessions`, `all` or `off`), where `<P>` is `VYOS`, `NXOS`, `IOSXR` or `IOSXE` |
| UniFi | HTTPS | `UNIFI_CONTROLLER`, `UNIFI_SITES`, `UNIFI_API_KEY` or `UNIFI_USER` and `UNIFI_PASS` |
| VeloCloud SD-WAN | HTTPS | `VELOCLOUD_<NAME>_URL`, `VELOCLOUD_<NAME>_TOKEN`, `VELOCLOUD_<NAME>_ENTERPRISES` and `VELOCLOUD_<NAME>_RELEASE` (`discover <name>` lists enterprises and `probe <name>` tests access) |
| Equinix Fabric and Network Edge | HTTPS | `EQUINIX_<NAME>_URL`, `EQUINIX_CLIENT_ID`, `EQUINIX_CLIENT_SECRET` and optional `EQUINIX_NETWORK_EDGE=on` |
| Proxmox VE | HTTPS | `PVE_<NAME>_URL` and `PVE_<NAME>_TOKEN` (`probe <name>` reads version and cluster status) |

## PostgreSQL inventory

The inventory can also stay in PostgreSQL. Device groups hold the credential, route, SSH settings, TLS trust, collection interval (`interval_seconds`), collection mode (`auto` or `manual`) and collector settings, and a device inherits each setting from its group unless it overrides it. A credential has one of 3 sources: `env` references a prefix in the env file, `env-url` references a key whose URL holds a login, and `managed` holds the kind (`password`, `ssh-key` or `api-key`), the user and the secret in the database sealed with `RSIM_SECRET_KEY`. The Inventory page and `PUT /v1/inventory/credentials/<name>` write a managed secret, and no response returns it. Each change increments the inventory version and writes an audit record, and each snapshot records the inventory version that its cycle read.

```sh
export RSIM_INVENTORY_URL=postgres://rsim:<password>@127.0.0.1:5432/rsim
rsim-inventory migrate
rsim-inventory import-env <env file>     # the groups, devices and routes of the env file
rsim-collect --env <env file> --data <data folder> run --repeat
rsim-api --inventory "$RSIM_INVENTORY_URL" --env <env file>   # GET and PUT /v1/inventory/...
```

With `RSIM_INVENTORY_URL` set, `rsim-collect` checks the inventory version before each cycle and reloads its configuration only when the version changes. The env file is then optional and gives only the secrets of `env` and `env-url` credentials. A device with `collection` set to `manual` runs only on an explicit request from the API ("Collect now"), which wakes the collector through PostgreSQL `NOTIFY rsim_collect`.

## Demo estate

The demo estate is a synthetic Cisco enterprise of 40 devices in 2 sites, Frankfurt and Paris. Each site has an NX-OS data centre fabric with EVPN, VXLAN and vPC, an IOS-XE campus, 2 IOS-XR WAN routers and an IOS-XE internet edge. `demo/` holds the command replies of each device across 3 cycles. The seed writes them into a new store through the fake transport of the collector with no network and refuses a store that already has a snapshot. With `--if-empty`, it writes nothing and succeeds:

```sh
rsim-collect --data <data folder> seed --demo demo
```

`cargo run -p rsim-collect --example demo_enterprise -- demo` generates `demo/` again from `crates/rsim-collect/examples/demo_enterprise/`, and `cargo test -p rsim-collect --test integration demo::` fails when `demo/` does not match its output.
