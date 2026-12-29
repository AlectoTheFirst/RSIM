---
title: Remote collection through SSH jump hosts
description: Inventory routes, env files and SSH host keys for remote collection.
---

Run one `rsim-collect` writer per snapshot store. The collector connects to the first jump host over SSH. Each jump host must allow SSH TCP forwarding (`direct-tcpip`) to the next host and port. The last jump host must reach the router's SSH port, normally 22. A shell login alone does not establish that forwarding works.

The jump hosts need no rsim software. A site that can only initiate outbound connections cannot use this route. rsim has no remote agent that sends results back to the central collector.

## Configure a route in Inventory

The Helm chart uses the [PostgreSQL inventory](/RSIM/rsim/collection/#postgresql-inventory). For [managed credentials](/RSIM/rsim/collection/#credentials), supply the same `RSIM_SECRET_KEY` to the API and the collector. Editing routes requires `rsim.inventory.write`. Requesting a collection requires `rsim.inventory.collect`.

1. In Credentials, add a credential for each jump host and a separate read-only credential for the routers. SSH accepts a password or a private key.
2. In Routes, select Add jump host. Enter a name, an address (`host` or `host:port`) and the host's credential. Save each host.
3. Select Add route. Give the route a name and select the jump hosts in order, starting with the one the collector can reach. Leave the proxy empty unless the first connection uses a proxy. Select Save.
4. In Devices, edit the group. Select the router credential and the route, then save. To test a single router first, open its device panel, select Override group settings and save the route on that device.
5. Select Collect now on one router. Check the last cycle in Devices and the [collection status](/RSIM/rsim/collection/#failed-reads). When it loads the inventory, the collector logs the device address and the jump hosts in connection order.

An empty device setting inherits the group route. For a directly reachable router in a group that uses jump hosts, create a named route with no proxy and no jump hosts. Select that route on the router.

## Env file without PostgreSQL

In this example, the collector reaches `edge` through `gateway` and then `branch`. It connects to `local` directly. The key files must be readable by the collector.

```text
JUMP_GATEWAY_IP=192.0.2.10
JUMP_GATEWAY_USER=transit
JUMP_GATEWAY_KEY_FILE=/run/keys/gateway
JUMP_BRANCH_IP=198.51.100.10:2222
JUMP_BRANCH_USER=transit
JUMP_BRANCH_KEY_FILE=/run/keys/branch

IOSXE_USER=readonly
IOSXE_KEY_FILE=/run/keys/routers
IOSXE_EDGE_IP=203.0.113.20
IOSXE_EDGE_VIA=gateway,branch
IOSXE_LOCAL_IP=192.0.2.20
```

`IOSXE_VIA` sets the jump hosts for all IOS-XE routers. A device value takes precedence. An empty `IOSXE_LOCAL_VIA=` skips the jump hosts for `local`. Proxy settings apply independently. The same rules apply to `VYOS`, `NXOS` and `IOSXR`.

For a single cycle, save the settings in `$HOME/collect.env` and [provision the snapshot keys](/RSIM/rsim/deployment/#snapshot-keys) for a new store. Leave `RSIM_INVENTORY_URL` unset. Check the [SSH host keys](#ssh-host-keys) before starting.

```sh
rsim-collect --env "$HOME/collect.env" --data "$HOME/rsim-data" run
rsim-collect --data "$HOME/rsim-data" status
```

For a failed section, `old` indicates a retained copy and `missing` indicates no successful read.

With `RSIM_INVENTORY_URL` set, the collector reads the routes from PostgreSQL. Configure the routes in Inventory or [import the env file](/RSIM/rsim/collection/#postgresql-inventory).

## SSH host keys

For SSH routers, the collector pins each host key on first contact by default. It rejects a key that differs from its pin. With `run --strict-pins` or Helm `collector.strictPins: true`, provision the verified public host keys in `<data folder>/pins` before starting the collector. The chart uses `/data/rsim/pins`.

Each SSH line has the form `ssh <route> <key type> <base64 public key>`. Use the first two fields of the OpenSSH public key without its comment. The direct router `local` uses `192.0.2.20` as its route. The connection to `edge` needs a pin for each of these routes.

```text
192.0.2.10
192.0.2.10>198.51.100.10:2222
192.0.2.10>198.51.100.10:2222>203.0.113.20
```

A proxy address precedes the first hop when the route uses a proxy. A change to the path can require new pins even when the router address stays the same.

`GET /v1/inventory/ssh-pins` lists the pins in the newest snapshot. It requires `rsim.inventory.read`.

To replace a router key, verify the expected fingerprint through a separate trusted channel. Select Replace the pin on the device in Inventory. This requires `rsim.inventory.pins`. The request contains no fingerprint. The collector removes the router’s pin and accepts the next key it sees for that route, even with strict pinning. Jump host pins stay in place. After collection, compare the new pin with the fingerprint you verified.

## HTTPS through jump hosts

A route can also forward connections to an HTTPS API. Set `UNIFI_VIA`, `VELOCLOUD_<NAME>_VIA`, `EQUINIX_<NAME>_VIA` or `PVE_<NAME>_VIA` to the ordered jump hosts. For VeloCloud, provision the SSH host key of every jump host in advance.

The collector checks the API certificate separately from the SSH host keys. UniFi and Proxmox VE default to certificate pins. VeloCloud and Equinix default to public certificate authorities. For an internal CA, select `ca` and supply the matching `_CA_FILE` on the collector.
