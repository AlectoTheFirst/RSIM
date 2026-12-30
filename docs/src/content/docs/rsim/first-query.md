---
title: Run your first query
description: Trace a TCP connection and verify the reply with the browser or the command line.
---

Choose a source host and a destination service in the same snapshot. The examples trace a TCP connection from a Paris workstation to a Frankfurt web server on port 443. For a different network, substitute addresses and ports from that snapshot.

## In the browser

1. [Sign in](/RSIM/rsim/browser-ui/#sign-in), open Trace and check the snapshot time. Pin the snapshot before comparing two runs.
2. Fill in the connection fields. Leave Packet assumptions set to New connection.
3. Select Run. Check the request outcome, then select a forward path and inspect its replies.

| Field | Example value |
|---|---|
| `source.ip` | `10.22.110.21` |
| `source.port` | `40000` |
| `destination.ip` | `10.11.10.11` |
| `destination.port` | `443` |
| `network.transport` | `tcp` |

Select Show in topology to see the devices on the path. For a large network, start with the path or [one device and its neighbours](/RSIM/rsim/browser-ui/#topology-layers).

## On the command line

For an existing store, [verify access to the snapshot keys](/RSIM/rsim/authentication/#open-an-existing-store). Run the query in the same shell so the CLI uses the same `data` directory and key paths. To start without a store, use the [local tools](/RSIM/rsim/installation/#build-the-local-tools) with the optional example below.

<details>
<summary>Optional example with the bundled demo network</summary>

The demo replays three snapshots from 40 synthetic devices without contacting a network. Run these commands from the repository root in a shell with `RSIM_STORE_ENVELOPE` and `RSIM_STORE_PRIVATE_KEY` unset. This gives the temporary store its own keys.

```sh
data="$(mktemp -d)/rsim"
rsim-collect --data "$data" init-keys
rsim-collect --data "$data" seed --demo demos/enterprise
```

Keep this value of `data` for the examples. The [collection guide](/RSIM/rsim/collection/#demo-estate) describes both bundled networks.

</details>

Run the query on the newest snapshot in the store.

```sh
rsim path "store:$data" \
  --source.ip 10.22.110.21 --source.port 40000 \
  --destination.ip 10.11.10.11 --destination.port 443 \
  --network.transport tcp
```

## Check the result

On the bundled network, the first lines of the trace include these two entries.

```text
ingress par-acc1/GigabitEthernet1/0/2 by attachment
summary same on each path, deliver to endpoint fra-dc-leaf1/vlan10/02:5e:0a:0b:0a:0b
```

The workstation connects to `par-acc1`. Every forward path delivers the request to the web server on VLAN 10. The replies reach the Paris workstation. Some return paths cross a different WAN link.

If the result differs, [check the ingress and the reason for each outcome](/RSIM/rsim/results/). To test whether the connection survives a failure, [repeat the query with one link down](/RSIM/rsim/what-if/#test-a-link-failure).
