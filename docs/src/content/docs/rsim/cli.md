---
title: Command line
description: Trace traffic, query network tables and compare scenarios with the rsim CLI.
---

## Open a store

The [`rsim` CLI](/RSIM/rsim/installation/#build-the-local-tools) reads the newest snapshot directly. It needs the data directory and both original key files. Replace the paths below with those for the existing store. If the keys are in the [default directory](/RSIM/rsim/authentication/#default-key-locations), skip the two `export` lines and leave both variables unset.

```sh
data="$HOME/rsim-data"
export RSIM_STORE_ENVELOPE="$HOME/rsim-keys/envelope.cms"
export RSIM_STORE_PRIVATE_KEY="$HOME/rsim-keys/private.key"
rsim devices "store:$data"
```

Check that the device list matches the expected network. If the command fails, [check the key locations and permissions](/RSIM/rsim/authentication/#troubleshooting). For access with an API token, use the [terminal UI](/RSIM/rsim/tui/#shared-instance).

## Trace a connection

Keep the same shell and store settings. This example uses the connection from the [first query](/RSIM/rsim/first-query/#on-the-command-line).

```sh
rsim path "store:$data" \
  --source.ip 10.22.110.21 --source.port 40000 \
  --destination.ip 10.11.10.11 --destination.port 443 \
  --network.transport tcp
```

Use `path` for one connection. Use `set` to see whether the same service is reachable from a whole prefix. This example tests both DNS transports.

```sh
rsim set "store:$data" \
  --source.ip 192.0.2.0/24 --destination.ip 198.51.100.53 \
  --network.transport udp,tcp --destination.port 53
```

Replace the documentation addresses with a source prefix and a DNS server in the snapshot. The set summary separates traffic by outcome. [Understand the results](/RSIM/rsim/results/) explains how to check the return path.

## Commands

In the examples, `"store:$data"` selects the local store. Replace values in angle brackets with names from the snapshot. For a source checkout, `cargo run --locked -p rsim-cli --` can replace `rsim`.

### Queries and evidence

| Task | Command |
|---|---|
| List devices, functions, endpoints and attachment records | `rsim devices "store:$data"` |
| Run a path query with its reply | `rsim path "store:$data" --source.ip <source> --destination.ip <destination> --network.transport udp --source.port 40000 --destination.port 53` |
| Mark an exit for one path or set query | Add `--edge <device>:<interface>` for each unlinked routed interface. Packets that reach it give `Exit`. The store stays unchanged. |
| Run a path query with a link down | Add `--down <device>:<interface>` (repeatable) |
| Run a query on a [named scenario](/RSIM/rsim/what-if/#scenario-kinds) | Add `--scenario <name> --scenarios <folder>` (on `path`, `set`, `explain`, `explain-set`, table commands, `search` and `claim run`) |
| Show one trace step | `rsim explain "store:$data" --source.ip <source> --destination.ip <destination> --network.transport udp --source.port 40000 --destination.port 53 --branch 0 --step 7` |
| Show one trace step of the reply of branch 0 | Add `--reply-of 0` to `explain` |
| Show masked source lines of a trace step | Add `--source-lines` to `explain` or `explain-set` |
| List stored configuration sections | `rsim "store:$data" config sections <device>` |
| Read configuration including secrets | `rsim "store:$data" config show <device> --section <section> --lines 1-20` |
| Get JSON | Add `--format json`, with optional `--pretty` and `--form summary`, `steps` or `full` |
| Run a set query | `rsim set "store:$data" --source.ip <source prefix> --destination.ip <destination> --network.transport udp,tcp` |
| Show one trace step of a set query | Use `explain-set` with the flags of `set`, `--branch` and `--step` |
| Show all flags | `rsim path --help` |

`explain` reruns the query. Keep every packet field identical and use the branch and step numbers from the trace. The DNS path and trace step commands both use source port 40000.

After a failed read, `config show` can display a retained configuration. Check `config_collected_at` and `failed_sections` in the `devices` table before using it. For a trace, `--source-lines` shows masked lines.

### Tables and topology

The `guests` table lists local addresses and their sources separately from `routed_destinations`. A destination in that column uses the guest NIC as a BGP next hop. Check `addresses` for evidence that the NIC owns the destination.

| Task | Command |
|---|---|
| List the table catalog | `rsim tables` |
| Query or export a table | `rsim "store:$data" fib show --device <device>` (verbs: `show`, `summarize`, `unique`, `top`, `lpm`, `export --as csv\|parquet`, `describe`) |
| Search all tables | `rsim "store:$data" search <text>` |
| Print or export the topology | `rsim "store:$data" topology` (optional `--as mermaid`, `d2` or `graphml`, `--device`, `--around`, `--hops`, `--level`, `--layer`) |

Use `rsim "store:$data" topology --device leaf1,leaf2 --layer physical` to show the links between two devices. If a name is missing, the command returns `invalid_filter` and exits with code 1. Check the names with `rsim devices "store:$data"`.

### Claims and scenarios

| Task | Command |
|---|---|
| List or run claims | `rsim "store:$data" claim list` and `claim run <claim>` |
| Manage named scenarios | `rsim scenario <list\|show\|create\|clone\|add-layer\|change-layer\|delete-layer\|rebase\|revert> --scenarios <folder>` (writes also take `--store <data folder>`) |
| Run a [guardrail suite](/RSIM/rsim/what-if/#guardrail-suites) | `rsim suite "store:$data" <suite file>` |
| Run an impact report | `rsim impact "store:$data" --scenario <name> --scenarios <folder> --suite <suite file>` (or `--down <device>:<interface>`) |
| Compute the [blast radius of a scenario](/RSIM/rsim/what-if/#blast-radius-and-sweep) | `rsim blast-radius "store:$data" --source.ip <prefixes> --destination.ip <prefixes> --scenario <name> --scenarios <folder>` (or `--down <device>:<interface>`) |
| Sweep single-link failures | `rsim sweep "store:$data" --source.ip <prefixes> --destination.ip <prefixes> --device <device>` |

## Query flags and semantics

A path query needs `--source.ip`, `--destination.ip` and either `--network.transport` or `--network.iana_number`.

| Field | Flags |
|---|---|
| Addresses and ports | `--source.ip`, `--source.port`, `--destination.ip`, `--destination.port` |
| Protocol | `--network.transport`, `--network.iana_number`, `--tcp_flags`, `--icmp_type`, `--icmp_code` |
| Reply | `--no-reply`, `--reply_tcp_flags` |
| Ethernet | `--source.mac`, `--destination.mac` |
| Outer VLAN | `--network.vlan.id`, `--l2_priority`, `--network.vlan.tpid` |
| Inner VLAN | `--network.inner.vlan.id`, `--inner_l2_priority`, `--network.inner.vlan.tpid` |
| IP header | `--dscp`, `--ecn`, `--fragment` |
| Starting point and link state | `--ingress`, `--edge`, `--down` |
| Omitted fields | `--unstated defaults` or `--unstated all` |

For `--tcp_flags`, separate flags with commas on `path` (`syn,ack`) and with `+` on `set` (`syn+ack`).

### Ingress and links

- Automatic ingress uses an exact source attachment first. If the attachment is on a disabled UniFi access port, the port drops the packets. Without an attachment, a covering edge network can supply the ingress without confirming the host. A missing or ambiguous ingress gives `Unknown` for the affected packets.
- `--ingress <device>/<interface>` starts the query at that interface. A router start tests only the path from the router onward. For a Proxmox node or a VeloCloud edge, include the full device name, as in `pve-lab/node/pve1/tap101i0` or `lab/edge/edge1/GE1`.
- In other device names, encode a slash as `%2F` and a percent sign as `%25`. Leave slashes in the port name unchanged. For example, `Core%2FSW1/Ethernet1/3` selects device `Core/SW1` and interface `Ethernet1/3`. An unescaped name must identify just one device and interface pair.
- With `--ingress`, a set query without `--source.ip` uses the attached hosts. If there are none, it uses the edge networks of that interface. If both are missing, specify a source. Use `0.0.0.0/0` for all IPv4 sources or `::/0` for all IPv6 sources.
- `--down <device>:<interface>` takes down the interface and the far end of its link in a store twin without writing to the store. It can repeat on `path`, `set`, `explain`, `explain-set`, table commands, `search`, `claim`, `suite`, `impact`, `blast-radius` and `sweep`.

### Connection defaults

- Path and set queries use connection defaults. A packet is unfragmented and untagged with DSCP and ECN 0. TCP starts with SYN. TCP and UDP source ports range from 49152 to 65535. ICMP and ICMPv6 use echo requests with code 0. An inner VLAN tag sets the outer TPID to 0x88a8. Explicit values take precedence. MAC addresses and destination ports have no default.
- A TCP SYN models the opening handshake with a SYN-ACK response. A SYN-ACK models the final ACK. A reset elicits no automatic reply. Other TCP requests leave the response flags unspecified. Non-echo ICMP requests leave the reply type and code unspecified. The reply sender chooses DSCP and ECN, so both fields remain unspecified. Use `--reply_tcp_flags ack,psh` to trace a specific response in a TCP path or set query. Use `--no-reply` when no response is expected. The equivalent JSON field is `"reply_tcp_flags": ["ack", "psh"]`.
- Use `--unstated all` to vary unspecified fields. A path query still assumes an unfragmented packet unless you select a fragment explicitly. A set query can include unfragmented packets and both first and later fragments. A path summary is `unknown` when the result depends on an unstated field. A set query lists the different results. To vary only TCP flags, use `--tcp_flags 0-255` on a set query.
- In a set query, each flag takes an address, a prefix, a number, a range such as `1-1023`, or a comma list. Defaults apply separately to each protocol in the set.

### Path outcomes

- Each `depends_on_path` result lists the possible `verdict_kinds` for its packet set, even when the branch list is truncated.
- `Exit` identifies an external handoff. Delivery beyond the exit is unverified. The CLI summary and the browser trace show this warning even if the exit falls outside the displayed paths. JSON retains the `exited` code and the device and interface in `detail`. An exit refutes `isolated` and leaves `reachable` unknown.

When a set query combines exit paths into forwarding groups, the text output lists each group's original packets and branch indexes. The JSON forms include these groups in `answer.forwarding_groups`. To inspect one path, pass its zero-based branch index to `explain-set --branch` with the same query flags and a step number in `--step`.

### Two VLAN tags

To trace a frame on service VLAN 300 and customer VLAN 5, add `--network.vlan.id 300 --network.inner.vlan.id 5`. With connection defaults, the outer TPID is `0x88a8` (`34984` in JSON). With `--unstated all`, specify `--network.vlan.tpid 34984` to keep that outer tag type.

### Simulated delay

`known_ns` sums the known delays in nanoseconds. When `lower_bound` is true, check `missing` for unavailable inputs and `overflow` for a total above the representable range. A lower bound of zero leaves the actual delay unknown. Only reply branches that reach the sender on the original connection include `round_trip`.

A reply can reach an endpoint before the sender check runs out of decision nodes. That branch keeps its `deliver` verdict and destination. Its `verdict.reason.code` is `return_budget` and it has no `round_trip`. The detail gives the limit. Check the affected source range separately before relying on the return. A blast report marks each affected side incomplete.

## Exit codes and JSON format

The exit code is 0 for an answer, 1 for a query error and 2 for a usage error. `Drop` and `Unknown` are answers. `claim run` returns 0 for confirmed, 1 for refuted and 3 for unknown. `suite` and `impact` return 0 for pass, 1 for fail and 3 for unknown. `sweep` prints the results and returns 3 when one or more members were refused or have incomplete comparisons.

The JSON output has the field `rsim_json` with the version number 2. A packet set is a list of members, and each member is a product of field values.

Prefix NAT replaces the network bits of the address at that step. In an answer, `{"translated":"198.51.100.0/24"}` uses that network and the host bits of the same field of the original request. For example, 192.0.2.10 becomes 198.51.100.10. This form requires an exact correspondence for every packet in the member. A prior translation that altered host bits can require separate members. If a packet set needs more than 4,096 members or ranges for a field, narrow the request. The query returns an explicit error instead of a partial description.

A path-dependent result lists every possible verdict kind, including outcomes outside the first 1,024 branches. Use `verdict_kinds` in JSON to distinguish a possible drop from a path with missing evidence.
