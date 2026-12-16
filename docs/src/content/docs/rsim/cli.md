---
title: CLI
description: Path queries, packet-set queries, tables, claims, named scenarios, suites, impact reports and sweeps in rsim.
---

The twin argument is `store:<data folder>`, which opens the newest snapshot of the store in the data folder of `rsim-collect`. rsim has no built-in topology. A twin comes only from collected data.

## Commands

| Task | Command |
|---|---|
| List devices, functions, endpoints and attachment records | `cargo run -p rsim-cli -- devices store:<data folder>` |
| Run a path query with its reply | `cargo run -p rsim-cli -- path store:<data folder> --source.ip <source> --destination.ip <destination> --network.transport udp --source.port 40000 --destination.port 53` |
| Run a path query with a link down | Add `--down <device>:<interface>` (repeatable) |
| Run a query on a named scenario | Add `--scenario <name> --scenarios <folder>` (on `path`, `set`, `explain`, `explain-set`, table commands, `search` and `claim run`) |
| Show one trace step | `cargo run -p rsim-cli -- explain store:<data folder> --source.ip <source> --destination.ip <destination> --network.transport udp --destination.port 53 --branch 0 --step 7` |
| Show one trace step of the reply of branch 0 | Add `--reply-of 0` to `explain` |
| Show masked source lines of a trace step | Add `--source-lines` to `explain` or `explain-set` |
| Get JSON | Add `--format json`, with optional `--pretty` and `--form summary`, `steps` or `full` |
| Run a set query | `cargo run -p rsim-cli -- set store:<data folder> --source.ip <source prefix> --destination.ip <destination> --network.transport udp,tcp` |
| Show one trace step of a set query | Use `explain-set` with the flags of `set`, `--branch` and `--step` |
| List the table catalog | `cargo run -p rsim-cli -- tables` |
| Query or export a table | `cargo run -p rsim-cli -- store:<data folder> fib show --device <device>` (verbs: `show`, `summarize`, `unique`, `top`, `lpm`, `export --as csv\|parquet`, `describe`) |
| Search all tables | `cargo run -p rsim-cli -- store:<data folder> search <text>` |
| Print or export the topology | `cargo run -p rsim-cli -- store:<data folder> topology` (optional `--as mermaid`, `d2` or `graphml`, `--device`, `--around`, `--hops`, `--level`, `--layer`) |
| List or run claims | `cargo run -p rsim-cli -- store:<data folder> claim list` and `claim run <claim>` |
| Manage named scenarios | `cargo run -p rsim-cli -- scenario <list\|show\|create\|clone\|add-layer\|change-layer\|delete-layer\|rebase\|revert> --scenarios <folder>` (writes also take `--store <data folder>`) |
| Run a guardrail suite | `cargo run -p rsim-cli -- suite store:<data folder> <suite file>` |
| Run an impact report | `cargo run -p rsim-cli -- impact store:<data folder> --scenario <name> --scenarios <folder> --suite <suite file>` (or `--down <device>:<interface>`) |
| Compute blast radius of a scenario | `cargo run -p rsim-cli -- blast-radius store:<data folder> --source.ip <prefixes> --destination.ip <prefixes> --scenario <name> --scenarios <folder>` (or `--down <device>:<interface>`) |
| Sweep single-link failures | `cargo run -p rsim-cli -- sweep store:<data folder> --source.ip <prefixes> --destination.ip <prefixes> --device <device>` |
| Show all flags | `cargo run -p rsim-cli -- path --help` |

## Query flags and semantics

The query flags are `--source.ip`, `--destination.ip`, `--network.iana_number`, `--network.transport`, `--source.port`, `--destination.port`, `--source.mac`, `--destination.mac`, `--network.vlan.id`, `--l2_priority`, `--network.vlan.tpid`, `--network.inner.vlan.id`, `--inner_l2_priority`, `--network.inner.vlan.tpid`, `--tcp_flags`, `--icmp_type`, `--icmp_code`, `--dscp`, `--ecn`, `--fragment`, `--ingress`, `--no-reply`, `--unstated` (`all` or `defaults`, on `path`) and `--down`. `--tcp_flags` takes a comma-separated list on `path`, for example `syn,ack`, and flag names joined with `+` on `set`, for example `syn+ack`.

- A path query needs `--source.ip`, `--destination.ip`, and `--network.iana_number` or `--network.transport`.
- `--ingress <device>/<interface>` sets the ingress. Without it, the attachment records of the source address give the ingress.
- In a path query, an unstated field is not known by default, or takes its default value with `--unstated defaults`. If the result depends on an unknown field, the summary is `unknown`.
- In a set query, each flag takes an address, a prefix, a number, a range such as `1-1023`, or a comma list. Unspecified fields have all values except for the source at an explicit ingress. The answer has a part for each different result.
- With `--ingress`, a set query without `--source.ip` uses the attached hosts. If there are none, it uses the edge networks of that interface. If both are missing, specify a source. Use `0.0.0.0/0` for all IPv4 sources or `::/0` for all IPv6 sources.
- `--down <device>:<interface>` takes down the interface and the far end of its link in a store twin without writing to the store. It can repeat on `path`, `set`, `explain`, `explain-set`, table commands, `search`, `claim`, `suite`, `impact`, `blast-radius` and `sweep`.

## Exit codes and JSON format

The exit code is 0 for an answer, 1 for a query error and 2 for a usage error. `Drop` and `Unknown` are answers. `claim run` returns 0 for confirmed, 1 for refuted and 3 for unknown. `suite` and `impact` return 0 for pass, 1 for fail and 3 for unknown.

The JSON output has the field `rsim_json` with the version number 2. A packet set is a list of members, and each member is a product of field values.
