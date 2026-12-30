---
title: Terminal UI
description: Connect to rsim-api, trace traffic and inspect network tables in a terminal.
---

## Connect to a server

The terminal client connects to [rsim-api](/RSIM/rsim/rest-api/). For a [local server](/RSIM/rsim/installation/#add-a-local-browser-ui) without sign-in, run this command from the repository root in another terminal.

```sh
RSIM_URL=http://127.0.0.1:8787 cargo run --locked -p rsim-tui
```

For a shared instance, set `RSIM_URL` and `RSIM_TOKEN` in the environment or an env file. Set `RSIM_CA_FILE` if the client needs an additional certificate authority.

```sh
cargo run --locked -p rsim-tui -- --env-file "$HOME/rsim-client.env"
```

By default, the terminal client reads `.env` in the current directory if it exists. An explicit `--env-file` must exist. Process environment variables override file values. On Unix, the client refuses a file readable by the group or other users. Mode `0600` works.

`--twin <id>` selects the starting twin, `--motion on|off` controls animations, and `--scheme light|dark|darcula|mono` selects the colour scheme.

On a large network, the first build can take time. Check [snapshot status](/RSIM/rsim/rest-api/#choose-a-snapshot) and wait for `held` to show a snapshot before running a query.

If the server returns 410 `snapshot_replaced`, the client refreshes the twin list. Check the selected snapshot and its predecessor before repeating a comparison.

## Trace a connection

In Trace, fill in the [connection fields](/RSIM/rsim/first-query/#in-the-browser) and run the query. To use the command palette, press `Esc` to leave the form, then press `:`. Enter this command for the bundled network.

```text
path --source.ip 10.22.110.21 --source.port 40000 --destination.ip 10.11.10.11 --destination.port 443 --network.transport tcp
```

[![Terminal trace with forward path 1 selected, four return paths and the packet fields at step 0.](/RSIM/terminal-trace.png)](/RSIM/terminal-trace.png)

The Paths panel numbers the four forward paths from 1 to 4. Each has four possible replies. Rows 1.1 through 1.4 belong to the first forward path. Compare 1.1 and 1.2. Both reach `par-acc1`, but 1.2 returns through `fra-wan2` and `par-wan2`. Select a path to inspect the packet at each step. Press `p` to replay it.

The Trace form uses [connection defaults](/RSIM/rsim/cli/#query-flags-and-semantics). Select `all` under Unstated fields or pass `--unstated all` to `path` or `set` to vary unspecified fields. A path still assumes an unfragmented packet unless given another fragment state. A set can include first and later fragments.

An `exit` marks the handoff interface. Open the exit step to see the delivery boundary. Delivery beyond that interface is unverified.

## Tabs

| Tab | Content |
|---|---|
| Trace | Run a new or recent query. Inspect paths, packet sets and forwarding groups. Replay a packet one hop at a time. |
| Topology | View a path and its neighbours on a map. Inspect devices, failed links and packet movement. |
| Tables | Filter rows, export CSV or Parquet and press `/` to search across tables. |
| Claims | Run a claim and open an evidence row to inspect the source lines. |
| Changes | Compare rows, queries and claims with the previous snapshot. |

When a set query lists Forwarding groups, select a group and press Enter to open Group paths. Select a path and press Enter to inspect its hops. Press Esc to return to the paths and Esc again to return to the group list.

The command palette accepts the [`rsim` CLI commands](/RSIM/rsim/cli/#commands) without the twin argument, including `down <device>:<interface>` and `up <device>:<interface>` to test link-down scenarios.
