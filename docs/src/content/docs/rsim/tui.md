---
title: Terminal UI
description: Connect to rsim-api, trace traffic and inspect network tables in a terminal.
---

## Connect to a server

The terminal UI connects to [rsim-api](/RSIM/rsim/rest-api/). Snapshot keys stay on the server. To open local snapshot files directly, use the [CLI](/RSIM/rsim/cli/#open-a-store).

### Shared instance

[Create an API token](/RSIM/rsim/authentication/#create-an-api-token) with `rsim.twin.query` for traces. At startup the client also requests the table and claim catalogs. Those requests use `rsim.twin.tables` and `rsim.twin.claims`. Add `rsim.twin.topology` to view the map.

If a secret manager already supplies `RSIM_TOKEN` in the environment, replace the example URL with the instance URL and run the client from the repository root.

```sh
RSIM_URL=https://rsim.example.com cargo run --locked -p rsim-tui
```

Alternatively, create a private file at `$HOME/rsim-client.env` outside the repository. On Unix, set its mode to `0600` before adding the token. Replace the example URL and token. Use the instance root URL and paste the token without the `Bearer` prefix.

```dotenv
RSIM_URL=https://rsim.example.com
RSIM_TOKEN=<paste the token here>
```

If the server uses a private certificate authority, add `RSIM_CA_FILE` with the path to its PEM file. Start the client and check the twin and snapshot in the top bar.

```sh
cargo run --locked -p rsim-tui -- --env-file "$HOME/rsim-client.env"
```

Process variables override file values. An explicit `--env-file` must exist. By default the client reads `.env` in the current directory if present. On Unix, the client rejects any group or other permissions on the file.

### Local server without sign-in

For a [loopback server](/RSIM/rsim/installation/#add-a-local-browser-ui) started without an inventory database, open another terminal in the repository root. An empty `RSIM_TOKEN` overrides any token in `.env`.

```sh
RSIM_URL=http://127.0.0.1:8787 RSIM_TOKEN= cargo run --locked -p rsim-tui
```

## Client options and snapshot status

`--twin <id>` selects the starting twin, `--motion on|off` controls animations, and `--scheme light|dark|darcula|mono` selects the colour scheme.

You can start a trace on `store` before the server reports a held snapshot. The first trace pins the snapshot that the server selected. The map, reply and step details use that same snapshot. On a large network, the first build can take time. Check [snapshot status](/RSIM/rsim/rest-api/#choose-a-snapshot) to follow its progress.

Use `--twin` with a snapshot ID or a named scenario revision ID to pin it explicitly. If a query reference expires with HTTP 410, the terminal leaves the original pin in place. Select a current twin and run the trace again to use newer observations. For a table on `store`, the terminal refreshes the snapshot list after `snapshot_replaced`. Check the selected snapshot and its predecessor before repeating a comparison.

## Trace a connection

In Trace, fill in the [connection fields](/RSIM/rsim/first-query/#in-the-browser) and run the query. To use the command palette, press `Esc` to leave the form, then press `:`. Enter this command for the bundled network.

```text
path --source.ip 10.22.110.21 --source.port 40000 --destination.ip 10.11.10.11 --destination.port 443 --network.transport tcp
```

[![Terminal trace with forward path 1 selected, four return paths and the packet fields at step 0.](/RSIM/terminal-trace.png)](/RSIM/terminal-trace.png)

The Paths panel numbers the four forward paths from 1 to 4. Each has four possible replies. Rows 1.1 through 1.4 belong to the first forward path. Compare 1.1 and 1.2. Both reach `par-acc1`, but 1.2 returns through `fra-wan2` and `par-wan2`. Select a path to inspect the packet at each step. Press `p` to replay it.

The Trace form uses [connection defaults](/RSIM/rsim/cli/#query-flags-and-semantics). Select `all` under Unstated fields or pass `--unstated all` to `path` or `set` to vary unspecified fields. A path still assumes an unfragmented packet unless given another fragment state. A set can include first and later fragments.

Press `e` to edit the last trace. Editing a field keeps the other command options, including TCP reply flags, VLAN priorities and inner tags. To request a TCP header with no flags, use `--tcp_flags 0` or `--reply_tcp_flags 0`. Omitting either option leaves its value to the query defaults. Edit the command in the palette to change options outside the form.

An `exit` marks the handoff interface. Open the exit step to see the delivery boundary. Delivery beyond that interface is unverified.

For an unknown outcome, open the deciding step to inspect its code, reason and available source lines. A `routing_budget` code identifies [a calculation limit](/RSIM/rsim/assumptions/). Check the other paths for decisions that the limit did not affect.

## Tabs

| Tab | Content |
|---|---|
| Trace | Run a new or recent query. Inspect paths, packet sets and forwarding groups. Replay a packet one hop at a time. |
| Topology | View a path and its neighbours on a map. Inspect devices, failed links and packet movement. |
| Tables | Filter rows, export CSV or Parquet and press `/` to search across tables. |
| Claims | Run a claim and open an evidence row to inspect the source lines. |
| Changes | Compare rows, queries and claims with the previous snapshot. |

Topology lists incomplete reads on the map or the selected device. A row count shows how much the client received. If a request fails, the message identifies the missing data. Select the device again to retry its details.

External tunnel peers appear on the path. Only devices in the twin contribute physical neighbours. When the neighbourhood exceeds the map limit, the client shows the paths alone if they fit.

When a set query lists Forwarding groups, select a group and press Enter to open Group paths. Select a path and press Enter to inspect its hops. Press Esc to return to the paths and Esc again to return to the group list.

The command palette accepts the [`rsim` CLI commands](/RSIM/rsim/cli/#commands) without the twin argument, including `down <device>:<interface>` and `up <device>:<interface>` to test link-down scenarios.
