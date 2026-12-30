---
title: Installation
description: Connect to a running instance or build the command line and browser UI locally.
---

## Connect to a running instance

Open the instance URL in a browser. [Sign in](/RSIM/rsim/authentication/#sign-in-to-a-server) if prompted and select Trace. The [snapshot control](/RSIM/rsim/browser-ui/#snapshot-control) shows which snapshot is available. If the instance has no snapshot, an operator needs to [collect device data](/RSIM/rsim/collection/) first.

For the [terminal UI](/RSIM/rsim/tui/), [REST API](/RSIM/rsim/rest-api/) or [MCP over HTTP](/RSIM/rsim/mcp/#shared-instance), [create an API token](/RSIM/rsim/authentication/#create-an-api-token) on the same instance. Only the server needs access to the snapshot files.

## Build the local tools

Use Rust 1.99 or later. Run these commands from the root of the [rsim repository](https://github.com/AlectoTheFirst/RSIM) in a POSIX shell.

```sh
cargo build --locked -p rsim-cli -p rsim-collect
export PATH="$PWD/target/debug:$PATH"
rsim --version
rsim-collect --help
```

Keep the shell open and [verify access to an existing store](/RSIM/rsim/authentication/#open-an-existing-store) before the first query. To populate a new store, provision its [snapshot keys](/RSIM/rsim/deployment/#snapshot-keys) and configure [device collection](/RSIM/rsim/collection/).

## Add a local browser UI

Use Node.js 24 to build the UI before compiling the API server. The server embeds the built files.

```sh
npm --prefix ui ci
npm --prefix ui run build
cargo build --locked -p rsim-api
```

Start the server in the shell where the [store access check](/RSIM/rsim/authentication/#open-an-existing-store) succeeded. The server uses the same `data` directory and key files as the CLI.

```sh
rsim-api --listen 127.0.0.1:8787 --store "$data"
```

Open `http://127.0.0.1:8787/`. The local server runs without sign-in and listens on loopback. For a shared service with users, device inventory and scheduled collection, follow the [Compose or Kubernetes deployment instructions](/RSIM/rsim/deployment/).
