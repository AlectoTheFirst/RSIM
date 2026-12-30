---
title: Installation
description: Connect to a running instance or build the command line and browser UI locally.
---

## Connect to a running instance

Open the instance URL in a browser. Sign in if prompted and select Trace. The [snapshot control](/RSIM/rsim/browser-ui/#snapshot-control) shows which snapshot is available. If the instance has no snapshot, an operator needs to [collect device data](/RSIM/rsim/collection/) first.

The [terminal UI](/RSIM/rsim/tui/) and [REST API](/RSIM/rsim/rest-api/) connect to the same server. Only the server needs access to the snapshot files.

## Build the local tools

Use Rust 1.99 or later. Run these commands from the root of the [rsim repository](https://github.com/AlectoTheFirst/RSIM) in a POSIX shell.

```sh
cargo build --locked -p rsim-cli -p rsim-collect
export PATH="$PWD/target/debug:$PATH"
rsim --version
rsim-collect --help
```

Keep the shell open for the [first query](/RSIM/rsim/first-query/). The CLI reads a snapshot store directly. To populate a new store with network data, provision its [snapshot keys](/RSIM/rsim/deployment/#snapshot-keys) and configure [device collection](/RSIM/rsim/collection/).

## Add a local browser UI

Use Node.js 24 to build the UI before compiling the API server. The server embeds the built files.

```sh
npm --prefix ui ci
npm --prefix ui run build
cargo build --locked -p rsim-api
```

Use the populated store from the [first query](/RSIM/rsim/first-query/#on-the-command-line) or set `data` to another store path. The server needs read access to the store and both key files.

```sh
rsim-api --listen 127.0.0.1:8787 --store "$data"
```

Open `http://127.0.0.1:8787/`. The local server runs without sign-in and listens on loopback. For a shared service with users, device inventory and scheduled collection, follow the [Compose or Kubernetes deployment instructions](/RSIM/rsim/deployment/).
