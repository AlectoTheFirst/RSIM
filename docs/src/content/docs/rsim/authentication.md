---
title: Authentication and access
description: Open an encrypted snapshot store or sign in to a server and create a token for the terminal, REST or MCP.
---

The CLI and a local MCP server read encrypted snapshots directly. They need the store’s original key files. On a shared instance, `rsim-api` reads those files and checks the client’s permissions.

| Client | What to provide |
|---|---|
| [Command line](/RSIM/rsim/cli/#open-a-store) | A data directory and both [snapshot key files](#open-an-existing-store) |
| [MCP over stdio](/RSIM/rsim/mcp/#local-store) | The same directory and key files, readable by the `rsim-mcp` process |
| [Browser](/RSIM/rsim/browser-ui/#sign-in) | The instance URL and a local account or single sign-on |
| [Terminal UI](/RSIM/rsim/tui/#shared-instance) | The instance URL and an API token |
| [REST API](/RSIM/rsim/rest-api/#authentication) | An API token or a browser session |
| [MCP over HTTP](/RSIM/rsim/mcp/#shared-instance) | The instance URL ending in `/mcp` and a token with `rsim.mcp` and the scopes for the tools |

## Open an existing store

Use the data directory passed to `rsim-collect --data`. The account running the command needs read access to that directory and the two files that belong to it. An API token cannot unlock a local store. If only a server URL and token are available, use the [terminal UI](/RSIM/rsim/tui/#shared-instance).

Choose the example that matches the key locations. Replace the paths and run it in the shell where the [local tools](/RSIM/rsim/installation/#build-the-local-tools) are on the search path.

### Default key locations

With both key variables unset, rsim looks beside the data directory. For `$HOME/rsim-data`, the files are `$HOME/rsim-data.snapshot-keys/envelope.cms` and `$HOME/rsim-data.snapshot-keys/private.key`.

```sh
data="$HOME/rsim-data"
unset RSIM_STORE_ENVELOPE RSIM_STORE_PRIVATE_KEY
rsim devices "store:$data"
```

### Keys in a different directory

Set both variables to absolute file paths outside the data directory. Use the paths visible to the process that opens the store. The variables hold file names only. Keep the key contents private.

```sh
data="$HOME/rsim-data"
export RSIM_STORE_ENVELOPE="$HOME/rsim-keys/envelope.cms"
export RSIM_STORE_PRIVATE_KEY="$HOME/rsim-keys/private.key"
rsim devices "store:$data"
```

### Verify the store

The device list confirms that the CLI can read the newest snapshot. Check that the devices belong to the expected network. Keep the same shell and `data` value for the [first query](/RSIM/rsim/first-query/#on-the-command-line).

Use `init-keys` only when [creating a new store](/RSIM/rsim/deployment/#snapshot-keys). If an existing store loses either file, restore the matching pair from backup. Newly generated keys cannot open its snapshots.

## Sign in to a server

Open the instance URL in a browser. Use the local account form or select the configured sign-in provider. The browser keeps the session cookie. The [local server](/RSIM/rsim/installation/#add-a-local-browser-ui) started without an inventory database accepts loopback requests without sign-in. It still needs both snapshot key files.

## Create an API token

1. Sign in and open My API tokens from the account menu. This requires `rsim.tokens.own` on the signed-in account.
2. Select Add token. Give the token a name that identifies the client.
3. The form selects every available scope by default. Clear all scopes except those needed for the task. Set an expiry in days. Federated accounts require an expiry.
4. Select Add token to save it. Select Copy token and save it in a secret manager before closing the view. The server returns the token only once.

| Task | Token scopes |
|---|---|
| Trace a connection over REST | `rsim.twin.query` |
| Trace a connection over HTTP MCP | `rsim.mcp` and `rsim.twin.query` |
| Run a terminal trace and load both startup catalogs | `rsim.twin.query`, `rsim.twin.tables` and `rsim.twin.claims` |
| View the topology | Add `rsim.twin.topology` |
| Inspect masked source lines | Add `rsim.twin.sources` |
| Repeat a query with a link down or a named scenario | Add `rsim.whatif.read` |

With `rsim.twin.tables`, select Restrict to specific tables and clear the tables the client does not need. The `rsim.twin.config` scope exposes full configuration, including secrets. A trace does not require it.

To replace a token, create a new one and verify it in the client. In My API tokens, select Revoke next to the old token and confirm its name.

## Check access

- In the [terminal UI](/RSIM/rsim/tui/#shared-instance), check the selected twin and snapshot in the top bar.
- With [REST](/RSIM/rsim/rest-api/#authentication), request `GET /v1/twins` with the token. A successful response confirms access to the twin list. Running a query also checks `rsim.twin.query`.
- With [MCP](/RSIM/rsim/mcp/#trace-a-connection), check that `tools/list` includes `path_query`. Run the example query to verify that the server can read the snapshot.

## Troubleshooting

| Symptom | Action |
|---|---|
| The CLI cannot find a key file | Check the data directory and both key paths. A shell variable set to an empty string still overrides the default. Unset both variables to use the defaults. |
| rsim refuses to read a key | Verify that both files belong to the store and the process can read them. On Unix, use mode `0400` for the owner or `0440` for a dedicated group. |
| The CLI works but stdio MCP fails | Check the account and environment of the process that launches `rsim-mcp`. An editor launched separately may lack the shell’s exported paths. |
| The terminal rejects `RSIM_TOKEN` before connecting | Use the raw token. It starts with `rsim_` followed by 64 lower-case hexadecimal digits. Check for an old environment variable overriding the file. |
| My API tokens is missing | Check that sign-in is enabled and ask the administrator to check `rsim.tokens.own` on the account. |
| HTTP 401 `unauthorized` | Check the instance URL and the token’s expiry and revocation status. For a browser session, sign in again. |
| HTTP 403 `forbidden` or a missing MCP tool | Check the token’s scopes and table restrictions. HTTP MCP checks `rsim.mcp` before it checks the requested tool. |
| HTTP 403 `forbidden_origin` | Check the browser’s `Origin` header and the server’s [proxy settings](/RSIM/rsim/rest-api/#authentication). |
