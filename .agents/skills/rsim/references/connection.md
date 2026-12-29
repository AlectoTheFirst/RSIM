# Connect to a twin

Use the interface the user authorized. If the requested twin is unavailable, identify the missing connection, mount or permission. Keep the requested scope.

## MCP

Call `tools/list`. Inspect the selected tool's `inputSchema` and `annotations.readOnlyHint`. Read the allowed twin names from `inputSchema.properties.topology.enum` when present. Use `store` only if the requested instance offers it. Some tools such as `list_tables` take `{}`.

- For a local store, the client launches `rsim-mcp --store` with the absolute store directory as the next argument. The process needs the snapshot keys. Stdio accepts MCP revisions `2025-11-25` and `2026-07-28`. Leave `--scenarios` unset for read-only access.
- For a shared instance, use the configured `/mcp` endpoint with a client that supports Streamable HTTP revision `2026-07-28`. Supply any required bearer token through the client's secret settings. A missing tool can depend on permissions or server options.

## REST

Read `GET /v1/twins` for the available twins and reload state. Use the instance's API schema for request bodies. For the twin `store`, submit a query to `POST /v1/twins/store/queries`. Follow the 303 response's `Location` on the same origin with GET. Keep the returned snapshot identifier for comparisons. See the [REST guide](https://alectothefirst.github.io/RSIM/rsim/rest-api/).

## CLI

Check the installed command with `rsim --help`. For a local store, use `rsim path` or `rsim set` with `store:` followed by the absolute path as one argument. Use `--format json --form steps` to inspect decisions. Match the [CLI flags](https://alectothefirst.github.io/RSIM/rsim/cli/) to the query. Verify the selected snapshot before comparing two runs.
