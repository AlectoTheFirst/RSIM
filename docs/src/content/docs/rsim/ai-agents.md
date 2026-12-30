---
title: AI agents
description: Connect an agent to a local rsim store or a shared instance and verify a path query against the demo.
---

## Load the rsim skill

The [rsim skill](https://github.com/AlectoTheFirst/RSIM/tree/main/.agents/skills/rsim) contains the instructions, references and examples for network investigations.

- In a checkout, clients that scan `.agents/skills` can load `rsim`.
- For a separate workspace, copy the complete `rsim` directory from the matching release into the client's skills directory. Keep `references` and `examples` alongside `SKILL.md`.
- For a client without skill discovery, open `rsim/SKILL.md` as instructions and give the client access to the linked files.

## Connect to a store

Choose one transport. The configuration files use the [VS Code MCP configuration format](https://code.visualstudio.com/docs/agents/reference/mcp-configuration). Merge the `rsim` server and its input into `.vscode/mcp.json`. For another client, use its server configuration format and check the protocol revision it supports.

### Local store

1. Build [`rsim-mcp`](/RSIM/rsim/mcp/#setup). Put the binary on the client's search path or set `command` to its absolute path.
2. Use [mcp-stdio.json](https://github.com/AlectoTheFirst/RSIM/blob/main/examples/ai/mcp-stdio.json). Enter the absolute store directory when prompted. If the keys are outside the default directory, [set both key paths in the server configuration](/RSIM/rsim/mcp/#local-store).
3. Start the server from the client. Stdio accepts MCP revisions `2025-11-25` and `2026-07-28`. The example omits `--scenarios`, so the agent cannot write scenario files.

### Shared instance

Use [mcp-http.json](https://github.com/AlectoTheFirst/RSIM/blob/main/examples/ai/mcp-http.json) with a client that supports Streamable HTTP revision `2026-07-28`. Replace `rsim.example.com` with the instance host before connecting.

[Create an API token](/RSIM/rsim/authentication/#create-an-api-token) with `rsim.mcp` and `rsim.twin.query` for the trace. The link failure in the comparison below also requires `rsim.whatif.read`. Enter the token in the password prompt. Keep tokens out of chat and configuration files.

If the client lacks that protocol revision, use the [REST API](/RSIM/rsim/rest-api/) or connect over stdio with a local store.

## Verify the connection

Call `tools/list`. Check that `path_query` is available and that its input schema includes `store` in `properties.topology.enum`.

For the [bundled Frankfurt and Paris network](/RSIM/rsim/first-query/#on-the-command-line), use this request.

> Trace TCP from 10.22.110.21 port 40000 to 10.11.10.11 port 443. Check the reply. Repeat with fra-wan2:TenGigE0/0/0/0 down for this query only. Report both snapshot IDs and the surviving WAN path.

Both requests and both replies reach their destinations. The surviving WAN path uses `par-wan1` and `fra-wan1`. Check the [snapshot IDs](/RSIM/rsim/mcp/#snapshot-freshness) before comparing the paths. The [example questions](https://github.com/AlectoTheFirst/RSIM/blob/main/examples/ai/example-questions.md) include a blocked reply and a failed collection.

## Control scenario access

A `down` argument applies a link failure to one query. Reading a named scenario requires the [scenario tools](/RSIM/rsim/mcp/#tools). Creating, cloning, rebasing or reverting a scenario and editing its layers write to the scenario folder. Limit write access to agents authorized to make those changes.
