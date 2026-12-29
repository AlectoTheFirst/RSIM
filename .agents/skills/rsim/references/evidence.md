# Check the evidence

## Snapshot

Read `_meta["rsim/freshness"]` on each successful MCP store query. Record `served` as the snapshot used for the answer. Compare it with `newest`. A named scenario can use a pinned base. Check `loading`, `reload_error` and `failed_devices`. The server also includes `structuredContent.freshness` when it reports a warning.

If the client hides metadata, identify which snapshot details are unavailable. A missing warning alone cannot identify the snapshot. If `served` changes during an investigation, repeat the related queries on a common snapshot before attributing a difference to a failure or edit.

## Decisive step

1. Request `"form":"steps"` to locate the decision or `"form":"full"` to inspect header changes. The default MCP summary omits steps.
2. Call `explain_step` with the original packet fields, topology and failure or scenario. Omit `form`. Set `mode` to `path` or `set`. Use the zero-based `branch` and `step` from the trace. For a reply, set `reply_of` to the forward branch and `branch` to the reply branch.
3. For grouped exits in `answer.forwarding_groups`, choose a branch from the group's `branches`. Use `"source_lines":true` only when masked lines are needed. Cite the device and the rule or line range.

## Limits

For a drop, identify the direction and first decision that dropped the packet. For an exit, identify the handoff device and interface. Delivery beyond that interface remains unverified. For `Unknown`, report the cause and affected packets. Keep independent results. Check [collection failures](troubleshooting.md) when a required section is unavailable.
