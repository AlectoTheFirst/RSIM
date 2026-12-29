# Investigate incomplete results

| Observation | Check |
|---|---|
| The first query fails during the build | Inspect the server error and verify access to the store and keys. No query verdict is available. |
| `served` differs from `newest` | Check for a pinned scenario, a build in progress or a reload error. Identify which snapshot the server used. |
| `reload_error` is present | For `build_failed`, identify the failed snapshot. For `head_unavailable`, check store access. The last successful twin can still answer. |
| `failed_devices` is nonzero | Inspect each relevant device's `collection` object with `list_devices`. Compare the failed sections with the evidence the path uses. |
| A route lookup has no rows | Check the device, VRF and address family. Verify collection of that section before concluding the route is absent. |
| The query returns `Unknown` | Locate the first unresolved step. Distinguish missing input, unsupported behaviour, resource limits and internal errors. Identify the smallest check that can resolve the uncertainty. |
| HTTP returns 410 `snapshot_replaced` | Identify the lost snapshot. For a current-state comparison, repeat both queries on the same available snapshot. A historical question still requires the requested snapshot. |

A stale section has a retained copy. A missing section has no successful read. The collector can fail again without publishing another snapshot. Use the collector logs for the last attempt when access permits. See [a failed read](../examples/failed-collection.md).
