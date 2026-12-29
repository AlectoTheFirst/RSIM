# A failed read

A store query reports one failed device. Check whether a missing route to `10.2.0.10` depends on that read. Call `list_devices`.

```json
{"topology":"store"}
```

1. Check that the [served snapshot](../references/evidence.md#snapshot) matches the query. Locate the failed device and section. Record the manifest time and the last successful read when available.
2. Check the [route lookup](../references/inventory.md#route-lookup) on the affected device and VRF. Inspect the trace step that used the route.
3. If the route lookup returns `Unknown` because the routing table was unreadable, report the device, section, affected destination and last successful read. Verify the section after the next collection before repeating the query.
4. If the failed read concerns an unrelated device and rsim resolved the path, retain the verdict. Report the failure separately.

A successful read with zero routes establishes an empty table only for the collected scope. A failed read leaves the table contents unknown.
