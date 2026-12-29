# Inspect a device or route

Call `list_tables` with `{}` to find columns, filters and verbs. Query the relevant table for the device and VRF. Use `search` for an identifier when the table is unknown. Limit the result to the relevant rows before requesting a trace.

## Route lookup

For a device called `leaf1`, call `table_query` with the packet's destination at that step.

```json
{"topology":"store","table":"fib","verb":"lpm","address":"10.2.0.10","filters":{"device":["leaf1"]}}
```

Check the matched prefix, VRF, next hops and egress interfaces against the trace. With destination NAT, use the translated address if translation precedes the lookup. A FIB match alone cannot establish that a policy permits the packet.

## Physical neighbours

For the Frankfurt demo, call `get_topology` with a one-hop radius.

```json
{"topology":"store","around":"fra-dc-leaf1","hops":1,"layers":["physical"]}
```

Use the returned interface names for a link failure. For attachment or collection details, inspect the relevant devices in `list_devices`. Keep unrelated inventory out of the report.
