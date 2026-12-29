# A blocked database reply

Use cycle 3 of the global demo (`demos/global`). Check TCP 5432 from the DEV host to the PROD database. Call `path_query`.

```json
{"topology":"store","source.ip":"10.32.10.11","source.port":40000,"destination.ip":"10.16.30.11","destination.port":5432,"network.transport":"tcp","form":"steps"}
```

Check the served snapshot and follow the reply of the delivered branch. Use [`explain_step`](../references/evidence.md#decisive-step) on the reply's drop.

In this demo, `DEV-IN/60` permits the request. The database receives it. Rule `PROD-IN/50` drops the reply, so the TCP handshake fails.

## Subnet

To check the whole source prefix, call `set_query`. Keep the destination and port fixed.

```json
{"topology":"store","source.ip":"10.32.10.0/24","source.port":40000,"destination.ip":"10.16.30.11","destination.port":5432,"network.transport":"tcp"}
```

Report each subset and its return path. Check which subset includes `10.32.10.11`. A result for the prefix describes addresses. Only an attachment record can confirm a particular host attachment.
