# A WAN link failure

Use cycle 3 of the Frankfurt and Paris demo (`demos/enterprise`). Trace the Paris workstation's HTTPS request to the Frankfurt web shop with `path_query`.

```json
{"topology":"store","source.ip":"10.22.110.21","source.port":40000,"destination.ip":"10.11.10.11","destination.port":443,"network.transport":"tcp","form":"steps"}
```

Repeat `path_query` with the second Frankfurt WAN link down.

```json
{"topology":"store","source.ip":"10.22.110.21","source.port":40000,"destination.ip":"10.11.10.11","destination.port":443,"network.transport":"tcp","form":"steps","down":["fra-wan2:TenGigE0/0/0/0"]}
```

Compare [both answers](../references/scenarios.md) on the same snapshot. In this demo, the request reaches the web shop and the reply reaches Paris in both runs. With the link down, the remaining WAN path uses `par-wan1` and `fra-wan1`. The failure applies only to the second query.
