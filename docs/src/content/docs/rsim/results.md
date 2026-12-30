---
title: Understand the results
description: Interpret the forward path, the reply and the evidence behind each decision.
---

## Check the snapshot and ingress

Use the snapshot time in the browser or `twin.id` in the JSON answer to identify the network state. When comparing a scenario with its original snapshot, check `twin.base` on both answers.

The ingress is where the packet enters the model. In the [first query](/RSIM/rsim/first-query/), rsim matches the workstation to an access port on `par-acc1`. When several locations match or none do, the trace can end with `Unknown` before the first step. Check the source address and the collected attachment records. A [manual ingress](/RSIM/rsim/cli/#query-flags-and-semantics) tests only the path from that point onward.

## Read the forward outcome

| Outcome | Meaning | What to check |
|---|---|---|
| Deliver | The packet reaches a modelled device or endpoint. | Confirm the destination and check the reply. |
| Drop | A forwarding decision stops the packet. | Inspect the final step for a policy rule, missing route or unavailable interface. |
| Exit | The packet leaves the model. | Check the handoff interface. Delivery beyond it remains unverified. |
| Unknown | The available evidence cannot establish an outcome. | Read the reason and check the relevant [collection failures](/RSIM/rsim/collection/#failed-reads) or [model limitations](/RSIM/rsim/assumptions/). |

A packet can have several possible paths. For example, two equal-cost routes can lead to different firewalls. If one allows the connection and the other drops it, the outcome depends on the selected path. In JSON, check `verdict_kinds` for every possible outcome.

For a set query, read `answer.summary` first. It groups the original packets by outcome. The list of individual branches can be incomplete. A single packet can appear on multiple alternative paths or flood copies.

## Check the reply

Open a delivered path and inspect its reply. A request can reach the server while a policy blocks the return traffic. Each reply uses the sessions and address translations from its own forward path.

A new TCP connection starts with SYN. The expected reply is SYN-ACK. A reset normally has no reply. In JSON, `answer.replies` associates each reply with its `forward_branch`. When `ran` is false, check `not_run_reason`.

## Inspect a decision

In the browser, select a trace step to inspect the packet, the decision and the available source evidence. On the command line, repeat the query with `explain` and the same packet fields. On the bundled network, step 21 of branch 0 shows the WAN route.

```sh
rsim explain "store:$data" \
  --source.ip 10.22.110.21 --source.port 40000 \
  --destination.ip 10.11.10.11 --destination.port 443 \
  --network.transport tcp --branch 0 --step 21
```

The router `par-wan1` selects a BGP route to `10.11.10.11/32` through `10.250.0.0`. Use the branch and step numbers from the current trace when the snapshot or query changes.
