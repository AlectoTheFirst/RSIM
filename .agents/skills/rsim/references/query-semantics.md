# Choose the query

Use `path_query` for one source address, destination address and protocol. Use `set_query` for prefixes, ranges, lists and questions about every packet. Keep the dots in keys such as `source.ip` and `network.transport`.

## Packet scope

- Specify the destination port for TCP and UDP services. Use the observed source port when known. The default source range is 49152 through 65535.
- Connection defaults start TCP with SYN and ICMP with an echo request. Packets start untagged and unfragmented with DSCP and ECN zero. Explicit fields override defaults. Use `"unstated":"all"` for unrestricted fields. Select fragments explicitly on a path query.
- Automatic ingress prefers the source attachment. A covering network can supply an ingress without establishing that the host exists. A manual `ingress` of `device/interface` limits the result to the path from that point.
- Leave replies enabled for a connection test. A TCP SYN requests a SYN-ACK response. Inspect both directions and any NAT translations. A successful trace describes simulated network forwarding. It cannot establish that an application listens on the port.

## Multiple outcomes

Keep each packet subset with its verdict. For `depends_on_path`, inspect `verdict_kinds` even if rsim truncates the branch list. Report which forwarding alternatives deliver, drop, exit or remain unknown. When an unstated field changes the result, use a set query to find the affected values.

For a policy assertion, read `list_claims` and use `run_claim` with the supported scope. An external exit refutes `isolated` and leaves `reachable` unknown. Check the reply separately when the question concerns both directions.
