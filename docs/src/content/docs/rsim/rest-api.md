---
title: REST API
description: Authenticate to the installed rsim API and submit requests over HTTPS.
---

Use the [installed API reference](/RSIM/rsim/api-reference/). The schema comes from `crates/rsim-api/installed.openapi.json`. Send an exact approved origin and a JSON body. Every installation requires enrollment and authenticated access, including connections from the local machine.

## Sign in

Use the trusted site origin. An empty site accepts an enrollment proof at `POST /v1/auth/setup`. The first administrator completes enrollment once. Use `POST /v1/auth/login` for local sign-in and `POST /v1/auth/access` for challenges and account operations. Enterprise administrators register two independent authenticators with user verification. Some actions also require an offline owner signature. An expired or previously consumed challenge requires a new request.

The federation start and callback endpoints use the configured issuer and signed assertions. A verified identity removal invalidates current rights. If upstream evidence expires, protected operations stop until fresh evidence is available. Keep a local recovery identity independent of federation.

The browser uses the secure, HTTP-only `__Host-rsim_session` cookie. API clients use a short-lived bearer token. After the first successful operation, send the returned `X-Rsim-Context` value on subsequent calls in that session. Discard old responses on a context change. End the session with `POST /v1/auth/logout`. Do not retry a mutation automatically after losing its response.

## Operations

Send `POST /v1/operations` with the operation ID and its arguments. The installed schema lists the accepted IDs. A request can also select a `snapshot` or a second snapshot in `against`.

```json
{"operation":"listTopologies","arguments":{}}
```

Request `capabilities` to discover available actions. A batch uses `runBatch` with at most 64 items. Each item requires authorization. The server checks read filters, resource ownership, overlay selections, allowed tables and the destination of each transfer. Keep all selectors, packet addresses, claim text, account details and private references out of URLs.

Use the twins status and point operations to check the served observation against the newest one. A pinned answer belongs to its selected snapshot. A retired snapshot can return 410. If the authority, key access or audit queue is unavailable, stop and check service readiness before trying a new read.

## Saved work

Named scenarios and suites belong to a stable account. A share grants access to the selected object. Drafts are private, expire after 24 hours and have a limit of eight per owner. The service stores historical layers and reference records in encrypted form. A saved link cannot grant permissions.

Send MCP messages to `POST /mcp` over the same authenticated channel. The [stdio client](/RSIM/rsim/mcp/) supplies the connection profile for local tools.
