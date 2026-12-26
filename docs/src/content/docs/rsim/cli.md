---
title: CLI
description: Connect to rsim with a private client profile, submit operations and handle results.
---

Run the installed `rsim` client with an absolute path to a connection profile. The client sends each operation to the HTTPS API. It needs no database login, folder of captures or decryption key.

## Connection profile

Create a private profile outside the checkout. The profile, token and CA file must belong to the client account. Use mode 0400 or 0600 and absolute paths without symbolic links. The token file contains only the finite API token. Omit `ca_file` to use the client’s built-in trust roots.

```json
{
  "url": "https://rsim.example.test:8787",
  "token_file": "/run/rsim/client/access",
  "ca_file": "/run/rsim/client/ca.pem"
}
```

Use the origin alone, without a path, query, credentials or trailing slash. Keep the token out of command arguments, environment variables, client logs and shell history.

## Commands

Put the operation arguments in one JSON object on standard input. A terminal with no input supplies an empty object. Use `invoke` for a complete operation with its name, optional snapshot and arguments. These examples use synthetic data.

```sh
rsim --profile /run/rsim/client/profile.json capabilities
printf '%s\n' '{}' | rsim --profile /run/rsim/client/profile.json status
printf '%s\n' '{"operation":"listTopologies","arguments":{}}' | rsim --profile /run/rsim/client/profile.json invoke
rsim --profile /run/rsim/client/profile.json path < /run/rsim/client/request.json
```

Run `rsim --help` for the command forms and `rsim --openapi` for the installed contract. The server checks every request against current rights. Access to a table, source lines, an overlay or an export may require a separate grant. A token can only narrow the user’s rights. If authentication or the session context changes, start a new process with a current profile.

Use `snapshot` for a pinned observation and `against` for the other side of a comparison. Put connection and packet fields in the request body. A saved query uses an opaque reference. A missing, inaccessible or expired reference supplies no information about its owner.

## Exports

Submit `exportTable` with the selected table, fields and a `transfer` object. Set a purpose. Terminal delivery uses `destination` equal to `terminal` and zero `retention_seconds`. Private file delivery uses `private_file` and a lifetime of 1 through 3,600 seconds. Use the private handle within its lifetime. Protect every copy made by the recipient.

## Exit codes and JSON format

The exit code is 0 for an answer, 1 for a query error and 2 for a usage error. `Drop` and `Unknown` are answers. `claim run` returns 0 for confirmed, 1 for refuted and 3 for unknown. `suite` and `impact` return 0 for pass, 1 for fail and 3 for unknown.

The JSON output has the field `rsim_json` with the version number 2. A packet set is a list of members, and each member is a product of field values.

Prefix NAT replaces the network bits of the address at that step. In an answer, `{"translated":"198.51.100.0/24"}` uses that network and the host bits of the same field of the original request. For example, 192.0.2.10 becomes 198.51.100.10. This form requires an exact correspondence for every packet in the member. A prior translation that altered host bits can require separate members. If a packet set needs more than 4,096 members or ranges for a field, narrow the request. The query returns an explicit error instead of a partial description.

A path-dependent result lists every possible verdict kind, including outcomes outside the first 1,024 branches. Use `verdict_kinds` in JSON to distinguish a possible drop from a path with missing evidence.
