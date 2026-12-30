# Inventory and access

## Schema and transactions

Add a numbered [SQL migration](../../../crates/rsim-inventory/migrations/) and append it to [`MIGRATIONS`](../../../crates/rsim-inventory/src/db.rs). Leave applied migrations unchanged. `Db::migrate` takes a PostgreSQL advisory lock. In one transaction it applies pending migrations in order and records their versions in `schema_migrations`. It rejects a newer schema. `Db::load` and `Db::apply` require the exact schema version.

Read the inventory and its version in one repeatable read transaction. Use `Db::apply` for a batch of inventory changes. It locks the version row and skips unchanged records. A failed batch rolls back. A batch that changes records increments the version once and sends `NOTIFY rsim_collect`. Each changed record gets an audit entry with the actor, database time, version, kind, key, action and old and new values.

Build public PostgreSQL errors from the SQLSTATE, constraint, table and column in `db_error`. Keep the server message and detail on standard error. Unique and foreign key violations return `Conflict`. Check violations, missing required values and overlong values return `Invalid`. An undefined table returns `Schema`. Other codes return `Database` with the SQLSTATE.

## Credentials and access

Keep secrets out of `Db::load`, inventory responses and audit records. The collector reads sealed credentials through `Db::load_with_secrets`. [Managed credentials](../../../crates/rsim-inventory/src/secret.rs) use ChaCha20-Poly1305 with the credential name and kind as associated data. A new managed credential or a change of kind requires a secret. Omitting the secret on an update of the same kind preserves it. Supplying a secret increments `secret_revision`.

The [inventory API](../../../crates/rsim-api/src/inventory.rs) returns HTTP 409 with `no_secret_key` for a secret write without `RSIM_SECRET_KEY`. The secret key endpoint reports only whether the key is present. Use the signed-in user's name as the audit actor. The fallback without sign-in is `rsim-api`.

Check the [route permissions](../../../crates/rsim-api/src/auth.rs) against [OpenAPI](../../../crates/rsim-api/src/openapi.rs) for both sessions and tokens.

| Operation under `/v1/inventory` | Required scope |
|---|---|
| GET, including `secret-key` | `rsim.inventory.read` |
| Collect a device or group | `rsim.inventory.collect` |
| Replace an SSH pin | `rsim.inventory.pins` |
| Other writes, including site imports | `rsim.inventory.write` |

Use [access tiers](../../../crates/rsim-inventory/src/db/auth.rs) for local users. The [inventory CLI](../../../crates/rsim-inventory/src/bin/rsim-inventory.rs) accepts `user add <name> --tier read-all` and reads the password from standard input. Protect the last enabled local admin against removal, demotion and disabling. Federated sign-in requires a matching enabled group mapping. Combine the matching grants. Intersect each API token's scopes and table permissions with the user's current access. Exclude `rsim.tokens.own` from tokens.

Store Argon2id hashes of local passwords and SHA-256 hashes of session and API tokens. Use database time for session expiry and sign-in limits. Sessions expire after 12 idle hours or 7 days from sign-in, whichever comes first. Delay sign-in after 50 failures for one username or 5 from one client address in 15 minutes.

Test [configuration access](../../../crates/rsim-inventory/tests/integration/scopes.rs) separately from masked source lines. The built-in tiers `admin`, `superuser` and `sre` grant `rsim.twin.config`, which exposes stored secrets. Those tiers and `change-assessor` grant [pin replacement](../../../crates/rsim-inventory/tests/integration/pins.rs).

## Settings and collection

Trace a new setting through the [record types](../../../crates/rsim-inventory/src/types.rs), SQL reads and writes, [resolution](../../../crates/rsim-inventory/src/resolve.rs), API, [browser fields](../../../ui/src/inventory/model.ts) and [collector setup](../../../crates/rsim-collect/src/bin/rsim-collect.rs). A null device setting inherits from the group. A null group setting uses the vendor default. Preserve the origin of each value. To override a group route with a direct connection, select a route with no proxy or jump hosts.

Check vendor defaults independently of browser fallbacks. The resolver defaults `capture_bgp` to `all`. The browser field lists `sessions` as its fallback. VeloCloud and Equinix default to public TLS roots. Other vendors default to pinning.

Equinix defaults to 900 seconds for both the collection interval and device timeout. The collector uses `paged_section_timeout_seconds` for Equinix and Infrahub. The browser exposes this setting only for Equinix. HTTPS transports receive the request timeout and retries separately.

Compare [env imports](../../../crates/rsim-inventory/src/env.rs) with direct collection for the same devices, routes, credentials, profiles and time limits. Preserve jump order and device route overrides. Store proxy logins as `env-url` references. Reject VeloCloud client certificates on import.

Keep `COLLECTOR_VENDORS` and its transports consistent with [`Vendor::ALL`](../../../crates/rsim-collect/src/device.rs). The API serves `GET /v1/inventory/vendors` without a database. Groups can use a vendor without a collector.

`configure_from_inventory` resolves settings before calling `setup_from_resolved`. Skip vendors without a collector. A failed inventory read, a missing required secret or an inventory without a supported device stops the cycle without a snapshot. Preserve the inventory version in the snapshot and each device's HA setting and ordered `other_names` in its manifest. Reject invalid or repeated names in that list.

Keep the first pending request for each device and request type. Notify `rsim_collect` in the same transaction. The repeating collector takes each request once in device order. [Manual devices](../../../crates/rsim-collect/src/pipeline.rs) run only on request. Site imports require Infrahub and pin replacements require an SSH collector. Return `Invalid` for an unsupported vendor and `NotFound` for a missing device.

## Sites and neighbours

Test [site ownership](../../../crates/rsim-inventory/tests/integration/sites.rs) separately from device placement. A manual site can replace any site of the same name. An import can replace only its own site. `PlaceDevice` updates an existing device only if its site, location and source are all unset or its source matches `infrahub:<device>`. A manual edit to site or location sets `site_source` to `manual` unless both fields are cleared. Unrelated edits preserve the source.

[Ignored devices](../../../crates/rsim-inventory/tests/integration/ignored.rs) affect only the Neighbours card. Repeated requests to ignore a name preserve the original actor and time. Removing an absent name returns `NotFound`.

## Scenarios and long queries

Capture the source and release the connection before building a scenario. In the short [publication transaction](../../../crates/rsim-inventory/src/db/whatif.rs), recheck the grant, token, owner, origin, source revision and destination. Serialize draft creation on the owner row before counting unexpired drafts. Reject the ninth draft. Reading an individual draft or writing it renews its 24-hour lifetime. Listing drafts leaves expiry unchanged. Check ownership and promote the draft to a named workspace scenario in one transaction. When syncing scenarios or suites, reject a conflicting origin or source. Restrict deletions to the source being synced. Audit workspace edits and Git source changes at the current inventory version.

Bind each sealed [Git source](../../../crates/rsim-api/src/github.rs) secret to the source slug and its purpose with `github-source:<slug>:token` or `github-source:<slug>:webhook` as associated data. Return the sealed values only through `Db::github_secrets`.

Keep [long query arguments](../../../crates/rsim-inventory/src/db/queries.rs) within the [64 MiB limit](../../../crates/rsim-api/src/handler.rs) shared by API processes using the same database. Serialize writers and evict the oldest entries first. A repeated query retains its position. These writes leave the inventory version and audit log unchanged.

## Tests

Run `cargo test -p rsim-inventory --locked` with the [CI PostgreSQL service](../../../.github/workflows/ci.yml) or a dedicated test database. [`test_database`](../../../crates/rsim-inventory/src/lib.rs) recreates a schema for each test. Without `RSIM_TEST_DATABASE_URL`, SQL tests print a skip message and return success.

Add cases to the [inventory integration tests](../../../crates/rsim-inventory/tests/integration/main.rs). Check [transactions and concurrent writes](../../../crates/rsim-inventory/tests/integration/pg.rs), [sign-in and tier changes](../../../crates/rsim-inventory/tests/integration/auth.rs) and the affected API tests for [inventory](../../../crates/rsim-api/tests/integration/inventory.rs), [permissions](../../../crates/rsim-api/tests/integration/auth.rs) or [SSH pins](../../../crates/rsim-api/tests/integration/ssh_pins.rs). For import changes, run `cargo test -p rsim-collect --locked --bin rsim-collect the_inventory_of_an_env_import_collects_what_the_env_file_collects`.
