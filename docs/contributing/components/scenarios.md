# Named scenarios

## Edits and twin identity

When adding an [edit kind](../../src/content/docs/rsim/what-if.md#edit-kinds), update [`EditIn`](../../../crates/rsim-contract/src/scenario.rs), [`layers::edit`](../../../crates/rsim-scenario/src/layers.rs) and the [ingest layer](../../../crates/rsim-ingest/src/scenario/layer.rs) together. For `state`, `semantic` and `macro`, reject text whose `Layer::plane` differs from the declared kind. Keep section replacements, snippets, stanza patches and new devices as structured edits. A stanza deletion takes no text. A set or insertion requires text.

Preserve the order of the edits in `Plan::of`. Number layers and edits from 1 before skipping disabled layers. A single edit takes the layer number as its label. If layer 1 is disabled and layer 2 has two edits, the build uses `2.1` and `2.2`. Map each preview back to its original layer and edit. Keep the file name `layer <label>: <summary>` in source spans.

For a named sweep use `Plan::sweep` for preview and execution. Append generated failures after all user slots, including trailing disabled slots. Each fault gets its own origin and an unused label such as `sweep.3`. Preserve the original prefix when building a member. An empty plan can read the pinned snapshot directly and still reports the selected scenario and revision. Treat a plan construction failure as a request error. Account for every refused member separately from completed members.

Resolve each comparison operand once. `Plan::selected` captures the public revision number and disabled positions from that same store view. Use this record for `scenario_view` and `against_view` even if a newer revision shares the model. The twin ID still depends on the enabled edits, their labels, the name and the base snapshot.

[`TwinJson::named`](../../../crates/rsim-contract/src/twin.rs) forms `<snapshot>~<name>~<hash>` from the base snapshot, scenario name and the hash of the ordered lines `<label> <layer text>`. Changing the contents of a disabled layer leaves the identifier unchanged. Removing that layer can renumber later edits and change the identifier. When displaying history, reuse a hash only through the exact shared prefix of ordered slots. Cache display text by layer key, then apply each revision’s positional labels.

Use `Layer::text` in `layers::out`. For a config edit it includes the content hash and omits the config text. A section replacement also includes the base hash. Apply the vendor mask to [stanza paths in previews](../../../crates/rsim-ingest/src/estate.rs). Keep nonsecret keys visible.

## Revisions and writes

Route named scenario operations through [`Scenarios`](../../../crates/rsim-cli/src/scenarios.rs). Append a revision for each change to the layers or base. Before committing a workspace revision, build its enabled edits against the selected base. If none are enabled, check the base alone. If the [build rejects a layer](../../../crates/rsim-cli/src/commands.rs), return `layer_conflict` with its label when available. Leave the stored revision unchanged on failure.

The CLI can use the newest snapshot and its parents. The API and MCP use the [current store twin and the previous one while available](../../../crates/rsim-mcp/src/tools.rs). For a valid snapshot name outside that set, return `snapshot_replaced` for an older snapshot and `unknown_topology` for a newer snapshot that has yet to build.

| Operation | Behaviour to preserve |
|---|---|
| Create or clone | Create starts with an empty `r1` on the requested or newest snapshot. Clone copies the base and layers of the selected revision into `r1`. Reject an occupied name with `scenario_exists`. |
| Add, change or remove a layer | Append new layers to the latest revision. Require the current layer ETag for a change or deletion. The ETag includes the content key and toggle. A title or edit change sets the layer author to the caller. A toggle alone keeps the author. |
| Rebase | Append a revision on the requested base. Apply each `base_hashes` entry to the specified layer and edit only if it replaces a section. Reject the same base with no hashes. |
| Revert | Append a revision with the base and layers of the selected older revision. Reverting to `base` keeps the latest base and clears the layers. |
| Patch metadata or rename | A description or suite change alone skips the build and keeps the revision number. A rename preserves the revisions, changes the twin identifiers and clears the idempotency keys. Reject an occupied destination. |

The [REST routes](../../../crates/rsim-api/src/scenarios.rs) return 428 `precondition_required` for a missing `If-Match` on a layer change or deletion and 412 `twin_changed` for a stale ETag. Create, clone, add layer and revert accept an `Idempotency-Key`. Match the key against the request hash. A different request gives `invalid_query`. A retry returns the recorded revision with current scenario metadata and adds no revision. Omit previews if the rebuild fails.

Reject user edits to `github_branch` and `github_pr` scenarios with `read_only_scenario`. [GitHub sync](../../../crates/rsim-api/src/github.rs) appends a revision when the base, layers, description or suites change. A synced revision can have a build error. Preserve the error in the source metadata.

## Storage and export

The [scenario file](../../../crates/rsim-scenario/src/file.rs) has `rsim_scenario` set to 1. Keep the pool of layers keyed by content hash. Each revision records its action, author, base snapshot and ordered layer keys with their toggles. Keep earlier revisions and their layers intact. Scenario names use 1 to 63 lowercase ASCII letters, digits or hyphens. Suite names follow the same rule and must be unique. A description can have up to 1,000 bytes. Each layer has an author, an optional title of up to 200 bytes and 1 to 256 edits.

In [`ScenarioStore::publish`](../../../crates/rsim-scenario/src/store.rs), validate the entire change once and publish against the same source revision. Check the destination and preserve an occupied name. A combined rename and edit has one outcome. Keep the stored scenario unchanged if the change fails or returns `None`. Return names in order and preserve origin and source metadata on reads. Folder scenarios have the origin `workspace`. In memory, use the origin of the store. `MemoryStore` serializes writers while allowing reads during the change. Keep shared scenarios and each user's drafts separate in the [PostgreSQL store](../../../crates/rsim-api/src/whatif_store.rs).

In memory and in PostgreSQL, [revision roots](../../../crates/rsim-scenario/src/history.rs) share unchanged slots. Keep an ordered summary and the existing twin hash for each revision. Select the requested root for validation and queries. Expand earlier roots for full file export or restoration. Keep entries that any retained revision uses. Only a replay of a receipt can omit the selected slots.

[Migration 20](../../../crates/rsim-inventory/migrations/0020_scenario_roots.sql) adds an immutable row identity and a mutation version. Check both with the origin, owner, expiry and current grant at publication. Commit the new nodes, revision, replay key, head and workspace audit together. Existing complete bodies and newly created empty scenarios without keys can stay self-contained until the first edit. Keep a complete file if a superseded revision uses retired edit syntax. Receipt lookup still works. Full history rendering, import and explicit conversion to roots must reject that syntax.

Rehearse conversion on a disposable database copy with [the history tests](../../../crates/rsim-api/tests/scenario_history.rs). Pause writers for a bulk switch. `PgScenarioStore::convert_history(true)` validates every complete file under the table lock, installs revision roots and compares the reconstructed file including its replay keys. To reverse it, `convert_history(false)` restores complete bodies including subsequent changes and keeps writing that format. Verify heads, grants and replay before resuming writes. Both operations keep schema 20. A failed conversion rolls back as one transaction.

Only [`folder`](../../../crates/rsim-scenario/src/folder.rs) writes scenario files. When the data folder is supplied, reject a scenario folder equal to or inside it. Expand `~/`, make relative paths absolute and resolve existing links before comparing paths. Hold `.<name>.lock` through the change. Write and sync `.<name>.tmp`, then rename it to `<name>.json`. Create files with mode `0600` on Unix. Take both locks in name order for a rename. Under the directory lock, sync the new file and rename journal before replacing the destination. Sync the directory before removing the source. Readers and writers finish any journaled rename before inspecting the folder.

Revision edits keep compact files up to 4 KiB inline. A larger revision uses an indexed append-only file called `.<name>.history`. Sync new records and any new directory entry before replacing the JSON head. Ignore unpublished bytes beyond its committed end. Verify the directory and record checksums and require every link to point backward. A read of one revision follows its slot tree. Full export and cross-name replacement materialize all revisions. Keep the old history available until the replacement is durable.

Both export formats can contain config text. Strip idempotency keys on file export and import. A full file keeps its revisions and bases. A [portable scenario](../../../crates/rsim-scenario/src/spec.rs) has `rsim_scenario_spec` set to 1. Export the current name, description and suites with the selected revision's layer titles, toggles and edits. Omit the base and revision list. Reject unknown fields. Import the layers as `r1` with action `import` on the requested or newest snapshot.

## Tests

| Check | Command |
|---|---|
| [File and store tests](../../../crates/rsim-scenario/src/) cover concurrent writes, opposite renames, replay, labels, config redaction and portable round trips. | `cargo test -p rsim-scenario --locked` |
| [CLI tests](../../../crates/rsim-cli/tests/integration/scenario.rs) check the query path after edits and verify that the snapshot store stays unchanged. | `cargo test -p rsim-cli --locked --test integration scenario::` |
| [Ingestion tests](../../../crates/rsim-ingest/tests/integration/scenario.rs) check forwarding, source spans and the position of a rejected edit. | `cargo test -p rsim-ingest --locked --test integration scenario::` |
| [API tests](../../../crates/rsim-api/tests/integration/scenarios.rs) cover stale ETags, retries, conflicts, snapshot replacement, MCP and the three stores. | `cargo test -p rsim-api --locked --test integration scenarios::` |
| [GitHub tests](../../../crates/rsim-api/tests/integration/github.rs) check read-only origins, sync errors and rebases. | `cargo test -p rsim-api --locked --test integration github::` |

The [database test helper](../../../crates/rsim-inventory/src/lib.rs) skips PostgreSQL cases when `RSIM_TEST_DATABASE_URL` is unset.
