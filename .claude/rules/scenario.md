---
paths:
  - "crates/rsim-scenario/**"
  - "crates/rsim-cli/src/scenarios.rs"
  - "crates/rsim-api/src/scenarios.rs"
  - "crates/rsim-contract/src/scenario.rs"
---

# `rsim-scenario` and the named scenarios

`rsim-scenario` holds the scenario file (`file.rs`), the portable scenario (`spec.rs`), the layers of a revision for a build (`layers.rs`), the trait `ScenarioStore` with `MemoryStore` (`store.rs`) and the scenario folder (`folder.rs`). Only the module `folder` writes files, and it writes only in the scenario folder. `Folder::open` refuses a scenario folder in the data folder of the store. It compares the absolute paths, with `~/` as the home folder, a relative path from the current folder, and each link resolved.

A scenario file `<name>.json` holds `rsim_scenario` with the value 1, the name, the pool of the layers by the hash of their content, the revisions and the idempotency keys. A name has 1 to 63 lower-case letters, digits and `-`. A layer has a title, an author and 1 to 256 edits. An edit is a state layer text, a semantic layer text, a macro text, a section replacement, a config snippet, a stanza patch or a new device (`rsim_contract::scenario::EditIn`). The kinds `state`, `semantic` and `macro` each take the text of a layer of their plane (`rsim_ingest::scenario::Layer::plane`), and `layers::edit` refuses the text of another plane. A scenario file also holds an optional description of at most 1,000 bytes and the names of the suites of its impact report. A revision has an action, an author, the snapshot of the base and the layers with their toggles. Each change of the layers or of the base adds a revision and removes nothing. A change of the description or of the suites adds no revision. The revision `r1` of a new scenario has no layer. The file holds the config text of its edits and has the mode 0600.

A `ScenarioStore` gives the names, reads a scenario with its origin and source (`Stored`, `ScenarioMeta`), and updates, removes and renames a scenario as an author. `update` calls the change once, and no other write of the scenario runs in that time. A change that fails writes nothing. `Folder::update` holds the lock of the file `.<name>.lock`, runs the change, writes the file `.<name>.tmp` and renames it to `<name>.json`. `Folder::rename` takes the locks of both names in name order. `MemoryStore` holds the files in memory, and each write holds its write lock for the time of its change while the reads go on. A scenario of a folder has the origin `workspace`, and a scenario of a memory store has the origin of the store (`MemoryStore::with_origin`).

The portable scenario `rsim_scenario_spec: 1` (`rsim_contract::scenario::ScenarioSpec`) holds the name, the description, the suites and the layers of one revision, each with its title, its toggle and its edits. It has no base, no revision list and no idempotency key, and an unknown key is refused. `File::from_spec` makes a scenario whose revision `r1` has the action `import` and the layers of the portable scenario on a base. `File::to_spec` gives the portable scenario of a revision.

`Plan::of` gives the enabled edits of a revision as the layers of a build, each with a label: `<n>` for the edit of the layer `n`, and `<n>.<k>` for the edit `k` of a layer with 2 or more edits. The numbers start at 1 and count the layers that are not enabled. The spans of a layer have the file `layer <label>: <summary>`. The twin of a revision has the identifier `<snapshot>~<name>~<hash>` (`TwinJson::named`), and the hash is over the lines `<label> <layer text>`. A layer that is not enabled is not in the identifier.

`rsim_cli::scenarios::Scenarios` has the operations on a scenario store (`Scenarios::open` for a folder, `Scenarios::memory`, `Scenarios::with_store`). A write of a scenario of the origin `github_branch` or `github_pr` is the error `read_only_scenario`. A write builds the twin of the new revision with a `Bases` value before it writes the file. A layer that the build refuses is the error `layer_conflict` with the label of the layer. `StoreBases` builds on the newest snapshot of a store and on its parents. `Tools` of `rsim-mcp` builds only on the current and the previous twin of the store, and another base is the error `snapshot_replaced`.

| Operation | Rule |
|---|---|
| Create | The base is a snapshot name, or the newest snapshot. A name that the folder has is `scenario_exists`. |
| Add layer | The layer goes after the layers of the newest revision. |
| Change layer, delete layer | The caller gives the ETag of the layer, which holds the key of its content and its toggle. Another ETag is `twin_changed`. A change of the title or of the edits makes the caller the author of the layer. |
| Rebase | The new revision has the new base. `base_hashes` sets the base hash of a section replacement by its layer number and edit number. |
| Revert | The new revision has the base and the layers of an older revision. The revision name `base` gives the base of the newest revision and no layer. |
| Clone | The revision `r1` of the new scenario has the base and the layers of one revision of the source. |
| Patch | The body sets the base, the base hashes, the description, the suites and the name. A new base or base hashes add a revision. A new name that the store has is `scenario_exists`, and the rename keeps the revisions. |
| Delete | The scenario leaves the store. |
| Import | A portable scenario gives a new scenario on the base of the body or the newest snapshot. A scenario file gives a new scenario with its revisions and no idempotency key. |
| Export | The portable scenario of a revision, or the scenario file with no idempotency key. |
| Idempotency key | A key with the request of its first use gives the answer of that request and writes nothing. A key with another request is refused. |

`layers::out` gives a scenario with each edit as the text of its layer, which holds the hash of a config text and no config text. The previews of a write hold the stanza keys of each source edit through the mask of the vendor: a key that is not a secret is in clear, and a secret is masked.

## Commands

| Task | Command |
|---|---|
| Tests of the file, the layers and the folder | `cargo test -p rsim-scenario` |
| Tests of the scenario routes | `cargo test -p rsim-api --test integration scenarios::` |
| Tests of the scenario commands | `cargo test -p rsim-cli --test integration scenario::` |
