---
paths:
  - "crates/rsim-scenario/**"
  - "crates/rsim-cli/src/scenarios.rs"
  - "crates/rsim-api/src/scenarios.rs"
  - "crates/rsim-contract/src/scenario.rs"
---

# `rsim-scenario` and the named scenarios

`rsim-scenario` holds the scenario file (`file.rs`), the layers of a revision for a build (`layers.rs`) and the scenario folder (`folder.rs`). Only the module `folder` writes files, and it writes only in the scenario folder. `Folder::open` refuses a scenario folder in the data folder of the store. It compares the absolute paths, with `~/` as the home folder, a relative path from the current folder, and each link resolved.

A scenario file `<name>.json` holds `rsim_scenario` with the value 1, the name, the pool of the layers by the hash of their content, the revisions and the idempotency keys. A name has 1 to 63 lower-case letters, digits and `-`. A layer has a title, an author and 1 to 256 edits. An edit is a state layer text, a semantic layer text, a macro text, a section replacement, a config snippet, a stanza patch or a new device (`rsim_contract::scenario::EditIn`). The kinds `state`, `semantic` and `macro` each take the text of a layer of their plane (`rsim_ingest::scenario::Layer::plane`), and `layers::edit` refuses the text of another plane. A revision has an action, an author, the snapshot of the base and the layers with their toggles. Each change adds a revision and removes nothing. The revision `r1` of a new scenario has no layer. The file holds the config text of its edits and has the mode 0600.

`Folder::update` holds the lock of the file `.<name>.lock`, runs the change, writes the file `.<name>.tmp` and renames it to `<name>.json`. A change that fails writes nothing.

`Plan::of` gives the enabled edits of a revision as the layers of a build, each with a label: `<n>` for the edit of the layer `n`, and `<n>.<k>` for the edit `k` of a layer with 2 or more edits. The numbers start at 1 and count the layers that are not enabled. The spans of a layer have the file `layer <label>: <summary>`. The twin of a revision has the identifier `<snapshot>~<name>~<hash>` (`TwinJson::named`), and the hash is over the lines `<label> <layer text>`. A layer that is not enabled is not in the identifier.

`rsim_cli::scenarios::Scenarios` has the operations on a scenario folder. A write builds the twin of the new revision with a `Bases` value before it writes the file. A layer that the build refuses is the error `layer_conflict` with the label of the layer. `StoreBases` builds on the newest snapshot of a store and on its parents. `Tools` of `rsim-mcp` builds only on the current and the previous twin of the store, and another base is the error `snapshot_replaced`.

| Operation | Rule |
|---|---|
| Create | The base is a snapshot name, or the newest snapshot. A name that the folder has is `scenario_exists`. |
| Add layer | The layer goes after the layers of the newest revision. |
| Change layer, delete layer | The caller gives the ETag of the layer, which holds the key of its content and its toggle. Another ETag is `twin_changed`. A change of the title or of the edits makes the caller the author of the layer. |
| Rebase | The new revision has the new base. `base_hashes` sets the base hash of a section replacement by its layer number and edit number. |
| Revert | The new revision has the base and the layers of an older revision. The revision name `base` gives the base of the newest revision and no layer. |
| Clone | The revision `r1` of the new scenario has the base and the layers of one revision of the source. |
| Idempotency key | A key with the request of its first use gives the answer of that request and writes nothing. A key with another request is refused. |

`layers::out` gives a scenario with each edit as the text of its layer, which holds the hash of a config text and no config text. The previews of a write hold the stanza keys of each source edit through the mask of the vendor: a key that is not a secret is in clear, and a secret is masked.

## Commands

| Task | Command |
|---|---|
| Tests of the file, the layers and the folder | `cargo test -p rsim-scenario` |
| Tests of the scenario routes | `cargo test -p rsim-api --test scenarios` |
| Tests of the scenario commands | `cargo test -p rsim-cli --test scenario` |
