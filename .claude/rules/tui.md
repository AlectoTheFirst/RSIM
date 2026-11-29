---
paths:
  - "crates/rsim-tui/**"
---

# `rsim-tui`

`rsim-tui` is the terminal client of `rsim-api`, a library and the binary `rsim-tui`. It uses `ratatui` with the `crossterm` backend through `ratatui::crossterm`, `tachyonfx` with the feature `std` and no default feature, and `ureq` with `rustls` on `ring`. It depends on `rsim-contract` and on no engine crate. `../rsim-project/design/rsim-tui.md` is the design.

`env.rs` reads the client env file of `KEY=VALUE` lines with `RSIM_URL`, `RSIM_TOKEN` and `RSIM_CA_FILE`: a variable of the process replaces the value of the file, a token is `rsim_` and 64 lower-case hex digits, and on Unix a file that the group or other users can read is refused. `settings` and `load` take the lookup of the process variables as an argument. The `Debug` text of `ClientEnv` does not show the token.

`client.rs` holds the trait `Transport` (one GET request of a path with its query parameters), `Api` on a transport and the HTTP transport `Http`. `Http` sends `Authorization: Bearer <token>`, follows no redirect, and turns on `http_status_as_error(false)`, so a problem body arrives. With `RSIM_CA_FILE`, the roots are the roots of `webpki-root-certs` and the certificates of the file, else the roots of `webpki-roots`. `Api::json` reads a 200 answer of at most `JSON_LIMIT` bytes, `Api::download` writes the body of a 200 answer to a new file with `export::write`, a 429 waits for `Retry-After` (1 s with no header, at most `MAX_WAIT`) and sends the request again up to `RETRIES` times, and a 401 gives `ApiError::Unauthorized` with the problem title.

`catalog.rs` reads `GET /v1/tables` and `GET /v1/twins` into owned types, because `TablesOut`, `TableDef` and `Column` of `rsim-contract` hold static texts. The table rows, the summary, the distinct values and the source lines use the types of `rsim-contract`. `TwinList::pin` gives the snapshot name of `held` for `store`, and `newer_than` compares snapshot names as text.

`command.rs` reads the command line in the syntax of the `rsim` CLI with no twin argument: `tables`, `twins`, `twin <id>`, `quit`, and `[<table>] <verb> [flags]` with the verbs `show`, `summarize`, `unique`, `top`, `lpm`, `describe` and `export`. `--<column> v1,v2` and `--<column>.<op> v` are filters in their order, `--columns`, `--sort` and `--limit` select, a column that the catalog does not have is refused, and a pair of `"` holds a word with spaces.

`app.rs` holds the state and does no I/O: each request is a `Job`, and the event loop or a test runs it with `app::run` and gives the `Done` back to `App::done`. A page answer of an older generation is dropped. `App::tick` takes the time step: it advances the load mark while a request runs, the slide of the row panel (`EffectTimer` of 150 ms with `QuadOut`, no effect with a random number generator) and the poll of `GET /v1/twins` each 60 s. With `motion` false, no slide runs and the load mark stays at the start. The moves: a cell of the semantic type `device` opens the row of the device in `devices`, `function` the row in `functions`, `mac` the table `mac` filtered to the address, and `interface` in a row with a `device` the row in `interfaces`; the row panel of a device lists each table with the column `device`. `Esc` goes back along the saved views, then to the table list with the table selected. A 410 `snapshot_replaced` reads the twin list again and moves the view to `held`. On the start, the twin is `--twin`, else `store`, else the first twin of the list.

`view.rs` draws the screen on the buffer: the main area with the row panel at the right, the key line, the status line and the command line in the last row. The colours come from `theme.rs`, the tokens of `ui/src/theme.ts` with the schemes `light`, `dark`, `darcula` and `mono`, as 24-bit colours or the nearest colours of the 256-colour palette; the drawing takes the theme from `Options` and reads no variable of the process. A null value shows the hatch `╱╱╱` and the value of its column `<column>_reason`, else "not available". The table view and the row panel do not show a column `<name>_reason` when the grid has the column `<name>` (`app::shown_columns`). `top` on an integer column draws its values as bars of at most 20 cells.

`main.rs` reads `--env-file`, `--twin`, `--motion on|off` and `--scheme`, picks `mono` with `NO_COLOR` and 24-bit colours with `COLORTERM` `truecolor` or `24bit`, runs the jobs on 4 threads, and waits 33 ms for an event while a request or an animation runs, else until the next poll.

The tests draw on the `TestBackend` of `ratatui` with the transport `Local` of `tests/common/mod.rs`, which calls `rsim_api::handler::handle` with no socket on the twin `builtin.leaf-spine`. `tests/frames/<name>.txt` holds the symbols of each row, a mark of the style of each cell and the style of each mark. A test with a missing or different frame prints each line between `FRAME|` and `|`. `tests/client.rs` runs `rsim-api` with no inventory on a loopback port.

## Commands

| Task | Command |
|---|---|
| Client | `cargo run -p rsim-tui -- --env-file <env file>`. Add `--twin <id>`, `--motion off` or `--scheme light`. |
| Client on a local server | `cargo run -p rsim-api -- --listen 127.0.0.1:8787 --store <data folder>`, then `RSIM_URL=http://127.0.0.1:8787 cargo run -p rsim-tui` |
| Tests | `cargo test -p rsim-tui` |
| Frame tests | `cargo test -p rsim-tui --test frames`. `RSIM_BLESS=1` writes the frames. |
| Client test on a loopback port | `cargo test -p rsim-tui --test client` |
