# TextFSM

Use `rsim-textfsm` to extract records from command output. Keep the interpretation of a route, interface or neighbour in `rsim-ingest`. Use `Template::parse_traced` when the reader needs source lines or must detect incomplete output. `parse_text` returns only the table.

## Select a template

Add the file to [templates](../../../crates/rsim-textfsm/templates/), register its filename in [`builtin!`](../../../crates/rsim-textfsm/src/library.rs) and add a row to the [command index](../../../crates/rsim-textfsm/templates/index). Use `cisco_ios` for IOS-XE, `cisco_xr` for IOS-XR and `cisco_nxos` for NX-OS.

[`Library::find`](../../../crates/rsim-textfsm/src/library.rs) selects the first template of the first row that matches the platform and command. The [index reader](../../../crates/rsim-textfsm/src/index.rs) matches from the start of each field. Put specific commands such as `show vrf detail` before `show vrf`. Use `$` to require the end of the command. The pattern `sh[[ow]]` accepts `sh`, `sho` and `show`.

Test selection separately from parsing. The library rejects a reference to a missing file, but the index reader skips rows with the wrong number of fields. A template can pass a test by filename and still be unreachable by command.

## Preserve Python compatibility

Declare `Value` fields in column order. Separate them from the states with a blank line. The [template reader](../../../crates/rsim-textfsm/src/template.rs) expands `$NAME` and `${NAME}` into named captures. Write `$$` for the end of a line in a rule.

Keep patterns within the syntax shared by Python `re` and Rust `regex`. The reader rejects ambiguous constructs such as `&&` inside a character class. The [IOS access list template](../../../crates/rsim-textfsm/templates/cisco_ios_show_ip_access-lists.textfsm) uses ordered rules for source and destination port ranges without lookbehind.

The [parser](../../../crates/rsim-textfsm/src/run.rs) begins in `Start` and tries rules in declaration order. It assigns captures before the record operation. By default it then reads the next line. `Continue.Record` attempts to save the record and tries the next rule on the same line. A `Continue` rule cannot change state.

Preserve the order of value options. `Required,List` checks the current capture before building the list. `List,Required` checks the accumulated list. `Clear` retains `Filldown` values and `Clearall` resets them. At the end of input the parser attempts a final record unless the template defines an empty `EOF` state or parsing stopped at `End`. A transition to `EOF` alone still allows that record.

## Trace incomplete output

Use `split_lines` to number command output from 1 with Python's `str.splitlines` rules. Pair each record with the corresponding inclusive range in `Traced.lines`. The range runs from the first to the last line that assigned a value without `Filldown`. With no such assignment, use the line of the record operation. Restore any offset for skipped lines when building source spans.

Distinguish these outcomes when changing a rule.

- If no rule matches, `Traced.unread` includes the line with `unmatched = true`. A rule that matches and skips the line removes that evidence.
- If an empty `Required` value prevents a record, the pending lines that assigned values without `Filldown` appear in `unread` with `unmatched = false`. Entries preserve input order, line text and the values in header order.
- An `Error` rule returns `ParseError::Rule`. A missing capture for a `List` value with nested captures returns `ParseError::ListItem`. Both errors identify the rule and input line and stop the parse. Propagate the failure to the section reader.

The [IOS-XR route template](../../../crates/rsim-textfsm/templates/cisco_xr_show_ip_route.textfsm) enters `AFTER_UNREAD` on an unrecognised route. Its continuation lines must stay unread even if `Filldown` still holds an earlier network. The [route reader](../../../crates/rsim-ingest/src/iosxr/state.rs) uses the line text and the preceding line to recover the prefix.

The [routing tests](../../../crates/rsim-ingest/tests/integration/iosxr_l3.rs) check that an unread path makes lookup of that prefix `Unknown`. If the reader cannot recover the prefix, the uncertainty extends to route lookups across the VRF. The router still recognises its own addresses as local.

## Verification

Run `cargo test -p rsim-textfsm --locked`.

- For each built-in template, add synthetic `.txt` input and its `.json` result under [conformance](../../../crates/rsim-textfsm/tests/fixtures/conformance/) in a directory with the template's filename stem. Add the platform and command to the [selection tests](../../../crates/rsim-textfsm/tests/integration/conformance.rs).
- For a language change, put a minimal `template.textfsm` beside the input and result under [language](../../../crates/rsim-textfsm/tests/fixtures/language/). Use [`expected.py`](../../../crates/rsim-textfsm/tests/fixtures/conformance/expected.py) with Python `textfsm` 2.1.0 and the reference template for new cases. The script rewrites every case under the supplied fixture directory. Isolate new cases to preserve existing expectations.
- Compare headers and records in order. The conformance tests check rejection for invalid templates and the exact message for parse errors. For IOS access list rule errors they check the offending input text because the rule numbers differ.
- Extend the [trace tests](../../../crates/rsim-textfsm/tests/integration/traced.rs) for source ranges and unread lines. Check that the traced table equals the result of `parse_text`. Python fixtures omit the trace.

For parser performance changes, the [route benchmark](../../../crates/rsim-textfsm/benches/route_table.rs) times parsing 100,000 IOS-XR routes. Every fourth route has a second path. The benchmark checks for 125,000 records before timing.
