# Assess a proposed change

1. Record the baseline query, snapshot and results for both directions. Include the packet sets and known exceptions.
2. For a temporary link failure, repeat the query with `down` set to an array of `device:interface` strings. For a named scenario, use `list_scenarios` to find its name and `get_scenario` to check the base and revision. Set `scenario` on the query. Use one of these selectors per query.
3. Confirm both answers used the same base snapshot. If the scenario uses an older base, compare against that base when available. Report a missing baseline if it is unavailable. Leave the scenario pinned.
4. Identify changes in verdicts, paths, translations and replies. Separate confirmed changes from uncertainty. Include unchanged services that the user asked to check.

Use `blast_radius` to find affected traffic within a packet set. For multiple failures, call `sweep` with a narrow scope and `"preview":true` first. Check the selected links or devices and the number of cases. Keep the requested scope within the agreed limits. Report any cases skipped or truncated.

If suite tools are available, use `list_suites` and run the relevant assertions with `run_suite` or compare them with `impact_report`.

## Persistent edits

`create_scenario`, `clone_scenario`, `rebase_scenario`, `revert_scenario`, `add_layer`, `change_layer` and `delete_layer` change saved scenarios. Confirm the target and requested edit are authorized. Read the current revision before editing. On a conflict, inspect the newer revision before retrying. Verify the saved result with `get_scenario`.
