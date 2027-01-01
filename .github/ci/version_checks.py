"""Check the release identities and contracts affected by a version-only change."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

import suites


# Keep the snapshot lifetime regressions from the v0.1.27 release in this selection.
TESTS = {
    "rsim-cli": (
        "lifecycle::tests::a_late_head_read_cannot_replace_the_newer_snapshot_or_revive_its_scenarios",
        "lifecycle::tests::waiting_releases_the_workers_reference_on_success_and_failure",
        "lifecycle::tests::a_newer_version_builds_on_a_thread_while_the_current_value_answers",
        "lifecycle::tests::previous_snapshot_destructor_can_read_publication_state",
        "lifecycle::tests::a_build_releases_the_previous_value_so_at_most_2_values_are_held",
        "lifecycle::tests::a_version_that_does_not_build_keeps_the_current_value_and_is_not_built_again",
        "lifecycle::tests::a_failed_first_build_is_not_built_again_until_the_head_changes",
        "lifecycle::tests::the_calls_during_the_first_build_wait_for_it",
        "lifecycle::tests::a_build_that_panics_is_a_failed_build",
        "lifecycle::tests::a_head_that_cannot_be_read_keeps_the_value_and_is_recorded",
        "lifecycle::tests::a_store_with_no_snapshot_gives_an_error_and_no_build",
    ),
    "rsim-mcp::stdio": (
        "a_new_snapshot_answers_the_next_call_from_the_old_twin_and_a_later_call_from_the_new_twin",
        "the_agent_knows_which_snapshot_answered_after_a_build_failure",
        "a_snapshot_that_does_not_build_keeps_the_current_twin_and_gives_reload_error",
        "a_store_with_no_new_snapshot_starts_no_build",
    ),
    "rsim-api": (
        "handler::query_tests::redirect_selects_the_full_answer_and_drawing_without_changing_the_query_id",
        "handler::query_tests::a_query_only_reader_cannot_revalidate_a_drawing",
    ),
    "rsim-api::integration": (
        "api::the_openapi_document_is_current_and_consistent",
        "api::create_query_schema_matches_the_handler",
        "api::an_equal_etag_gives_304",
        "api::a_newer_snapshot_of_the_store_builds_in_the_background_and_keeps_the_previous_twin",
        "ui::the_page_is_served_at_the_root_with_its_policy",
        "ui::each_built_file_is_served_with_its_media_type",
        "ui::the_contract_has_no_ui_path",
    ),
    "rsim-cli::integration": ("cli::a_path_query_with_its_reply_gives_the_stored_json",),
}


def check_workspace(version, packages, locked, bundle):
    expected = [(p["name"], version) for p in packages]
    suites.check("workspace versions", expected, [(p["name"], p["version"]) for p in packages])
    suites.check("locked versions", expected, [(p["name"], p["version"]) for p in locked if "source" not in p])
    if not any(f"{quote}v{version}{quote}" in bundle for quote in ("'", '"', "`")):
        raise ValueError(f"The built UI lacks release tag v{version}")


def check_binaries(directory, version):
    cli = subprocess.check_output([directory / "rsim", "--version"], text=True, timeout=30)
    if cli.strip() != f"rsim {version}":
        raise ValueError(f"Expected CLI version {version}")
    request = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                   "clientInfo": {"name": "rsim-ci", "version": "1"}},
    }
    reply = subprocess.check_output([directory / "rsim-mcp"], input=json.dumps(request) + "\n",
                                    text=True, timeout=30)
    info = json.loads(reply)["result"]["serverInfo"]
    if info != {"name": "rsim-mcp", "version": version}:
        raise ValueError(f"Expected MCP server rsim-mcp {version}")


def run_tests():
    selected = [(binary, name) for binary, names in TESTS.items() for name in names]
    args = [
        "--locked", "--profile", "ci", "-p", "rsim-api", "-p", "rsim-mcp", "-p", "rsim-cli",
        "--lib", "--test", "integration", "--test", "stdio", "-E", suites.filterset(selected),
    ]
    report = json.loads(subprocess.check_output(
        ["cargo", "nextest", "list", "--message-format", "json", *args]
    ))
    suites.check_list("version", suites.load_suites() | {"version": selected}, report)
    subprocess.run(["cargo", "nextest", "run", "--no-tests", "fail", *args], check=True)


def main():
    if os.environ.get("RSIM_UI_REQUIRED") != "1":
        raise ValueError("Set RSIM_UI_REQUIRED=1 to verify the embedded UI")
    version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"]
    ))
    check_workspace(version, metadata["packages"], tomllib.loads(Path("Cargo.lock").read_text())["package"],
                    Path("ui/dist/assets/app.js").read_text())
    run_tests()
    # Cargo builds the command binaries alongside their integration tests.
    check_binaries(Path(metadata["target_directory"]) / "debug", version)


if __name__ == "__main__":
    try:
        main()
    except ValueError as error:
        sys.exit(str(error))
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
