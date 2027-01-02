"""Guard the version-only checks using synthetic identities and nextest lists."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/ci"))
import version_checks as checks


EXPECTED = {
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
    ),
    "rsim-cli::integration": ("cli::a_path_query_with_its_reply_gives_the_stored_json",),
}


class VersionChecks(unittest.TestCase):
    def test_ui_build_is_required(self):
        with patch.dict(checks.os.environ, clear=True), self.assertRaisesRegex(ValueError, "RSIM_UI_REQUIRED"):
            checks.main()

    def test_every_local_version_and_the_built_tag_must_match(self):
        packages = [{"name": "example", "version": "1.2.3"}]
        locked = packages + [{"name": "other", "version": "0.1.0", "source": "registry"}]
        bundle = 'const tag = "v1.2.3"'
        checks.check_workspace("1.2.3", packages, locked, bundle)
        old = [{"name": "example", "version": "1.2.2"}]
        for inputs in ((old, locked, bundle), (packages, old, bundle), (packages, [], bundle),
                       (packages, locked, '"v1.2.30"'), (packages, locked, '"v1.2.3-rc"')):
            with self.assertRaises(ValueError):
                checks.check_workspace("1.2.3", *inputs)

    @patch.object(checks.subprocess, "check_output")
    def test_cli_and_mcp_report_the_workspace_release(self, output):
        info = {"name": "rsim-mcp", "version": "1.2.3"}
        reply = json.dumps({"result": {"serverInfo": info}})
        output.side_effect = ["rsim 1.2.3\n", reply]
        checks.check_binaries(Path("bin"), "1.2.3")
        self.assertEqual(output.call_args_list[0].args[0], [Path("bin/rsim"), "--version"])
        self.assertEqual(output.call_args.args[0], [Path("bin/rsim-mcp")])
        self.assertEqual(json.loads(output.call_args.kwargs["input"])["method"], "initialize")
        for cli, mcp in (("rsim 1.2.30", reply), ("rsim 1.2.3", reply.replace("1.2.3", "1.2.2"))):
            output.side_effect = [cli, mcp]
            with self.assertRaises(ValueError):
                checks.check_binaries(Path("bin"), "1.2.3")

    @patch.object(checks.subprocess, "run")
    @patch.object(checks.subprocess, "check_output")
    def test_nextest_requires_the_reload_regressions_and_the_same_selection(self, listing, run):
        self.assertEqual(checks.TESTS, EXPECTED)
        report = {"rust-suites": {
            binary: {"testcases": {name: {"ignored": False, "filter-match": {"status": "matches"}}
                                   for name in names}}
            for binary, names in EXPECTED.items()
        }}
        listing.return_value = json.dumps(report)
        checks.run_tests()
        run.assert_called_once()
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:5], ["cargo", "nextest", "run", "--no-tests", "fail"])
        self.assertEqual(cmd[5:], listing.call_args.args[0][5:])
        self.assertIn("--locked", cmd)
        self.assertTrue(run.call_args.kwargs["check"])
        run.reset_mock()
        tests = report["rust-suites"]["rsim-cli"]["testcases"]
        self.assertEqual(len(tests), 11)
        self.assertTrue(all(name.startswith("lifecycle::tests::") for name in tests))
        for binary, names in EXPECTED.items():
            tests = report["rust-suites"][binary]["testcases"]
            for name in names:
                with self.subTest(binary=binary, name=name):
                    self.assertIn(f"test(={name})", cmd[-1])
                    case = tests.pop(name)
                    listing.return_value = json.dumps(report)
                    with self.assertRaisesRegex(ValueError, "missing"):
                        checks.run_tests()
                    tests[name] = case
                    case["ignored"] = True
                    listing.return_value = json.dumps(report)
                    with self.assertRaisesRegex(ValueError, "ignore status"):
                        checks.run_tests()
                    case["ignored"] = False
        run.assert_not_called()
