"""Guard the version-only checks using synthetic identities and nextest lists."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/ci"))
import version_checks as checks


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
        report = {"rust-suites": {
            binary: {"testcases": {name: {"ignored": False, "filter-match": {"status": "matches"}}
                                   for name in names}}
            for binary, names in checks.TESTS.items()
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
        for name in ("lifecycle::tests::a_build_releases_the_previous_value_so_at_most_2_values_are_held",
                     "lifecycle::tests::waiting_releases_the_workers_reference_on_success_and_failure"):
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
