"""Check deep verification against source registrations and nextest inventory."""

from collections import Counter
import json
from pathlib import Path
import sys
import subprocess
import tomllib
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github/ci"))
import suites


def report(tests, ignored):
    binaries = {}
    for binary, name in tests:
        cases = binaries.setdefault(binary, {"testcases": {}})["testcases"]
        cases[name] = {
            "ignored": (binary, name) in ignored,
            "filter-match": {"status": "matches"},
        }
    return {"rust-suites": binaries}


class Suites(unittest.TestCase):
    def setUp(self):
        self.groups = suites.load_suites()
        self.ignored = self.groups["slow"] | self.groups["evpn"]
        self.all_tests = set.union(*self.groups.values())

    def test_expanded_properties_and_ignored_tests_are_accounted_for(self):
        suites.check_sources(self.groups, ROOT / "crates")
        self.assertEqual({name: len(tests) for name, tests in self.groups.items()}, {
            "properties": 58, "sweep": 14, "frames": 2, "standard": 1, "slow": 13, "evpn": 1,
        })
        counts = Counter(binary.split("::")[0] for binary, _ in self.groups["properties"])
        self.assertEqual(counts, {"rsim-dd": 17, "rsim-core": 27, "rsim-engine": 14})
        self.assertEqual(sum(len(self.groups[k]) * int(n) for k, n in suites.CASES.items()), 130000)

    def test_duplicate_and_empty_registrations_are_rejected(self):
        data = tomllib.loads(suites.MANIFEST.read_text())
        data["frames"]["rsim-cli"] *= 2
        with patch.object(tomllib, "loads", return_value=data):
            with self.assertRaisesRegex(ValueError, "duplicate test"):
                suites.load_suites()
            data["frames"] = {}
            with self.assertRaisesRegex(ValueError, "empty suite"):
                suites.load_suites()

    def test_a_new_property_or_ignored_case_needs_a_classification(self):
        read = Path.read_text
        for extra in (
            "proptest! {\n    #[test]\n    fn new_case(x in 0..4) {}\n}",
            "#[test]\n#[ignore]\nfn new_case() {}",
            "proptest!(unrecognized);",
        ):
            def edited(path):
                return read(path) + ("\n" + extra if path.name == "unique.rs" else "")

            with self.subTest(extra=extra), patch.object(Path, "read_text", edited):
                error = "unrecognized proptest block" if "unrecognized" in extra else "unexpected .*unique.rs.*new_case"
                with self.assertRaisesRegex(ValueError, error):
                    suites.check_sources(self.groups, ROOT / "crates")

    def test_workspace_inventory_accepts_only_classified_ignores(self):
        extra = {("rsim-engine::integration", "properties::ordinary")}
        data = report(self.all_tests | extra, self.ignored)
        suites.check_list("inventory", self.groups, data)
        with self.assertRaisesRegex(ValueError, "compiled ignored"):
            suites.check_list("inventory", self.groups, report(self.all_tests | extra, self.ignored | extra))
        without_frames = self.all_tests - self.groups["frames"]
        with self.assertRaisesRegex(ValueError, "missing compiled frames"):
            suites.check_list("inventory", self.groups, report(without_frames, self.ignored))

    def test_inventory_lists_all_tests_without_executing_them(self):
        data = report(self.all_tests, self.ignored)
        with patch.object(sys, "argv", ["suites.py", "inventory"]), \
                patch.object(suites, "check_sources"), \
                patch.object(suites.subprocess, "check_output", return_value=json.dumps(data)) as listing, \
                patch.object(suites.subprocess, "run") as run:
            suites.main()
            args = listing.call_args.args[0]
            self.assertIn("--workspace", args)
            self.assertEqual(args[args.index("--run-ignored") + 1], "all")
            run.assert_not_called()

    def test_an_incomplete_or_broad_filter_stops_before_execution(self):
        frames = self.groups["frames"]
        for tests in (set(), {next(iter(frames))}, frames | {("rsim-cli", "frame::tests::other")}):
            with self.subTest(tests=tests), patch.object(sys, "argv", ["suites.py", "frames"]), \
                    patch.object(suites, "check_sources"), \
                    patch.object(suites.subprocess, "check_output", return_value=json.dumps(report(tests, set()))), \
                    patch.object(suites.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "frames"):
                    suites.main()
                run.assert_not_called()

    def test_each_run_uses_the_validated_selection_and_mode(self):
        suite = "frames-and-slow"
        tests = self.groups["frames"] | self.groups["slow"]
        self.assertEqual(len(tests), 15)
        self.assertIn((
            "rsim-collect::integration",
            "demo::paris::admitting_vlan_110_on_an_observed_parallel_trunk_preserves_each_return",
        ), self.groups["slow"])
        for replay in (
            "generated_enterprise_preserves_guards_and_the_planned_queries",
            "generated_global_preserves_endpoint_ownership_and_the_provider_history",
        ):
            self.assertIn(("rsim-collect::integration", "demo::" + replay), self.groups["slow"])
        self.assertIn(("rsim-api::integration", "github::partial_listings_keep_the_completed_head_until_the_same_commit_can_be_retried"), tests)
        with self.assertRaisesRegex(ValueError, "ignore status"):
            suites.check_list(suite, self.groups, report(tests, set()))
        packages = {
            "properties": {"rsim-core", "rsim-dd", "rsim-engine"},
            "sweep": {"rsim-engine"},
            "frames": {"rsim-cli"},
            "frames-and-slow": {"rsim-api", "rsim-collect", "rsim-ingest", "rsim-cli"},
            "slow": {"rsim-api", "rsim-collect", "rsim-ingest"},
            "evpn": {"rsim-routing"},
        }
        for suite, expected in packages.items():
            tests = self.groups["frames"] | self.groups["slow"] if suite == "frames-and-slow" else self.groups[suite]
            data = report(tests, self.ignored)
            with self.subTest(suite=suite), patch.object(sys, "argv", ["suites.py", suite]), \
                    patch.object(suites, "check_sources"), patch.dict(suites.os.environ, clear=True), \
                    patch.object(suites.subprocess, "check_output", return_value=json.dumps(data)) as listing, \
                    patch.object(suites.subprocess, "run") as run:
                suites.main()
                args = run.call_args.args[0]
                env = run.call_args.kwargs["env"]
                self.assertTrue(run.call_args.kwargs["check"])
                list_args = listing.call_args.args[0]
                self.assertEqual(list_args[:5], ["cargo", "nextest", "list", "--message-format", "json"])
                self.assertEqual(args[:5], ["cargo", "nextest", "run", "--no-tests", "fail"])
                self.assertEqual(list_args[5:], args[5:-2] if suite == "evpn" else args[5:])
                self.assertNotIn("--workspace", args)
                self.assertEqual({args[i + 1] for i, key in enumerate(args) if key == "-p"}, expected)
                expression = args[args.index("-E") + 1]
                for binary, name in tests:
                    self.assertIn(f"binary_id(={binary})", expression)
                    self.assertIn(f"test(={name})", expression)
                self.assertEqual(env.get("PROPTEST_CASES"), suites.CASES.get(suite))
                self.assertEqual(env.get("RSIM_DEEP_TESTS"), "1" if suite in ("frames", "frames-and-slow") else None)
                self.assertEqual("sweep-check" in args, suite == "sweep")
                self.assertEqual("--run-ignored" in args, suite in {"evpn", "slow", "frames-and-slow"})
                if "--run-ignored" in args:
                    self.assertEqual(args[args.index("--run-ignored") + 1],
                                     "all" if suite == "frames-and-slow" else "only")
                self.assertEqual("--release" in args, suite == "evpn")
                if suite == "evpn":
                    self.assertEqual(args[-2:], ["--test-threads", "1"])


    def test_filter_pairs_each_name_with_its_binary(self):
        names = {("rsim-engine", "first"), ("rsim-cli", "second")}
        self.assertEqual(suites.filterset(names),
                         "(binary_id(=rsim-cli) & (test(=second))) | (binary_id(=rsim-engine) & (test(=first)))")
        for decoy in [("rsim-engine", "second"), ("rsim-cli", "first")]:
            with self.assertRaisesRegex(ValueError, "unexpected"):
                suites.check_list("frames", self.groups | {"frames": names}, report(names | {decoy}, set()))
        with self.assertRaisesRegex(ValueError, "duplicate entry"):
            suites.read_report('{"rust-suites":{"rsim-cli":{"testcases":{"second":{},"second":{}}}}}')

    def test_discovery_and_execution_failures_propagate(self):
        data = json.dumps(report(self.groups["frames"], set()))
        for stage in ("list", "run"):
            with self.subTest(stage=stage), patch.object(sys, "argv", ["suites.py", "frames"]), \
                    patch.object(suites, "check_sources"), \
                    patch.object(suites.subprocess, "check_output", return_value=data) as listing, \
                    patch.object(suites.subprocess, "run") as run:
                (listing if stage == "list" else run).side_effect = subprocess.CalledProcessError(17, stage)
                with self.assertRaises(subprocess.CalledProcessError) as failure:
                    suites.main()
                self.assertEqual(failure.exception.returncode, 17)
                self.assertEqual(run.call_count, int(stage == "run"))


if __name__ == "__main__":
    unittest.main()
