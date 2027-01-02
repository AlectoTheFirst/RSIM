"""Exercise active and inactive sweep exclusions with a real input tree."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github/ci"))
import sweeps

UNIT = ("rsim-engine", "exec::independent")
WALK = ("rsim-engine::integration", "properties::walk")
OTHER = ("rsim-engine::integration", "contract::independent")


def report(tests):
    binaries = {}
    for binary, name in tests:
        cases = binaries.setdefault(binary, {"testcases": {}})["testcases"]
        cases[name] = {"ignored": False, "filter-match": {"status": "matches"}}
    return json.dumps({"rust-suites": binaries})


class Sweeps(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.inputs = {
            ".github/ci/sweep-independent.txt": b"# matched\nexec::independent\ncontract::independent\n",
            "Cargo.lock": b"lock",
            "tests/cases.rs": b"cases",
            "Cargo.toml": b"workspace",
            "crates/rsim-engine/Cargo.toml": b"manifest",
            "crates/rsim-engine/build.rs": b"build",
            "crates/rsim-engine/src/exec.rs": b"unit",
            "crates/rsim-engine/tests/integration/contract.rs": b"contract",
            "crates/rsim-engine/benches/support/sessions.rs": b"helper",
            "crates/rsim-engine/benches/support/attachments.rs": b"input",
            "crates/rsim-topologies/src/builders.rs": b"builder",
            "crates/rsim-core/tests/fixtures/header.json": b"{}",
            "crates/rsim-functions/src/fib.rs": b"fib",
            "crates/rsim-dd/src/dd.rs": b"dd",
        }
        for name, value in self.inputs.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(value)
        reviewed = sha256(b"".join(name.encode() + b"\0" + sha256(value).digest()
                                   for name, value in sorted(self.inputs.items()))).hexdigest()
        self.enterContext(patch.multiple(sweeps, ROOT=self.root, REVIEWED=reviewed,
                                         MANIFEST=self.root / ".github/ci/sweep-independent.txt"))
        self.enterContext(patch.object(sweeps.suites, "load_suites", return_value={"sweep": {WALK}}))
        self.inventory = {UNIT, WALK, OTHER}

    def test_only_exact_independent_tests_are_excluded(self):
        self.assertEqual(sweeps.fingerprint(), sweeps.REVIEWED)
        self.assertEqual(sweeps.exclusions(self.inventory), {UNIT, OTHER})
        for cases in (self.inventory - {UNIT}, self.inventory | {(WALK[0], UNIT[1])}):
            with self.assertRaisesRegex(ValueError, "one compiled test"):
                sweeps.exclusions(cases)
        with patch.object(sweeps, "REVIEWED", "stale"):
            self.assertEqual(sweeps.exclusions(self.inventory), set())

    def test_changed_inputs_restore_the_full_suite(self):
        for name, value in self.inputs.items():
            path = self.root / name
            with self.subTest(name=name):
                self.assertEqual(sweeps.exclusions(self.inventory), {UNIT, OTHER})
                path.write_bytes(value + b"\n")
                self.assertEqual(sweeps.exclusions(self.inventory), set())
                path.write_bytes(value)
                moved = path.rename(path.with_suffix(".moved"))
                self.assertEqual(sweeps.exclusions(self.inventory), set())
                moved.unlink()
                self.assertEqual(sweeps.exclusions(self.inventory), set())
                path.write_bytes(value)
                self.assertEqual(sweeps.exclusions(self.inventory), {UNIT, OTHER})
        (self.root / "crates/rsim-engine/src/added.rs").touch()
        self.assertEqual(sweeps.exclusions(self.inventory), set())
        (self.root / "crates/rsim-engine/src/added.rs").unlink()
        self.assertEqual(sweeps.exclusions(self.inventory), {UNIT, OTHER})
        with patch.object(Path, "read_bytes", side_effect=PermissionError):
            self.assertEqual(sweeps.exclusions(self.inventory), set())

    def test_each_invocation_selects_one_feature_and_propagates_failures(self):
        expression = ("not ((binary_id(=rsim-engine) & (test(=exec::independent))) | "
                      "(binary_id(=rsim-engine::integration) & (test(=contract::independent))))")
        for feature in ("sweep-check", "sweep-each-step"):
            for active in (True, False):
                expected = ["-p", "rsim-engine", "--locked", "--features", feature, "--profile", "ci"]
                reports = [report(self.inventory)]
                if active:
                    expected.extend(["-E", expression])
                    reports.append(report({WALK}))
                with self.subTest(feature=feature, active=active), patch.object(sys, "argv", ["sweeps.py", feature]), \
                        patch.object(sweeps, "REVIEWED", sweeps.REVIEWED if active else "stale"), \
                        patch.object(subprocess, "check_output", side_effect=reports) as listing, \
                        patch.object(subprocess, "call", return_value=19) as run:
                    self.assertEqual(sweeps.main(), 19)
                    listing.assert_called_with(["cargo", "nextest", "list", "--message-format", "json", *expected],
                                               cwd=self.root)
                    run.assert_called_once_with(["cargo", "nextest", "run", "--no-tests", "fail", *expected],
                                                cwd=self.root)

    def test_empty_incomplete_and_failed_discovery_stop_before_running(self):
        for reports in ([report([])], [report(self.inventory), report([])], [report({UNIT, OTHER})],
                        [report(self.inventory), report({WALK, OTHER})], [subprocess.CalledProcessError(2, "list")]):
            with self.subTest(reports=reports), patch.object(sys, "argv", ["sweeps.py", "sweep-check"]), \
                    patch.object(subprocess, "check_output", side_effect=reports), \
                    patch.object(subprocess, "call") as run:
                with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    sweeps.main()
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
