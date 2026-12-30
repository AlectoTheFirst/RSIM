"""Guard the engine sweep selections against the reviewed workspace suite."""

from pathlib import Path
import re
import sys
import tomllib
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github/ci"))
import sweeps


class Sweeps(unittest.TestCase):
    def test_only_exact_independent_tests_are_excluded(self):
        if sweeps.fingerprint() != sweeps.REVIEWED:
            self.assertEqual(sweeps.filters(), [])
            return

        option, expression = sweeps.filters()
        self.assertEqual(option, "-E")
        names = re.findall(r"test\(=([\w:]+)\)", expression)
        self.assertEqual(expression, "not (" + " | ".join(f"test(={n})" for n in names) + ")")
        self.assertEqual(len(names), 94)
        self.assertEqual(len(set(names)), len(names))

        engine = ROOT / "crates/rsim-engine"
        reference = set()
        for path in [*engine.glob("src/*.rs"), *engine.glob("tests/integration/*.rs")]:
            module = path.stem + ("::tests" if path.parent.name == "src" else "")
            outer, _, dag = path.read_text().partition("mod dag {")
            for prefix, body in [(module, outer), (module + "::dag", dag)]:
                for name in re.findall(r"#\[test\]\s*fn (\w+)", body):
                    reference.add(f"{prefix}::{name}")
        self.assertEqual(len(reference), 233)
        self.assertLessEqual(set(names), reference)
        selected = reference.difference(names)
        self.assertEqual(len(selected), 139)
        suites = tomllib.loads((ROOT / ".github/ci/suites.toml").read_text())
        properties = suites["properties"]["rsim-engine::integration"]
        self.assertEqual(len(properties), 13)
        self.assertLessEqual(set(properties), selected)
        self.assertIn("set_mode::a_query_near_the_node_budget_gives_the_same_answer_with_each_sweep", selected)
        self.assertIn("determinism::queries_in_parallel_threads_give_the_same_answers", selected)

    def test_changed_inputs_restore_the_full_suite(self):
        original = Path.read_bytes
        for filename in ("exec.rs", "contract.rs", "builders.rs", "sweep-independent.txt"):
            def edited(path):
                return original(path) + (b"\n" if path.name == filename else b"")

            with self.subTest(filename=filename), patch.object(Path, "read_bytes", edited):
                self.assertEqual(sweeps.filters(), [])

    def test_each_invocation_selects_one_feature_and_propagates_failures(self):
        for feature in ("sweep-check", "sweep-each-step"):
            with patch.object(sys, "argv", ["sweeps.py", feature]), \
                    patch.object(sweeps.subprocess, "call", return_value=1) as run:
                self.assertEqual(sweeps.main(), 1)
                run.assert_called_once_with(
                    ["cargo", "nextest", "run", "-p", "rsim-engine", "--locked",
                     "--features", feature, "--profile", "ci", *sweeps.filters()],
                    cwd=ROOT,
                )


if __name__ == "__main__":
    unittest.main()
