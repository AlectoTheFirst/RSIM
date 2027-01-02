"""Require the selected CI path and keep test dependencies out of the product."""

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github/ci"))
import changes
import dependencies
import version_only


class Scope(unittest.TestCase):
    @patch.object(version_only, "is_version_only", return_value=True)
    def test_only_a_proven_version_change_skips_simulation(self, detector):
        paths = sorted(version_only.FILES)
        full = dict(code=True, sweep=True, image=True, chart=True, version=False)
        self.assertEqual(changes.plan(paths), full)
        self.assertEqual(changes.plan(paths + ["crates/rsim-mcp/src/tools.rs"], "base"), full)
        self.assertEqual(changes.plan([], "base"), full)
        detector.assert_not_called()
        self.assertEqual(changes.plan(paths, "base"), dict(full, sweep=False, version=True))
        detector.assert_called_once_with("base")
        detector.return_value = False
        self.assertEqual(changes.plan(paths, "base"), full)

    def test_gate_requires_exactly_the_selected_test_step(self):
        for version in (True, False):
            flags = dict(version=str(version).lower(), sweep=str(not version).lower(),
                         code="true", chart="true", image="true")
            selected, other = ("version", "full") if version else ("full", "version")
            results = {selected: "success", other: "skipped"}
            jobs = {"changes": {"outputs": flags}, "workspace": {"outputs": results}}
            changes.check_scope(jobs)
            for key, outcome in ((selected, "skipped"), (selected, "failure"),
                                 (selected, "cancelled"), (other, "success")):
                with self.assertRaises(ValueError):
                    changes.check_scope({**jobs, "workspace": {"outputs": {**results, key: outcome}}})
            if version:
                for key in ("image", "chart", "code", "sweep"):
                    with self.assertRaises(ValueError):
                        changes.check_scope({**jobs, "changes": {"outputs": {
                            **flags, key: "true" if key == "sweep" else "false"}}})

        with self.subTest(case="documentation_needs_no_workspace_step"):
            flags = changes.plan(["docs/guide.md", "README.md"], "base")
            self.assertEqual(flags, dict(code=False, sweep=False, image=False, chart=False, version=False))
            changes.check_scope({"changes": {"outputs": dict.fromkeys(flags, "false")}})


class DependencyWorkspace(unittest.TestCase):
    def test_preserves_manifest_paths_and_replaces_all_workspace_sources(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out = root / "recipe"
            package = root / "crates/example"
            package.mkdir(parents=True)
            for name in ("Cargo.toml", "Cargo.lock", "crates/example/Cargo.toml"):
                (root / name).write_text(name)
            targets = []
            for name, kind in (("src/lib.rs", "lib"), ("src/bin/tool.rs", "bin"),
                               ("build.rs", "custom-build"), ("tests/integration/main.rs", "test")):
                targets.append({"src_path": str(package / name), "kind": [kind]})
            dependencies.prepare(root, out, [{"manifest_path": str(package / "Cargo.toml"),
                                               "targets": targets}])
            self.assertEqual((out / "Cargo.toml").read_text(), "Cargo.toml")
            self.assertEqual((out / "Cargo.lock").read_text(), "Cargo.lock")
            self.assertEqual((out / "crates/example/Cargo.toml").read_text(), "crates/example/Cargo.toml")
            for target in targets:
                path = Path(target["src_path"]).relative_to(root)
                self.assertEqual((out / path).read_text(), "" if path.name == "lib.rs" else "fn main() {}\n")
                self.assertFalse((root / path).exists())
