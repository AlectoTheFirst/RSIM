"""Policy checks for the required PR gate."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/ci"))
import changes


class Changes(unittest.TestCase):
    def test_docs_and_unknown_inputs(self):
        self.assertFalse(any(changes.classify(["README.md", "docs/package.json"]).values()))
        for paths in ([], ["Cargo.lock"], ["Cargo.toml"], ["new-input"],
                      [".agents/skills/rsim/examples/example.md"], [".github/workflows/ci.yml"]):
            self.assertTrue(all(changes.classify(paths).values()), paths)

    def test_changed_inputs(self):
        for path, sweep, image, chart in (
            ("crates/rsim-engine/src/exec.rs", True, True, False),
            ("crates/rsim-functions/tests/integration.rs", True, False, False),
            ("crates/rsim-inventory/src/lib.rs", False, True, False),
            ("ui/test/app.test.ts", False, False, False),
            ("ui/src/main.ts", False, True, False),
            ("demos/global/input", False, True, False),
            ("deploy/helm/rsim/Chart.yaml", False, False, True),
            ("docker-bake.hcl", False, True, False),
        ):
            self.assertEqual(changes.classify([path, "docs/renamed.md"]),
                             dict(code=True, sweep=sweep, image=image, chart=chart), path)

    def test_gate_requires_exact_results(self):
        for docs in (True, False):
            flags = dict.fromkeys(("code", "image", "chart", "sweep"), "false" if docs else "true")
            jobs = {job: {"result": "skipped" if docs else "success"} for job in
                    ("workspace", "audit", "image", "chart", "sweep-check", "sweep-each-step")}
            jobs["changes"] = {"result": "success", "outputs": flags}
            jobs["secrets"] = {"result": "success"}
            changes.validate(jobs)
            for name in jobs:
                for result in ("cancelled", "failure", "skipped", "success"):
                    if jobs[name]["result"] != result:
                        with self.assertRaises(ValueError):
                            changes.validate({**jobs, name: {**jobs[name], "result": result}})
