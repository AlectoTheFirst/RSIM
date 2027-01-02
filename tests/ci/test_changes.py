"""Policy checks for the required PR gate."""

from pathlib import Path
import sys
import tempfile
from unittest.mock import patch
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/ci"))
import changes


class Changes(unittest.TestCase):
    def test_docs_and_unknown_inputs(self):
        self.assertFalse(any(changes.classify(["README.md", "docs/package.json"]).values()))
        for paths in ([], ["Cargo.lock"], ["Cargo.toml"], ["new-input"],
                      [".agents/skills/rsim/examples/example.md"], [".github/workflows/ci.yml"]):
            self.assertTrue(all(changes.classify(paths).values()), paths)

    INPUTS = (
        ("crates/rsim-engine/src/exec.rs", True, True, False),
        ("crates/rsim-functions/tests/integration.rs", True, False, False),
        ("tests/cases.rs", True, False, False),
        ("crates/rsim-inventory/src/lib.rs", False, True, False),
        ("ui/test/app.test.ts", False, False, False),
        ("ui/src/main.ts", False, True, False),
        ("demos/global/input", False, True, False),
        ("deploy/helm/rsim/Chart.yaml", False, False, True),
        ("docker-bake.hcl", False, True, False),
        ("crates/rsim-test-support/src/delta.rs", False, True, False),
    )

    def test_changed_inputs(self):
        for path, sweep, image, chart in self.INPUTS:
            expected = dict(code=True, sweep=sweep, image=image, chart=chart)
            for paths in ([path, "docs/renamed.md"], ["docs/old.md", path]):
                with self.subTest(paths=paths):
                    self.assertEqual(changes.classify(paths), expected)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "output"
            env = dict(GITHUB_EVENT_NAME="pull_request", BASE="parent", GITHUB_OUTPUT=str(out))
            with patch.dict(changes.os.environ, env), patch.object(sys, "argv", ["changes.py"]), \
                    patch.object(changes.subprocess, "check_output",
                                 return_value=b"crates/rsim-engine/tests/old.rs\0deploy/helm/new.yaml\0") as diff:
                changes.main()
                diff.assert_called_once_with(["git", "diff", "--name-only", "--no-renames",
                                              "--ignore-submodules=none", "-z", "parent", "HEAD", "--"])
                self.assertCountEqual(out.read_text().splitlines(),
                                      ["code=true", "sweep=true", "chart=true", "image=false", "version=false"])

    def test_gate_requires_exact_results(self):
        plans = [(False,) * 4, (True,) * 4] + [(True, *row[1:]) for row in self.INPUTS]
        for code, sweep, image, chart in plans:
            flags = dict(zip(("code", "sweep", "image", "chart"),
                             (str(v).lower() for v in (code, sweep, image, chart))))
            jobs = {job: {"result": "success" if required else "skipped"} for job, required in (
                ("workspace", code), ("audit", code), ("image", image), ("chart", chart),
                ("sweep-check", sweep), ("sweep-each-step", sweep))}
            jobs["changes"] = {"result": "success", "outputs": flags}
            jobs["secrets"] = {"result": "success"}
            changes.validate(jobs)
            for name in jobs:
                for result in ("cancelled", "failure", "skipped", "success"):
                    if jobs[name]["result"] != result:
                        with self.subTest(flags=flags, job=name, result=result), self.assertRaises(ValueError):
                            changes.validate({**jobs, name: {**jobs[name], "result": result}})
