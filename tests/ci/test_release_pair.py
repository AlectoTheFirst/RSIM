"""Check release selection entirely with local assets, a stub registry and Helm."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy/helm"))
sys.path.insert(0, str(ROOT / "tests/ci"))
import release_pair as pair
import test_publish

CHART = ROOT / "deploy/helm/rsim"
TAG = "v" + re.search(r"^version: (\S+)$", (CHART / "Chart.yaml").read_text(), re.M)[1]
SOURCE = pair.identity("Example/RSIM", TAG, "f" * 40, "e" * 40)
API, COLLECTOR = ["sha256:" + digest for digest in test_publish.PAIR.split("-")]
ENV = dict(GITHUB_SHA=SOURCE["source"], VERIFIED_TREE=SOURCE["tree"], GITHUB_WORKFLOW_REF=SOURCE["workflow"],
           RSIM_DIGEST=API, RSIM_COLLECT_DIGEST=COLLECTOR, RECEIPT=test_publish.PAIR)


class ReleasePair(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.assets = self.root / "dist"
        self.assets.mkdir()
        self.chart = b"fixture"
        self.selected = self.root / "selected.json"
        self.previous = pair.record(SOURCE, self.chart, COLLECTOR, API, "b" * 64 + "-" + "a" * 64)
        self.selected.write_bytes(self.previous)

    def store(self, record):
        (self.assets / "release.json").write_bytes(record)
        (self.assets / pair.archive_name(SOURCE)).write_bytes(self.chart)
        (self.assets / "SHA256SUMS").write_bytes(pair.checksums(SOURCE, self.chart, record))

    def test_select_and_roll_back_both_pins_together(self):
        expected = pair.record(SOURCE, self.chart, API, COLLECTOR, test_publish.PAIR)
        self.store(expected)
        for _ in range(2):
            pair.select(self.assets, SOURCE, self.selected)
            self.assertEqual(self.selected.read_bytes(), expected)
        self.store(self.previous)
        pair.select(self.assets, SOURCE, self.selected)
        self.assertEqual(self.selected.read_bytes(), self.previous)

    def test_missing_and_contradictory_evidence_preserves_the_previous_pair(self):
        expected = pair.record(SOURCE, self.chart, API, COLLECTOR, test_publish.PAIR)
        for path, replacement in [
            (["verifiedRelease", "receipt"], None), (["verifiedRelease", "receipt"], "a" * 129),
            (["verifiedRelease", "source"], "c" * 40), (["verifiedRelease", "tree"], "d" * 40),
            (["verifiedRelease", "tag"], "v0.0.1"), (["verifiedRelease", "workflow"], "other"),
            (["image", "repository"], "ghcr.io/other/rsim"), (["collector"], None),
            (["image", "digest"], COLLECTOR), (["collector", "image", "digest"], API),
            (["verifiedRelease", "chartSha256"], "0" * 64),
        ]:
            with self.subTest(path=path):
                data = parent = json.loads(expected)
                for key in path[:-1]:
                    parent = parent[key]
                if replacement is None:
                    del parent[path[-1]]
                else:
                    parent[path[-1]] = replacement
                self.store((json.dumps(data, sort_keys=True, indent=2) + "\n").encode())
                with self.assertRaises((KeyError, ValueError)):
                    pair.select(self.assets, SOURCE, self.selected)
                self.assertEqual(self.selected.read_bytes(), self.previous)
        self.store(expected)
        (self.assets / pair.archive_name(SOURCE)).write_bytes(b"other chart")
        with self.assertRaisesRegex(ValueError, "checksum"):
            pair.select(self.assets, SOURCE, self.selected)
        self.assertEqual(self.selected.read_bytes(), self.previous)

    def test_detects_another_verified_tree_before_packaging(self):
        for field in ("VERIFIED_TREE", "GITHUB_WORKFLOW_REF", "GITHUB_SHA"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                pair.package(self.assets, SOURCE, dict(ENV, **{field: "other"}))
        self.assertFalse(any(self.assets.iterdir()))

    def test_conflict_on_either_repository_never_yields_a_new_selection(self):
        registry = test_publish.PairPublication()
        registry.setUp()
        self.addCleanup(registry.doCleanups)
        for i in [0, 1]:
            for bad in [registry.commits[i], registry.tags[i]]:
                path = registry.root / bad
                path.write_text(registry.digests[1 - i])
                self.assertEqual(registry.publish(success=False), [])
                receipt = (registry.root / "outputs").read_text()
                with self.assertRaisesRegex(ValueError, "receipt"):
                    pair.record(SOURCE, self.chart, API, COLLECTOR, receipt)
                self.assertEqual(self.selected.read_bytes(), self.previous)
                path.unlink()

    def test_conflicting_release_assets_are_never_replaced(self):
        self.store(pair.record(SOURCE, self.chart, API, COLLECTOR, test_publish.PAIR))
        previous = self.root / "original"
        shutil.copytree(self.assets, previous)
        gh = self.root / "gh"
        gh.write_text("""#!/usr/bin/env bash
set -eu
if [ "$1" = api ]; then
  echo "HTTP/2.0 $STATUS"
  test "$STATUS" = 200
elif [ "$1 $2" = "release download" ]; then
  cp "$RUNNER_TEMP/original/"* "$5/"
else
  echo "$*" >> "$RUNNER_TEMP/unexpected"
  exit 2
fi
""")
        gh.chmod(0o700)

        def existing(status=200):
            env = dict(PATH=str(self.root) + os.pathsep + os.environ["PATH"], TAG=TAG,
                       VERSION=TAG[1:], GITHUB_REPOSITORY=SOURCE["repository"],
                       RUNNER_TEMP=str(self.root), STATUS=str(status))
            return subprocess.run(["bash", ".github/ci/existing-release.sh"], cwd=ROOT, env=env,
                                  capture_output=True, text=True)

        self.assertEqual(existing(404).returncode, 3)
        self.assertEqual(existing(403).returncode, 1)
        self.assertEqual(existing(500).returncode, 1)
        self.assertEqual(existing().returncode, 0)
        self.assertEqual(existing().returncode, 0)
        (previous / "release.json").write_bytes(b"conflict")
        result = existing()
        self.assertEqual(result.returncode, 1)
        self.assertIn("release.json", result.stdout + result.stderr)
        self.assertFalse((self.root / "unexpected").exists())
        self.assertEqual((previous / "release.json").read_bytes(), b"conflict")

    @unittest.skipUnless(shutil.which("helm"), "Helm is required for chart rendering")
    def test_chart_selects_the_same_pair_for_the_collector_and_seed(self):
        pair.package(self.assets, SOURCE, ENV)
        pair.package(self.assets, SOURCE, ENV)
        with self.assertRaises(ValueError):
            pair.package(self.assets, SOURCE, dict(ENV, RECEIPT=""))
        pair.select(self.assets, SOURCE, self.selected)

        def render(instance, *overrides):
            return subprocess.run(["helm", "template", instance, self.assets / pair.archive_name(SOURCE),
                                   "-f", CHART / "ci" / f"{instance}-values.yaml",
                                   "-f", self.selected, *overrides], capture_output=True, text=True)

        for instance in ("rsim", "rsim-dev", "rsim-demo"):
            result = render(instance)
            self.assertEqual(result.returncode, 0, result.stderr)
            manifest = result.stdout
            self.assertIn('rsim.dev/revision: "' + SOURCE["source"] + '"', manifest)
            self.assertIn("image: ghcr.io/example/rsim@" + API, manifest)
            self.assertIn("image: ghcr.io/example/rsim-collect@" + COLLECTOR, manifest)
            roles = {"api": "ghcr.io/example/rsim@" + API,
                     "seed" if instance == "rsim-demo" else "collector": "ghcr.io/example/rsim-collect@" + COLLECTOR}
            lines = [line.strip() for line in manifest.splitlines()]
            for role, image in roles.items():
                self.assertEqual([lines[i + 1] for i, line in enumerate(lines) if line == f"- name: {role}"],
                                 ["image: " + image], (instance, role))
            for changed in ("collector.image.digest=", "image.digest=" + COLLECTOR, "verifiedRelease.source=bad",
                            "verifiedRelease.tag=v0.0.1", "verifiedRelease.receipt=missing", "image.tag=latest"):
                with self.subTest(instance=instance, changed=changed):
                    bad = render(instance, "--set-string", changed)
                    self.assertNotEqual(bad.returncode, 0)
                    self.assertNotIn("kind: Deployment", bad.stdout)
