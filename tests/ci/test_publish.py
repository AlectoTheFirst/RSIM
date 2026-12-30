"""Exercise tag promotion with a local Docker stub."""

import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[2]
PAIR = "a" * 64 + "-" + "b" * 64

# Only the commands in the publication job are available. Nothing contacts a registry.
DOCKER = r"""#!/usr/bin/env bash
set -eu
echo "$*" >> "$RUNNER_TEMP/calls"
case "$*" in
  'image inspect '*) echo sha256:config ;;
  'tag '*|'image push '*|'buildx imagetools create '*) ;;
  'buildx imagetools inspect '*--raw)
    if [[ "$*" == *"@sha256:"* ]]; then
      echo '{"config":{"digest":"sha256:config"}}'
    elif [[ "$MODE" == denied ]]; then
      echo "denied" >&2
      exit 1
    elif [[ "$MODE" == conflict ]]; then
      echo '{"config":{"digest":"sha256:other"}}'
    else
      echo "manifest unknown" >&2
      exit 1
    fi ;;
  'buildx imagetools inspect '*--format*)
    if [[ "$MODE" == conflict && "$*" == *":v1.0.0"* ]]; then
      echo "sha256:${PAIR##*-}"
    elif [[ "$*" == *rsim-collect* ]]; then
      echo "sha256:${PAIR##*-}"
    else
      echo "sha256:${PAIR%%-*}"
    fi ;;
  *) exit 2 ;;
esac
"""


class Publish(unittest.TestCase):
    def invoke(self, published="", mode="new"):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            docker = path / "docker"
            docker.write_text(DOCKER)
            docker.chmod(0o700)
            env = dict(PATH=directory + os.pathsep + os.environ["PATH"], PAIR=PAIR,
                       GITHUB_OUTPUT=str(path / "outputs"), GITHUB_STEP_SUMMARY=str(path / "summary"),
                       GITHUB_REPOSITORY_OWNER="Example", GITHUB_SHA="f" * 40, TAG="v1.0.0",
                       RUNNER_TEMP=directory, MODE=mode, PUBLISHED=published)
            result = subprocess.run(["bash", ".github/ci/publish.sh"], cwd=ROOT, env=env,
                                    capture_output=True, text=True)
            calls = (path / "calls").read_text()
            if mode == "new":
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"receipt={PAIR}", (path / "outputs").read_text())
                self.assertEqual(calls.count("imagetools create --prefer-index=false"), 2)
                self.assertIn("ghcr.io/example/rsim@sha256:" + "a" * 64, calls)
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("imagetools create", calls)
            return calls

    def test_pushes_each_target_once(self):
        self.assertEqual(self.invoke().count("image push --platform linux/amd64"), 2)

    def test_promotes_an_existing_pair_without_pushing_again(self):
        self.assertNotIn("image push", self.invoke(PAIR))

    def test_refuses_conflicting_tags_and_registry_errors(self):
        for mode in ("denied", "conflict"):
            self.assertNotIn("image push", self.invoke(PAIR, mode))
