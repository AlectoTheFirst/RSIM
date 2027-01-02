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
        repos = ["ghcr.io/example/" + name for name in ("rsim", "rsim-collect")]
        for case, pair in [("empty", ""), ("published", PAIR)]:
            with self.subTest(case=case):
                calls = self.invoke(pair).splitlines()
                self.assertEqual([line for line in calls if line.startswith("image push")],
                                 [] if pair else [f"image push --platform linux/amd64 {repo}:" + "f" * 40
                                                  for repo in repos])
                self.assertEqual([line for line in calls if line.startswith("buildx imagetools create")],
                                 [f"buildx imagetools create --prefer-index=false --tag {repo}:v1.0.0 {repo}@sha256:{digest}"
                                  for repo, digest in zip(repos, PAIR.split("-"), strict=True)])

    def test_refuses_conflicting_tags_and_registry_errors(self):
        for mode in ("denied", "conflict"):
            self.assertNotIn("image push", self.invoke(PAIR, mode))

# A persistent mock registry records only successful writes. Each invocation
# gets fresh GitHub output files, as it would on a new runner.
REGISTRY = r"""#!/usr/bin/env python3
from pathlib import Path
import os
import sys

root = Path(os.environ["RUNNER_TEMP"])
args = sys.argv[1:]
pair = os.environ["PAIR"].split("-")
failure = os.environ.get("FAIL")
def key(ref):
    return ref.rsplit("/", 1)[1].replace(":", "-")
def config(ref):
    return "sha256:" + pair[int("rsim-collect" in ref)]
def write(ref, digest):
    name = key(ref)
    with (root / "writes").open("a") as out:
        print(name, file=out)
    if failure == name:
        sys.exit(1)
    (root / name).write_text(digest)
    if failure == "interrupt-" + name:
        sys.exit(1)
    if failure == "drift-" + name:
        (root / "rsim-v1.0.0").write_text("sha256:" + "c"*64)
if args[:2] == ["image", "inspect"]:
    print(config(args[2]))
elif args[0] == "tag":
    pass
elif args[:2] == ["image", "push"]:
    write(args[-1], config(args[-1]))
elif args[:3] == ["buildx", "imagetools", "create"]:
    write(args[-2], args[-1].split("@")[1])
elif args[:3] == ["buildx", "imagetools", "inspect"]:
    ref = args[3]
    if "@" in ref:
        print('{"config":{"digest":"' + ref.split("@")[1] + '"}}')
    else:
        path = root / key(ref)
        if not path.exists():
            print("manifest unknown", file=sys.stderr)
            sys.exit(1)
        print(path.read_text())
else:
    sys.exit(2)
"""


class PairPublication(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        docker = self.root / "docker"
        docker.write_text(REGISTRY)
        docker.chmod(0o700)
        self.commits = [name + "-" + "f" * 40 for name in ("rsim", "rsim-collect")]
        self.tags = ["rsim-v1.0.0", "rsim-collect-v1.0.0"]
        self.digests = ["sha256:" + value for value in PAIR.split("-")]

    def publish(self, *, published="", failure="", success=True, tag="v1.0.0"):
        output = self.root / "outputs"
        writes = self.root / "writes"
        writes.write_text("")
        output.write_text("")
        env = dict(PATH=str(self.root) + os.pathsep + os.environ["PATH"], PAIR=PAIR,
                   GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(self.root / "summary"),
                   GITHUB_REPOSITORY_OWNER="Example", GITHUB_SHA="f" * 40, TAG=tag,
                   RUNNER_TEMP=str(self.root), FAIL=failure, PUBLISHED=published)
        result = subprocess.run(["bash", ".github/ci/publish.sh"], cwd=ROOT, env=env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        receipt = self.root / "digests"
        if success:
            self.assertEqual(receipt.read_text().splitlines(), PAIR.split("-"))
            self.assertEqual(output.read_text().splitlines(), [
                f"rsim_digest={self.digests[0]}", f"rsim_collect_digest={self.digests[1]}",
                f"receipt={PAIR}",
            ])
        else:
            self.assertFalse(receipt.exists())
            self.assertEqual(output.read_text(), "")
        return writes.read_text().splitlines()

    def test_second_image_conflict_prevents_all_writes(self):
        for published in ("", PAIR):
            for bad in (self.commits[1], self.tags[1]):
                with self.subTest(published=published, bad=bad):
                    for name in self.commits + self.tags:
                        path = self.root / name
                        path.unlink(missing_ok=True)
                    if published:
                        (self.root / self.commits[0]).write_text(self.digests[0])
                        (self.root / self.commits[1]).write_text(self.digests[1])
                    (self.root / bad).write_text(self.digests[0])
                    self.assertEqual(self.publish(published=published, success=False), [])

    def test_matching_pair_is_reusable(self):
        self.assertEqual(self.publish(tag=""), self.commits)
        self.assertEqual(self.publish(published=PAIR), self.tags)
        self.assertEqual(self.publish(published=PAIR), [])
        self.assertEqual(self.publish(), [])
