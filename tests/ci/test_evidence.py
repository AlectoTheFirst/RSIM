"""Use synthetic Actions records. No GitHub token or network access is needed."""

import hashlib
import io
import os
from pathlib import Path
import sys
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/ci"))
import evidence


REPO = "example/rsim"
TREE = "a" * 40
HEAD = "b" * 40
SHA = "c" * 40
SOURCE = "42-123-" + "0" * 64
PR = dict(merged_at="today", base=dict(ref="main", sha="d" * 40),
          head=dict(sha=HEAD), number=5, merge_commit_sha=SHA)
RUN = dict(id=42, head_sha=HEAD, event="pull_request", path=".github/workflows/ci.yml",
           head_repository=dict(full_name=REPO), conclusion="success", run_attempt=2)
MAIN = dict(RUN, head_sha=SHA, event="push", head_branch="main", status="completed")


def record(number, source=SOURCE):
    return dict(name=f"tested-2-{number}-{TREE}-{source}", expired=False)


class Evidence(unittest.TestCase):
    @patch.dict(os.environ, GITHUB_REPOSITORY=REPO)
    @patch.object(evidence, "api", return_value=[PR])
    @patch.object(evidence, "runs", return_value=[RUN])
    @patch.object(evidence, "artifacts", return_value=[record(5)])
    @patch.object(evidence.subprocess, "run")
    def test_merge_requires_exact_tree_and_trusted_builder(self, diff, records, runs, api):
        diff.return_value.returncode = 0
        self.assertEqual(evidence.merge(SHA, TREE), SOURCE)
        with self.assertRaises(ValueError):
            evidence.merge(SHA, "f" * 40)
        diff.return_value.returncode = 1
        self.assertEqual(evidence.merge(SHA, TREE), evidence.NONE)
        diff.return_value.returncode = 0
        diff.return_value = subprocess.CompletedProcess(["git", "diff"], 128)
        with self.assertRaises(subprocess.CalledProcessError) as failed:
            evidence.merge(SHA, TREE)
        self.assertEqual(failed.exception.returncode, 128)
        diff.return_value = subprocess.CompletedProcess(["git", "diff"], 0)
        runs.return_value = [dict(RUN, head_repository=dict(full_name="another/fork"))]
        self.assertEqual(evidence.merge(SHA, TREE), evidence.NONE)
        runs.return_value = [dict(RUN, id=43)]
        self.assertEqual(evidence.merge(SHA, TREE), evidence.NONE)
        api.return_value = []
        with self.assertRaises(ValueError):
            evidence.merge(SHA, TREE)

    @patch.object(evidence, "artifacts", return_value=[record(0)])
    def test_only_successful_main_evidence_allows_publication(self, records):
        for event in ("push", "workflow_dispatch"):
            with patch.object(evidence, "runs", return_value=[dict(MAIN, event=event)]):
                self.assertEqual(evidence.protected(SHA, TREE), SOURCE)
        for override in (dict(head_branch="dev"), dict(head_sha=HEAD), dict(conclusion="failure"),
                         dict(event="pull_request"), dict(run_attempt=3), dict(path="other.yml")):
            with patch.object(evidence, "runs", return_value=[dict(MAIN, **override)]):
                with self.assertRaises(ValueError):
                    evidence.protected(SHA, TREE)
        records.return_value = [record(0), record(0, evidence.NONE)]
        with self.assertRaises(ValueError):
            evidence.verified(MAIN, SHA, 0, TREE)
        records.return_value = [dict(record(0), expired=True)]
        self.assertIsNone(evidence.verified(MAIN, SHA, 0, TREE))

    @patch.dict(os.environ, GITHUB_REPOSITORY=REPO)
    @patch.object(evidence, "artifacts")
    def test_only_absent_candidates_allow_fallback(self, records):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("images.tar", b"sample")
        digest = hashlib.sha256(data.getvalue()).hexdigest()
        source = "42-123-" + digest
        with TemporaryDirectory() as temp:
            path = Path(temp)
            self.assertFalse(evidence.download(evidence.NONE, path))
            records.return_value = [dict(id=123, expired=True)]
            self.assertFalse(evidence.download(source, path))
            records.return_value = [dict(id=123, expired=False, digest="sha256:" + digest)]
            with self.assertRaises(ValueError):
                evidence.download(SOURCE, path)
            for names in ([], ["images.tar", "other.tar"], ["other.tar"]):
                with self.subTest(names=names):
                    invalid = io.BytesIO()
                    with zipfile.ZipFile(invalid, "w") as archive:
                        for name in names:
                            archive.writestr(name, b"sample")
                    checksum = hashlib.sha256(invalid.getvalue()).hexdigest()
                    records.return_value = [dict(id=123, expired=False, digest="sha256:" + checksum)]
                    def deliver(args, stdout, check):
                        self.assertTrue(check)
                        stdout.write(invalid.getvalue())
                    with patch.object(evidence.subprocess, "run", deliver), \
                            self.assertRaisesRegex(ValueError, "exactly one image archive"):
                        evidence.download("42-123-" + checksum, path)
                    self.assertFalse((path / "images.tar").exists())
            records.return_value = [dict(id=123, expired=False, digest="sha256:" + digest)]
            for content in (b"tampered", data.getvalue()):
                def fetch(args, stdout, check):
                    stdout.write(content)

                with patch.object(evidence.subprocess, "run", fetch):
                    if content == b"tampered":
                        with self.assertRaises(ValueError):
                            evidence.download(source, path)
                    else:
                        self.assertTrue(evidence.download(source, path))
                        self.assertEqual((path / "images.tar").read_bytes(), b"sample")

    @patch.object(evidence, "api")
    @patch.object(evidence, "artifacts")
    def test_registry_reuse_requires_a_successful_manual_main_run(self, artifacts, api):
        pair = "0" * 64 + "-" + "1" * 64
        artifacts.return_value = [dict(name="published-2-" + pair, expired=False)]
        run = dict(MAIN, event="workflow_dispatch", path=".github/workflows/image.yml")
        api.return_value = {"workflow_runs": [run]}
        self.assertEqual(evidence.published(SHA), pair)
        for change in (dict(head_branch="dev"), dict(head_sha=HEAD), dict(event="push"),
                       dict(conclusion="cancelled"), dict(run_attempt=3)):
            api.return_value = {"workflow_runs": [dict(run, **change)]}
            self.assertEqual(evidence.published(SHA), "")
