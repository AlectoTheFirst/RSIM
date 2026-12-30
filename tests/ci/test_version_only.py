"""Only the synchronized five-file release update can take the shortcut."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / ".github/ci"))
from version_only import API, CARGO, CHART, DOCS, LOCK, is_version_only


def release(version):
    names = [f"rsim-test-{i}" for i in range(19)]
    members = json.dumps(["crates/" + name for name in names])
    local = "".join(f'[[package]]\nname = "{name}"\nversion = "{version}"\n\n' for name in names)
    return {
        CARGO: f'[workspace]\nmembers = {members}\n[workspace.package]\nversion = "{version}"\n',
        LOCK: local + '[[package]]\nname = "dep"\nversion = "1.0.0"\nsource = "registry"\n',
        API: json.dumps({"info": {"version": version + "-json2"}, "paths": {}}),
        CHART: f'name: rsim\nversion: {version}\nappVersion: "{version}"\n',
        DOCS: f"The example uses `v{version}` and the release name `rsim`.\n\ntag=v{version}\n",
    }


def classify(before, after, mode="100644", status="M"):
    # Synthetic Git output also works in a shallow checkout without the release history.
    blobs = {}
    records = []
    for index, name in enumerate(after):
        old, new = str(2 * index), str(2 * index + 1)
        blobs[old.encode()] = before.get(name, "").encode()
        blobs[new.encode()] = after[name].encode()
        records.append(f":100644 {mode} {old} {new} {status}\0{name}\0".encode())

    def git(args):
        if args[1] == "diff":
            return b"".join(records)
        return blobs[args[-1]]

    with patch("version_only.subprocess.check_output", side_effect=git):
        return is_version_only("base")


class VersionOnly(unittest.TestCase):
    def setUp(self):
        self.before = release("0.1.9")
        self.after = release("0.1.10")

    def test_exact_numeric_increase(self):
        self.assertTrue(classify(self.before, self.after))
        for version in ("0.1.8", "0.1.9", "0.1.010", "0.1.10-rc.1", "0.1.10+build", "0.1"):
            with self.subTest(version=version):
                self.assertFalse(classify(self.before, release(version)))

    def test_extra_or_missing_paths_and_changed_modes(self):
        for name in ("crates/rsim-mcp/src/tools.rs", "notes.md", "docs/new\nfile.md"):
            self.assertFalse(classify(self.before, {**self.after, name: "extra"}))
        for name in self.after:
            partial = self.after.copy()
            del partial[name]
            self.assertFalse(classify(self.before, partial))
            partial["new-name"] = self.after[name]
            self.assertFalse(classify(self.before, partial))
        self.assertFalse(classify(self.before, self.after, mode="100755"))
        self.assertFalse(classify(self.before, self.after, status="D"))

    def test_other_bytes_in_the_five_files_require_full_ci(self):
        for name, old, new in (
            (CARGO, "[workspace]", '[workspace]\nresolver = "3"'),
            (LOCK, '"1.0.0"', '"1.0.1"'),
            (LOCK, '"0.1.10"', '"0.1.9"'),
            (API, "-json2", "-json3"),
            (API, '"paths": {}', '"paths": {"/new": {}}'),
            (CHART, 'appVersion: "0.1.10"', 'appVersion: "0.1.9"'),
            (DOCS, "tag=v0.1.10", "tag=v0.1.10\nother command"),
            (DOCS, "\n", "\r\n"),
        ):
            with self.subTest(name=name, old=old):
                changed = self.after[name].replace(old, new, 1)
                self.assertNotEqual(changed, self.after[name])
                self.assertFalse(classify(self.before, {**self.after, name: changed}))

    def test_ambiguous_or_malformed_inputs_require_full_ci(self):
        for name, extra in (
            (LOCK, '[[package]]\nname = "rsim-extra"\nversion = "0.1.9"\n'),
            (API, "invalid"),
            (CHART, 'version: 0.1.9\n'),
            (DOCS, 'tag=v0.1.9\n'),
        ):
            before = {**self.before, name: self.before[name] + extra}
            after = {**self.after, name: self.after[name] + extra}
            self.assertFalse(classify(before, after))
