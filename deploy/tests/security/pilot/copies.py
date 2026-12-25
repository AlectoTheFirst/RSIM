"""Check an independently inventoried set of synthetic ordinary copies."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

CLASSES = frozenset((
    "snapshots", "postgresql", "backups", "replicas", "deployment", "release-history",
    "cluster", "control-plane", "unattended", "logs", "temporary", "support",
))
PRIVATE = frozenset(("application", "authority", "custody", "credentials"))
ESTATE = Path(__file__).parent.parent / "fixtures" / "estate.json"
BLOCK = 65536
MAX_FILES = 100000
MAX_INVENTORY = 32 * 1024 * 1024
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Refused(Exception):
    """Report only fixed labels, never an artifact name or contents."""


def digest(value):
    return (isinstance(value, str) and len(value) == 64 and value != "0" * 64
            and all(c in "0123456789abcdef" for c in value))


def unique(fields):
    result = dict(fields)
    if len(result) != len(fields):
        raise Refused("duplicate field")
    return result


def metadata(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)


class Inventory:
    def __init__(self, data, pin):
        self.checks = self.files = self.total = 0
        self.require(len(data) <= MAX_INVENTORY and hashlib.sha256(data).hexdigest() == pin,
                     "unapproved inventory")
        self.pin = pin
        record = json.loads(data, object_pairs_hook=unique)
        fixture = json.loads(ESTATE.read_bytes())
        self.require(set(record) == {"fixture", "profile", "installation", "set", "operation",
                                     "ordinary", "private"}, "inventory fields")
        self.require(record["fixture"] == "rsim-synthetic-estate-v1" and
                     record["installation"] in fixture["installations"], "fixture")
        self.require(record["profile"] in ("compose", "helm"), "profile")
        self.require(digest(record["set"]) and isinstance(record["operation"], str)
                     and len(record["operation"]) == 32 and digest(record["operation"] * 2),
                     "recovery binding")
        self.record = record
        self.marker = fixture["marker"].encode("ascii")
        self.require(len(self.marker) > 0 and set(record["ordinary"]) == CLASSES, "artifact classes")
        self.require(set(record["private"]) == PRIVATE, "private classes")
        self.private = set()
        for identifiers in record["private"].values():
            self.require(isinstance(identifiers, list) and identifiers and all(map(digest, identifiers)),
                         "private inventory")
            self.private.update(identifiers)
        self.expected = {}
        for group, files in record["ordinary"].items():
            self.require(isinstance(files, dict) and (files or group in ("unattended", "temporary")),
                         "missing artifact")
            for name, value in files.items():
                self.require(all(part not in ("", ".", "..") for part in name.split("/"))
                             and len(name) <= 4096 and digest(value), "invalid inventory entry")
                self.expected[group + "/" + name] = value
        self.require(len(self.expected) <= MAX_FILES, "inventory size")
        self.require(record["set"] in record["ordinary"]["backups"].values(), "missing set envelope")

    def require(self, ok, reason):
        self.checks += 1
        if not ok:
            raise Refused(reason)

    def check_file(self, parent, name, path, before):
        approved = self.expected.pop(path, None)
        self.require(approved is not None, "unlisted copy")
        self.require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "unsupported entry")
        if path.startswith("backups/") and approved == self.record["set"]:
            self.require(65 <= before.st_size <= 4096, "set envelope size")
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
        with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
            self.require(metadata(os.fstat(stream.fileno())) == metadata(before), "file changed")
            value = hashlib.sha256()
            suffix = b""
            count = 0
            while chunk := stream.read(BLOCK):
                value.update(chunk)
                count += len(chunk)
                window = suffix + chunk
                if self.marker in window:
                    raise Refused("protected fixture marker")
                suffix = window[-(len(self.marker) - 1):]
            self.require(count == before.st_size and metadata(os.fstat(stream.fileno())) == metadata(before),
                         "incomplete copy")
        actual = value.hexdigest()
        self.require(actual not in self.private, "private fixture file")
        self.require(actual == approved, "copy digest")
        self.total += count
        self.files += 1

    def visit(self, directory, prefix="", depth=0):
        self.require(depth <= 64, "directory depth")
        initial = metadata(os.fstat(directory))
        names = os.listdir(directory)
        if not depth:
            self.require(set(names) == CLASSES, "missing or extra artifact class")
        for name in sorted(names):
            path = prefix + name
            info = os.stat(name, dir_fd=directory, follow_symlinks=False)
            self.require(self.marker not in os.fsencode(name), "fixture marker in metadata")
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, DIRECTORY, dir_fd=directory)
                try:
                    self.require(metadata(os.fstat(child)) == metadata(info), "directory changed")
                    self.visit(child, path + "/", depth + 1)
                finally:
                    os.close(child)
            else:
                self.check_file(directory, name, path, info)
        self.require(metadata(os.fstat(directory)) == initial, "directory changed")

    def check(self, root):
        self.require(root.is_absolute() and root.resolve(strict=True) == root, "copy path")
        directory = os.open(root, DIRECTORY)
        try:
            self.visit(directory)
        finally:
            os.close(directory)
        self.require(not self.expected, "missing copy")
        return {"case": "E14", "test": "ordinary_inventory", "profile": self.record["profile"],
                "installation": self.record["installation"],
                "set": self.record["set"], "operation": self.record["operation"], "inventory": self.pin,
                "files": self.files, "bytes": self.total, "assertions": self.checks}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--digest", required=True, help="SHA-256 from the independent signed fixture record")
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.inventory.open("rb") as source:
            inventory = Inventory(source.read(MAX_INVENTORY + 1), args.digest)
        print(json.dumps(inventory.check(args.root), sort_keys=True))
        return 0
    except Refused as error:
        print("E14 ordinary_inventory refused", error, file=sys.stderr)
    except (OSError, ValueError, LookupError, TypeError, RecursionError, AttributeError):
        print("E14 ordinary_inventory refused invalid or unavailable input", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
