"""Recognize an exact release version substitution between two Git trees."""

import json
import re
import subprocess
import tomllib


CARGO = "Cargo.toml"
LOCK = "Cargo.lock"
API = "crates/rsim-api/openapi.json"
CHART = "deploy/helm/rsim/Chart.yaml"
DOCS = "docs/src/content/docs/rsim/deployment.md"
FILES = {CARGO, LOCK, API, CHART, DOCS}


def _version(value):
    # Prereleases and build metadata take the full verification path.
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", value):
        raise ValueError("Expected a stable version")
    return tuple(map(int, value.split(".")))


def _unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate OpenAPI field")
    return result


def _matches(before, after):
    workspace = tomllib.loads(before[CARGO])["workspace"]
    old = workspace["package"]["version"]
    new = tomllib.loads(after[CARGO])["workspace"]["package"]["version"]
    if _version(new) <= _version(old):
        return False

    members = workspace["members"]
    if len(members) != 19 or any(not re.fullmatch(r"crates/rsim-[a-z0-9-]+", m) for m in members):
        return False
    packages = tomllib.loads(before[LOCK])["package"]
    local = [p["name"] for p in packages if "source" not in p]
    if len(set(local)) != 19 or sorted("crates/" + name for name in local) != sorted(members):
        return False

    info = json.loads(before[API], object_pairs_hook=_unique_keys)["info"]["version"]
    if not re.fullmatch(re.escape(old) + r"-json[1-9][0-9]*", info):
        return False
    if len(re.findall(r"^(?:version|appVersion)\s*:", before[CHART], re.M)) != 2:
        return False

    # Reconstruct the expected files from the base. Even whitespace edits
    # outside the listed substitutions require full verification.
    expected = before.copy()

    def bump(path, field):
        contents = expected[path]
        if field not in contents or contents.find(field) != contents.rfind(field):
            raise ValueError(f"Missing or ambiguous version in {path}")
        expected[path] = contents.replace(field, field.replace(old, new))

    bump(CARGO, f'[workspace.package]\nversion = "{old}"\n')
    for name in local:
        bump(LOCK, f'[[package]]\nname = "{name}"\nversion = "{old}"\n')
    bump(API, f'"version": "{info}"')
    bump(CHART, f'\nversion: {old}\nappVersion: "{old}"\n')
    bump(DOCS, f'The example uses `v{old}` and the release name `rsim`.')
    bump(DOCS, f"\ntag=v{old}\n")
    return after == expected


def is_version_only(base, head="HEAD"):
    """Read immutable blobs and require five regular files with unchanged modes."""
    try:
        diff = subprocess.check_output([
            "git", "diff", "--raw", "--no-abbrev", "--no-renames", "--ignore-submodules=none",
            "-z", base, head, "--",
        ])
        fields = diff.split(b"\0")
        if len(fields) != 2 * len(FILES) + 1 or fields[-1]:
            return False
        before, after = {}, {}
        for metadata, path in zip(fields[::2], fields[1::2]):
            old_mode, new_mode, old_id, new_id, status = metadata.split()
            if (old_mode, new_mode, status) != (b":100644", b"100644", b"M"):
                return False
            name = path.decode()
            if name not in FILES or name in before:
                return False
            for files, blob in ((before, old_id), (after, new_id)):
                files[name] = subprocess.check_output(["git", "cat-file", "blob", blob]).decode()
        return _matches(before, after)
    except (KeyError, TypeError, ValueError, subprocess.CalledProcessError):
        return False
