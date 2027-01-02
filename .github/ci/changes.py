"""Classify the synthetic merge diff and enforce its required job results."""

import json
import os
from pathlib import Path
import subprocess
import sys

import version_only


def classify(paths):
    code = sweep = image = chart = not paths
    for path in paths:
        if path.startswith(".agents/skills/rsim/examples/"):
            return dict(code=True, sweep=True, image=True, chart=True)
        if path.endswith(".md") or path.startswith("docs/"):
            continue
        code = True
        if path.startswith("deploy/helm/"):
            chart = True
        elif path.startswith("crates/") and path.count("/") >= 2:
            _, crate, tail = path.split("/", 2)
            sweep |= crate in {"rsim-engine", "rsim-core", "rsim-dd", "rsim-functions", "rsim-topologies"}
            image |= not tail.startswith("tests/")
        elif path == "tests/cases.rs":
            # The engine integration binary includes the shared case runner.
            sweep = True
        elif path.startswith("ui/"):
            image |= not path.startswith(("ui/test/", "ui/dist/", "ui/node_modules/"))
        elif path in {"Containerfile", ".dockerignore", "docker-bake.hcl"} or path.startswith(
            ("demos/enterprise/", "demos/global/")
        ):
            image = True
        elif not path.startswith(("tests/", "examples/")):
            # Unknown inputs, toolchain changes and workspace versions get all checks.
            return dict(code=True, sweep=True, image=True, chart=True)
    return dict(code=code, sweep=sweep, image=image, chart=chart)


def validate(needs):
    flags = needs["changes"]["outputs"]
    expected = {"changes": "success", "secrets": "success"}
    for job, flag in {
        "workspace": "code", "audit": "code", "image": "image", "chart": "chart",
        "sweep-check": "sweep", "sweep-each-step": "sweep",
    }.items():
        expected[job] = {"true": "success", "false": "skipped"}[flags[flag]]
    for job, result in expected.items():
        if needs[job]["result"] != result:
            raise ValueError(f"{job} must be {result}, got {needs[job]['result']}")


def plan(paths, base=None):
    flags = classify(paths)
    version = bool(base and set(paths) == version_only.FILES and version_only.is_version_only(base))
    if version:
        flags["sweep"] = False
    return dict(flags, version=version)


def check_scope(needs):
    flags = needs["changes"]["outputs"]
    version = {"true": True, "false": False}[flags["version"]]
    if version and any(flags[key] != value for key, value in {
        "code": "true", "sweep": "false", "image": "true", "chart": "true"
    }.items()):
        raise ValueError("Invalid version check selection")
    if flags["code"] == "true":
        steps = needs["workspace"]["outputs"]
        selected, other = ("version", "full") if version else ("full", "version")
        if steps[selected] != "success" or steps[other] != "skipped":
            raise ValueError(f"Expected only the {selected} test selection to pass")


def main():
    if sys.argv[1:] == ["gate"]:
        needs = json.loads(os.environ["NEEDS"])
        validate(needs)
        check_scope(needs)
        return
    paths = []
    base = None
    if os.environ["GITHUB_EVENT_NAME"] == "pull_request":
        base = os.environ["BASE"]
        changed = subprocess.check_output(
            ["git", "diff", "--name-only", "--no-renames", "--ignore-submodules=none", "-z", base, "HEAD", "--"]
        )
        paths = [os.fsdecode(p) for p in changed.split(b"\0") if p]
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as out:
        for name, enabled in plan(paths, base).items():
            print(f"{name}={str(enabled).lower()}", file=out)


if __name__ == "__main__":
    main()
