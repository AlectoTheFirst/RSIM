#!/usr/bin/env python3
"""Build the allowlisted Linux release from one checkout in CI."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "recovery"))
import kit


def run(*args):
    subprocess.run(args, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["check", "commit", "release"])
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true":
        parser.error("use the image or release workflow")
    commit = os.environ["GITHUB_SHA"]
    owner = os.environ["GITHUB_REPOSITORY_OWNER"].lower()
    tag = os.environ.get("TAG") if args.mode == "release" else None
    if not re.fullmatch("[a-f0-9]{40}", commit) or (args.mode == "release"
            and not re.fullmatch(r"v[0-9][a-zA-Z0-9.-]*", tag or "")):
        parser.error("unverified release identity")
    outputs = Path(os.environ["RUNNER_TEMP"]) / "dist"
    outputs.mkdir(exist_ok=True)
    spec = json.loads(Path("deploy/release/targets.json").read_bytes())
    if set(spec["roles"]) != kit.ROLES or set(spec["packages"]) != set(kit.TOOLS):
        raise ValueError("the inventories for release and offline use disagree")
    common = ["docker", "buildx", "build", "-f", "Containerfile", "--platform", "linux/amd64",
              "--label", f"org.opencontainers.image.revision={commit}",
              "--label", "org.opencontainers.image.source=https://github.com/" + os.environ["GITHUB_REPOSITORY"]]
    if tag:
        common.extend(["--label", "org.opencontainers.image.version=" + os.environ["VERSION"]])
    if Path("/tmp/.buildx-cache/index.json").exists():
        common.extend(["--cache-from", "type=local,src=/tmp/.buildx-cache"])
    images = {}
    with tempfile.TemporaryDirectory() as work:
        metadata = Path(work) / "build.json"
        for index, (role, target) in enumerate(spec["roles"].items()):
            repo = f"ghcr.io/{owner}/{target}"
            options = []
            if index == 0 and not tag:
                options += ["--cache-to", "type=local,dest=/tmp/.buildx-cache-new,mode=max"]
            if args.mode == "check":
                options += ["--output", "type=cacheonly"]
            else:
                options += ["--push", "-t", f"{repo}:{commit}", "--metadata-file", str(metadata)]
                if tag:
                    options += ["-t", f"{repo}:{tag}"]
            run(*common, "--target", target, *options, ".")
            if args.mode != "check":
                digest = json.loads(metadata.read_bytes())["containerimage.digest"]
                metadata.unlink()
                if not re.fullmatch("sha256:[0-9a-f]{64}", digest):
                    raise ValueError("invalid per-role image digest")
                images[role] = f"{repo}@{digest}"
        for name in spec["packages"]:
            directory = Path(work) / name
            run(*common, "--target", name, "--output", f"type=local,dest={directory}", ".")
            with tarfile.open(outputs / f"{name}-linux-amd64.tar.gz", "w:gz") as archive:
                for file in sorted(directory.iterdir()):
                    if file.is_symlink() or not file.is_file() or file.stat().st_mode & 0o777 != 0o555:
                        raise ValueError("unexpected tool artifact")
                    archive.add(file, arcname=file.name)
            kit.inspect_package(outputs / f"{name}-linux-amd64.tar.gz", kit.TOOLS[name])
    if images:
        if len(set(image.split("@")[1] for image in images.values())) != len(images):
            raise ValueError("coincident role digests")
        lock = {"version": 1, "commit": commit, "images": images}
        (outputs / "images.lock.json").write_text(json.dumps(lock, indent=2) + "\n")
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as summary:
            print("| Role | Pinned image |\n|---|---|", file=summary)
            for role, image in images.items():
                print(f"| {role} | {image} |", file=summary)


if __name__ == "__main__":
    main()
