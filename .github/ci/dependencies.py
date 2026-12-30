"""Prepare an empty test workspace with the original locked dependency graph."""

import json
from pathlib import Path
import shutil
import subprocess
import sys


def prepare(root, destination, packages):
    destination.mkdir()
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(root / name, destination / name)
    for package in packages:
        manifest = Path(package["manifest_path"]).relative_to(root)
        (destination / manifest).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / manifest, destination / manifest)
        for target in package["targets"]:
            path = destination / Path(target["src_path"]).relative_to(root)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("" if "lib" in target["kind"] else "fn main() {}\n")


if __name__ == "__main__":
    data = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--no-deps"]
    ))
    prepare(Path(data["workspace_root"]), Path(sys.argv[1]), data["packages"])
