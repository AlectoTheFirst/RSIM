"""Run one engine sweep while leaving independent tests to workspace CI."""

import argparse
import subprocess
from hashlib import sha256
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / ".github/ci/sweep-independent.txt"
# Recheck the excluded tests and their helpers before updating this digest.
REVIEWED = "02740f15a945fc5cf5a68b563b41030d3ef3567672cc158dc2160d02d8ffc4c3"


def fingerprint():
    files = [MANIFEST]
    for crate in ("rsim-engine", "rsim-topologies"):
        base = ROOT / "crates" / crate
        files.extend([base / "Cargo.toml", *base.glob("build.rs")])
        for directory in ("src", "tests"):
            files.extend((base / directory).rglob("*.rs"))
    digest = sha256()
    for path in sorted(files):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def filters():
    try:
        current = fingerprint()
    except OSError:
        current = None
    if current != REVIEWED:
        print("Sweep inputs changed. Running the full engine suite.", flush=True)
        return []

    tests = [name for name in MANIFEST.read_text().splitlines() if name and not name.startswith("#")]
    print(f"Workspace CI covers {len(tests)} tests independent of the sweep default.", flush=True)
    return ["-E", "not (" + " | ".join(f"test(={name})" for name in tests) + ")"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("feature", choices=("sweep-check", "sweep-each-step"))
    args = parser.parse_args()
    return subprocess.call(
        ["cargo", "nextest", "run", "-p", "rsim-engine", "--locked",
         "--features", args.feature, "--profile", "ci", *filters()],
        cwd=ROOT,
    )


if __name__ == "__main__":
    raise SystemExit(main())
