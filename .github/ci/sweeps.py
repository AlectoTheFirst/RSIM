"""Run one engine sweep while leaving independent tests to workspace CI."""

import argparse
import subprocess
import sys

from hashlib import sha256
from pathlib import Path

import suites


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / ".github/ci/sweep-independent.txt"
# Recheck the excluded tests and their helpers before updating this digest.
REVIEWED = "02740f15a945fc5cf5a68b563b41030d3ef3567672cc158dc2160d02d8ffc4c3"


def fingerprint():
    files = [MANIFEST, ROOT / "Cargo.toml", ROOT / "Cargo.lock", ROOT / "tests/cases.rs"]
    for crate in ("engine", "functions", "core", "dd", "topologies"):
        base = ROOT / "crates" / f"rsim-{crate}"
        files.extend(path for path in base.rglob("*") if path.is_file())
    digest = sha256()
    for path in sorted(files):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def exclusions(compiled):
    try:
        if fingerprint() != REVIEWED:
            return set()
        names = [name for name in MANIFEST.read_text().splitlines() if name and not name.startswith("#")]
    except OSError:
        return set()
    if not names or len(set(names)) != len(names):
        raise ValueError("empty or duplicate sweep exclusions")
    excluded = set()
    for name in names:
        matches = [test for test in compiled if test[1] == name]
        if len(matches) != 1:
            raise ValueError(f"expected one compiled test for {name}, found {len(matches)}")
        excluded.add(matches[0])
    return excluded


def listing(args):
    output = subprocess.check_output(
        ["cargo", "nextest", "list", "--message-format", "json", *args], cwd=ROOT
    )
    tests = suites.matched_tests(suites.read_report(output))
    if not tests or any(tests.values()):
        raise ValueError("expected a nonempty sweep without ignored tests")
    return set(tests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("feature", choices=("sweep-check", "sweep-each-step"))
    feature = parser.parse_args().feature
    args = ["-p", "rsim-engine", "--locked", "--features", feature, "--profile", "ci"]
    compiled = listing(args)
    excluded = exclusions(compiled)
    required = suites.load_suites()["sweep"]
    selected = compiled - excluded
    if not required <= selected:
        raise ValueError(f"missing engine properties {sorted(required - selected)}")
    if excluded:
        args.extend(["-E", f"not ({suites.filterset(excluded)})"])
        suites.check("engine sweep", selected, listing(args))
    print(f"Sweep selected {len(selected)} tests and excluded {len(excluded)}.", flush=True)
    return subprocess.call(["cargo", "nextest", "run", "--no-tests", "fail", *args], cwd=ROOT)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
    except ValueError as error:
        sys.exit(str(error))
