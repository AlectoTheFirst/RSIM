"""Measure isolated nextest builds. Archive times cover local tar and zstd I/O."""

import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


STRATEGIES = ("dependencies", "workspace", "incremental", "sccache")
PACKAGES = ("rsim-engine", "rsim-contract", "rsim-functions")
COLD = 3
WARM = 5

# Record each invocation separately. Links can overlap compilation and each other.
LINKER = """#!/usr/bin/env python3
import os, subprocess, sys, time
start = time.monotonic()
result = subprocess.call(["cc", *sys.argv[1:]])
with open(os.environ["LINK_LOG"], "a") as out:
    print(time.monotonic() - start, file=out)
sys.exit(result)
"""


def timed(command, env, stdout=sys.stderr):
    start = time.monotonic()
    subprocess.run(command, env=env, stdout=stdout, check=True)
    return time.monotonic() - start


def environment(root, strategy):
    env = {k: v for k, v in os.environ.items() if not k.startswith("SCCACHE_")}
    for key in ("RSIM_BLESS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key, None)
    host = subprocess.check_output(["rustc", "-vV"], text=True).split("host: ")[1].splitlines()[0]
    linker = root / "linker"
    linker.write_text(LINKER)
    linker.chmod(0o700)
    env[f"CARGO_TARGET_{host.upper().replace('-', '_')}_LINKER"] = str(linker)
    env.update(CARGO_TARGET_DIR=str(root / "target"), CARGO_BUILD_BUILD_DIR=str(root / "target"),
               CARGO_NET_OFFLINE="true",
               CARGO_INCREMENTAL="1" if strategy == "incremental" else "0",
               LINK_LOG=str(root / "links"))
    if strategy == "sccache":
        config = root / "sccache.toml"
        config.touch()
        env.update(RUSTC_WRAPPER="sccache", SCCACHE_DIR=str(root / "compiler"),
                   SCCACHE_CONF=str(config))
    return env


def sample(root, env, strategy, package, warm):
    target = root / "target"
    cache = root / ("compiler" if strategy == "sccache" else "target")
    archive = root / "seed.tar.zst"
    output = root / "sample.tar.zst" if warm else archive
    binaries = root / "binaries.json"
    links = Path(env["LINK_LOG"])
    links.write_text("")
    start = time.monotonic()
    restore = 0
    if warm:
        restore = timed(["tar", "--use-compress-program=unzstd", "-xf", archive, "-C", root], env)
    if strategy == "sccache":
        # A stopped server can leave its socket in place until the process exits.
        env = dict(env, SCCACHE_SERVER_UDS=str(root / f"{time.monotonic_ns()}.sock"))
        timed(["sccache", "--start-server"], env)
    try:
        with binaries.open("w") as out:
            build = timed(["cargo", "nextest", "list", "--locked", "--profile", "ci",
                           "-p", package, "--list-type", "binaries-only", "--message-format", "json"],
                          env, out)
    finally:
        if strategy == "sccache":
            timed(["sccache", "--stop-server"], env)
    execute = timed(["cargo", "nextest", "run", "--profile", "ci", "--binaries-metadata",
                     binaries, "--status-level", "fail", "--no-tests", "fail"], env)
    prune = time.monotonic()
    if strategy == "dependencies":
        timed(["cargo", "clean", "--frozen", "--workspace"], env)
    elif strategy != "sccache":
        # Rebuild the test harness on every restore, even on an unchanged checkout.
        for item in json.loads(binaries.read_text())["rust-binaries"].values():
            path = Path(item["binary-path"]).resolve()
            path.relative_to(target.resolve())
            path.unlink()
    prune = time.monotonic() - prune
    save = timed(["tar", "--use-compress-program=zstd", "-cf", output, "-C", root, cache.name], env)
    elapsed = time.monotonic() - start
    durations = [float(line) for line in links.read_text().splitlines()]
    result = dict(restore_s=restore, build_s=build, linker_sum_s=sum(durations), links=len(durations),
                  tests_s=execute, prune_s=prune, save_s=save, archive_bytes=output.stat().st_size,
                  elapsed_s=elapsed)
    for path in {target, cache}:
        shutil.rmtree(path)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strategy", choices=STRATEGIES, required=True)
    parser.add_argument("--package", choices=PACKAGES, default="rsim-engine")
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        env = environment(root, args.strategy)
        summary = dict(strategy=args.strategy, package=args.package, revision=revision)
        for phase, count in (("cold", COLD), ("warm", WARM)):
            rows = []
            for index in range(count):
                row = sample(root, env, args.strategy, args.package, phase == "warm")
                print(json.dumps(dict(phase=phase, sample=index + 1, **row)), flush=True)
                rows.append(row)
            summary[phase] = {key: statistics.median(row[key] for row in rows) for key in rows[0]}
    summary["elapsed_minutes"] = (time.monotonic() - start) / 60
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    summary["peak_child_rss_bytes"] = peak if sys.platform == "darwin" else peak * 1024
    print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
