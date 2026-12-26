"""Accept one successful Rust test trace and persist only its measurement."""
from pathlib import Path
import argparse
import json
import re
import sys
from report import queue, store
from workload import require, write


def capture(kind, lines):
    name = "protected_router_estate" if kind == "store" else "audit_high_water"
    marker = "RSIM_" + kind.upper() + "_SAMPLE "
    summary = re.compile(r"test result: ok\. 1 passed; 0 failed; 0 ignored;")
    sample = None
    ran = False
    complete = False
    for line in lines:
        if "test " in line and "::" + name + " ..." in line:
            ran = True
        if marker in line:
            require(sample is None)
            sample = json.loads(line.split(marker)[1])
        if summary.search(line):
            complete = True
    require(ran and complete and sample is not None)
    (queue if kind == "queue" else store)(sample)
    return sample


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("store", "queue"))
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    try:
        write(args.path, capture(args.kind, sys.stdin))
    except Exception:
        sys.exit("Missing, skipped, duplicate or incomplete capacity measurement.")
