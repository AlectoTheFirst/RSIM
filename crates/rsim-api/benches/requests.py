"""Run from the repo root with freshly built API and collector binaries."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
from itertools import groupby
from math import ceil
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter


QUERY = {
    "source.ip": "10.22.110.21", "source.port": 40000,
    "destination.ip": "10.11.10.11", "destination.port": 443,
    "network.transport": "tcp",
}


def fetch(port, path, body=None):
    connection = HTTPConnection("127.0.0.1", port, timeout=90)
    try:
        start = perf_counter()
        if body is None:
            connection.request("GET", path)
        else:
            connection.request("POST", path, json.dumps(body), {"Content-Type": "application/json"})
        response = connection.getresponse()
        data = response.read()
        elapsed = (perf_counter() - start) * 1000
        return response, data, elapsed
    finally:
        connection.close()


def p95(values):
    return round(sorted(values)[ceil(len(values) * .95) - 1], 2)


def check_enterprise(document):
    result, trace = document["result"], document["trace"]
    answer = result["answer"]
    if any(result["query"][key] != value for key, value in QUERY.items()):
        raise RuntimeError("wrong enterprise query")
    paths = iter(trace["branches"])

    def delivered(branches, reverse):
        expected = ("10.22.110.21", 40000, "10.11.10.11", 443, 6)
        endpoint = "fra-dc-leaf1/vlan10/02:5e:0a:0b:0a:0b"
        if reverse:
            expected = ("10.11.10.11", 443, "10.22.110.21", 40000, 6)
            endpoint = "par-acc1/vlan110/02:5e:0a:16:6e:15"
        seen = Counter()
        for branch in branches:
            verdict = branch["verdict"]
            if verdict["kind"] != "deliver" or verdict["destination"]["endpoint"] != endpoint:
                raise RuntimeError(f"wrong enterprise destination {verdict}")
            member, = branch["packets"]["members"]
            for side in ("original", "current"):
                fields = ("source.ip", "source.port", "destination.ip", "destination.port", "network.iana_number")
                if tuple(member[side][field]["known"] for field in fields) != expected:
                    raise RuntimeError(f"wrong {side} tuple on branch {branch['index']}")
            seen[tuple(device for device, _ in groupby(trace["steps"][i]["device"] for i in next(paths)))] += 1
        return seen

    forward, backward = Counter(), Counter()
    for spine in ("fra-dc-spine1", "fra-dc-spine2"):
        for peer in ((), ("fra-dc-leaf2",)):
            forward[("par-acc1", "par-core1", "par-wan1", "fra-wan1", "fra-dc-bl1", spine,
                     *peer, "fra-dc-leaf1")] += 1
        for border in ("1", "2"):
            transit = ("par-core2",) if border == "2" else ()
            backward[("fra-dc-leaf1", spine, "fra-dc-bl" + border, "fra-wan" + border,
                      "par-wan" + border, *transit, "par-core1", "par-acc1")] += 1
    owners = Counter(branch["index"] for branch in answer["branches"])
    if owners != Counter(range(4)) or delivered(answer["branches"], False) != forward:
        raise RuntimeError("wrong enterprise forward paths")
    if Counter(reply["forward_branch"] for reply in answer["replies"]) != owners:
        raise RuntimeError("missing or duplicate enterprise reply owner")
    for reply in answer["replies"]:
        if not reply["ran"] or reply["not_run_reason"] is not None or delivered(
                reply["answer"]["branches"], True) != backward:
            raise RuntimeError(f"wrong return paths for {reply['forward_branch']}")
    if next(paths, None) is not None:
        raise RuntimeError("extra compact paths")


def measure(port, waves):
    created, body, cold = fetch(port, "/v1/twins/store/queries", QUERY)
    if created.status != 303:
        raise RuntimeError(f"cold submission returned {created.status} "
                           f"({json.loads(body)['code']}) after {cold:.2f} ms")
    path = created.getheader("Location") + "?form=full&compact=true"
    response, expected, first = fetch(port, path)
    if response.status != 200:
        raise RuntimeError(f"first query returned {response.status}")
    check_enterprise(json.loads(expected))
    print(f"cold_ms={cold:.2f} first_ms={first:.2f} bytes={len(expected)} paths=4 replies=4", flush=True)

    def query(barrier):
        barrier.wait(30)
        status, body, elapsed = fetch(port, path)
        if body != expected or status.status != 200:
            raise RuntimeError(f"response changed at status {status.status}")
        handler = float(status.getheader("Server-Timing").removeprefix("engine;dur="))
        return status.status, elapsed, handler

    with ThreadPoolExecutor(max_workers=17) as pool:
        widths = (1, 4, 8, 12, 16)
        for wave in range(waves):
            for width in widths if wave % 2 == 0 else reversed(widths):
                barrier = Barrier(width + 1)
                jobs = [pool.submit(query, barrier) for _ in range(width)]
                barrier.wait(30)
                meta, _, metadata = fetch(port, "/v1/twins")
                if meta.status != 200:
                    raise RuntimeError(f"metadata returned {meta.status}")
                results = [job.result() for job in jobs]
                status, elapsed, duration = zip(*results)
                print(json.dumps({
                    "wave": wave, "width": width, "status": dict(Counter(status)),
                    "p95_ms": p95(elapsed), "handler_p95_ms": p95(duration),
                    "outside_handler_p95_ms": p95([t - d for _, t, d in results]),
                    "metadata_ms": round(metadata, 2),
                }), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", type=Path, required=True)
    parser.add_argument("--collector", type=Path, required=True)
    parser.add_argument("--waves", type=int, default=6)
    args = parser.parse_args()
    if args.waves < 1:
        parser.error("--waves must be positive")
    revision = os.environ.get("RSIM_BENCH_REVISION") or subprocess.check_output(
        ["git", "rev-parse", "HEAD"], text=True).strip()
    fixture = subprocess.check_output(
        ["git", "rev-parse", "HEAD:demos/enterprise"], text=True).strip()
    print(f"bench=requests revision={revision} fixture={fixture} waves={args.waves} "
          f"rayon_threads=1 order={os.environ.get('RSIM_BENCH_ORDER', '1')}", flush=True)
    with TemporaryDirectory() as root:
        data = Path(root) / "data"
        env = {"HOME": root, "PATH": os.environ["PATH"], "RAYON_NUM_THREADS": "1"}
        for command in [["init-keys"], ["seed", "--demo", "demos/enterprise"]]:
            subprocess.run([args.collector, "--data", data, *command], env=env,
                           stdout=subprocess.DEVNULL, check=True)
        with subprocess.Popen([args.api, "--store", data, "--listen", "127.0.0.1:0"],
                              stderr=subprocess.PIPE, text=True, env=env) as server:
            try:
                for line in server.stderr:
                    match = re.search(r"listens on http://127\.0\.0\.1:(\d+)", line)
                    if match:
                        measure(int(match[1]), args.waves)
                        break
                else:
                    raise RuntimeError("server failed to start")
            finally:
                server.terminate()


if __name__ == "__main__":
    main()
