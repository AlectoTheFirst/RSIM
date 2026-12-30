"""Run from the repo root with freshly built API and collector binaries."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
import json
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


def measure(port, waves):
    created, body, cold = fetch(port, "/v1/twins/store/queries", QUERY)
    if created.status != 303:
        raise RuntimeError(f"cold submission returned {created.status} "
                           f"({json.loads(body)['code']}) after {cold:.2f} ms")
    path = created.getheader("Location") + "?form=full&compact=true"
    response, expected, first = fetch(port, path)
    if response.status != 200:
        raise RuntimeError(f"first query returned {response.status}")
    answer = json.loads(expected)["result"]["answer"]
    if len(answer["branches"]) != 4 or len(answer["replies"]) != 4:
        raise RuntimeError("unexpected enterprise path count")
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
