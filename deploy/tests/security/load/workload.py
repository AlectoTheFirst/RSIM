"""Fixed-rate, authenticated, read-only qualification traffic for a synthetic site."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import threading
import time
from urllib.parse import urlsplit


KINDS = {"warm": "getTwin", "path": "runPathQuery", "table": "queryTable",
         "batch": "runBatch", "denial": "queryTable", "export": "exportTable", "mcp": "tools/call"}
READS = {"list_devices", "path_query", "set_query", "table_query", "list_tables", "search"}
PHASES = ("control", "durable", "outage", "overlap")
DIGEST = re.compile("[0-9a-f]{64}")
LIMIT = 16 << 20


def require(good):
    if not good:
        raise ValueError("invalid load measurement")


def private(path, limit):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        m = os.fstat(stream.fileno())
        require(stat.S_ISREG(m.st_mode) and m.st_nlink == 1 and m.st_uid == os.geteuid()
                and stat.S_IMODE(m.st_mode) in (0o400, 0o600) and 0 < m.st_size <= limit)
        data = stream.read(limit + 1)
        require(len(data) == m.st_size)
        return data


def write(path, data):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as stream:
        json.dump(data, stream, separators=(",", ":"), allow_nan=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def validate_query(kind, body):
    require(kind in KINDS)
    if kind == "mcp":
        require(body["method"] == KINDS[kind] and body["jsonrpc"] == "2.0"
                and body["params"]["name"] in READS)
        return
    require(body["operation"] == KINDS[kind])
    if kind == "batch":
        calls = body["arguments"]["items"]
        require(0 < len(calls) <= 64 and all(call["op"] in {"table", "claim", "query"} for call in calls))
    if kind == "export":
        transfer = body["arguments"]["transfer"]
        require(transfer["destination"] == "terminal" and transfer["retention_seconds"] == 0)


class Traffic:
    def __init__(self, path, phase):
        cfg = json.loads(private(path, 1 << 20))
        require(cfg["synthetic"] is True and cfg["profile"] in ("compose", "helm"))
        require(re.fullmatch("[0-9a-f]{40}", cfg["revision"]))
        for key in ("hardware", "fixture", "deployment", "control_build"):
            require(DIGEST.fullmatch(cfg[key]) and int(cfg[key], 16))
        self.target = urlsplit(cfg["origin"])
        require(self.target.scheme == "https" and self.target.hostname and not self.target.username
                and not self.target.password and cfg["origin"] == "https://" + self.target.netloc)
        self.origin = cfg["origin"]
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.load_verify_locations(cadata=private(cfg["ca_file"], 1 << 20).decode("ascii"))
        self.tokens = {}
        for role in ("reader", "restricted"):
            token = private(cfg[role + "_file"], 1024).decode("ascii").strip()
            require(re.fullmatch("rsim_[0-9a-f]{64}", token))
            self.tokens[role] = token
        require(self.tokens["reader"] != self.tokens["restricted"])
        self.context = {}
        self.lock = threading.Lock()
        self.cases = cfg["cases"]
        require(set(self.cases) == set(KINDS))
        for kind, case in self.cases.items():
            validate_query(kind, case["body"])
            require(DIGEST.fullmatch(case["expected"]) and case["status"] == (403 if kind == "denial" else 200))
        order = cfg["order"]
        require(set(order) == set(KINDS) and len(order) <= 256)
        self.order = order
        self.workers = cfg["workers"]
        self.rate = cfg["rate"]
        self.seconds = cfg["seconds"]
        require(1 <= self.workers <= 128 and 1 <= self.rate <= 10000 and 1 <= self.seconds <= 3600
                and len(order) <= self.rate * self.seconds <= 2_000_000)
        self.header = {k: cfg[k] for k in ("profile", "revision", "hardware", "fixture", "deployment",
                                          "control_build", "workers", "rate", "seconds")}
        digest = sha256(json.dumps([order, self.cases], sort_keys=True, separators=(",", ":")).encode())
        self.header.update(version=1, phase=phase, workload=digest.hexdigest())

    def call(self, kind, scheduled):
        role = "restricted" if kind == "denial" else "reader"
        headers = {"Authorization": "Bearer " + self.tokens[role], "Origin": self.origin,
                   "Content-Type": "application/json", "Accept": "application/json"}
        with self.lock:
            if role in self.context:
                headers["X-Rsim-Context"] = self.context[role]
        case = self.cases[kind]
        wire = json.dumps(case["body"], separators=(",", ":"), ensure_ascii=False).encode()
        conn = http.client.HTTPSConnection(self.target.hostname, self.target.port or 443,
                                           context=self.tls, timeout=30)
        try:
            conn.request("POST", "/mcp" if kind == "mcp" else "/v1/operations", wire, headers)
            reply = conn.getresponse()
            require(reply.status == case["status"] and reply.getheader("Cache-Control") == "no-store")
            if reply.status == 200:
                stamp = reply.getheader("X-Rsim-Context", "")
                require(re.fullmatch("[0-9a-f]{32}", stamp))
                with self.lock:
                    require(self.context.setdefault(role, stamp) == stamp)
            digest = sha256()
            count = 0
            while chunk := reply.read(16384):
                count += len(chunk)
                require(count <= LIMIT)
                digest.update(chunk)
                if kind == "export":
                    time.sleep(0.005)
            require(digest.hexdigest() == case["expected"])
            return [kind, (time.monotonic_ns() - scheduled + 999) // 1000, count, reply.status]
        finally:
            conn.close()

    def run(self):
        samples = []
        # Bound queued work and include scheduling delay in every latency.
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            self.call("warm", time.monotonic_ns())
            start = time.monotonic_ns()
            self.header["start_ns"] = time.time_ns()
            pending = []
            for i in range(self.rate * self.seconds):
                due = start + i * 1_000_000_000 // self.rate
                if len(pending) >= self.workers * 2:
                    samples.append(pending.pop(0).result())
                wait = due - time.monotonic_ns()
                if wait > 0:
                    time.sleep(wait / 1e9)
                pending.append(pool.submit(self.call, self.order[i % len(self.order)], due))
            samples.extend(task.result() for task in pending)
            self.header["elapsed_us"] = (time.monotonic_ns() - start + 999) // 1000
            self.header["end_ns"] = time.time_ns()
        return dict(self.header, samples=samples)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("phase", choices=PHASES)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        write(args.output, Traffic(args.profile, args.phase).run())
    except Exception:
        sys.exit("Incomplete synthetic workload. Inspect protected service receipts.")
