"""Exercise the isolated pilot against the independent, recorded estate."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import http.client
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import re
import ssl
import stat
import sys
import time
from urllib.parse import urlsplit

from copies import DIRECTORY, ESTATE, Refused, digest, metadata, unique

COOKIE = "__Host-rsim_session"
MAX_RESPONSE = 1 << 20


def require(ok, label):
    if not ok:
        raise Refused(label)


def private(location):
    path = Path(location)
    require(path.is_absolute() and ".." not in path.parts, "private path")
    directory = os.open("/", DIRECTORY)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, DIRECTORY, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o400
                    and 0 < info.st_size <= 65536, "private input")
            data = stream.read(65537)
            require(len(data) == info.st_size and metadata(info) == metadata(os.fstat(fd)),
                    "private input changed")
            return data
    finally:
        os.close(directory)


def name(row):
    return datetime.fromtimestamp(row["time_ms"] // 1000, timezone.utc).strftime(
        "snapshot-%Y-%m-%d-%H%M%S")


def controls(estate, count):
    require(type(count) is int and 0 <= count <= len(estate["answers"]), "history count")
    rows = list(reversed(estate["answers"][:count]))
    require(all(row["cycle"] == count - i - 1 for i, row in enumerate(rows)), "fixture order")
    return dict(history_count=count, query=estate["query"],
                neighbor_ip=estate["neighbor"]["destination.ip"], device=estate["source"]["device"],
                section=estate["source"]["section"], interface=estate["row"]["interface"],
                answers=rows[:2])


class Pilot:
    def __init__(self, profile, estate):
        self.profile = profile
        self.estate = estate
        self.controls = controls(estate, profile["history_count"])
        self.trace = []
        self.checks = 0
        self.url = urlsplit(profile["origin"])
        require(self.url.scheme == "https" and self.url.hostname and not self.url.username
                and not self.url.password and not self.url.path and not self.url.query
                and not self.url.fragment and profile["origin"] == "https://" + self.url.netloc
                and "@" not in self.url.netloc and digest(profile["leaf"]), "endpoint")
        require(type(profile["from"]) is int and type(profile["until"]) is int
                and 0 < profile["from"] < profile["until"], "profile window")
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        self.ctx.load_verify_locations(cadata=private(profile["ca"]).decode("ascii"))

    def check(self, condition, label):
        require(condition, label)
        self.checks += 1

    def request(self, route, expected, body=None, cookie=None, *, starting=False):
        require(self.profile["from"] <= time.time() < self.profile["until"], "expired profile")
        data = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
        headers = {"Host": self.url.netloc, "Origin": self.profile["origin"],
                   "Content-Type": "application/json", "Connection": "close"}
        if cookie is not None:
            headers["Cookie"] = COOKIE + "=" + cookie
        connection = http.client.HTTPSConnection(self.url.hostname, self.url.port,
                                                 context=self.ctx, timeout=10)
        try:
            connection.connect()
            leaf = connection.sock.getpeercert(binary_form=True)
            self.check(hashlib.sha256(leaf).hexdigest() == self.profile["leaf"], "leaf identity")
            require(time.time() < self.profile["until"], "expired profile")
            connection.request("POST", "/v1/" + route, body=data, headers=headers)
            response = connection.getresponse()
            raw = response.read(MAX_RESPONSE + 1)
            waiting = starting and route == "twins/status" and response.status == 503
            self.check(len(raw) <= MAX_RESPONSE and (response.status == expected or waiting),
                       route + " status")
            require(self.profile["from"] <= time.time() < self.profile["until"], "expired profile")
            self.check(response.getheader("Cache-Control") == "no-store", "cache policy")
            received = response.headers.get_all("Set-Cookie", [])
            identity = route in ("auth/login", "auth/logout")
            self.check(len(received) == int(identity), "session count")
            self.trace.append(dict(path=route, status=response.status, at_ns=time.time_ns(),
                                   digest=hashlib.sha256(raw).hexdigest()))
            if waiting:
                self.check(json.loads(raw, object_pairs_hook=unique) == {"error": "unavailable"},
                           "unavailable response")
                return None
            if identity:
                jar = SimpleCookie()
                jar.load(received[0])
                self.check(list(jar) == [COOKIE], "session name")
                morsel = jar[COOKIE]
                self.check(morsel["secure"] and morsel["httponly"] and not morsel["domain"]
                           and morsel["path"] == "/" and morsel["samesite"] == "Strict",
                           "session attributes")
                if route == "auth/login":
                    self.check(re.fullmatch(r"[a-f0-9]{64}", morsel.value) is not None,
                               "session value")
                    return morsel.value
                self.check(not morsel.value and morsel["max-age"] == "0", "logout")
            if expected == 204:
                self.check(not raw, "empty body")
                return None
            parsed = json.loads(raw, object_pairs_hook=unique)
            self.check(isinstance(parsed, dict), "response object")
            if expected >= 400:
                label = "no_snapshot" if expected == 404 else "unavailable"
                self.check(parsed == {"error": label}, "refusal body")
            return parsed
        finally:
            connection.close()

    def status(self, expected, session=None):
        # A committed identity change invalidates the previous reader lease.
        end = time.monotonic() + 30
        while True:
            result = self.request("twins/status", expected, cookie=session, starting=True)
            if result is not None:
                return result
            require(time.monotonic() < end, "reader unavailable")
            time.sleep(1)

    def point(self, session, row, neighbor=False):
        query = self.controls["query"].copy()
        if neighbor:
            query["destination.ip"] = self.controls["neighbor_ip"]
        snapshot = name(row)
        answer = self.request("twins/query", 200, {"query": query, "snapshot": snapshot}, session)
        self.check(answer["served"] == snapshot and answer["stale"] is False, "served snapshot")
        branches = answer["answer"]["answer"]["branches"]
        self.check(len(branches) == 1, "branch count")
        branch = branches[0]
        verdict = self.estate["neighbor"]["verdict"] if neighbor else row["verdict"]
        self.check(branch["verdict"]["kind"] == verdict, "point verdict")
        if not neighbor:
            prefix = self.controls["device"] + "/" + self.controls["section"] + "@"
            self.check(any(span["file"].startswith(prefix) and
                           span["first_line"] == row["line"] == span["last_line"]
                           for step in branch["steps"] for span in step["provenance"]), "source line")

    def exercise(self, enroll):
        p = self.profile
        login = {"name": p["account"], "password": private(p["password"]).decode()}
        if enroll:
            require(p["history_count"] == 0, "enrollment history")
            self.request("auth/setup", 204,
                         {**login, "credential": private(p["enrollment"]).decode()})
        else:
            self.status(401)
        session = self.request("auth/login", 204, login)
        try:
            if not enroll:
                self.queries(session)
        finally:
            self.request("auth/logout", 204, cookie=session)
        if not enroll:
            self.status(401, session)
        return dict(profile=p["profile"], installation=p["installation"], operation=p["operation"],
                    assertions=self.checks, requests=self.trace, history_count=self.controls["history_count"])

    def queries(self, session):
        status = self.status(200, session)
        answers = self.controls["answers"]
        current, previous = ([name(row) for row in answers] + [None, None])[:2]
        self.check(status == dict(current=current, newest=current, previous=previous,
                                  stale=False), "two-slot status")
        if not answers:
            self.request("twins/query", 404, {"query": self.controls["query"]}, session)
        for row in answers:
            self.point(session, row)
            self.point(session, row, True)
        if self.controls["history_count"] > 2:
            older = self.estate["answers"][self.controls["history_count"] - 3]
            self.request("twins/query", 410,
                         {"query": self.controls["query"], "snapshot": name(older)}, session)


def hex_id(values, size):
    require(isinstance(values, list) and len(values) == size and
            all(type(v) is int and 0 <= v < 256 for v in values) and any(values), "identity")
    return bytes(values).hex()


def load_report(entry):
    raw = private(entry["path"])
    require(hashlib.sha256(raw).hexdigest() == entry["digest"], "report digest")
    return json.loads(raw, object_pairs_hook=unique)


def answer_chain(report, profile):
    n = profile["history_count"]
    require(report["action"] == "verify" and digest(report["profile_digest"])
            and report["history_count"] == n and report["assertions"] > 0
            and all(report[k] == profile[k] for k in ("operation", "profile", "installation")),
            "live identity")
    # Compare in the reader's exact schedule. A 503 is admissible only while
    # waiting for a status after a grant change, never as the terminal result.
    plan = bytes.fromhex(profile["plan"])
    replies = report["requests"]
    i = 0

    def take(path, status):
        nonlocal i
        while i < len(replies):
            event = replies[i]
            i += 1
            require(event["path"] == path and digest(event["digest"])
                    and report["started_ns"] <= event["at_ns"] <= report["ended_ns"],
                    "request order")
            if path == "twins/status" and event["status"] == 503:
                continue
            require(event["status"] == status, "unexpected status")
            return bytes.fromhex(event["digest"])
        raise Refused("incomplete requests")

    take("twins/status", 401)
    take("auth/login", 204)
    commands = [200] + [200] * (2 * min(2, n))
    if n == 0:
        commands.append(404)
    if n > 2:
        commands.append(410)
    for position, code in enumerate(commands):
        payload = take("twins/query" if position else "twins/status", code)
        status = code.to_bytes(2, "big")
        if code != 200:
            payload = hashlib.sha256(status).digest()
        plan = hashlib.sha256(plan + status + payload).digest()
    take("auth/logout", 204)
    take("twins/status", 401)
    require(i == len(replies), "extra request")
    return plan.hex(), len(commands)


def compare(profile, estate):
    controls(estate, profile["history_count"])
    require(all(digest(profile[k]) for k in ("plan", "set", "inventory")), "approved pins")
    inputs = profile["reports"]
    require(set(inputs) == {"before", "after", "ordinary", "witness"}
            and len({entry["digest"] for entry in inputs.values()}) == 4, "separate reports")
    ordinary, witness, before, after = (load_report(inputs[k]) for k in
                                        ("ordinary", "witness", "before", "after"))
    require(ordinary["case"] == "E14" and ordinary["test"] == "ordinary_inventory"
            and all(ordinary[k] == profile[k] for k in
                    ("installation", "profile", "operation", "set", "inventory"))
            and ordinary["files"] > 0 and ordinary["bytes"] > 0 and ordinary["assertions"] > 0,
            "copy inventory")
    require(witness["case"] == "retained_verification"
            and all(hex_id(witness[k], size) == profile[k] for k, size in
                    (("operation", 16), ("site", 16), ("destination", 16),
                     ("plan", 32), ("set", 32), ("marker", 32), ("publication", 32)))
            and witness["history_count"] == profile["history_count"] and witness["denied"] == 2,
            "witness identity")
    for field in ("receipt", "monitor", "retirement", "checkpoint"):
        hex_id(witness[field], 32)
    require(before["profile_digest"] != after["profile_digest"], "distinct live profiles")
    require(0 < before["started_ns"] <= before["ended_ns"] < witness["time_us"] * 1000
            < after["started_ns"] <= after["ended_ns"], "exercise order")
    chain = (hex_id(witness["answers"], 32), witness["allowed"])
    require(answer_chain(before, profile) == chain == answer_chain(after, profile),
            "restored answers")
    return dict(case="recorded_answer_comparison", operation=profile["operation"],
                profile=profile["profile"], installation=profile["installation"],
                set=profile["set"], inventory=profile["inventory"], plan=profile["plan"],
                receipt=hex_id(witness["receipt"], 32), answers=chain[0], responses=chain[1],
                files=ordinary["files"], inputs={k: v["digest"] for k, v in inputs.items()})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["enroll", "verify", "controls", "compare"])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--digest", required=True)
    args = parser.parse_args()
    raw = private(args.config)
    require(hashlib.sha256(raw).hexdigest() == args.digest, "unapproved profile")
    p = json.loads(raw, object_pairs_hook=unique)
    estate = json.loads(ESTATE.read_bytes(), object_pairs_hook=unique)
    require(p["installation"] in estate["installations"] and p["profile"] in ("compose", "helm")
            and re.fullmatch(r"[0-9a-f]{32}", p["operation"]) and int(p["operation"], 16),
            "synthetic installation")
    if args.action == "compare":
        result = compare(p, estate)
    elif args.action == "controls":
        require(not sys.stdout.isatty(), "private output")
        request = p["replacement"]
        require(request["target"]["operation"] == list(bytes.fromhex(p["operation"]))
                and not (set(request) & set(controls(estate, p["history_count"]))), "control fields")
        result = {**request, **controls(estate, p["history_count"])}
    else:
        started = time.time_ns()
        result = Pilot(p, estate).exercise(args.action == "enroll")
        result.update(action=args.action, started_ns=started, ended_ns=time.time_ns(), profile_digest=args.digest)
    print(json.dumps(result, separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Refused as failure:
        sys.exit("Pilot refused at " + str(failure))
    except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, AttributeError, RecursionError, http.client.HTTPException):
        sys.exit("Pilot evidence incomplete")
