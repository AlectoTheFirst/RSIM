#!/usr/bin/env python3
"""Exercise two local test identities through an installed HTTPS test proxy."""
import argparse
from collections import Counter
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from urllib.parse import urlsplit


def require(ok):
    if not ok:
        raise ValueError("unverified browser exercise")


def unique(fields):
    result = dict(fields)
    require(len(result) == len(fields))
    return result


def read_private(path):
    require(path.is_absolute() and path.resolve(strict=True) == path)
    with path.open("rb") as stream:
        m = os.fstat(stream.fileno())
        require(stat.S_ISREG(m.st_mode) and m.st_mode & 0o777 in (0o400, 0o600)
                and m.st_nlink == 1 and m.st_uid == os.getuid())
        data = stream.read(16385)
    require(0 < len(data) <= 16384)
    return data


def profile(path):
    cfg = json.loads(read_private(path), object_pairs_hook=unique)
    require(cfg["synthetic"] is True and cfg["profile"] in ("compose", "helm"))
    require(re.fullmatch("[a-f0-9]{40}", cfg["revision"]) and re.fullmatch("[a-f0-9]{64}", cfg["deployment"]))
    uri = urlsplit(cfg["origin"])
    require(uri.scheme == "https" and uri.hostname and uri.hostname.endswith(".test")
            and uri.username is None and uri.password is None and not uri.path and not uri.query and not uri.fragment
            and re.fullmatch(r"https://[a-z0-9.-]+(:[0-9]+)?", cfg["origin"]))
    identities = cfg["identities"]
    require(len(identities) == 2 and identities[0]["name"] != identities[1]["name"])
    for item in identities:
        require(re.fullmatch("[a-z][a-z0-9_-]{7,47}", item["name"]))
        password = read_private(Path(item["password_file"])).decode("ascii").removesuffix("\n")
        require(16 <= len(password) <= 128 and password.isprintable())
        item["password"] = password
    require(identities[0]["password"] != identities[1]["password"])
    return cfg


class Driver:
    """One fresh W3C session. Never access cookie values or browser storage."""
    def __init__(self, port, browser):
        require(type(port) is int and 1024 <= port <= 65535)
        self.port = port
        self.base = ""
        capabilities = {"browserName": browser, "acceptInsecureCerts": False}
        result = self.request("POST", "/session", {"capabilities": {"alwaysMatch": capabilities}})
        identity = result["sessionId"]
        require(re.fullmatch("[a-zA-Z0-9-]{1,128}", identity))
        self.base = "/session/" + identity
        if result["capabilities"]["acceptInsecureCerts"] is not False:
            self.close()
            raise ValueError()

    def request(self, method, path, body=None, absent=False):
        client = HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            wire = json.dumps(body).encode() if body is not None else None
            client.request(method, self.base + path, wire, {"Content-Type": "application/json"})
            reply = client.getresponse()
            data = reply.read(262145)
            require(len(data) <= 262144)
            value = json.loads(data, object_pairs_hook=unique)["value"]
            if absent and reply.status == 404 and value.get("error") in ("no such element", "stale element reference"):
                return None
            require(reply.status == 200)
            return value
        finally:
            client.close()

    def close(self):
        self.request("DELETE", "")

    def locate(self, selector):
        method = "xpath" if selector.startswith("//") else "css selector"
        value = self.request("POST", "/element", {"using": method, "value": selector}, absent=True)
        if value is None:
            return None
        ref = value["element-6066-11e4-a52e-4f735466cecf"]
        require(re.fullmatch("[a-zA-Z0-9_.-]{1,256}", ref))
        return "/element/" + ref

    def wait(self, selector):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            element = self.locate(selector)
            if element:
                return element
            time.sleep(0.1)
        raise TimeoutError()

    def click(self, selector):
        self.request("POST", self.wait(selector) + "/click", {})

    def type(self, selector, text):
        element = self.wait(selector)
        self.request("POST", element + "/clear", {})
        self.request("POST", element + "/value", {"text": text})

    def at(self, origin):
        require(self.request("GET", "/url") == origin + "/")

    def exercise(self, cfg):
        origin = cfg["origin"]
        self.request("POST", "/url", {"url": origin + "/#retired-fixture-selector"})
        self.wait("#signin-name")
        self.at(origin)
        for index, user in enumerate(cfg["identities"]):
            self.type("#signin-name", user["name"])
            self.type("#signin-password", user["password"])
            self.click("button.auth-submit")
            self.wait('button[aria-label="Account of ' + user["name"] + '"]')
            self.at(origin)
            self.click("button.account")
            name = self.request("GET", self.wait(".account-name .strong") + "/text")
            require(name == user["name"])
            other = cfg["identities"][1 - index]["name"]
            require(self.locate('button[aria-label="Account of ' + other + '"]') is None)
            self.click("//button[@role='menuitem' and normalize-space(.)='Sign out']")
            self.wait("#signin-name")
            self.at(origin)
            require(self.locate(".account") is None)
            self.request("POST", "/refresh", {})
            self.wait("#signin-name")
            require(self.locate(".account") is None)
            self.at(origin)


def check_log(path, identities):
    """Review a dedicated complete JSONL log. No values are returned on error."""
    require(path.is_absolute() and path.resolve(strict=True) == path)
    digest = hashlib.sha256()
    counts = Counter()
    posts = {"/v1/auth/access", "/v1/auth/logout", "/v1/operations"}
    static = {"/", "/assets/app.js", "/assets/app.css", "/fonts/Inter-Variable.woff2",
              "/fonts/JetBrainsMono-Variable.ttf", "/favicon.ico"}
    with path.open("rb") as stream:
        m = os.fstat(stream.fileno())
        require(stat.S_ISREG(m.st_mode) and 0 < m.st_size <= 16 << 20)
        for line in stream:
            require(0 < len(line) <= 2048)
            digest.update(line)
            for identity in identities:
                for key in ("name", "password"):
                    require(identity[key].encode() not in line)
            row = json.loads(line, object_pairs_hook=unique)
            require(set(row) == {"method", "path", "status", "cache", "referrer"})
            route, status = row["path"], row["status"]
            require(type(status) is int and 100 <= status <= 599)
            require(row["referrer"] in ("", "-", None))
            if route in posts:
                require(row["method"] == "POST" and row["cache"] == "no-store")
            else:
                require(route in static and row["method"] == "GET")
                if status == 200:
                    require(row["cache"] == "no-store")
            counts[(route, status)] += 1
        require(m.st_size == stream.tell() and m.st_mtime_ns == os.fstat(stream.fileno()).st_mtime_ns)
    require(counts[("/", 200)] >= 3 and counts[("/assets/app.js", 200)] >= 1)
    require(counts[("/v1/auth/access", 202)] == counts[("/v1/auth/access", 200)] == 2)
    require(counts[("/v1/auth/logout", 204)] == 2 and counts[("/v1/operations", 200)] >= 4)
    require(counts[("/v1/operations", 401)] + counts[("/v1/operations", 403)] >= 3)
    return {"requests": sum(counts.values()), "log_sha256": digest.hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("settings", type=Path)
    parser.add_argument("log", type=Path)
    parser.add_argument("--browser", choices=("chrome", "firefox"), required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    settings = profile(args.settings)
    result = {k: settings[k] for k in ("revision", "deployment", "profile")}
    result.update(browser=args.browser, started=int(time.time()))
    driver = Driver(args.port, args.browser)
    try:
        driver.exercise(settings)
    finally:
        driver.close()
    result.update(check_log(args.log, settings["identities"]))
    result.update(finished=int(time.time()), sign_ins=2, sign_outs=2)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Browser exercise incomplete. Check protected fixture records.")
