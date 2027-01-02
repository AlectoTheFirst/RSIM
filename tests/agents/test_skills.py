"""Check skill discovery and run the documented requests on isolated demo stores."""

import copy
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SKILLS = ROOT / ".agents/skills"
EXAMPLES = SKILLS / "rsim/examples"
BIN = ROOT / os.environ.get("CARGO_TARGET_DIR", "target") / "debug"


def client(transport):
    path = ROOT / f"examples/ai/mcp-{transport}.json"
    return json.loads(path.read_text())


def input_ref(item):
    return "${input:" + item["id"] + "}"


def requests(example):
    text = (EXAMPLES / f"{example}.md").read_text()
    return [json.loads(body) for body in re.findall(r"^```json\n(.*?)\n```$", text, re.M | re.S)]


class Discovery(unittest.TestCase):
    def test_claude_imports_agent_instructions(self):
        self.assertEqual((ROOT / "CLAUDE.md").read_text().splitlines(), ["@AGENTS.md"])

    def test_entry_points(self):
        instructions = (ROOT / "AGENTS.md").read_text()
        for name in ("rsim", "rsim-new-function", "rsim-lower-stanza"):
            directory = SKILLS / name
            entry = directory / "SKILL.md"
            self.assertTrue(entry.is_file())
            links = re.findall(r"\[([^\]]+)\]\(([^)]+)\)", instructions)
            self.assertEqual([(ROOT / target).resolve() for label, target in links if label == name],
                             [entry.resolve()])
            self.assertTrue(entry.resolve().is_relative_to(SKILLS.resolve()))
            header = re.match(r"\A---\n(.*?)\n---\n", entry.read_text(), re.S)
            self.assertIsNotNone(header, entry)
            self.assertEqual(re.findall(r"^name: *(.+)$", header[1], re.M), [name])
            descriptions = re.findall(r"^description: *(.*)$", header[1], re.M)
            self.assertEqual(len(descriptions), 1)
            self.assertTrue(descriptions[0].strip())

    def test_local_references(self):
        required = {
            "rsim": {"references/connection.md", "references/evidence.md",
                     "references/query-semantics.md", "examples/reachability.md"},
            "rsim-new-function": {"../../../AGENTS.md", "../../../docs/contributing/components/network-functions.md#function-contract"},
            "rsim-lower-stanza": {"../../../AGENTS.md", "../../../docs/contributing/components/ingestion.md",
                                 "../../../CONTRIBUTING.md#vendor-changes"},
        }
        self.assertEqual({p.parent.name for p in SKILLS.glob("rsim*/SKILL.md")}, set(required))
        for page in SKILLS.glob("rsim*/**/*.md"):
            links = set(re.findall(r"\]\(([^)]+)\)", page.read_text()))
            if page.name == "SKILL.md":
                self.assertLessEqual(required[page.parent.name], links)
            for link in links:
                if link.startswith("https://"):
                    continue
                path, _, anchor = link.partition("#")
                target = (page.parent / path).resolve() if path else page.resolve()
                self.assertTrue(target.exists(), f"{page}: {link}")
                boundary = SKILLS / "rsim" if page.is_relative_to(SKILLS / "rsim") else ROOT
                self.assertTrue(target.is_relative_to(boundary.resolve()), link)
                if anchor:
                    headings = re.findall(r"^#{1,6}\s+(.+)$", target.read_text(), re.M)
                    self.assertIn(anchor, {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-")
                                           for h in headings}, link)

    def test_client_inputs(self):
        stdio = client("stdio")
        server = stdio["servers"]["rsim"]
        self.assertEqual(server["type"], "stdio")
        self.assertEqual(server["command"], "rsim-mcp")
        self.assertEqual(server["args"], ["--store", input_ref(stdio["inputs"][0])])
        http = client("http")
        token, = http["inputs"]
        self.assertTrue(token["password"])
        self.assertNotIn("default", token)
        server = http["servers"]["rsim"]
        self.assertEqual(server["type"], "http")
        self.assertEqual(server["url"], "https://rsim.example.com/mcp")
        self.assertEqual(server["headers"]["Authorization"], "Bearer " + input_ref(token))


class Demo(unittest.TestCase):
    def query(self, demo, calls):
        with tempfile.TemporaryDirectory() as folder:
            store = Path(folder) / "store"
            env = os.environ.copy()
            for key in ("RSIM_STORE_ENVELOPE", "RSIM_STORE_PRIVATE_KEY"):
                env.pop(key, None)
            for args in (["init-keys"], ["seed", "--demo", ROOT / demo]):
                subprocess.run([BIN / "rsim-collect", "--data", store, *args],
                               env=env, check=True, stdout=subprocess.DEVNULL, timeout=120)

            messages = [("initialize", {"protocolVersion": "2025-11-25",
                         "clientInfo": {"name": "rsim-test", "version": "1"}, "capabilities": {}}),
                        ("tools/list", {})]
            messages.extend(("tools/call", {"name": name, "arguments": args}) for name, args in calls)
            lines = [json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params})
                     for i, (method, params) in enumerate(messages)]
            lines.insert(1, json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            run = subprocess.run([BIN / "rsim-mcp", "--store", store], env=env, check=True,
                                 input="\n".join(lines) + "\n", text=True, stdout=subprocess.PIPE,
                                 timeout=180)
        decoded = list(map(json.loads, run.stdout.splitlines()))
        self.assertCountEqual([msg["id"] for msg in decoded], range(len(messages)))
        results = {msg["id"]: msg["result"] for msg in decoded}
        tools = {tool["name"]: tool for tool in results[1]["tools"]}
        snapshots = set()
        answers = []
        for i, (name, args) in enumerate(calls, start=2):
            tool = tools[name]
            self.assertTrue(tool["annotations"]["readOnlyHint"])
            self.assertIn(args["topology"], tool["inputSchema"]["properties"]["topology"]["enum"])
            result = results[i]
            self.assertFalse(result["isError"], result["structuredContent"])
            snapshots.add(result["_meta"]["rsim/freshness"]["served"])
            answers.append(result["structuredContent"])
        self.assertEqual(len(snapshots), 1)
        return answers

    def check_path(self, answer, expected_reply):
        branches = answer["branches"]
        self.assertTrue(branches)
        for branch in branches:
            self.assertEqual(branch["verdict"]["kind"], "deliver")
        replies = answer["replies"]
        self.assertEqual([b["index"] for b in branches], list(range(len(branches))))
        self.assertCountEqual([r["forward_branch"] for r in replies], range(len(branches)))
        for reply in replies:
            self.assertTrue(reply["ran"])
            self.assertEqual({b["verdict"]["kind"] for b in reply["answer"]["branches"]},
                             {expected_reply})

    def test_wan_failure(self):
        baseline, failure = requests("change-assessment")
        self.assertEqual(failure, {**baseline, "down": ["fra-wan2:TenGigE0/0/0/0"]})
        before, after = self.query("demos/enterprise", [("path_query", baseline), ("path_query", failure)])
        self.check_wan(before, after)
        with self.assertRaises(AssertionError):
            self.check_wan(before, before)

    def check_wan(self, before, after):
        for response in (before, after):
            self.check_path(response["answer"], "deliver")
        for response, surviving in ((before, {1, 2}), (after, {1})):
            for branch in response["answer"]["branches"]:
                self.assertEqual(self.wan_steps(branch), [
                    "par-wan1/out/TenGigE0/0/0/0", "fra-wan1/in/TenGigE0/0/0/0"])
            paths = set()
            for reply in response["answer"]["replies"]:
                for branch in reply["answer"]["branches"]:
                    pair = self.wan_steps(branch)
                    choices = {n: [f"fra-wan{n}/out/TenGigE0/0/0/0", f"par-wan{n}/in/TenGigE0/0/0/0"]
                               for n in surviving}
                    self.assertIn(pair, choices.values())
                    paths.update(n for n, value in choices.items() if pair == value)
            self.assertEqual(paths, surviving)

    @staticmethod
    def wan_steps(branch):
        return [s["function"] for s in branch["steps"]
                if re.fullmatch(r"(fra|par)-wan[12]/(in|out)/TenGigE0/0/0/0", s["function"])]

    def test_database_reply(self):
        path, subnet = requests("reachability")
        devices, = requests("failed-collection")
        inventory, flow, group = self.query("demos/global", [
            ("list_devices", devices), ("path_query", path), ("set_query", subnet)
        ])
        self.assertEqual({key: path[key] for key in ("source.ip", "source.port", "destination.ip",
                                                      "destination.port", "network.transport")},
                         {"source.ip": "10.32.10.11", "source.port": 40000, "destination.ip": "10.16.30.11",
                          "destination.port": 5432, "network.transport": "tcp"})
        self.assertEqual(subnet, {**{k: v for k, v in path.items() if k != "form"},
                                  "source.ip": "10.32.10.0/24"})
        self.assertTrue(inventory["devices"])
        self.check_database(flow, group)
        wrong_rule = copy.deepcopy(flow)
        steps = wrong_rule["answer"]["replies"][0]["answer"]["branches"][0]["steps"]
        steps[0]["reason"]["detail"] = steps[-1]["reason"]["detail"]
        steps[-1]["reason"]["detail"] = "rule PROD-IN/60, line 1"
        with self.assertRaises(AssertionError):
            self.check_database(wrong_rule, group)
        wrong_partition = copy.deepcopy(group)
        parts = wrong_partition["answer"]["summary"]
        delivered = next(p for p in parts if p["result"]["verdict"]["kind"] == "deliver")
        delivered["packets"]["members"][0]["original"]["source.ip"] = {"in": ["10.32.10.13/32"]}
        with self.assertRaises(AssertionError):
            self.check_database(flow, wrong_partition)

    def check_database(self, flow, group):
        self.check_path(flow["answer"], "drop")
        for reply in flow["answer"]["replies"]:
            for branch in reply["answer"]["branches"]:
                step = branch["steps"][-1]
                self.assertEqual(step["outcome"], "drop")
                self.assertEqual(step["function"], "ams-fw1/acl-in/TenGigabitEthernet0/1/0")
                self.assertEqual(step["reason"]["code"], "denied")
                self.assertRegex(step["reason"]["detail"], r"\brule PROD-IN/50, line 142\b")
        self.assertTrue(group["answer"]["branches"])
        decisions = {}
        for region in group["answer"]["summary"]:
            verdict = region["result"]["verdict"]
            if verdict["kind"] == "unknown":
                self.assertEqual(verdict["reason"]["code"], "ambiguous_owner")
            for member in region["packets"]["members"]:
                original = member["original"]
                self.assertEqual(original["destination.ip"], {"known": "10.16.30.11"})
                self.assertEqual(original["destination.port"], {"known": 5432})
                for prefix in original["source.ip"]["in"]:
                    for address in ipaddress.ip_network(prefix):
                        self.assertNotIn(address, decisions)
                        decisions[address] = verdict["kind"]
        expected = {a: "deliver" if str(a) in {"10.32.10.11", "10.32.10.12"} else "unknown"
                    for a in ipaddress.ip_network("10.32.10.0/24")}
        self.assertEqual(decisions, expected)


if __name__ == "__main__":
    unittest.main()
