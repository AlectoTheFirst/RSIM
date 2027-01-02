/// <reference types="node" />
// The deciding step of a path, the line in the place of a missing reply, the
// session of a reply, the endpoint picker and the rule of the keys of a view.
import { type ComponentChildren, isValidElement, toChildArray } from "preact";
import { AclWarning } from "../src/ladder/Trace";
import { checkCases } from "./cases";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Answer, Branch, PathAnswer } from "../src/api/types";
import { autoStep, decidingStep, ingressHint, ladder, ladderOf, rowKeyOfStep } from "../src/ladder/layout";
import { aclChecks, forwardPaths, replyPaths, replyState, sessionText } from "../src/ladder/paths";
import {
  type EndpointRow,
  PICKER_CLOSED,
  endpointAddresses,
  endpointRows,
  hasMore,
  matchEndpoints,
  pickerLimit,
  pickerKey,
  pickerQuery,
  placesByHost,
  recordsOf,
} from "../src/page/pick";

function golden(name: string): PathAnswer {
  const url = new URL(`../../crates/rsim-cli/tests/golden/${name}.json`, import.meta.url);
  return JSON.parse(readFileSync(url, "utf8")) as PathAnswer;
}

/** A forward branch whose last function gives Unknown. */
function unknownBranch(): Branch {
  const base = golden("mini-enterprise").answer.branches[0]!;
  const steps = base.steps.slice(0, 3).map((s, i) => ({ ...s, outcome: { kind: i === 2 ? "unknown" : "forward" } }));
  const reason = { code: "incomplete_table", detail: "198.51.100.7 not in the ARP table of r1 on eth1, table incomplete" };
  steps[2] = { ...steps[2]!, reason };
  return { ...base, steps, verdict: { kind: "unknown", reason } };
}

function withBranch(a: Answer, b: Branch): Answer {
  return { ...a, branches: [b], replies: [], summary: [{ ...a.summary[0]!, result: { kind: "same", verdict: b.verdict } as never }] };
}

describe("deciding step", () => {
  it("is the step that gives Unknown, with its reason", () => {
    const b = unknownBranch();
    const d = decidingStep(b)!;
    expect(d.step.index).toBe(b.steps[2]!.index);
    expect(d.reason).toBe("198.51.100.7 not in the ARP table of r1 on eth1, table incomplete");
    expect(d.path).toEqual({ replyOf: null, branch: b.index });
  });

  it("is the step that drops", () => {
    const b = golden("leaf-spine-no-route").answer.branches[0]!;
    const d = decidingStep(b)!;
    expect(d.step.function).toBe("spine1/route");
    expect(d.reason).toBe("no route in VRF default");
  });

  it("is the last step with the reason of the verdict for a loop", () => {
    const b = golden("routing-loop").answer.branches[0]!;
    const d = decidingStep(b)!;
    expect(d.step.index).toBe(b.steps[b.steps.length - 1]!.index);
    expect(d.reason).toBe("loop at r2/vrf");
  });

  it("does not exist for a path that delivers", () => {
    expect(decidingStep(golden("mini-enterprise").answer.branches[0]!)).toBeNull();
  });

  it("is selected for a new answer with one verdict of Unknown or Drop, at each level", () => {
    const a = withBranch(golden("mini-enterprise").answer, unknownBranch());
    const d = autoStep(a)!;
    expect(d.step.outcome.kind).toBe("unknown");
    for (const level of ["function", "device"] as const) {
      const key = rowKeyOfStep(ladder(a, level, d.path).rows, d.path, d.step.index);
      const row = ladder(a, level, d.path).rows.find((r) => r.key === key);
      expect(row && row.steps.some((s) => s.index === d.step.index)).toBe(true);
    }
    expect(autoStep(golden("routing-loop").answer)?.reason).toBe("loop at r2/vrf");
  });

  it("is selected for an answer whose branches have one verdict kind with different reasons", () => {
    const a = withBranch(golden("mini-enterprise").answer, unknownBranch());
    const same = { ...a, summary: [{ ...a.summary[0]!, result: { kind: "same_kind", verdict: null, verdict_kind: "unknown" } as never }] };
    expect(autoStep(same)?.step.outcome.kind).toBe("unknown");
  });

  it("is not selected for an answer that delivers or has more than one verdict", () => {
    expect(autoStep(golden("mini-enterprise").answer)).toBeNull();
    expect(autoStep(golden("leaf-spine-no-route").answer)).toBeNull();
  });
});

describe("reply of a forward path", () => {
  it("is no reply for a path that does not deliver and has no reply", checkCases([
    ["is no reply for a path that does not deliver and has no reply", () => {
      expect(replyState(golden("routing-loop").answer, 0, true)).toEqual({ kind: "no_reply" });
    }],
    ["is nothing for a query with no reply", () => {
      expect(replyState(golden("routing-loop").answer, 0, false)).toEqual({ kind: "none" });
    }],
  ]));

  it("is the paths of the reply of that forward path", () => {
    const a = golden("leaf-spine-no-route").answer;
    expect(replyState(a, 0, true)).toEqual({ kind: "no_reply" });
    const r = replyState(a, 1, true);
    expect(r.kind === "paths" && r.paths.map((p) => p.number)).toEqual(["2.1", "2.2"]);
  });

  it("gives the reason of a reply that did not run", () => {
    const a = golden("mini-enterprise").answer;
    const x = { ...a, replies: [{ forward_branch: 0, ran: false, not_run_reason: "the forward path does not deliver", answer: null }] };
    expect(replyState(x, 0, true)).toEqual({ kind: "not_run", reason: "the forward path does not deliver" });
  });

  it("gives the session number in the reply fact of a reply through a session", checkCases([
    ["gives the session number in the reply fact of a reply through a session", () => {
      const p = replyPaths(golden("edge-dnat").answer, 0)[0]!;
      expect(p.session).toBe(0);
      expect(sessionText(p)).toBe(", session 0");
    }],
    ["gives no session in the reply fact of a reply through no session", () => {
      const p = replyPaths(golden("leaf-spine").answer, 0)[0]!;
      expect(p.session).toBeNull();
      expect(sessionText(p)).toBeNull();
    }],
  ]));
});

describe("ingress hint", () => {
  it("is the one entry point that the runs found", () => {
    expect(ingressHint(golden("leaf-spine").answer)).toBe("leaf1/eth9");
    expect(ingressHint({ ingress: [] })).toBeNull();
  });
});

describe("endpoint picker", () => {
  const rows: EndpointRow[] = [
    { name: "web-02", addresses: ["192.0.2.12", "2001:db8::12"], places: [] },
    { name: "web-01", addresses: ["192.0.2.11"], places: [] },
    { name: "Printer", addresses: ["198.51.100.40"], places: [] },
    { name: "192.0.2.99-host", addresses: [], places: [] },
  ];

  it("matches a prefix of the name or of an address with no regard to case, in name order", () => {
    expect(matchEndpoints(rows, "web").map((s) => [s.name, s.address])).toEqual([
      ["web-01", "192.0.2.11"],
      ["web-02", "192.0.2.12"],
    ]);
    expect(matchEndpoints(rows, "printer").map((s) => s.name)).toEqual(["Printer"]);
    expect(matchEndpoints(rows, "2001:db8").map((s) => [s.name, s.address])).toEqual([["web-02", "2001:db8::12"]]);
    expect(matchEndpoints(rows, "192.0.2.1").map((s) => s.name)).toEqual(["web-01", "web-02"]);
  });

  it("leaves out an endpoint with no address, and a text that is a list, a prefix or empty", () => {
    expect(matchEndpoints(rows, "192.0.2.99")).toEqual([]);
    expect(matchEndpoints(rows, " ")).toEqual([]);
    expect(pickerQuery("192.0.2.0/24")).toBeNull();
    expect(pickerQuery("192.0.2.1,192.0.2.2")).toBeNull();
    expect(pickerQuery(" web ")).toBe("web");
  });

  it("shows one page of 50 endpoints, and one more page for each page that the list reads", () => {
    const many = Array.from({ length: 120 }, (_, i) => ({ name: `h${String(i).padStart(3, "0")}`, addresses: [`192.0.2.${i}`], places: [] }));
    const got = matchEndpoints(many, "h");
    expect(got.length).toBe(50);
    expect(got[0]!.name).toBe("h000");
    expect(matchEndpoints(many, "h", pickerLimit(2)).length).toBe(100);
    expect(hasMore({ rows: new Array(50).fill([]) }, 50)).toBe(true);
    expect(hasMore({ rows: new Array(49).fill([]), next_cursor: null }, 50)).toBe(false);
    expect(hasMore({ rows: [], next_cursor: "c" }, 50)).toBe(true);
  });

  it("reads the rows of the tables endpoints and attachments, each endpoint once", () => {
    const ep = recordsOf({
      columns: ["endpoint", "addresses"],
      rows: [
        ["web-01", ["192.0.2.11"]],
        ["web-01", ["192.0.2.11"]],
      ],
    });
    expect(endpointRows(ep)).toEqual([{ name: "web-01", addresses: ["192.0.2.11"], places: [] }]);
    const att = recordsOf({
      columns: ["host", "device", "interface"],
      rows: [
        ["web-01", "sw1", "eth3"],
        ["web-01", "sw1", "eth3"],
        ["web-01", "sw2", "eth4"],
        [null, "sw3", "eth5"],
      ],
    });
    expect([...placesByHost(att)]).toEqual([["web-01", ["sw1/eth3", "sw2/eth4"]]]);
  });

  it("moves through the list with the arrows, chooses with Enter and closes with Escape", checkCases([
    ["moves through the list with the arrows, chooses with Enter and closes with Escape", () => {
      let s = { open: true, active: -1 };
      let r = pickerKey(s, "ArrowDown", 3);
      expect(r).toEqual({ state: { open: true, active: 0 }, action: "none", handled: true });
      s = r.state;
      s = pickerKey(s, "ArrowDown", 3).state;
      s = pickerKey(s, "ArrowDown", 3).state;
      s = pickerKey(s, "ArrowDown", 3).state;
      expect(s.active).toBe(2);
      s = pickerKey(s, "ArrowUp", 3).state;
      expect(s.active).toBe(1);
      r = pickerKey(s, "Enter", 3);
      expect(r).toEqual({ state: PICKER_CLOSED, action: "choose", handled: true });
      expect(pickerKey(s, "Escape", 3)).toEqual({ state: PICKER_CLOSED, action: "none", handled: true });
    }],
    ["move down and up, choose with Enter and close with Escape, as in the endpoint picker", () => {
      let s = pickerKey(PICKER_CLOSED, "ArrowDown", 3).state;
      expect(s).toEqual({ open: true, active: 0 });
      s = pickerKey(s, "ArrowDown", 3).state;
      expect(s.active).toBe(1);
      const enter = pickerKey(s, "Enter", 3);
      expect(enter.action).toBe("choose");
      expect(pickerKey({ open: true, active: 0 }, "Escape", 3).state).toEqual(PICKER_CLOSED);
    }],
  ]));

  it("leaves Enter with no active proposal, Escape of a closed list and other keys to the field", () => {
    expect(pickerKey({ open: true, active: -1 }, "Enter", 3).handled).toBe(false);
    expect(pickerKey(PICKER_CLOSED, "Escape", 3).handled).toBe(false);
    expect(pickerKey({ open: true, active: 0 }, "Enter", 0).handled).toBe(false);
    expect(pickerKey({ open: true, active: 0 }, "a", 3).handled).toBe(false);
    expect(pickerKey(PICKER_CLOSED, "ArrowUp", 3).handled).toBe(false);
    expect(pickerKey(PICKER_CLOSED, "ArrowDown", 3).state).toEqual({ open: true, active: 0 });
  });
});

describe("endpoint row of the Tables view", () => {
  it("gives the addresses of the column addresses", () => {
    expect(endpointAddresses(["endpoint", "addresses"], ["web-01", ["192.0.2.11", "2001:db8::11"]])).toEqual([
      "192.0.2.11",
      "2001:db8::11",
    ]);
    expect(endpointAddresses(["endpoint"], ["web-01"])).toEqual([]);
  });
});

describe("the ladder of a path and its reply", () => {
  it("puts the forward rows and then the reply rows on the lanes of both paths", () => {
    const a = golden("mini-enterprise").answer;
    const fwd = forwardPaths(a)[0]!.ref;
    const rep = replyPaths(a, fwd.branch)[0]!.ref;
    const f = ladder(a, "function", fwd);
    const r = ladder(a, "function", rep);
    const both = ladderOf(a, "function", [fwd, rep]);
    expect(both.rows.map((x) => [x.key, x.dir, x.steps[0]!.index, x.lane])).toEqual([
      ...Array.from({ length: 21 }, (_, i) => ["f.0." + i, "forward", i, i < 12 ? 0 : i < 15 ? 1 : 2]),
      ...Array.from({ length: 21 }, (_, i) => ["r0.0." + i, "reply", i, i < 6 ? 2 : i < 9 ? 1 : 0]),
    ]);
    expect(both.lanes.map((l) => l.device)).toEqual(["fra01-fgt-01", "fra01-ips-01", "fra01-core-01"]);
    expect(new Set(both.rows.map((x) => x.key)).size).toBe(both.rows.length);
    const names = both.lanes.map((l) => l.device);
    for (const l of [...f.lanes, ...r.lanes]) expect(names).toContain(l.device);
    expect(both.rows.filter((x) => x.start)).toHaveLength(2);
  });
});

it("uses the selected branch for the ladder entry point", () => {
  const a = golden("leaf-spine").answer;
  a.mode = "set";
  a.ingress = ["eth8", "eth9"].map((port) => ({ ...a.ingress[0]!, function: `leaf1/in/${port}`, interface: port }));
  a.branches.forEach((b, i) => {
    b.steps[0]!.function = a.ingress[i]!.function!;
    b.packets.members[0]!.original["source.ip"] = { known: `192.0.2.${i + 1}` };
  });
  for (const ingress of [a.ingress, [...a.ingress].reverse()]) {
    expect(ingressHint({ ingress }, a.branches[0]!)).toBe("leaf1/eth8");
    expect(ingressHint({ ingress }, a.branches[1]!)).toBe("leaf1/eth9");
  }
  a.ingress.push({ ...a.ingress[1]!, interface: "eth4" });
  expect(ingressHint(a, a.branches[1]!)).toBeNull();
});

it("identifies each ACL check on the request, its reply or an unlisted return", () => {
  const clean = golden("mini-enterprise").answer;
  expect(aclChecks(clean)).toEqual([]);
  const check = {
    device: "r1", family: "ipv4", list: "RETURN", interface: "eth0", direction: "in",
    rule: 10, fields: ["action"], unread: false, configured: "permit", observed: "deny", provenance: [],
  };
  const finding = (list: string, line: number, direction: string) => ({
    ...check, list, direction, rule: line, provenance: [{ file: "r1/config", first_line: line, last_line: line }],
  });
  const request = finding("REQUEST", 10, "in");
  const unseen = { ...finding("UNLISTED", 30, "out"), unlisted_reply: 2 };
  const reverse = { ...finding("RETURN", 20, "out"), configured: "deny", observed: "permit" };
  const reply = { ...clean.replies[0]!.answer!, replies: [], acl_validation: [reverse] };
  const answer = {
    ...clean, acl_validation: [request, unseen], branches: [{ ...clean.branches[0]!, index: 7 }],
    replies: [{ ...clean.replies[0]!, forward_branch: 7, answer: reply }],
  };
  expect(aclChecks(answer)).toEqual([
    { check: request, leg: "Request" }, { check: unseen, leg: "Unlisted reply 2" }, { check: reverse, leg: "Reply of branch 7" },
  ]);
  expect(aclChecks({ ...answer, acl_validation: [] })).toEqual([{ check: reverse, leg: "Reply of branch 7" }]);
  function text(children: ComponentChildren): string {
    return toChildArray(children).map((child) => isValidElement(child) ? text(child.props.children) : String(child)).join("");
  }
  expect(aclChecks(answer).map((item) => [item.check.provenance[0]?.first_line, text(AclWarning(item))])).toEqual([
    [10, "IPv4 ACL REQUESTRequest. r1 eth0 in. Configured permit. Observed deny. Check action."],
    [30, "IPv4 ACL UNLISTEDUnlisted reply 2. r1 eth0 out. Configured permit. Observed deny. Check action."],
    [20, "IPv4 ACL RETURNReply of branch 7. r1 eth0 out. Configured deny. Observed permit. Check action."],
  ]);
});
