/// <reference types="node" />
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import type { Branch, SetAnswer } from "../src/api/types";
import { commonPermits, decisionParts, packetScope, resultRows, unknownLabel, unresolvedPaths } from "../src/ladder/setLayout";

const url = new URL("../../crates/rsim-cli/tests/golden/set-mini-enterprise.json", import.meta.url);
const a = (JSON.parse(readFileSync(url, "utf8")) as SetAnswer).answer;
const base = a.branches[1]!;
const policy = base.steps.find((s) => s.kind === "firewall_policy")!;
const placement = { code: "unknown_attribute", detail: "client sensor not placed: conflicting network" };
const neighbour = { code: "incomplete_table", detail: "destination not in the ARP or neighbour table of r1 on eth0, table incomplete" };

function unresolved(index: number, atIngress: boolean): Branch {
  const reason = atIngress ? placement : neighbour;
  const last = {
    ...base.steps[0]!, reason, outcome: { kind: "unknown" }, device: "r1",
    kind: atIngress ? "ingress" : "next_hop_resolution",
    function: atIngress ? "r1/unplaced/sensor" : "r1/resolve",
  };
  return { ...base, index, steps: atIngress ? [last] : [policy, last], verdict: { kind: "unknown", reason } };
}

it("keeps direction-specific path evidence separate from a same-kind summary", () => {
  const forward = unresolved(2, true);
  const otherForward = unresolved(0, false);
  const answer = { ...a, branches: [forward, otherForward, { ...otherForward, index: 4 }], replies: [],
    summary: [{ packets: a.input, result: { kind: "same_kind", verdict_kind: "unknown" } }] };
  expect(resultRows(answer)).toMatchObject([{ kind: "unknown", verdict: undefined }]);
  expect(unresolvedPaths(answer)).toEqual([
    { paths: [3], detail: placement.detail, policy: "Policy not evaluated" },
    { paths: [1, 5], detail: neighbour.detail, policy: expect.stringContaining(policy.reason.detail) },
  ]);
  const reply = { ...a.replies[0]!.answer!, branches: [otherForward], replies: [] };
  const withReturn = { ...a, branches: [forward, base], replies: [{ ...a.replies[0]!, forward_branch: base.index, answer: reply }] };
  expect(unresolvedPaths(withReturn)).toEqual([{ paths: [3], detail: placement.detail, policy: "Policy not evaluated" }]);
  expect(withReturn.replies[0]!.forward_branch).toBe(1);
  expect(unresolvedPaths(withReturn.replies[0]!.answer)).toEqual([
    { paths: [1], detail: neighbour.detail, policy: expect.stringContaining(policy.reason.detail) },
  ]);
  expect(unknownLabel(forward.verdict)).toBe("Client placement unresolved");
  expect(unknownLabel(otherForward.verdict)).toBe("Neighbour entry missing");
  const other = { code: "incomplete_table", detail: "Routing table incomplete" };
  expect(unknownLabel({ kind: "unknown", reason: other })).toBe(other.detail);
});

it("retains a permit before an unresolved next hop without inferring delivery", () => {
  const b = unresolved(0, false);
  const answer = { ...a, branches: [b], forwarding_groups: [] };
  expect(commonPermits(answer)(b.verdict)).toContain(policy.reason.detail);
  expect(decisionParts(answer)[0]).toMatchObject({ kind: "unknown", policy: policy.reason.detail, reason: neighbour.detail });
  const other = { ...b, index: 1, steps: b.steps.slice(1) };
  expect(commonPermits({ ...answer, branches: [b, other] })(b.verdict)).toBeFalsy();
  expect(commonPermits({ ...answer, branches_overflow: true })(b.verdict)).toBeFalsy();
  expect(commonPermits({ ...answer, branches: [b, unresolved(1, true)] })(b.verdict)).toContain(policy.reason.detail);
});

it("counts distinct addresses in a fragmented set while keeping exact original fields", () => {
  const addresses = ["192.0.2.1", "192.0.2.1", "192.0.2.3", "192.0.2.5", "192.0.2.7", "192.0.2.9", "192.0.2.11"];
  const m = base.packets.members[0]!;
  const packets = (dst: string[]) => ({ members: [{ ...m, original: {
    ...m.original, "source.ip": { known: "198.51.100.1" }, "destination.ip": { in: dst },
  } }] });
  const original = packets(addresses);
  const before = structuredClone(original);
  expect(packetScope(packets(["192.0.2.0/24"]), original)).toBe("198.51.100.1 to 6 addresses");
  expect(original).toEqual(before);
});
