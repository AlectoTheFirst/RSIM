/// <reference types="node" />
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import type { Branch, PacketSet, SetAnswer } from "../src/api/types";
import { decisionCoverage, decisionParts, includesSource, packetColumns, packetScope, partAnswer } from "../src/ladder/setLayout";

const example = new URL("../../crates/rsim-cli/tests/golden/set-mini-enterprise.json", import.meta.url);
const answer = (JSON.parse(readFileSync(example, "utf8")) as SetAnswer).answer;
const deliver = answer.branches[1]!;
const drop = answer.branches[2]!;
const original = deliver.packets.members[0]!;
const subnet = ["192.0.2.0/24"];
const address = ["198.51.100.1"];
const other = ["198.51.100.0/32", ...[2, 4, 8, 16, 32, 64, 128].map((x) => "198.51.100." + x + "/" + (32 - Math.log2(x)))];

function packets(src: string[], dst: string[]): PacketSet {
  return { members: [17, 6].map((transport) => ({
    ...original,
    original: {
      ...original.original,
      "source.ip": { in: src },
      "destination.ip": { in: dst },
      "destination.port": { known: 53 },
      "network.iana_number": { known: transport },
      tcp_flags: transport === 6 ? { known: 2 } : "absent",
    },
  })) };
}

const input = packets(subnet, ["198.51.100.0/24"]);
const sources = Array.from({ length: 256 }, (_, i) => "192.0.2." + i + "/32");
const branches = [sources.filter((_, i) => i % 10 !== 0), ...sources.filter((_, i) => i % 10 === 0).map((ip) => [ip])].flatMap((src, i) =>
  [deliver, drop].map((b, j): Branch => {
    const set = packets(src, j === 0 ? address : other);
    if (i % 2) set.members.reverse();
    return { ...b, index: 2 * i + j, packets: set };
  }));
const trace = {
  ...answer, input, branches, forwarding_groups: [],
  replies: [20, 22].map((owner) => {
    const reply = answer.replies[0]!;
    const returned = reply.answer!;
    const client = owner === 20 ? "192.0.2.90" : "192.0.2.100";
    const member = returned.input.members[0]!;
    const header = { ...member.original, "destination.ip": { known: client } };
    const input = { members: [{ original: header, current: header }] };
    return { ...reply, forward_branch: owner, answer: {
      ...returned, input, branches: returned.branches.map((b) => ({ ...b, packets: input })),
    } };
  }),
  summary: [deliver, drop].map((b, i) => ({
    packets: packets(subnet, i ? other : address), result: { kind: "same", verdict: b.verdict },
  })),
};

it("shows two decisions for 54 paths with both UDP and TCP SYN in each path", () => {
  const rows = decisionParts(trace);
  expect(rows).toHaveLength(2);
  for (const [j, row] of rows.entries()) {
    expect(row.branches).toEqual(Array.from({ length: 27 }, (_, i) => 2 * i + j));
    expect(packetColumns(input, row.packets!)).toEqual({
      source: subnet[0], destination: j ? "198.51.100.0/24 except 198.51.100.1" : address[0],
      service: "udp 53 or tcp 53 SYN",
    });
    expect(row.members).toBeUndefined();
    expect(decisionCoverage(trace, row)).toBe(trace.summary[j]!.packets);
  }
  expect(packetScope(input, packets(subnet, other))).toBe("192.0.2.0/24 to 198.51.100.0/24 except 198.51.100.1, udp 53 or tcp 53 SYN");
  for (const [owner, client] of [[20, "192.0.2.90"], [22, "192.0.2.100"]] as const) {
    const selected = partAnswer(trace, owner);
    expect(selected.branches).toEqual([branches[owner]]);
    expect(selected.replies).toMatchObject([{ forward_branch: owner, answer: {
      input: { members: [{ original: { "destination.ip": { known: client } } }] },
    } }]);
  }
  expect(partAnswer(trace, 21).replies).toEqual([]);
  expect(packetColumns(input, branches[0]!.packets)?.source).toBe("230 addresses");
  expect(includesSource(branches[0]!.packets, "192.0.2.92")).toBe(true);
  expect(includesSource(branches[0]!.packets, "192.0.2.0")).toBe(false);
  expect(includesSource(input, "192.0.2.255")).toBe(true);
  expect(includesSource(packets(["2001:db8:2::/64"], address), "2001:db8:2::45")).toBe(true);
});

it("keeps address and service pairs intact even if their projections look identical", () => {
  const first = packets(["192.0.2.1"], address);
  const second = packets(["192.0.2.2"], address);
  const paired = { members: [first.members[0]!, second.members[1]!] };
  expect(packetColumns(input, paired)).toBeNull();
  expect(packetColumns(input, { members: [first.members[0]!, packets(["192.0.2.1"], other).members[1]!] })).toBeNull();
  const listed = [paired, first, { members: [second.members[1]!] }].map((packets, index) => ({ ...deliver, index, packets }));
  const rows = decisionParts({ ...trace, branches: listed });
  expect(rows.map((p) => [p.branches, p.packets])).toEqual([
    [[0], paired], [[1], first], [[2], { members: [second.members[1]] }],
  ]);
});

it("separates policies and never infers complete coverage from a partial listing", () => {
  const steps = deliver.steps.map((s) => s.kind === "firewall_policy" ? { ...s, reason: { ...s.reason, detail: "other policy" } } : s);
  const paths = [branches[0]!, { ...branches[2]!, steps }];
  const changed = { ...trace, branches: paths };
  const rows = decisionParts(changed);
  expect(rows.map((r) => r.branches)).toEqual([[0], [2]]);
  expect(rows.map((r) => partAnswer(changed, r.branch).branches[0]!.steps.find((s) => s.kind === "firewall_policy")!.reason.detail))
    .toEqual(["permitted, policy fgt:root:policy rule guest-to-dns, line 100", "other policy"]);
  expect(rows.map((r) => r.policy)).toEqual(Array(2).fill("permitted, ACL nxos:users-in rule dns-from-fgt, line 41"));
  for (const cut of [{ branches_cut: { listed: 54, total: 60 } }, { branches_overflow: true }]) {
    expect(decisionParts({ ...trace, ...cut }).map((r) => r.branch)).toEqual(Array.from({ length: 54 }, (_, i) => i));
  }
});
