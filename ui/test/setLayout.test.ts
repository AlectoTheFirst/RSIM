/// <reference types="node" />
// The parts of a set answer on the stored set answer of the CLI tests, the
// ladder of one part, the tunnel of an outer packet, the counts of the
// result line and the upright lane names.
import { checkCases } from "./cases";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Branch, Header, SetAnswer, TraceStep } from "../src/api/types";
import { ladder, upright } from "../src/ladder/layout";
import { outcomeOf, partAnswer, partFields, partList, rawParts, resultRows, tunnelOf } from "../src/ladder/setLayout";

const url = new URL("../../crates/rsim-cli/tests/golden/set-mini-enterprise.json", import.meta.url);
const a = (JSON.parse(readFileSync(url, "utf8")) as SetAnswer).answer;

describe("the parts of mini-enterprise", () => {
  const parts = partList(a);

  it("has one part for each branch, with each field in which it differs from the query", checkCases([
    ["has one part for each branch, with each field in which it differs from the query", () => {
      expect(parts.map((p) => [p.branch, p.fields])).toEqual([
        [
          0,
          [
            ["source.port", "0-1023"],
            ["destination.port", "53"],
          ],
        ],
        [
          1,
          [
            ["source.port", "1024-65535"],
            ["destination.port", "53"],
          ],
        ],
        [2, [["destination.port", "80"]]],
      ]);
    }],
    ["gives the outcome of each part: the destination, or the deciding step and the reason", () => {
      expect(parts.map((p) => [p.kind, p.place, p.at?.step.function ?? null, p.tunnel])).toEqual([
        ["drop", null, "fra01-ips-01/filter-1b-1a", null],
        ["deliver", "fra01-dns", null, null],
        ["drop", null, "fra01-fgt-01/policy", null],
      ]);
      expect(parts[0]!.reason).toBe(a.branches[0]!.verdict.reason!.detail);
      expect(parts[1]!.reason).toBeNull();
    }],
    ["compares each header field over the members, the DSCP included", () => {
      const b = a.branches[1]!;
      const members = b.packets.members.map((m) => ({ ...m, original: { ...m.original, dscp: { known: 46 } } as Header }));
      expect(partFields(a.input, { members })).toContainEqual(["dscp", "46"]);
    }],
  ]));

  it("compares the TPID 0x8100 of a tag with no TPID member", () => {
    const tagged = (tag: Record<string, unknown>) => ({
      members: a.input.members.map((m) => ({ ...m, original: { ...m.original, "network.vlan.id": { known: 10 }, ...tag } as Header })),
    });
    expect(partFields(tagged({}), tagged({ "network.vlan.tpid": { known: 0x88a8 } }))).toEqual([["network.vlan.tpid", "0x88a8"]]);
    expect(partFields(tagged({ "network.vlan.tpid": { known: 0x88a8 } }), tagged({}))).toEqual([["network.vlan.tpid", "0x8100"]]);
    expect(partFields(tagged({}), tagged({ "network.vlan.tpid": { known: 0x8100 } }))).toEqual([]);
  });
});

describe("the ladder of one part", () => {
  const one = partAnswer(a, 1);

  it("prints a range as a value, with no hatch, at the function where the part splits off", checkCases([
    ["prints a range as a value, with no hatch, at the function where the part splits off", () => {
      const l = ladder(one, "function", { replyOf: null, branch: 1 }, true);
      expect(l.rows[0]!.key).toBe(`f.1.${one.branches[0]!.steps[0]!.index}`);
      const split = l.rows.flatMap((r) => r.rewrites).find((w) => w.field === "source.port");
      expect(split?.after).toEqual({ known: true, text: "1024-65535" });
      const path = ladder(one, "function", { replyOf: null, branch: 1 });
      const p = path.rows.flatMap((r) => r.rewrites).find((w) => w.field === "source.port");
      expect(p?.after.known).toBe(false);
    }],
    ["holds the branch of the part with its index and its reply", () => {
      expect(one.branches.map((b) => b.index)).toEqual([1]);
      expect(one.replies.map((r) => r.forward_branch)).toEqual([1]);
    }],
  ]));
});

/** A branch whose packets go into a WireGuard tunnel at step 2 and exit as outer packets. */
function wireguardBranch(): Branch {
  const base = a.branches[1]!;
  const wg = { kind: "wireguard", src: { known: "198.51.100.1" }, dst: { known: "203.0.113.9" }, vni: null, label: null };
  const withEncap = (ps: TraceStep["input"]) => ({
    members: ps.members.map((m) => ({ ...m, current: { ...m.current, encap: [wg] } as unknown as Header })),
  });
  const steps = base.steps.slice(0, 4).map((s, i) => ({
    ...s,
    device: "core1",
    function: i === 2 ? "core1/wireguard/wg44" : s.function,
    input: i > 2 ? withEncap(s.input) : s.input,
    output: i >= 2 ? withEncap(s.output) : s.output,
  }));
  return { ...base, steps, verdict: { kind: "exit", destination: null, reason: { code: "exited", detail: "core1 pppoe0" } } };
}

/**
 * A branch whose packets go into the WireGuard tunnel wg44 at step 1, come
 * out of it at step 2, and go into the VXLAN tunnel of VNI 5001 at step 3.
 */
function reencapsulatedBranch(): Branch {
  const base = a.branches[1]!;
  const wg = { kind: "wireguard", src: { known: "198.51.100.1" }, dst: { known: "203.0.113.9" }, vni: null, label: null };
  const vx = { kind: "vxlan", src: { known: "192.0.2.1" }, dst: { known: "192.0.2.2" }, vni: { known: 5001 }, label: null };
  const withEncap = (ps: TraceStep["input"], encap: unknown[]) => ({
    members: ps.members.map((m) => ({ ...m, current: { ...m.current, encap } as unknown as Header })),
  });
  const encapAt = (i: number): unknown[] => (i === 1 ? [wg] : i >= 3 ? [vx] : []);
  const steps = base.steps.slice(0, 5).map((s, i) => ({
    ...s,
    device: "core1",
    function: ["core1/acl", "core1/wireguard/wg44", "core1/wireguard/wg44-in", "core1/vxlan/nve1", "core1/egress"][i]!,
    input: withEncap(s.input, i === 0 ? [] : encapAt(i - 1)),
    output: withEncap(s.output, encapAt(i)),
  }));
  return { ...base, steps, verdict: { kind: "exit", destination: null, reason: { code: "exited", detail: "core1 eth1" } } };
}

describe("tunnel of an outer packet", () => {
  it("is the tunnel of the last encapsulation after a decapsulation", () => {
    const b = reencapsulatedBranch();
    expect(b.steps).toHaveLength(5);
    expect(tunnelOf(b)).toBe("VXLAN 5001");
  });

  it("names the encapsulation kind and the function that encapsulates", () => {
    const b = wireguardBranch();
    expect(tunnelOf(b)).toBe("WireGuard wg44");
    expect(outcomeOf(b)).toMatchObject({ kind: "exit", place: "core1 pppoe0", tunnel: "WireGuard wg44", reason: null });
  });
});

describe("lane names", () => {
  it("stand upright when a name is wider than its lane", () => {
    expect(upright(["core1", "unifi-01"], 52, 5)).toBe(false);
    expect(upright(["edge-sw-0012", "core1", "unifi-01"], 52, 5)).toBe(true);
  });
});

describe("forwarding groups", () => {
  const via = wireguardBranch();
  const branches = Array.from({ length: 22 }, (_, index) => {
    const source = index === 7 ? { in: ["192.0.2.43/32", "192.0.2.44/31"] } : { known: `192.0.2.${index + 10}` };
    const h = { ...a.input.members[0]!.original, "source.ip": source };
    const packets = { members: [{ original: h, current: h }] };
    const steps = index === 7 ? via.steps : [{ ...via.steps[0]!, function: `sw/in/${index}`, device: "sw", input: packets }];
    return { ...via, index, packets, steps };
  });
  const input = { members: branches.flatMap((b) => b.packets.members) };
  const makeGroup = (indices: number[], tunnels: string[] = []) => ({
    branches: indices,
    packets: { members: indices.flatMap((i) => branches[i]!.packets.members) },
    tunnels,
  });
  const direct = makeGroup(branches.filter((b) => b.index !== 7).map((b) => b.index));
  const tunnel = makeGroup([7], ["core1/wireguard/wg44"]);
  const answer = { ...a, input, branches, replies: [], forwarding_groups: [direct, tunnel],
    summary: [{ packets: input, result: { kind: "same", verdict: via.verdict } }] };

  it("shows two forwarding groups and retains each source and raw path", () => {
    const groups = partList(answer);
    expect(resultRows(answer, "exit")).toHaveLength(1);
    expect(groups.map((g) => [g.tunnel, g.branches?.length])).toEqual([["direct", 21], ["WireGuard wg44", 1]]);
    expect(groups[1]!.packets).toEqual(tunnel.packets);
    const paths = rawParts(answer, groups[0]!.branches);
    expect(paths.map((p) => p.branch)).toEqual(direct.branches);
    expect(paths[7]!.fields).toContainEqual(["source.ip", "192.0.2.18"]);
    expect(partAnswer(answer, paths[7]!.branch).branches).toEqual([branches[8]]);
    expect(partAnswer(answer, groups[1]!.branch).branches).toEqual([branches[7]]);
  });

  it("preserves singleton drops, delivery replies and incomplete listings", () => {
    const mixed = { ...answer, branches: [a.branches[0]!, a.branches[1]!, ...branches.slice(2)], replies: a.replies,
      forwarding_groups: [makeGroup([0]), makeGroup([1]), makeGroup(direct.branches.slice(2)), tunnel] };
    expect(partList(mixed).map((g) => g.kind)).toEqual(["drop", "deliver", "exit", "exit"]);
    expect(partAnswer(mixed, 1).replies).toEqual(a.replies);
    expect(partAnswer(mixed, 8).replies).toEqual([]);
    expect(partList({ ...answer, branches_cut: { listed: 22, total: 25 } })).toHaveLength(22);
    expect(partList({ ...answer, forwarding_groups: [direct, direct] })).toHaveLength(22);
    expect(partList({ ...answer, forwarding_groups: [] })).toHaveLength(22);
  });
});

describe("IPv4 source addresses of forwarding groups", () => {
  const via = wireguardBranch();
  const member = (source: Header["source.ip"], port = 53) => {
    const original = { ...a.input.members[0]!.original, "source.ip": source, "destination.port": { known: port } };
    return { original, current: original };
  };
  const cidrs = (...prefixes: string[]) => member({ in: prefixes });
  const network = cidrs("192.0.2.0/24");
  const direct = cidrs("192.0.2.0/27", "192.0.2.32/29", "192.0.2.40/31", "192.0.2.42/32",
    "192.0.2.46/31", "192.0.2.48/28", "192.0.2.64/26", "192.0.2.128/25");
  const tunnel = cidrs("192.0.2.43/32", "192.0.2.44/31");

  function grouped(input: typeof network, local: (typeof network)[], remote: typeof network) {
    const packets = { members: [input] };
    const branches = [...local, remote].map((m, index) => ({
      ...via, index, packets: { members: [m] },
      steps: index === local.length ? via.steps : via.steps.slice(0, 1),
    }));
    return {
      ...a, input: packets, branches, replies: [],
      summary: [{ packets, result: { kind: "same", verdict: via.verdict } }],
      forwarding_groups: [
        { packets: { members: local }, branches: local.map((_, i) => i), tunnels: [] },
        { packets: { members: [remote] }, branches: [local.length], tunnels: ["core1/wireguard/wg44"] },
      ],
    };
  }

  it("counts the three addresses of a host prefix and a disjoint pair, with the exact prefixes available", () => {
    const answer = grouped(network, [direct], tunnel);
    const rows = partList(answer);
    expect(rows.map((p) => p.sourceCount)).toEqual([253, 3]);
    expect(rows[0]!.fields).toEqual([["source.ip", "192.0.2.0/24 except 192.0.2.43-192.0.2.45"]]);
    expect(rows[1]!.fields).toEqual([["source.ip", "192.0.2.43-192.0.2.45"]]);
    expect(rows[0]!.packets!.members).toEqual([direct]);
    expect(rawParts(answer, rows[1]!.branches)[0]!.fields).toEqual([["source.ip", "192.0.2.43/32,192.0.2.44/31"]]);
    expect(resultRows(answer)).toHaveLength(1);
    expect(partList({ ...answer, branches_cut: { listed: 2, total: 3 } }).every((p) => p.sourceCount === undefined)).toBe(true);
  });

  it("keeps a second direct path selectable when the exceptions are two hosts", () => {
    const answer = grouped(network, [direct, member({ known: "192.0.2.45" })], cidrs("192.0.2.43/32", "192.0.2.44/32"));
    const rows = partList(answer);
    expect(rows.map((p) => p.sourceCount)).toEqual([254, 2]);
    expect(rows[0]!.fields[0]![1]).toBe("192.0.2.0/24 except 192.0.2.43-192.0.2.44");
    const path = rawParts(answer, rows[0]!.branches)[1]!;
    expect(partAnswer(answer, path.branch).branches[0]!.packets.members[0]!.original["source.ip"]).toEqual({ known: "192.0.2.45" });
  });

  it("counts a union without expanding hosts or double counting overlapping prefixes", () => {
    const answer = grouped(cidrs("0.0.0.0/0"), [cidrs("0.0.0.0/1", "0.0.0.0/2")], cidrs("128.0.0.0/1"));
    expect(partList(answer).map((p) => p.sourceCount)).toEqual([2147483648, 2147483648]);
    const small = grouped(cidrs("255.255.255.248/29"), [cidrs("255.255.255.248/31", "255.255.255.252/30")], cidrs("255.255.255.250/31"));
    expect(partList(small)[0]!.fields[0]![1]).toBe("255.255.255.248/29 except 255.255.255.250-255.255.255.251");
  });

  it("retains each attachment and rejects ambiguous source ownership between groups", () => {
    const clients = Array.from({ length: 18 }, (_, i) => {
      const known = `192.0.2.${i + 1}`;
      const m = member({ known });
      m.original["source.mac"] = { known: `00:00:5e:00:53:${i.toString(16).padStart(2, "0")}` };
      return m;
    });
    const answer = grouped(cidrs("192.0.2.1/32"), clients, tunnel);
    answer.input.members = [...clients, tunnel];
    const rows = partList(answer);
    expect(rows[0]!.members).toHaveLength(18);
    const paths = rawParts(answer, rows[0]!.branches);
    expect(paths.map((p) => p.branch)).toEqual(clients.map((_, i) => i));
    expect(partAnswer(answer, paths[17]!.branch).branches[0]!.packets.members[0]).toEqual(clients[17]);
    const ambiguous = grouped(network, [network], tunnel);
    expect(partList(ambiguous).every((p) => p.sourceCount === undefined)).toBe(true);
  });

  it("preserves source and service correlations and withholds counts for uncertain coverage", () => {
    const correlated = grouped(network, [direct, member({ known: "192.0.2.45" }, 80)], cidrs("192.0.2.43/32", "192.0.2.44/32"));
    const row = partList(correlated)[0]!;
    expect(row.sourceCount).toBeUndefined();
    expect(row.members?.[1]).toContainEqual(["destination.port", "80"]);
    expect(row.members?.[1]).toContainEqual(["source.ip", "192.0.2.45"]);
    for (const other of [member("unknown"), cidrs("2001:db8::/32"), cidrs("192.0.2.43/31"), cidrs("192.0.2.43/32")]) {
      expect(partList(grouped(network, [direct], other)).every((p) => p.sourceCount === undefined)).toBe(true);
    }
  });
});

it("retains the pairing of source and destination ports", () => {
  const m = a.input.members[0]!;
  const members = [0, 1].map((i) => ({ ...m, original: {
    ...m.original, "source.port": { known: 40000 + i }, "destination.port": { known: 80 + i },
  } as Header }));
  const fields = partFields(a.input, { members });
  expect(fields).toContainEqual(["member 1", "source.port=40000, destination.port=80"]);
  expect(fields).toContainEqual(["member 2", "source.port=40001, destination.port=81"]);
});
