/// <reference types="node" />
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import type { PathAnswer, TraceStep } from "../src/api/types";
import { pathRows, lanesOf } from "../src/ladder/layout";

it("keeps the WireGuard boundary and outer UDP steps separate on the same router", () => {
  const url = new URL("../../crates/rsim-cli/tests/golden/mini-enterprise.json", import.meta.url);
  const a = (JSON.parse(readFileSync(url, "utf8")) as PathAnswer).answer;
  const branch = a.branches[0]!;
  const step = branch.steps[0]!;
  const plain = step.input;
  const outer = {
    ...plain,
    members: plain.members.map((m) => ({ ...m, current: { ...m.current, encap: [{ kind: "wireguard" }] } })),
  };
  const make = (index: number, input: TraceStep["input"], output: TraceStep["output"]) =>
    ({ ...step, index, input, output });
  const steps = [make(0, plain, plain), make(1, plain, outer), make(2, outer, outer),
    make(3, outer, outer), make(4, outer, plain), make(5, plain, plain)];
  const rows = pathRows({ ...branch, steps }, { replyOf: null, branch: 0 }, "device", lanesOf([[step.device ?? null]]));
  expect(rows.map((r) => r.label)).toEqual(["0", "1", "2-3", "4", "5"]);
  expect(rows[2]!.fn).toBe("WireGuard UDP");
});
