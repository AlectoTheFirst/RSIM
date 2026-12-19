import { describe, expect, it } from "vitest";
import type { TraceStep } from "../src/api/types";
import { rewritesOf } from "../src/ladder/layout";
import { requestBody, showTcpFlags } from "../src/page/query";

describe("TCP traces", () => {
  const fields = {
    "source.ip": "192.0.2.0/24",
    "destination.ip": "198.51.100.1/32",
    "destination.port": "53",
    "network.transport": "tcp",
  };

  it("serializes omitted flags separately from explicit SYN", () => {
    expect(showTcpFlags(fields)).toBe(true);
    expect(showTcpFlags({ "network.iana_number": "6" })).toBe(true);
    expect(showTcpFlags({ "network.transport": "udp" })).toBe(false);
    expect(requestBody(fields)).toEqual({ mode: "set", ...fields });
    expect(requestBody({ ...fields, tcp_flags: "syn" })).toEqual({ mode: "set", ...fields, tcp_flags: "syn" });
  });

  it("distinguishes flag and address matches from source NAT in a device row", () => {
    const input = {
      original: { tcp_flags: { in: [[0, 255]] }, "source.ip": { in: ["192.0.2.0/24"] } },
      current: { tcp_flags: "original", "source.ip": "original" },
    };
    const original = { tcp_flags: { in: [[2, 2], [16, 16]] }, "source.ip": { known: "192.0.2.5" } };
    const matched = { original, current: { tcp_flags: "original", "source.ip": original["source.ip"] } };
    const translated = { original, current: { ...matched.current, "source.ip": { known: "203.0.113.1" } } };
    const step = (a: unknown, b: unknown) => ({ input: { members: [a] }, output: { members: [b] } }) as TraceStep;
    const match = step(input, matched);
    expect(rewritesOf([match], true).filter((r) => r.matched).map((r) => r.field)).toEqual(["tcp_flags", "source.ip"]);
    const changes = rewritesOf([match, step(matched, translated)], true);
    expect(changes.filter((r) => !r.matched).map((r) => r.after.text)).toEqual(["203.0.113.1"]);
  });
});
