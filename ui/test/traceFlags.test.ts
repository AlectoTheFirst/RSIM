import { describe, expect, it } from "vitest";
import { fieldText } from "../src/ladder/layout";
import { firstError } from "../src/page/fields";
import { connectionPlaceholder, requestBody, traceEcho, traceFields } from "../src/page/query";

const host = { "source.ip": "192.0.2.1", "destination.ip": "198.51.100.1", "network.transport": "tcp", "destination.port": "53" };
const subnet = { ...host, "source.ip": "192.0.2.0/24", "destination.ip": "198.51.100.1/32" };

describe("Trace connection defaults", () => {
  it("requests SYN for both hosts and prefixes", () => {
    expect(requestBody(traceFields(host))).toMatchObject({ tcp_flags: ["syn"] });
    expect(requestBody(traceFields(subnet))).toMatchObject({ mode: "set", tcp_flags: "syn" });
    expect(traceFields({ "network.iana_number": "6" }).tcp_flags).toBe("syn");
    expect(traceFields({ ...host, fragment: "later" }).tcp_flags).toBeUndefined();
    expect(traceFields({ "network.transport": "tcp,udp" }).tcp_flags).toBeUndefined();
    expect(traceFields({ "network.transport": "udp" }).tcp_flags).toBeUndefined();
  });

  it("shows the effective defaults and respects exhaustive mode", () => {
    expect(connectionPlaceholder(host, "source.port")).toBe("49152-65535");
    expect(connectionPlaceholder(host, "network.vlan.id")).toBe("untagged");
    expect(connectionPlaceholder(host, "dscp")).toBe("0");
    expect(connectionPlaceholder({ ...host, "network.transport": "icmpv6" }, "icmp_type")).toBe("echo-request");
    expect(connectionPlaceholder({ ...host, unstated: "all" }, "source.port")).toBeUndefined();
    expect(traceFields({ ...subnet, unstated: "all" }).tcp_flags).toBeUndefined();
    expect(traceEcho({ ...subnet, unstated: "all", tcp_flags: "2" }).tcp_flags).toBe("syn");
  });

  it("keeps explicit selections through the query echo", () => {
    expect(requestBody(traceFields({ ...host, tcp_flags: "syn+ack" })).tcp_flags).toEqual(["syn", "ack"]);
    expect(traceEcho({ ...subnet, tcp_flags: "18" }).tcp_flags).toBe("syn+ack");
    expect(traceFields(traceEcho({ ...subnet, tcp_flags: "2" })).tcp_flags).toBe("syn");
    const any = { ...host, tcp_flags: "any" };
    expect(firstError(any)).toBeNull();
    expect(requestBody(traceFields(any))).toMatchObject({ mode: "set", tcp_flags: "0-255" });
    expect(traceEcho({ ...subnet, tcp_flags: "0-255" }).tcp_flags).toBe("any");
  });
});

describe("TCP flag results", () => {
  it("names combinations and distinguishes all flags from no flags", () => {
    expect(fieldText({ known: 0 }, "tcp_flags").text).toBe("No flags");
    expect(fieldText({ known: 18 }, "tcp_flags").text).toBe("SYN+ACK");
    expect(fieldText({ in: [[0, 255]] }, "tcp_flags", true).text).toBe("Any flags");
  });

  it("summarizes the new and invalid first packets without losing optional bits", () => {
    const all = Array.from({ length: 256 }, (_, i) => i);
    const fresh = all.filter((m) => [2, 16, 34, 48].includes(m & 0x37));
    const show = (masks: number[]) => fieldText({ in: masks.map((m) => [m, m]) }, "tcp_flags", true).text;
    expect(fresh).toHaveLength(32);
    expect(show(fresh)).toBe("SYN or ACK (optional PSH, URG, ECE, CWR)");
    expect(show(all.filter((m) => !fresh.includes(m)))).toBe("All except [SYN or ACK (optional PSH, URG, ECE, CWR)]");
  });
});
