import { expect, it } from "vitest";
import { explainCommand, requestBody, traceEcho, traceFields } from "../src/page/query";

it("keeps an explicit empty flag list through replay and command export", () => {
  const host = { "source.ip": "192.0.2.1", "destination.ip": "198.51.100.1", "network.transport": "tcp" };
  const fields = traceFields(traceEcho({ ...host, tcp_flags: [] }));
  expect(requestBody(fields)).toMatchObject({ tcp_flags: [] });
  expect(explainCommand("path", "store", fields, 1, 1, null)).toContain("--tcp_flags 0");
  expect(requestBody(traceFields(traceEcho(host))).tcp_flags).toEqual(["syn"]);
});
