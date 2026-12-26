// Busy responses and private references on the installed client.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { busyWait, createQuery, createToken, getQuery, listTwins, queryProblem } from "../src/api/client";
import { clearSession } from "../src/api/session";
import { attempt, browser, challenge, json, unavailable } from "./installedBrowser";

const busy = { code: "too_many_queries", title: "too many queries", detail: "too many queries run now" };

describe("busyWait", () => {
  it("waits the seconds of Retry-After", () => {
    expect(busyWait(0, 1, 0)).toBe(1000);
    expect(busyWait(2, 1, 0.5)).toBe(1125);
  });

  it("doubles 250 ms for each attempt with no Retry-After", () => {
    expect([0, 1, 2].map((a) => busyWait(a, null, 0))).toEqual([250, 500, 1000]);
    expect(busyWait(0, null, 0.999)).toBe(499);
  });
});

describe("a busy server", () => {
  let api: ReturnType<typeof browser>;
  const refused = () => json(busy, 503, { "retry-after": "1" });
  beforeEach(async () => {
    vi.useFakeTimers();
    api = browser();
    await api.authenticate(["listTopologies", "listTokens"], ["rsim.tokens.own", "rsim.twin.query"]);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("only sends another view request when the caller tries again", async () => {
    api.reply(refused(), json({ twins: [{ id: "store" }] }));
    await expect(listTwins()).rejects.toMatchObject({ status: 503, retryAfter: 1 });
    await vi.runAllTimersAsync();
    expect(api.calls()).toEqual([{ operation: "listTopologies", arguments: {} }]);
    await expect(listTwins()).resolves.toEqual([{ id: "store" }]);
    expect(api.calls()).toHaveLength(2);
  });

  it("reports the wait without retrying or exposing the server diagnostic", async () => {
    api.reply(refused());
    await expect(listTwins()).rejects.toMatchObject({ status: 503, code: "unavailable", detail: unavailable, retryAfter: 1 });
    await vi.runAllTimersAsync();
    expect(api.calls()).toHaveLength(1);
  });

  it("never resubmits a token issue after a 503 at the write boundary", async () => {
    const intent = { operation: "issue", name: "ci", scopes: ["rsim.twin.query"], tables: [], days: 30 };
    api.reply(challenge(), refused());
    const token = { name: intent.name, scopes: intent.scopes, expires_days: 30, allowed_tables: null };
    await expect(createToken(token)).rejects.toMatchObject({ status: 503, detail: unavailable, retryAfter: 1 });
    await vi.runAllTimersAsync();
    expect(api.posts()).toEqual([
      { url: "/v1/auth/access", body: { intent } },
      { url: "/v1/auth/access", body: { intent, response: { attempt } } },
    ]);
  });

  it("treats a different 503 as an equally private, single failure", async () => {
    api.reply(json({ code: "no_inventory", detail: "no inventory database" }, 503));
    await expect(listTwins()).rejects.toMatchObject({ status: 503, code: "unavailable", detail: unavailable, retryAfter: null });
    await vi.runAllTimersAsync();
    expect(api.calls()).toHaveLength(1);
  });
});

it("distinguishes a legacy expired stored query from an invalid link or an unavailable twin", async () => {
  const { ApiProblem, queryProblem } = await import("../src/api/client");
  const missing = new ApiProblem(404, "no_such_query", "The query is no longer available.");
  const malformed = new ApiProblem(404, "no_such_query", "h123 is not a query identifier");
  const twin = new ApiProblem(404, "unknown_twin", "Unknown twin");
  const id = "h" + "0".repeat(32);
  expect(queryProblem(missing, id)).toContain("expired");
  expect(queryProblem(missing, "h" + "A".repeat(32))).toContain("expired");
  expect(queryProblem(malformed, "H" + "0".repeat(32))).toContain("not a query identifier");
  expect(queryProblem(malformed, "h123")).toContain("not a query identifier");
  expect(queryProblem(twin, id)).toContain("Unknown twin");
});

it("reopens a private reference after restart and hides whether a miss is foreign, absent or expired", async () => {
  const snapshot = "snapshot-2026-12-10-080000";
  const qid = "A_1-".repeat(8);
  const filter = { "destination.ip": "192.0.2.10,".repeat(100) + "192.0.2.11" };
  const api = browser();
  const scopes = ["rsim.twin.query"];
  await api.authenticate(["createQuery", "getQuery"], scopes);
  api.reply(json({}, 200, { "x-rsim-query-reference": qid }));
  const link = await createQuery(snapshot, filter);
  expect(link).toEqual({ twin: snapshot, qid });
  expect(api.calls()).toEqual([{ operation: "createQuery", snapshot, arguments: filter }]);

  clearSession();
  const reopened = browser();
  await reopened.authenticate(["getQuery"], scopes);
  const read = () => getQuery(link.twin, link.qid);
  reopened.reply(json({ kind: "set_answer" }), json({ detail: "expired" }, 404), json({ detail: "absent" }, 404));
  await expect(read()).resolves.toMatchObject({ out: { kind: "set_answer" } });
  const missing = () => read().catch(e => queryProblem(e, qid));
  await expect(missing()).resolves.toBe(unavailable);
  await expect(missing()).resolves.toBe(unavailable);
  const lookup = { operation: "getQuery", snapshot, arguments: { reference: qid, form: "full" } };
  expect(reopened.calls()).toEqual([lookup, lookup, lookup]);

  clearSession();
  const foreign = browser();
  await foreign.authenticate(["getQuery"], scopes, "04".repeat(16));
  foreign.reply(json({ detail: "owned by another user" }, 404));
  await expect(missing()).resolves.toBe(unavailable);
  await expect(getQuery(snapshot, "h" + "1".repeat(32))).rejects.toMatchObject({ status: 400 });
  expect(foreign.calls()).toEqual([lookup]);
});
