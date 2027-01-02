// The retry of a request that a busy server refuses.
import { checkCases } from "./cases";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { busyWait, createToken, listTwins } from "../src/api/client";

const busy = { code: "too_many_queries", title: "too many queries", detail: "too many queries run now" };

describe("busyWait", () => {
  it("waits the seconds of Retry-After", checkCases([
    ["waits the seconds of Retry-After", () => {
      expect(busyWait(0, 1, 0)).toBe(1000);
      expect(busyWait(2, 1, 0.5)).toBe(1125);
    }],
    ["doubles 250 ms for each attempt with no Retry-After", () => {
      expect([0, 1, 2].map((a) => busyWait(a, null, 0))).toEqual([250, 500, 1000]);
      expect(busyWait(0, null, 0.999)).toBe(499);
    }],
  ]));
});

describe("a busy server", () => {
  const real = globalThis.fetch;
  let sent = 0;
  const requests: unknown[] = [];
  /** Answers each request with the next answer of the list; the last answer repeats. */
  const answers = (list: { status: number; body: unknown }[]) => {
    sent = 0;
    requests.length = 0;
    globalThis.fetch = (async (input, init) => {
      requests.push([String(input), init?.method ?? "GET", init?.body]);
      const a = list[Math.min(sent, list.length - 1)]!;
      sent += 1;
      return new Response(JSON.stringify(a.body), {
        status: a.status,
        headers: { "content-type": "application/json", ...(a.status === 503 ? { "retry-after": "1" } : {}) },
      });
    }) as typeof fetch;
  };
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
    globalThis.fetch = real;
  });

  it("sends the request again after one 503 too_many_queries", async () => {
    answers([
      { status: 503, body: busy },
      { status: 200, body: { twins: [{ id: "store" }] } },
    ]);
    vi.spyOn(Math, "random").mockReturnValue(0);
    const twins = listTwins();
    await vi.advanceTimersByTimeAsync(999);
    expect(sent).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    await expect(twins).resolves.toEqual([{ id: "store" }]);
    expect(sent).toBe(2);
  });

  it("throws the problem when the retries end", async () => {
    answers([{ status: 503, body: busy }]);
    const done = expect(listTwins()).rejects.toMatchObject({ status: 503, code: "too_many_queries", retryAfter: 1 });
    await vi.runAllTimersAsync();
    await done;
    expect(requests).toEqual(Array(4).fill(["/v1/twins", "GET", undefined]));
  });

  it("sends a write again after a 503 too_many_queries", async () => {
    answers([
      { status: 503, body: busy },
      { status: 200, body: { id: 1, token: "t" } },
    ]);
    const made = createToken({ name: "ci", scopes: ["rsim.twin.query"] } as Parameters<typeof createToken>[0]);
    await vi.runAllTimersAsync();
    await expect(made).resolves.toMatchObject({ id: 1 });
    expect(requests).toEqual(Array(2).fill(["/v1/auth/tokens", "POST", '{"name":"ci","scopes":["rsim.twin.query"]}']));
    expect(sent).toBe(2);
  });

  it("does not send again a 503 with another code", async () => {
    answers([{ status: 503, body: { code: "no_inventory", detail: "no inventory database" } }]);
    const done = expect(listTwins()).rejects.toMatchObject({ status: 503, code: "no_inventory" });
    await vi.runAllTimersAsync();
    await done;
    expect(sent).toBe(1);
  });
});

it("recovers a stored query after restart and explains eviction separately from a missing twin", checkCases([
  ["recovers a stored query after restart and explains eviction separately from a missing twin", async () => {
    const {createQuery, getQuery, queryProblem} = await import("../src/api/client");
    const qid = "h" + "1".repeat(32);
    const target = `/v1/twins/demo/queries/${qid}`;
    const real = globalThis.fetch;
    try {
      const post = new Response("{}", {status: 200});
      Object.defineProperty(post, "url", {value: `https://example.test${target}`});
      const responses = [
        post,
        Response.json({kind: "set_answer"}),
        Response.json({code:"no_such_query", detail:"The stored query is no longer available."}, {status:404}),
        Response.json({code:"unknown_twin",detail:"Unknown twin demo"}, {status:404}),
      ];
      const send = vi.fn(async (_url: string, _args?: RequestInit) => responses.shift()!);
      globalThis.fetch = send as typeof fetch;
      const link = await createQuery("demo", {"destination.ip":"192.0.2.10,".repeat(100)+"192.0.2.11"});
      expect(link).toEqual({twin:"demo", qid});
      expect(send.mock.calls[0]?.[1]?.method).toBe("POST");
      const reload = () => getQuery(link.twin, link.qid).catch(e => queryProblem(e,link.qid));
      await expect(reload()).resolves.toMatchObject({out:{kind:"set_answer"}});
      await expect(reload()).resolves.toContain("expired");
      await expect(reload()).resolves.toEqual("Unknown twin demo");
      expect(send.mock.calls.slice(1).map(([url]) => url)).toEqual(Array(3).fill(target + "?form=full&compact=true"));
    } finally {
      globalThis.fetch = real;
    }
  }],
  ["distinguishes an expired stored query from an invalid link or an unavailable twin", async () => {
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
  }],
]));
