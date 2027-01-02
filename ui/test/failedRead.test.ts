// A failed read: the problem of an answer with no JSON problem, and the
// state of the config dialog and of the facts of the device panel after it.
import { checkCases } from "./cases";
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import { listTwins } from "../src/api/client";
import { type PanelFacts, useDeviceFacts } from "../src/topology/panelFacts";
import { type ConfigRead, useConfigRead } from "../src/whatif/configRead";
import { configBody } from "../src/whatif/sources";

const real = globalThis.fetch;
/** The path of each request, in the order of the requests. */
let sent: string[] = [];

/** An answer of an ingress: an HTML body and no reason phrase. */
const html = (status: number) => () => new Response(`<html><body>${status}</body></html>`, { status, headers: { "content-type": "text/html" } });

const json = (body: unknown, status = 200, statusText = "") => () =>
  new Response(JSON.stringify(body), { status, statusText, headers: { "content-type": "application/json" } });

/** Answers each request with the answer of the first key that its path holds. */
function serve(routes: Record<string, () => Response>) {
  sent = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const path = String(input);
    sent.push(path);
    const key = Object.keys(routes).find((k) => path.includes(k));
    if (!key) throw new Error(`no answer for ${path}`);
    return routes[key]!();
  }) as typeof fetch;
}

// A container that holds a component that renders no element.
const container = { childNodes: [] } as unknown as HTMLElement;

afterEach(async () => {
  await act(() => render(null, container));
  globalThis.fetch = real;
});

describe("the problem of an answer with no JSON problem", () => {
  it("has the text HTTP 504 for an answer with no JSON body and no reason phrase", checkCases([
    ["has the text HTTP 504 for an answer with no JSON body and no reason phrase", async () => {
      serve({ "/v1/twins": html(504) });
      await expect(listTwins()).rejects.toMatchObject({ status: 504, code: "", detail: "HTTP 504", title: "HTTP 504", message: "HTTP 504" });
      expect(sent).toEqual(["/v1/twins"]);
    }],
    ["has the text of the status for a JSON body with no detail and no title", async () => {
      serve({ "/v1/twins": json({ message: "upstream timeout" }, 502) });
      await expect(listTwins()).rejects.toMatchObject({ status: 502, code: "", detail: "HTTP 502", title: "HTTP 502" });
    }],
    ["has the reason phrase of an answer that has one", async () => {
      serve({ "/v1/twins": () => new Response("", { status: 504, statusText: "Gateway Timeout" }) });
      await expect(listTwins()).rejects.toMatchObject({ status: 504, detail: "Gateway Timeout", title: "Gateway Timeout" });
    }],
  ]));

  it("is not the text of a JSON problem with a detail", async () => {
    serve({ "/v1/twins": json({ code: "no_such_twin", title: "No such twin", detail: "the twin store does not exist" }, 404) });
    await expect(listTwins()).rejects.toMatchObject({ status: 404, code: "no_such_twin", detail: "the twin store does not exist", title: "No such twin" });
    serve({ "/v1/twins": json({ title: "Gone from inventory" }, 404, "Not Found") });
    await expect(listTwins()).rejects.toMatchObject({ detail: "Gone from inventory", title: "Gone from inventory" });
  });
});

describe("the body of the config dialog", () => {
  it("is the problem of a failed read, also with an empty problem text", checkCases([
    ["is the problem of a failed read, also with an empty problem text", () => {
      expect(configBody("HTTP 504", false, 0, 0)).toBe("problem");
      expect(configBody("", false, 0, 0)).toBe("problem");
      expect(configBody("HTTP 504", true, 6, 6)).toBe("problem");
    }],
    ["is the mark of a read that runs, of a file with no line and of a search with no match, else the lines", () => {
      expect(configBody(null, true, 0, 0)).toBe("loading");
      expect(configBody(null, false, 0, 0)).toBe("no-text");
      expect(configBody(null, false, 6, 0)).toBe("no-match");
      expect(configBody(null, false, 6, 2)).toBe("lines");
    }],
  ]));
});

describe("the read of the config dialog", () => {
  let read: ConfigRead;
  function Probe(props: { twin: string; device: string }) {
    read = useConfigRead(props.twin, props.device);
    return null;
  }

  const body = () => configBody(read.error, read.busy, read.lines.length, read.lines.length);

  /** Renders the read of the device r1 and waits for its end. */
  async function settle() {
    await act(() => render(h(Probe, { twin: "store", device: "r1" }), container));
    expect(body()).toBe("loading");
    await vi.waitFor(() => expect(read.busy).toBe(false));
  }

  const SPANS = { columns: ["provenance"], rows: [[["r1/config@abc:1-2", "r1/routes#row:1"]], [["r1/config@abc:40-41"]]] };
  const LINES = {
    source: {
      lines: [
        { number: 1, text: "hostname r1" },
        { number: 2, text: "feature bgp" },
        { number: 40, text: "interface Ethernet1/1" },
        { number: 41, text: "  ip address 192.0.2.1/31" },
      ],
    },
  };

  it("shows the problem of a failed read of the lines", async () => {
    serve({ "/tables/functions/rows": json(SPANS), "/sources": html(502) });
    await settle();
    expect(read.error).toBe("HTTP 502");
    expect(body()).toBe("problem");
    expect(read.selectedFile).toBe("r1/config@abc");
  });

  it("shows the mark of a device with no config text after an answer with no text span", async () => {
    serve({ "/tables/functions/rows": json({ columns: ["provenance"], rows: [[["r1/routes#row:1"]]] }) });
    await settle();
    expect(read.error).toBeNull();
    expect(body()).toBe("no-text");
  });

  it("shows the lines of the first file", async () => {
    serve({ "/tables/functions/rows": json(SPANS), "/sources": json(LINES) });
    await settle();
    expect(read.error).toBeNull();
    expect(body()).toBe("lines");
    expect(read.lines).toEqual(LINES.source.lines);
    expect(read.files?.map((f) => f.section)).toEqual(["config"]);
    expect(sent[1]).toBe(`/v1/twins/store/sources?file=${encodeURIComponent("r1/config@abc")}&lines=1-41`);
  });

  it("reads again after a failed read, and then shows the lines", async () => {
    serve({ "/tables/functions/rows": html(504) });
    await settle();
    expect(read.error).toBe("HTTP 504");
    expect(body()).toBe("problem");
    expect(read.files).toEqual([]);
    expect(sent).toEqual(["/v1/twins/store/tables/functions/rows?device=r1&columns=provenance&limit=1000"]);
    serve({ "/tables/functions/rows": json(SPANS), "/sources": json(LINES) });
    await act(() => read.reload());
    await vi.waitFor(() => expect(read.busy).toBe(false));
    expect(read.error).toBeNull();
    expect(body()).toBe("lines");
  });
});

describe("the facts of the device panel", () => {
  let facts: PanelFacts;
  function Probe(props: { twin: string; device: string }) {
    facts = useDeviceFacts(props.twin, props.device);
    return null;
  }

  const show = (device: string) => act(() => render(h(Probe, { twin: "store", device }), container));

  it("have the detail of a JSON problem of a failed read", checkCases([
    ["have the detail of a JSON problem of a failed read", async () => {
      serve({ "/tables/devices/rows": json({ code: "no_such_twin", title: "No such twin", detail: "the twin store does not exist" }, 404) });
      await show("r1");
      await vi.waitFor(() => expect(facts.problem).toBe("the twin store does not exist"));
    }],
    ["have the facts of the row and no problem", async () => {
      await act(() => render(null, container));
      serve({ "/tables/devices/rows": json({ columns: ["device", "vendor"], rows: [["r1", "nxos"]] }) });
      await show("r1");
      await vi.waitFor(() => expect(facts.list).not.toBeNull());
      expect(facts.problem).toBeNull();
      expect(facts.list![0]).toEqual({ fact: "vendor", value: "nxos", reason: null });
    }],
  ]));

  it("drops late device facts and clears the same device on a different snapshot", async () => {
    const row = (device: string, vendor: string) => json({ columns: ["device", "vendor"], rows: [[device, vendor]] })();
    let finish!: (response: Response) => void;
    const pending = new Promise<Response>((resolve) => { finish = resolve; });
    const fetch = vi.fn<typeof globalThis.fetch>().mockReturnValueOnce(pending).mockResolvedValueOnce(row("r2", "nxos"));
    globalThis.fetch = fetch;
    await show("r1");
    await show("r2");
    await vi.waitFor(() => expect(facts.list?.[0]?.value).toBe("nxos"));
    await act(async () => { finish(row("r1", "iosxe")); await pending; });
    expect(facts.list?.[0]?.value).toBe("nxos");
    let load!: (response: Response) => void;
    fetch.mockReturnValueOnce(new Promise((resolve) => { load = resolve; }));
    await act(() => render(h(Probe, { twin: "next", device: "r2" }), container));
    expect(facts).toEqual({ list: null, problem: null });
    load(row("r2", "iosxr"));
    await vi.waitFor(() => expect(facts.list?.[0]?.value).toBe("iosxr"));
  });

  it("do not have the problem of the read of the device before it", async () => {
    serve({ "/tables/devices/rows?device=r1": html(504), "/tables/devices/rows?device=r2": json({ columns: ["device", "vendor"], rows: [["r2", "nxos"]] }) });
    await show("r1");
    expect(facts).toEqual({ list: null, problem: null });
    await vi.waitFor(() => expect(facts.problem).toBe("HTTP 504"));
    expect(facts.list).toBeNull();
    expect(sent).toEqual(["/v1/twins/store/tables/devices/rows?device=r1&limit=1"]);
    await show("r2");
    expect(facts).toEqual({ list: null, problem: null });
    await vi.waitFor(() => expect(facts.list).not.toBeNull());
    expect(facts.problem).toBeNull();
  });
});
