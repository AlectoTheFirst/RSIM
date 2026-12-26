// A failed read: the problem of an answer with no JSON problem, and the
// state of the config dialog and of the facts of the device panel after it.
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { browser, json, unavailable } from "./installedBrowser";
import { listTwins } from "../src/api/client";
import { type PanelFacts, useDeviceFacts } from "../src/topology/panelFacts";
import { type ConfigRead, useConfigRead } from "../src/whatif/configRead";
import { configBody } from "../src/whatif/sources";

let api: ReturnType<typeof browser>;
const html = (status: number) => new Response("<html>Private diagnostics</html>", {
  status, headers: { "content-type": "text/html" },
});
const container = { childNodes: [] } as unknown as HTMLElement;
beforeEach(async () => {
  api = browser();
  await api.authenticate(["listTopologies", "queryTable", "getSourceLines"],
    ["rsim.twin.query", "rsim.twin.tables", "rsim.twin.sources"]);
});
afterEach(async () => {
  await act(() => render(null, container));
});

describe("public errors for failed views", () => {
  it.each([
    ["an HTML page with no reason phrase", () => html(504), 504],
    ["a JSON body with no title or detail", () => json({ message: "upstream timeout" }, 502), 502],
    ["an arbitrary reason phrase", () => new Response("", { status: 504, statusText: "Private gateway" }), 504],
    ["a JSON error with internal details", () => json({ code: "no_such_twin", title: "No such twin", detail: "private name" }, 404), 404],
  ] as const)("keeps the HTTP status but hides %s", async (_description, response, status) => {
    api.reply(response());
    await expect(listTwins()).rejects.toMatchObject({
      status, code: "unavailable", detail: unavailable, title: unavailable, message: unavailable,
    });
    expect(api.calls()).toEqual([{ operation: "listTopologies", arguments: {} }]);
  });
});

describe("the body of the config dialog", () => {
  it("is the problem of a failed read, also with an empty problem text", () => {
    expect(configBody("HTTP 504", false, 0, 0)).toBe("problem");
    expect(configBody("", false, 0, 0)).toBe("problem");
    expect(configBody("HTTP 504", true, 6, 6)).toBe("problem");
  });

  it("is the mark of a read that runs, of a file with no line and of a search with no match, else the lines", () => {
    expect(configBody(null, true, 0, 0)).toBe("loading");
    expect(configBody(null, false, 0, 0)).toBe("no-text");
    expect(configBody(null, false, 6, 0)).toBe("no-match");
    expect(configBody(null, false, 6, 2)).toBe("lines");
  });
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

  const functions = {
    operation: "queryTable",
    arguments: { table: "functions", columns: ["provenance"], filters: { device: ["r1"] }, limit: 1000 },
  };
  const lines = { operation: "getSourceLines", arguments: { file: "r1/config@abc", lines: "1-41" } };

  it("distinguishes a failed functions read from an empty configuration", async () => {
    api.reply(html(504));
    await settle();
    expect(read.error).toBe(unavailable);
    expect(body()).toBe("problem");
    expect(read.files).toEqual([]);
    expect(api.calls()).toEqual([functions]);
  });

  it("retains the selected file but no lines when the source request fails", async () => {
    api.reply(json(SPANS), html(502));
    await settle();
    expect(read.error).toBe(unavailable);
    expect(body()).toBe("problem");
    expect(read.selectedFile).toBe("r1/config@abc");
    expect(read.lines).toEqual([]);
    expect(api.calls()).toEqual([functions, lines]);
  });

  it("shows no text for a successful answer without a text span", async () => {
    api.reply(json({ columns: ["provenance"], rows: [[["r1/routes#row:1"]]] }));
    await settle();
    expect(read.error).toBeNull();
    expect(body()).toBe("no-text");
    expect(api.calls()).toEqual([functions]);
  });

  it("shows the lines from the requested range of the first file", async () => {
    api.reply(json(SPANS), json(LINES));
    await settle();
    expect(read.error).toBeNull();
    expect(body()).toBe("lines");
    expect(read.lines).toEqual(LINES.source.lines);
    expect(read.files?.map(f => f.section)).toEqual(["config"]);
    expect(api.calls()).toEqual([functions, lines]);
  });

  it("reads again on explicit reload after a failure and then shows the lines", async () => {
    api.reply(html(504), json(SPANS), json(LINES));
    await settle();
    expect(body()).toBe("problem");
    expect(api.calls()).toEqual([functions]);
    await act(() => read.reload());
    await vi.waitFor(() => expect(read.busy).toBe(false));
    expect(read.error).toBeNull();
    expect(body()).toBe("lines");
    expect(api.calls()).toEqual([functions, functions, lines]);
  });
});

describe("the facts of the device panel", () => {
  let facts: PanelFacts;
  function Probe(props: { twin: string; device: string }) {
    facts = useDeviceFacts(props.twin, props.device);
    return null;
  }

  const show = (device: string) => act(() => render(h(Probe, { twin: "store", device }), container));
  const request = (device: string) => ({
    operation: "queryTable", arguments: { table: "devices", filters: { device: [device] }, limit: 1 },
  });

  it("moves from loading to a safe error after a failed read", async () => {
    api.reply(html(504));
    await show("r1");
    expect(facts).toEqual({ list: null, problem: null });
    await vi.waitFor(() => expect(facts.problem).toBe(unavailable));
    expect(facts.list).toBeNull();
    expect(api.calls()).toEqual([request("r1")]);
  });

  it("keeps a JSON refusal private", async () => {
    api.reply(json({ code: "no_such_twin", title: "No such twin", detail: "the twin store does not exist" }, 404));
    await show("r1");
    await vi.waitFor(() => expect(facts.problem).toBe(unavailable));
    expect(facts.list).toBeNull();
    expect(api.calls()).toEqual([request("r1")]);
  });

  it("has the facts of the row and no problem", async () => {
    api.reply(json({ columns: ["device", "vendor"], rows: [["r1", "nxos"]] }));
    await show("r1");
    await vi.waitFor(() => expect(facts.list).not.toBeNull());
    expect(facts.problem).toBeNull();
    expect(facts.list![0]).toEqual({ fact: "vendor", value: "nxos", reason: null });
    expect(api.calls()).toEqual([request("r1")]);
  });

  it("clears the previous device's error before the next row arrives", async () => {
    api.reply(html(504), json({ columns: ["device", "vendor"], rows: [["r2", "nxos"]] }));
    await show("r1");
    await vi.waitFor(() => expect(facts.problem).toBe(unavailable));
    await show("r2");
    expect(facts).toEqual({ list: null, problem: null });
    await vi.waitFor(() => expect(facts.list).not.toBeNull());
    expect(facts.problem).toBeNull();
    expect(api.calls()).toEqual([request("r1"), request("r2")]);
  });
});
