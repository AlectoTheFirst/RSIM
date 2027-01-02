// The hooks of the entry point list, rendered with Preact into a stub
// container: the request count of the button Select entry point, and the
// rows of the list by twin.
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { EntryOption } from "../src/page/pick";

type Rows = { columns: string[]; rows: unknown[][]; next_cursor?: string | null };
const pending: { twin: string; table: string; params: Record<string, string>; resolve: (t: Rows) => void }[] = [];

function serve(input: string): Promise<Response> {
  const { pathname, searchParams } = new URL(input, "https://example.test");
  const parts = pathname.split("/");
  return new Promise<Response>((resolve) => pending.push({
    twin: parts[3]!,
    table: parts[5]!,
    params: Object.fromEntries(searchParams),
    resolve: rows => resolve(Response.json({ ...rows, twin: { id: parts[3] } })),
  }));
}

const { useAsk, useEntryList, useEndpoints } = await import("../src/page/Picker");

// The answers that resolved reach their handlers.
const settled = () => vi.advanceTimersByTimeAsync(0);

// A container that holds a component that renders no element.
const root = () => ({ childNodes: [] }) as unknown as HTMLElement;

let container: HTMLElement;

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("fetch", serve);
  pending.length = 0;
  container = root();
});

afterEach(async () => {
  await act(() => render(null, container));
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("request count of Select entry point", () => {
  function Ask(props: { count: number; onAsk: () => void }) {
    useAsk(props.count, props.onAsk);
    return null;
  }

  it("is a request each time it changes after the mount, and once for each change", async () => {
    const onAsk = vi.fn();
    await act(() => render(h(Ask, { count: 3, onAsk }), container));
    expect(onAsk).not.toHaveBeenCalled();
    await act(() => render(h(Ask, { count: 4, onAsk }), container));
    expect(onAsk).toHaveBeenCalledTimes(1);
    await act(() => render(h(Ask, { count: 4, onAsk }), container));
    expect(onAsk).toHaveBeenCalledTimes(1);
    await act(() => render(h(Ask, { count: 5, onAsk }), container));
    expect(onAsk).toHaveBeenCalledTimes(2);
  });

  it("is not a request when the bar mounts again with the same count", async () => {
    const onAsk = vi.fn();
    await act(() => render(h(Ask, { count: 3, onAsk }), container));
    expect(onAsk).not.toHaveBeenCalled();
    await act(() => render(h(Ask, { count: 4, onAsk }), container));
    await act(() => render(null, container));
    await act(() => render(h(Ask, { count: 4, onAsk }), container));
    expect(onAsk).toHaveBeenCalledTimes(1);
  });
});

describe("rows of the entry point list", () => {
  let shown: EntryOption[] = [];
  function Entries(props: { twin: string; value: string }) {
    shown = useEntryList(props.twin, props.value, true, null, 1).list;
    return null;
  }

  async function answer(twin: string, rows: Rows) {
    await act(() => {
      vi.advanceTimersByTime(200);
    });
    const reqs = pending.filter((r) => r.twin === twin);
    expect(reqs.length).toBeGreaterThan(0);
    await act(async () => {
      for (const r of reqs) r.resolve(rows);
      await settled();
    });
  }

  it("are the devices of the shown twin, not those of the twin before it", async () => {
    await act(() => render(h(Entries, { twin: "a", value: "" }), container));
    await answer("a", { columns: ["device"], rows: [["ra1"], ["ra2"]] });
    expect(shown.map((o) => o.name)).toEqual(["ra1", "ra2"]);

    await act(() => render(h(Entries, { twin: "b", value: "" }), container));
    expect(shown).toEqual([]);
    await answer("b", { columns: ["device"], rows: [["rb1"]] });
    expect(shown.map((o) => o.name)).toEqual(["rb1"]);
  });

  it("are the entry interfaces of both forms of the device of the text", async () => {
    await act(() => render(h(Entries, { twin: "a", value: "sw1/" }), container));
    await act(() => {
      vi.advanceTimersByTime(200);
    });
    expect(pending.map((r) => r.params["function.prefix"])).toEqual(["sw1/in/", "sw1/host/"]);
    await act(async () => {
      pending[0]!.resolve({ columns: ["function"], rows: [["sw1/in/vlan10"]] });
      pending[1]!.resolve({ columns: ["function"], rows: [["sw1/host/port/1"], ["sw1/host/port/2"]] });
      await settled();
    });
    expect(shown.map((o) => o.value)).toEqual(["sw1/port/1", "sw1/port/2", "sw1/vlan10"]);
  });
});

it("continues twenty pages without rereading prefixes or enriching duplicate hosts", async () => {
  let names: string[] = [];
  let more = false;
  function Probe({ pages }: { pages: number }) {
    const out = useEndpoints("snapshot", "host", true, pages);
    names = out.list.map((s) => s.name);
    more = out.more;
    return null;
  }
  let transferred = 0;
  let hosts = 0;
  for (let i = 0; i < 20; i++) {
    await act(() => render(h(Probe, { pages: i + 1 }), container));
    await act(() => { vi.advanceTimersByTime(200); });
    expect(pending.length).toBe(i ? 1 : 2);
    if (i === 0) expect(pending.map(({ table, params }) => [table, params])).toEqual([
      ["endpoints", { "endpoint.prefix": "host", limit: "50" }],
      ["endpoints", { "addresses.prefix": "host", limit: "50" }],
    ]);
    const rows = Array.from({ length: 50 }, (_, j) => ["host" + (i * 50 + j), ["192.0.2.1"]]);
    await act(async () => {
      for (const request of pending.splice(0)) {
        const byName = !!request.params["endpoint.prefix"];
        expect(request.params["limit"]).toBe("50");
        expect(request.params["cursor"]).toBe(i ? "p" + i : undefined);
        request.resolve({ columns: ["endpoint", "addresses"], rows, next_cursor: byName && i < 19 ? "p" + (i + 1) : null });
        transferred += rows.length;
      }
      await settled();
    });
    expect(pending).toHaveLength(1);
    const attachments = pending.shift()!;
    expect(attachments.table).toBe("attachments");
    hosts += attachments.params["host"]!.split(",").length;
    expect(attachments.params["host"]!.split(",")).toEqual(Array.from({ length: 50 }, (_, j) => "host" + (50 * i + j)).sort());
    await act(async () => {
      attachments.resolve({ columns: ["host", "device", "interface"], rows: [] });
      await settled();
    });
    expect(names).toHaveLength((i + 1) * 50);
    expect(more).toBe(i < 19);
  }
  expect(transferred).toBe(1050);
  expect(hosts).toBe(1000);
  expect(new Set(names).size).toBe(1000);
});

it("drops a pending cursor on an input, twin or permission change", async () => {
  let names: string[] = [];
  function Probe(p: { twin: string; input: string; pages: number }) {
    names = useEntryList(p.twin, p.input, true, null, p.pages).list.map((o) => o.name);
    return null;
  }
  const show = async (twin: string, input: string, pages: number, key: string) => {
    await act(() => render(h(Probe, { twin, input, pages, key }), container));
    await act(() => { vi.advanceTimersByTime(200); });
    return pending.shift()!;
  };
  for (const [twin, input, key] of [["b", "", "all"], ["a", "new", "all"], ["a", "", "limited"]] as const) {
    const first = await show("a", "", 1, "all");
    await act(async () => {
      first.resolve({ columns: ["device"], rows: Array.from({ length: 50 }, (_, i) => ["old" + i]), next_cursor: "old-page" });
      await settled();
    });
    const late = await show("a", "", 2, "all");
    expect(late.params["cursor"]).toBe("old-page");
    const fresh = await show(twin, input, 1, key);
    expect(names).toEqual([]);
    await act(async () => {
      fresh.resolve({ columns: ["device"], rows: [["new"]] });
      late.resolve({ columns: ["device"], rows: [["obsolete"]] });
      await settled();
    });
    expect(names).toEqual(["new"]);
    await act(() => render(null, container));
  }
});
