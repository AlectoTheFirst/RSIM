import { h, render } from "preact";
import { act } from "preact/test-utils";
import { useRowPages } from "../src/page/rowPages";
import { afterEach, expect, it, vi } from "vitest";
import { pickerRows } from "../src/page/Picker";
import { outsideScope } from "../src/topology/scope";
import { guestsOfNode } from "../src/topology/TopologyView";
import { readFacts } from "../src/inventory/InventoryView";
import { allRows, getConfigText, getTableDiff, tableRows } from "../src/api/client";

const a = "snapshot-2026-12-30-010000";
const b = "snapshot-2026-12-30-020000";
const expired = () => Response.json({ code: "snapshot_replaced", detail: `${a} expired` }, { status: 410 });
const page = (id: string, name: string, next_cursor: string | null, columns = ["device"]) =>
  Response.json({ twin: { id }, columns, rows: [[name]], next_cursor });
const serve = (...answers: Response[]) => {
  const paths: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    paths.push(path);
    return answers.shift();
  });
  return paths;
};
afterEach(() => { vi.unstubAllGlobals(); });

it.each([0, 1, 2])("drops the entire live read on replacement at page %i", async (n) => {
  const paths = serve(...Array.from({ length: n }, (_, i) => page(a, "old", "old" + i)), expired(),
    page(b, "last", "next"), page(b, "first", null));
  expect(await allRows("store", "devices", { sort: "-device" })).toEqual({ twin: b, columns: ["device"], rows: [["last"], ["first"]] });
  expect(paths[n + 1]).toBe(paths[0]);
  expect(paths[n + 2]).toBe(`/v1/twins/${b}/tables/devices/rows?sort=-device&limit=1000&cursor=next`);
  if (n) expect(paths[n]).toContain(`/${a}/`);
});

it("limits the operation to one new snapshot even when the response switches silently", async () => {
  const paths = serve(page(a, "old", "1"), page(b, "wrong", null), page(b, "fresh", "1"), expired());
  await expect(allRows("store", "devices")).rejects.toMatchObject({ code: "snapshot_replaced" });
  expect(paths).toHaveLength(4);
});

it("rejects a schema change or a cursor cycle", async () => {
  serve(page(a, "first", "1"), page(a, "second", null, ["name"]));
  await expect(allRows(a, "devices")).rejects.toThrow("table changed");
  serve(page(a, "first", "1"), page(a, "second", "1"));
  await expect(allRows(a, "devices")).rejects.toThrow("repeated a cursor");
});

it("keeps a pin, scenario, comparison, single page and configuration on their requested snapshot", async () => {
  const paths = serve(page(a, "first", "1"), expired(), expired(), expired(), expired(), expired());
  for (const read of [
    () => allRows(a, "devices"),
    () => allRows(a + "~outage~abc", "devices"),
    () => getTableDiff(b, "devices", a),
    () => tableRows(a, "devices", { cursor: "1" }),
    () => getConfigText(a, "sw", "config", 1),
  ]) await expect(read()).rejects.toMatchObject({ status: 410 });
  expect(paths).toHaveLength(6);
  expect(paths.every((path) => !path.includes("/store/"))).toBe(true);
});

it("cancels a late page before it can request another", async () => {
  const controller = new AbortController();
  const paths = serve(page(a, "old", "1"));
  const request = allRows("store", "devices", {}, controller.signal);
  controller.abort();
  await expect(request).rejects.toMatchObject({ name: "AbortError" });
  expect(paths).toHaveLength(1);
});


it("includes guest and inventory evidence after row 1,000", async () => {
  const signal = new AbortController().signal;
  const rows = Array.from({ length: 1000 }, (_, i) => ["host", "guest" + i, "eth0"]);
  const response = (columns: string[], rows: string[][], next_cursor: string | null) =>
    Response.json({ columns, rows, twin: { id: a }, next_cursor });
  const guest = ["device", "endpoint", "port"];
  const facts = ["device", "store_device", "collected_at"];
  const paths = serve(response(guest, rows, "next"), response(guest, [["host", "guest1000", "eth1"]], null),
    response(facts, [], null), response(facts, rows, "next"), response(facts, [["leaf", "console", "2026-12-30T00:00:00Z"]], null));
  const result = await guestsOfNode(a, "host", signal);
  expect(result).toHaveLength(1001);
  expect(result.map((g) => g.label)).toEqual(Array.from({ length: 1001 }, (_, i) => "guest" + i));
  expect(result.at(-1)).toEqual({ label: "guest1000", device: "host", port: "eth1" });
  expect((await readFacts(a, ["console"], signal)).get("console")?.collectedAt).toBe("2026-12-30T00:00:00Z");
  expect(paths.filter((p) => p.includes("cursor=next"))).toHaveLength(2);
  expect(paths.map((path) => {
    const url = new URL(path, "https://example.test");
    const q = url.searchParams;
    return [url.pathname, q.get("device"), q.get("store_device"), q.get("cursor")];
  })).toEqual([
    ["/v1/twins/" + a + "/tables/guests/rows", "host", null, null],
    ["/v1/twins/" + a + "/tables/guests/rows", "host", null, "next"],
    ["/v1/twins/" + a + "/tables/devices/rows", "console", null, null],
    ["/v1/twins/" + a + "/tables/devices/rows", null, "console", null],
    ["/v1/twins/" + a + "/tables/devices/rows", null, "console", "next"],
  ]);
});

it("continues after an earlier match through server page limits without resetting the search", async () => {
  const paths = serve(page(a, "edge-a", "one"), page(a, "edge-b", "two"), page(a, "edge-c", null));
  const reader = pickerRows("store", "devices", { "device.prefix": "edge", limit: "50" }, new AbortController().signal);
  const { value: result, done } = await reader.next();
  if (done) throw new Error("Missing matches");
  expect((await reader.next()).done).toBe(true);
  expect(result.rows).toEqual([["edge-a"], ["edge-b"], ["edge-c"]]);
  expect(paths.every(p => p.includes("device.prefix=edge&limit=50"))).toBe(true);
  expect(paths[2]).toContain("cursor=two");
});

it("scopes whole external cards and every associated link at the 300-peer boundary", () => {
  const rows = Array.from({ length: 301 }, (_, i) => ({ device: "r1", neighbour: "peer" + i, port: null, remotePort: null }));
  rows.push({ ...rows[300]!, device: "r2" });
  const a = outsideScope(rows, 0), b = outsideScope(rows, 1);
  expect(a.links).toHaveLength(300);
  expect(b.links).toEqual(rows.slice(300));
  expect([...a.links, ...b.links]).toEqual(rows);
  expect(b.total).toBe(301);
  expect(outsideScope(rows.slice(0, 300), 1).page).toBe(0);
});

it("discards a late response after navigation and coalesces repeated loads", async () => {
  const root = { childNodes: [] } as unknown as HTMLElement;
  let shown!: ReturnType<typeof useRowPages>;
  function Probe({ twin }: { twin: string }) {
    shown = useRowPages(twin, "devices", { limit: "1" });
    return null;
  }
  let finish!: (response: Response) => void;
  const late = new Promise<Response>(resolve => { finish = resolve; });
  const send = vi.fn().mockResolvedValueOnce(page(a, "old", "next")).mockReturnValueOnce(late)
    .mockResolvedValueOnce(page(b, "new", null));
  vi.stubGlobal("fetch", send);
  try {
    await act(() => render(h(Probe, { twin: a }), root));
    await vi.waitFor(() => expect(shown.more).toBe(true));
    await act(() => { shown.load(); shown.load(); });
    expect(send.mock.calls).toHaveLength(2);
    await act(() => render(h(Probe, { twin: b }), root));
    await vi.waitFor(() => expect(shown.rows).toEqual([["new"]]));
    await act(async () => { finish(page(a, "stale", "further")); await late; });
    expect(send.mock.calls[1]![1].signal.aborted).toBe(true);
    expect(send.mock.calls).toHaveLength(3);
    expect(shown.rows).toEqual([["new"]]);
  } finally {
    await act(() => render(null, root));
  }
});
