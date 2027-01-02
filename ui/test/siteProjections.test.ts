import { afterEach, expect, it, vi } from "vitest";
import { mapSites, resolveScope, sitePages, type ScopeApi } from "../src/topology/scope";
import { siteLabel } from "../src/inventory/model";
import { traceSites } from "../src/ladder/sites";

const version = "0";
const twin = "snapshot-2026-12-30-010000";
const site = { name: "branch", country: "Poland", metro: "Warsaw", source: "manual" };
const signal = new AbortController().signal;
afterEach(() => vi.unstubAllGlobals());

it.each([0, 1, 299, 300, 301])("reads only selected site assignments for %i members", async (n) => {
  const members = Array.from({ length: n }, (_, i) => ({ name: "lab-" + i, site: "lab" }));
  const names = n ? ["branch", "lab"] : ["branch"];
  const calls: string[] = [];
  const bytes: number[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    const url = new URL(path, "https://example.test");
    calls.push(path);
    const page = url.pathname.endsWith("/site-names")
      ? { version, names, sites: [site], more: false }
      : { version, total: n, devices: n <= 300 ? members : [] };
    const response = Response.json(page);
    bytes.push((await response.clone().arrayBuffer()).byteLength);
    return response;
  });
  expect(await mapSites(null, false, true, signal)).toBeNull();
  expect(await mapSites("lab", true, false, signal)).toBeNull();
  const picker = await sitePages("", signal).next();
  expect(calls).toEqual(["/v1/inventory/site-names?q=&offset=0"]);
  expect(picker.value?.names).toEqual(names);
  expect(picker.value?.records.has("lab")).toBe(false);
  expect(siteLabel(picker.value!.records.get("branch")!)).toBe("branch - Warsaw, Poland");
  const selected = await mapSites("lab", false, true, signal);
  expect(selected?.devices).toEqual(n <= 300 ? members : []);
  expect(selected?.total).toBe(n);
  const api = {
    devicesWhere: async (_col: string, values: string[]) => ({ devices: values, total: values.length }),
    topology: async ({ device }: { device: string }) => ({ nodes: device.split(",").map((id) => ({ id, kind: "device" })) }),
  } as unknown as ScopeApi;
  const scope = await resolveScope({ kind: "site", site: "lab" }, api, selected!.devices, null, true, selected?.total);
  expect(scope.state).toBe(n > 300 ? "too-many" : n ? "draw" : "none");
  if (scope.state === "too-many") expect(scope.count).toBe(n);
  expect(calls).toEqual(["/v1/inventory/site-names?q=&offset=0", "/v1/inventory/site-members?site=lab"]);
  expect(bytes[0]).toBeLessThan(200);
  expect(bytes[1]).toBeLessThan(n > 300 ? 64 : 64 + n * 32);
});

it("rejects a later page from another version and aborts a pending selector", async () => {
  const calls: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    calls.push(path);
    return Response.json({ version: String(calls.length), names: ["lab"], sites: [], more: true });
  });
  const pages = sitePages("l", signal);
  await pages.next();
  await expect(pages.next()).rejects.toThrow("Inventory changed");
  expect(calls[1]).toContain("offset=1&version=1");
  const pending = new AbortController();
  const read = mapSites("lab", false, true, pending.signal);
  pending.abort();
  await expect(read).rejects.toMatchObject({ name: "AbortError" });
});

it("uses direct labels first and resolves only missing names on the pinned twin", async () => {
  const calls: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    calls.push(path);
    if (path.includes("/tables/")) {
      return Response.json({ twin: { id: twin }, columns: ["device", "store_device"], rows: [["ap", "store-ap"]] });
    }
    const name = calls.length === 1 ? "core" : "store-ap";
    return Response.json({ version, total: 1, devices: [{ name, site: name === "core" ? "lab" : "branch" }] });
  });
  const labels = await traceSites(twin, ["core", "ap", "core", "missing"], signal);
  expect([...labels]).toEqual([["core", "lab"], ["ap", "branch"]]);
  expect(calls).toEqual([
    "/v1/inventory/device-sites?device=core&device=ap&device=missing",
    `/v1/twins/${twin}/tables/devices/rows?device=ap%2Cmissing&columns=device%2Cstore_device&limit=2`,
    "/v1/inventory/device-sites?device=store-ap&version=0",
  ]);
});

it("does not mix two twins or inventory versions", async () => {
  const fetch = vi.fn()
    .mockResolvedValueOnce(Response.json({ version, devices: [] }))
    .mockResolvedValueOnce(Response.json({ twin: { id: "another" } }))
    .mockResolvedValueOnce(Response.json({ version, devices: [] }))
    .mockResolvedValueOnce(Response.json({ version: "1", devices: [] }));
  vi.stubGlobal("fetch", fetch);
  await expect(traceSites(twin, ["ap"], signal)).rejects.toMatchObject({ code: "snapshot_replaced" });
  await expect(traceSites(twin, Array.from({ length: 65 }, (_, i) => "d" + i), signal)).rejects.toThrow("Inventory changed");
});
