import { inBrowser } from "./browser";
import { expect, it } from "vitest";
import { impactKey, sessionForStore, sessionOf } from "../src/whatif/model";

it("keeps the same report through two refreshes and isolates rebases, edits and suites", async () => {
  const base = "snapshot-2026-01-01-120000";
  const next = "snapshot-2026-01-01-120100";
  const session = sessionOf({
    rsim_json: 1, kind: "scenario", scenario: "outage", revision: "r1", base, base_state: "current",
    twin: { id: base + "~outage~abc", base, snapshot: null, layers: [] },
    layers: [{ layer: 1, title: "test", enabled: true, edits: ["link-down edge:eth1"], author: "test", etag: "r1" }],
    revisions: [],
  });
  const previous = sessionForStore(session, { held: next, previous: base });
  const stale = sessionForStore(previous, { held: "snapshot-2026-01-01-120200", previous: next });
  const key = impactKey(session, []);
  expect(key).toBeTruthy();
  expect(impactKey(previous, [])).toBe(key);
  expect(impactKey(stale, [])).toBe(key);
  expect(impactKey(stale, ["checks"])).not.toBe(key);
  expect(impactKey(null, [])).toBeNull();
  for (const edit of [{ base: next }, { revision: "r2" }, { scenario: "clone" }, { layers: [] }]) {
    expect(impactKey(sessionOf({ ...session.scenario, ...edit }), [])).not.toBe(key);
  }
  const held = "snapshot-2026-01-01-120200";
  const rebased = sessionOf({
    ...session.scenario, revision: "r2", base: held,
    twin: { ...session.scenario.twin, base: held, id: held + "~outage~def" },
  });
  await inBrowser(async (page) => {
    const reads: string[] = [], writes: string[] = [];
    await page.route("**/v1/**", (r) => {
      const request = r.request();
      const url = new URL(request.url());
      if (request.method() !== "GET") writes.push(request.method() + " " + url.pathname);
      if (url.pathname === "/v1/suites") return r.fulfill({ json: { suites: [] } });
      if (!url.pathname.endsWith("/impact")) return r.fulfill({ json: { scenarios: [] } });
      reads.push(url.pathname + url.search);
      const old = url.searchParams.get("against") === base;
      const { twin, base: id } = (old ? session : rebased).scenario;
      return r.fulfill({ json: {
        rsim_json: 1, kind: "impact", topology: "store", twin, against: { id, base: id, snapshot: null, layers: [] }, suites: [],
        confirmed: {
          routes: [{
            change: "changed", device: "core1", vrf: "default", prefix: old ? "10.20.0.0/24" : "10.30.0.0/24",
            function: "core1/fib/default", before: { kind: "ospf", next_hops: ["10.0.0.1"], unknown: null },
            after: { kind: "ospf", next_hops: ["10.0.0.2"], unknown: null },
          }],
          routes_total: 1, sessions: [], convergence: [], assertions: [], symmetry: [],
        }, uncertain: [], unchanged: { compared: ["routes"], devices: [], vrfs: [] },
      } });
    });
    const mount = (s: typeof session, current: string) => page.evaluate(([state, id]) => window.fixtures.impact(state, id), [s, current] as const);
    const run = page.getByRole("button", { name: "Run impact" });
    const prefix = page.getByText("10.20.0.0/24", { exact: true });
    await mount(session, base);
    await prefix.waitFor();
    expect(await run.isEnabled()).toBe(true);
    const check = page.getByLabel("Toggle layer 1");
    expect(await check.isChecked()).toBe(true);
    expect(await check.evaluate((el) => [...el.attributes].filter((a) => a.name.startsWith("data-")).map((a) => a.name))).toEqual([]);
    await prefix.click();
    const actions = page.getByRole("button", { name: /^(Trace prefix|Topology|FIB table)$/ });
    expect(await actions.allInnerTexts()).toEqual(["Trace prefix", "Topology", "FIB table"]);
    await mount(previous!, next);
    await prefix.first().waitFor();
    await mount(stale!, held);
    await page.getByText("Last impact for " + base + " (r1). Read-only. Rebase to run again.").waitFor();
    expect(await run.isDisabled()).toBe(true);
    await run.evaluate((button) => (button as HTMLButtonElement).click());
    await prefix.click();
    await page.getByLabel("Route change").waitFor();
    expect(await actions.count()).toBe(0);
    expect(await page.getByRole("button", { name: "Rebase to latest" }).isEnabled()).toBe(true);
    const first = "/v1/twins/" + session.scenario.twin.id + "/impact?against=" + base;
    expect(reads).toEqual([first]);
    await mount(rebased, held);
    await page.getByText("10.30.0.0/24", { exact: true }).waitFor();
    expect(await run.isEnabled()).toBe(true);
    expect(await prefix.count()).toBe(0);
    expect(reads).toEqual([first, "/v1/twins/" + rebased.scenario.twin.id + "/impact?against=" + held]);
    expect(writes).toEqual([]);
  });
}, 30_000);
