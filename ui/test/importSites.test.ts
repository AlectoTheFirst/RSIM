// The button "Read sites from a source" of the device panel: when it shows,
// the request of a press, the toast after it and the problem of a refusal.
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { browser, json, unavailable } from "./installedBrowser";
import { getInventory, importSites } from "../src/api/client";
import { showsImportSites, useImportSites } from "../src/inventory/importSites";
import type { Problem, ResolvedDevice } from "../src/inventory/model";
import { type ToastNote, dismiss, subscribe } from "../src/page/notes";

/** A resolved device of the vendor with the resolved value of `import_sites`. */
function device(vendor: string, value: "on" | "off"): ResolvedDevice {
  const settings = { import_sites: { value, origin: "group" } } as unknown as ResolvedDevice["settings"];
  return { name: "infrahub-01", group: "g", address: "192.0.2.40", vendor, settings };
}

describe("the button Read sites from a source", () => {
  it("shows for a user with both write and collection scopes and an Infrahub device with import_sites on only", () => {
    expect(showsImportSites(true, true, device("infrahub", "on"))).toBe(true);
    expect(showsImportSites(true, false, device("infrahub", "on"))).toBe(false);
    expect(showsImportSites(false, true, device("infrahub", "on"))).toBe(false);
    expect(showsImportSites(true, true, device("infrahub", "off"))).toBe(false);
    expect(showsImportSites(true, true, device("arista", "on"))).toBe(false);
    expect(showsImportSites(true, true, undefined)).toBe(false);
  });
});

describe("a press of Read sites from a source", () => {
  const container = { childNodes: [] } as unknown as HTMLElement;
  let state: ReturnType<typeof useImportSites>;
  let refused: Problem[];
  let shown: ToastNote | null = null;
  let unsubscribe: () => void;
  let api: ReturnType<typeof browser>;
  const queued = { queued: true, job: "1".repeat(32), request: "2".repeat(64) };

  function Probe(props: { device: string }) {
    state = useImportSites(props.device, (p) => refused.push(p));
    return null;
  }

  beforeEach(async () => {
    refused = [];
    shown = null;
    unsubscribe = subscribe((n) => { shown = n; });
    api = browser();
    await api.authenticate(["getInventory", "importSites"],
      ["rsim.inventory.read", "rsim.inventory.write", "rsim.inventory.collect"]);
    api.reply(json({ version: 12 }));
    await getInventory();
  });

  afterEach(async () => {
    await act(() => render(null, container));
    if (shown) dismiss(shown.id);
    unsubscribe();
  });

  function expectImport(name: string) {
    expect(api.calls()).toEqual([
      { operation: "getInventory", arguments: {} },
      { operation: "importSites", arguments: { name, version: 12, idempotency_key: expect.stringMatching(/^[0-9a-f]{32}$/) } },
    ]);
  }

  it("shows a toast only after the versioned import has been queued", async () => {
    api.reply(json(queued));
    await act(() => render(h(Probe, { device: "infrahub:01" }), container));
    expect(state.busy).toBe(false);
    await act(() => state.press());
    expectImport("infrahub:01");
    expect(shown?.text).toBe("site import requested for infrahub:01");
    expect(refused).toEqual([]);
    expect(state.busy).toBe(false);
  });

  it("keeps refusal details private and shows no toast", async () => {
    api.reply(json({ code: "invalid_record", detail: "the device r1 of the vendor arista has no site import" }, 422));
    await act(() => render(h(Probe, { device: "r1" }), container));
    await act(() => state.press());
    expectImport("r1");
    expect(refused).toEqual([{ title: unavailable, detail: unavailable }]);
    expect(shown).toBeNull();
    expect(state.busy).toBe(false);
  });

  it("returns the requested device for a queued receipt", async () => {
    api.reply(json(queued));
    await expect(importSites("infrahub-02")).resolves.toBe("infrahub-02");
    expectImport("infrahub-02");
  });

  it("does not announce success on a device echo or incomplete receipt", async () => {
    api.reply(json({ device: "r1" }), json({ queued: true }));
    await act(() => render(h(Probe, { device: "r1" }), container));
    await act(() => state.press());
    await act(() => state.press());
    expect(refused.map(p => p.detail)).toEqual(["Access unavailable.", "Access unavailable."]);
    expect(shown).toBeNull();
    expect(api.calls()).toHaveLength(3);
  });
});
