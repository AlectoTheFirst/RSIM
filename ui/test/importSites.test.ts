// The button "Read sites from a source" of the device panel: when it shows,
// the request of a press, the toast after it and the problem of a refusal.
import { checkCases } from "./cases";
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { importSites } from "../src/api/client";
import { showsImportSites, useImportSites } from "../src/inventory/importSites";
import type { Problem, ResolvedDevice } from "../src/inventory/model";
import { type ToastNote, dismiss, subscribe } from "../src/page/notes";

/** A resolved device of the vendor with the resolved value of `import_sites`. */
function device(vendor: string, value: "on" | "off"): ResolvedDevice {
  const settings = { import_sites: { value, origin: "group" } } as unknown as ResolvedDevice["settings"];
  return { name: "infrahub-01", group: "g", address: "192.0.2.40", vendor, settings };
}

describe("the button Read sites from a source", () => {
  it("shows for a user with the write scope and an Infrahub device with import_sites on only", () => {
    expect(showsImportSites(true, device("infrahub", "on"))).toBe(true);
    expect(showsImportSites(false, device("infrahub", "on"))).toBe(false);
    expect(showsImportSites(true, device("infrahub", "off"))).toBe(false);
    expect(showsImportSites(true, device("arista", "on"))).toBe(false);
    expect(showsImportSites(true, undefined)).toBe(false);
  });
});

describe("a press of Read sites from a source", () => {
  const real = globalThis.fetch;
  // A container that holds a component that renders no element.
  const container = { childNodes: [] } as unknown as HTMLElement;
  let state: { busy: boolean; press: () => Promise<void> };
  let refused: Problem[] = [];
  let shown: ToastNote | null = null;
  let unsubscribe = () => {};
  /** The method, the path and the body of each request. */
  let sent: { request: string; body: unknown }[] = [];

  function Probe(props: { device: string }) {
    state = useImportSites(props.device, (p) => refused.push(p));
    return null;
  }

  const answer = (status: number, body: unknown) => {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      sent.push({ request: `${init?.method ?? "GET"} ${String(input)}`, body: init?.body });
      const type = status === 200 ? "application/json" : "application/problem+json";
      return new Response(JSON.stringify(body), { status, headers: { "content-type": type } });
    }) as typeof fetch;
  };

  beforeEach(() => {
    refused = [];
    sent = [];
    unsubscribe = subscribe((n) => {
      shown = n;
    });
  });

  afterEach(async () => {
    await act(() => render(null, container));
    if (shown) dismiss(shown.id);
    unsubscribe();
    globalThis.fetch = real;
  });

  it("posts the request of the device with no body and shows a toast", checkCases([
    ["posts the request of the device with no body and shows a toast", async () => {
      answer(200, { device: "infrahub 01" });
      await act(() => render(h(Probe, { device: "infrahub 01" }), container));
      expect(state.busy).toBe(false);
      await act(() => state.press());
      expect(sent).toEqual([{ request: "POST /v1/inventory/devices/infrahub%2001/import-sites", body: undefined }]);
      expect(shown?.text).toBe("site import requested for infrahub 01");
      expect(refused).toEqual([]);
      expect(state.busy).toBe(false);
    }],
    ["calls the route of the device", async () => {
      sent = [];
      answer(200, { device: "canonical-name" });
      await expect(importSites("infrahub-02")).resolves.toBe("canonical-name");
      expect(sent).toEqual([{ request: "POST /v1/inventory/devices/infrahub-02/import-sites", body: undefined }]);
    }],
  ]));

  it("gives the problem of a refusal and shows no toast", async () => {
    answer(422, { code: "invalid_record", title: "Invalid record", status: 422, detail: "the device r1 of the vendor arista has no site import" });
    await act(() => render(h(Probe, { device: "r1" }), container));
    await act(() => state.press());
    expect(sent).toEqual([{ request: "POST /v1/inventory/devices/r1/import-sites", body: undefined }]);
    expect(refused.map((p) => p.detail)).toEqual(["the device r1 of the vendor arista has no site import"]);
    expect(shown).toBeNull();
    expect(state.busy).toBe(false);
  });
});
