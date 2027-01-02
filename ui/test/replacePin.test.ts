// The button "Replace the pin" of the device panel: when it shows, the
// request of a press, the toast after it and the problem of a refusal.
import { checkCases } from "./cases";
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { replacePin } from "../src/api/client";
import type { Problem, SshPin } from "../src/inventory/model";
import { showsReplacePin, useReplacePin } from "../src/inventory/replacePin";
import { type ToastNote, dismiss, subscribe } from "../src/page/notes";

const PIN: SshPin = {
  device: "r1",
  address: "192.0.2.1",
  port: 22,
  key_type: "ssh-ed25519",
  fingerprint: "SHA256:abc",
  snapshot: "snapshot-2026-12-10-080000",
};

describe("the button Replace the pin", () => {
  it("shows for a user with the scope and a device with a pin only", () => {
    expect(showsReplacePin(true, PIN)).toBe(true);
    expect(showsReplacePin(false, PIN)).toBe(false);
    expect(showsReplacePin(true, undefined)).toBe(false);
  });
});

describe("a press of Replace the pin", () => {
  const real = globalThis.fetch;
  // A container that holds a component that renders no element.
  const container = { childNodes: [] } as unknown as HTMLElement;
  let state: { busy: boolean; press: () => Promise<void> };
  let refused: Problem[] = [];
  let shown: ToastNote | null = null;
  let unsubscribe = () => {};
  /** The method and the path of each request. */
  let sent: string[] = [];

  function Probe(props: { device: string }) {
    state = useReplacePin(props.device, (p) => refused.push(p));
    return null;
  }

  const answer = (status: number, body: unknown) => {
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      sent.push(`${init?.method ?? "GET"} ${String(input)}`);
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

  it("posts the request of the device and shows a toast", checkCases([
    ["posts the request of the device and shows a toast", async () => {
      answer(200, { device: "r 1" });
      await act(() => render(h(Probe, { device: "r 1" }), container));
      expect(state.busy).toBe(false);
      await act(() => state.press());
      expect(sent).toEqual(["POST /v1/inventory/devices/r%201/replace-pin"]);
      expect(shown?.text).toBe("pin replacement requested for r 1");
      expect(refused).toEqual([]);
      expect(state.busy).toBe(false);
    }],
    ["calls the route of the device", async () => {
      sent = [];
      answer(200, { device: "canonical-name" });
      await expect(replacePin("r2")).resolves.toBe("canonical-name");
      expect(sent).toEqual(["POST /v1/inventory/devices/r2/replace-pin"]);
    }],
  ]));

  it("gives the problem of a refusal and shows no toast", async () => {
    answer(403, { code: "forbidden", title: "Forbidden", status: 403, detail: "this route needs the scope rsim.inventory.pins" });
    await act(() => render(h(Probe, { device: "r1" }), container));
    await act(() => state.press());
    expect(sent).toEqual(["POST /v1/inventory/devices/r1/replace-pin"]);
    expect(refused.map((p) => p.detail)).toEqual(["this route needs the scope rsim.inventory.pins"]);
    expect(shown).toBeNull();
    expect(state.busy).toBe(false);
  });
});
