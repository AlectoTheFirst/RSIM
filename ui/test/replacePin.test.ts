// The button "Replace the pin" of the device panel: when it shows, the
// request of a press, the toast after it and the problem of a refusal.
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { access } from "../src/api/access";
import { browser, json, subject } from "./installedBrowser";
import { getInventory, getSshPins, replacePin } from "../src/api/client";
import type { Problem, SshPin } from "../src/inventory/model";
import { showsReplacePin, useReplacePin } from "../src/inventory/replacePin";
import { type ToastNote, dismiss, subscribe } from "../src/page/notes";

// Simulate the independent approval device. The client must still prepare
// and submit exactly the same request through the installed API.
vi.mock("../src/api/access", () => ({ access: vi.fn(), signIn: vi.fn(), signOut: vi.fn(), setUp: vi.fn() }));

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
  const container = { childNodes: [] } as unknown as HTMLElement;
  const row = { device: "a".repeat(32), name: "r:1", endpoint: "b".repeat(64), fingerprint: "c".repeat(64), revision: 3 };
  const proposal = {
    device: row.device, endpoint: row.endpoint, previous: row.fingerprint, previous_policy: "1".repeat(64),
    fingerprint: "2".repeat(64), policy: "3".repeat(64), history: "4".repeat(64), approver: "5".repeat(32),
    staged: "6".repeat(64), target: "7".repeat(64),
  };
  const reviewed = JSON.stringify({ ...proposal, name: row.name, inventory_version: 12 });
  const challenge = { target: "8".repeat(64) };
  const queued = { queued: true, job: "9".repeat(32), request: "d".repeat(64) };
  const receipt = { operation: "confirm_pin", job: queued.job, request: queued.request, target: proposal.target };
  let api: ReturnType<typeof browser>;
  let current: SshPin;
  let state: ReturnType<typeof useReplacePin>;
  let refused: Problem[];
  let shown: ToastNote | null = null;
  let unsubscribe: () => void;

  function Probe() {
    state = useReplacePin(row.name, (p) => refused.push(p), current);
    return null;
  }

  beforeEach(async () => {
    refused = [];
    shown = null;
    unsubscribe = subscribe((n) => { shown = n; });
    api = browser();
    await api.authenticate(["getInventory", "listSshPins", "prepareApproval", "replacePin"],
      ["rsim.admin", "rsim.inventory.read", "rsim.inventory.pins", "rsim.inventory.write"]);
    api.reply(json({ version: 12 }), json({ pins: [row], next_offset: null }));
    await getInventory();
    current = (await getSshPins())[0]!;
    expect(current).toMatchObject({ device: row.name, fingerprint: row.fingerprint });
  });

  afterEach(async () => {
    await act(() => render(null, container));
    if (shown) dismiss(shown.id);
    unsubscribe();
    vi.clearAllMocks();
  });

  function expectApproved() {
    const calls = api.calls().slice(2);
    expect(calls).toHaveLength(2);
    expect(calls[0]).toEqual({ operation: "prepareApproval", arguments: { request: calls[1] } });
    expect(access).toHaveBeenCalledExactlyOnceWith({ operation: "approve", target: challenge.target });
    expect(calls[1]).toEqual({
      operation: "replacePin",
      arguments: { ...proposal, name: row.name, version: 12, idempotency_key: expect.stringMatching(/^[0-9a-f]{32}$/) },
    });
  }

  it("submits one reviewed change and displays the receipt for the second administrator", async () => {
    api.reply(json(challenge), json(queued));
    await act(() => render(h(Probe, {}), container));
    expect(state.busy).toBe(false);
    await act(() => state.press(reviewed));
    expect(JSON.parse(state.receipt)).toEqual(receipt);
    await act(() => state.press(reviewed));
    expectApproved();
    expect(shown?.text).toBe("pin replacement requested for r:1");
    expect(refused).toEqual([]);
    expect(state.busy).toBe(false);
  });

  it("shows a safe refusal without a toast or confirmation receipt", async () => {
    api.reply(json(challenge), json({ code: "forbidden", detail: "this route needs the scope rsim.inventory.pins" }, 403));
    await act(() => render(h(Probe, {}), container));
    await act(() => state.press(reviewed));
    expectApproved();
    expect(refused.map(p => p.detail)).toEqual(["Access unavailable."]);
    expect(shown).toBeNull();
    expect(state.receipt).toBe("");
    expect(state.busy).toBe(false);
  });

  it("refuses a name alone and self approval, then returns a receipt for the staged pin", async () => {
    await expect(replacePin(row.name)).rejects.toMatchObject({ status: 403 });
    const self = JSON.stringify({ ...JSON.parse(reviewed), approver: subject });
    await expect(replacePin(row.name, current, self)).rejects.toMatchObject({ status: 400 });
    expect(api.calls()).toHaveLength(2);
    expect(access).not.toHaveBeenCalled();
    api.reply(json(challenge), json(queued));
    await expect(replacePin(row.name, current, reviewed)).resolves.toEqual(receipt);
    expectApproved();
  });
});
