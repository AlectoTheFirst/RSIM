import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { useRetention } from "../src/inventory/Collection";
import type { Write } from "../src/inventory/parts";
import { type ToastNote, dismiss, subscribe } from "../src/page/notes";

const container = { childNodes: [] } as unknown as HTMLElement;
let retention: ReturnType<typeof useRetention>;
let note: ToastNote | null;
let stop: () => void;

function Probe(props: { days: number; canWrite: boolean; write: Write }) {
  retention = useRetention(props);
  return null;
}

beforeEach(() => {
  stop = subscribe((n) => { note = n; });
});

afterEach(async () => {
  await act(() => render(null, container));
  vi.unstubAllGlobals();
  stop();
  if (note) dismiss(note.id);
});

it("saves the retention period on request and reloads the stored value", async () => {
  const fetch = vi.fn(async () => Response.json({ version: 2 }));
  vi.stubGlobal("fetch", fetch);
  const write: Write = async (send) => (await send()) === 2;
  const show = (days: number) => render(h(Probe, { days, canWrite: true, write }), container);
  await act(() => show(30));
  await act(() => retention.setText(" 7 "));
  expect(retention.changed).toBe(true);
  expect(fetch).not.toHaveBeenCalled();
  await act(() => retention.save());
  expect(fetch).toHaveBeenCalledExactlyOnceWith("/v1/inventory/collection", expect.objectContaining({
    method: "PUT", body: JSON.stringify({ history_days: 7 }),
  }));
  expect(note?.text).toBe("Snapshot retention saved");
  await act(() => show(7));
  expect(retention.text).toBe("7");
  expect(retention.changed).toBe(false);
  await act(() => retention.setText("1"));
  await act(() => retention.cancel());
  expect(retention.text).toBe("7");
  expect(fetch).toHaveBeenCalledTimes(1);
});

it("skips invalid, unchanged and read-only edits", async () => {
  const write = vi.fn(async () => true);
  await act(() => render(h(Probe, { days: 30, canWrite: true, write }), container));
  for (const text of ["", "0", "7.5", "3651", "030"]) {
    await act(() => retention.setText(text));
    await act(() => retention.save());
  }
  await act(() => render(h(Probe, { days: 30, canWrite: false, write }), container));
  await act(() => retention.setText("7"));
  await act(() => retention.save());
  expect(write).not.toHaveBeenCalled();
});

it("keeps a refused change available for correction or cancellation", async () => {
  const write = vi.fn(async () => false);
  await act(() => render(h(Probe, { days: 30, canWrite: true, write }), container));
  await act(() => retention.setText("1"));
  await act(() => retention.save());
  expect(write).toHaveBeenCalledOnce();
  expect(note).toBeNull();
  expect(retention.busy).toBe(false);
  expect(retention.changed).toBe(true);
  expect(retention.text).toBe("1");
  await act(() => retention.cancel());
  expect(retention.text).toBe("30");
});
