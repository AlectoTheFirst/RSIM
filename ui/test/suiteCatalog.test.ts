import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, expect, it, vi } from "vitest";
import { getImpact } from "../src/api/client";
import { type SuiteSelection, useSuiteCatalog } from "../src/whatif/suites";

const container = { childNodes: [] } as unknown as HTMLElement;
let current: ReturnType<typeof useSuiteCatalog>;
function Probe({ selection }: { selection: SuiteSelection }) {
  current = useSuiteCatalog(selection);
  return null;
}
const show = (selection: SuiteSelection) => act(() => render(h(Probe, { selection }), container));
afterEach(async () => {
  await act(() => render(null, container));
  vi.unstubAllGlobals();
});

it("keeps the previous selection on failure and sends exactly that selection after retry", async () => {
  const calls: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    calls.push(path);
    if (calls.length === 1) return Response.json({ detail: "Read failed" }, { status: 503 });
    return Response.json({ suites: [{ suite: "core" }, { suite: "wan" }] });
  });
  await show(["core"]);
  expect(current.ready).toBe(false);
  await vi.waitFor(() => expect(current.problem).toBe("Read failed"));
  expect(current.names).toEqual(["core"]);
  await act(() => current.retry());
  await vi.waitFor(() => expect(current.ready).toBe(true));
  await getImpact("scenario", { against: "base", suites: current.request });
  expect(calls.at(-1)).toMatch(/against=base&suite=core$/);
  await show(["retired"]);
  expect(current.ready).toBe(false);
  expect(current.missing).toEqual(["retired"]);
  await show([]);
  expect(current.ready).toBe(false);
  await show("all");
  expect(current.ready).toBe(true);
  await getImpact("scenario", { against: "base", suites: current.request });
  expect(calls.at(-1)).toMatch(/impact\?against=base$/);
});

it("keeps an empty catalogue distinct from loading and cancels an obsolete selection", async () => {
  vi.stubGlobal("fetch", async () => Response.json({ suites: [] }));
  await show([]);
  await vi.waitFor(() => expect(current.catalog).toEqual([]));
  expect(current.ready).toBe(false);
  expect(current.problem).toBeNull();
  const controller = new AbortController();
  const response = getImpact("scenario", { suites: ["core"], signal: controller.signal });
  controller.abort();
  await expect(response).rejects.toMatchObject({ name: "AbortError" });
});

it("never translates an invalid explicit selection to all suites", async () => {
  const send = vi.fn();
  vi.stubGlobal("fetch", send);
  for (const suites of [[], [""], ["a,b"]]) {
    await expect(getImpact("scenario", { suites })).rejects.toThrow("Select the suites");
  }
  expect(send).not.toHaveBeenCalled();
});
