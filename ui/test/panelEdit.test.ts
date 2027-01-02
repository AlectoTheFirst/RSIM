// The write of a layer from the device panel: the refusal of the server
// reaches the layer editor, and the editor closes only after a write.
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { EditIn, ScenarioOut } from "../src/whatif/model";

vi.mock("../src/api/client", async (original) => ({
  ...(await original<typeof import("../src/api/client")>()),
  createDraft: vi.fn(),
}));

const { ApiProblem, createDraft } = await import("../src/api/client");
const { dismiss, subscribe, toast, toastProblem } = await import("../src/page/notes");
const { usePanelEdit } = await import("../src/topology/panelEdit");
const { addLayerNoted } = await import("../src/whatif/ops");
type ToastNote = import("../src/page/notes").ToastNote;
type PanelEditState = import("../src/topology/panelEdit").PanelEditState;

const REFUSAL = new ApiProblem(409, "layer_conflict", "layer 1 is refused", "Layer conflict");

const DRAFT: ScenarioOut = {
  rsim_json: 1,
  kind: "scenario",
  scenario: "draft-1",
  origin: "draft",
  base: "snapshot-2026-12-04-070000",
  revision: "r1",
  twin: { id: "snapshot-2026-12-04-070000~draft-1~abc123", base: "snapshot-2026-12-04-070000", snapshot: "2026-12-04T07:00:00Z", layers: [] },
  layers: [],
  revisions: [],
  previews: [],
};

const EDITS: EditIn[] = [{ kind: "state", text: "link-down r1:eth0" }];
const LAYER = { title: null, enabled: true, edits: EDITS };

describe("the note of an action", () => {
  it("is a problem for a refused action only", () => {
    expect(toast("layer 1 added").problem).toBe(false);
    const refused = toastProblem("layer 1 is refused");
    expect(refused.problem).toBe(true);
    dismiss(refused.id);
  });
});

describe("the write of a layer with its note", () => {
  let notes: (ToastNote | null)[] = [];
  let stop: (() => void) | null = null;

  beforeEach(() => {
    notes = [];
    stop = subscribe((n) => notes.push(n));
    notes.length = 0;
  });

  afterEach(() => {
    stop?.();
    vi.mocked(createDraft).mockReset();
  });

  it("rejects with the problem of a refused write, and shows no note and gives no session", async () => {
    vi.mocked(createDraft).mockRejectedValue(REFUSAL);
    const apply = vi.fn();
    await expect(addLayerNoted(null, false, null, LAYER, apply)).rejects.toBe(REFUSAL);
    expect(apply).not.toHaveBeenCalled();
    expect(notes).toEqual([]);
  });

  it("gives the session of the new draft and shows its note after a write", async () => {
    vi.mocked(createDraft).mockResolvedValue(DRAFT);
    const apply = vi.fn();
    await addLayerNoted(null, false, null, LAYER, apply);
    expect(vi.mocked(createDraft).mock.calls).toEqual([[{
      base: null, layer: { title: null, enabled: true, edits: [{ kind: "state", text: "link-down r1:eth0" }] },
    }]]);
    expect(vi.mocked(createDraft).mock.invocationCallOrder[0]).toBeLessThan(apply.mock.invocationCallOrder[0]!);
    expect(apply).toHaveBeenCalledWith({ kind: "draft", scenario: DRAFT });
    expect(notes.at(-1)).toMatchObject({ text: "draft draft-1 created", problem: false });
    dismiss(notes.at(-1)!.id);
  });
});

describe("the layer editor of the device panel", () => {
  // A container that holds a component that renders no element.
  const container = { childNodes: [] } as unknown as HTMLElement;
  let state: PanelEditState;

  function Probe(props: { write: (title: string | null, edits: EditIn[]) => Promise<void>; id: string }) {
    state = usePanelEdit(props.write, props.id);
    return null;
  }

  const CONFIG_EDIT = { kind: "merge-snippet" as const, iface: "", section: "config", text: "interface Loopback9\n ip address 192.0.2.9 255.255.255.255" };

  afterEach(async () => {
    await act(() => render(null, container));
  });

  it("stays open with its config text after a refused write, and gives the reason of the refusal", async () => {
    const write = vi.fn().mockRejectedValue(REFUSAL);
    await act(() => render(h(Probe, { write, id: "device:r1" }), container));
    const text = CONFIG_EDIT.text.replace("192.0.2.9", "192.0.2.99");
    const edit = { kind: "merge-snippet" as const, device: "r1", section: "config", text };
    await act(() => state.open({ ...CONFIG_EDIT, text }));
    let reason: string | null = null;
    await act(async () => {
      reason = await state.run(null, [edit]);
    });
    expect(reason).toBe("layer 1 is refused");
    expect(write.mock.calls).toEqual([[null, [edit]]]);
    expect(state.edit).toMatchObject({ ...CONFIG_EDIT, text });
    expect(state.busy).toBe(false);
  });

  it("closes after a write", async () => {
    const write = vi.fn().mockResolvedValue(undefined);
    await act(() => render(h(Probe, { write, id: "device:r1" }), container));
    await act(() => state.open(CONFIG_EDIT));
    let reason: string | null = "";
    await act(async () => {
      reason = await state.run("Loopback 9", EDITS);
    });
    expect(write).toHaveBeenCalledWith("Loopback 9", EDITS);
    expect(reason).toBeNull();
    expect(state.edit).toBeNull();
  });

  it.each(["success", "refusal"])("keeps the new editor through a late %s", async (result) => {
    let finish!: () => void;
    const write = () => new Promise<void>((resolve, reject) => {
      finish = () => result === "success" ? resolve() : reject(REFUSAL);
    });
    await act(() => render(h(Probe, { write, id: "device:r1" }), container));
    await act(() => state.open(CONFIG_EDIT));
    let pending!: Promise<string | null>;
    await act(() => { pending = state.run(null, EDITS); });
    expect(state.busy).toBe(true);
    await act(() => render(h(Probe, { write, id: "device:r2" }), container));
    await act(() => state.open({ ...CONFIG_EDIT, text: "interface Loopback2" }));
    const current = state.edit;
    expect(current?.text).toBe("interface Loopback2");
    expect(state.busy).toBe(false);
    await act(async () => { finish(); expect(await pending).toBeNull(); });
    expect(state.edit).toBe(current);
    expect(state.busy).toBe(false);
  });

  it("closes when the panel shows another card", async () => {
    const write = vi.fn().mockResolvedValue(undefined);
    await act(() => render(h(Probe, { write, id: "device:r1" }), container));
    await act(() => state.open(CONFIG_EDIT));
    expect(state.edit?.seq).toBe(1);
    await act(() => render(h(Probe, { write, id: "device:r2" }), container));
    expect(state.edit).toBeNull();
  });
});
