// Composer of a layer of a draft or a named scenario with each edit kind of
// `EDIT_GROUPS` and multi-edit bundles. With `initialLayer`, it changes the
// edits and the title of that layer.
import { NO_FILL } from "../page/nofill";
import { useEffect, useState } from "preact/hooks";
import { allRows } from "../api/client";
import { Icon } from "../page/Icon";
import { SIZE } from "../theme";
import { ConfigDialog } from "./ConfigDialog";
import {
  EDIT_GROUPS,
  type EditDraft,
  type EditFormKind,
  type EditIn,
  type LayerOut,
  type PatchOp,
  assembleLayer,
  buildEditIn,
  draftFromEdit,
  editSummary,
  emptyDraft,
} from "./model";

let deviceLists = 0;

/** The form slot of a layer: the last edit when it has a form, else none. */
function initialSlot(edits: readonly EditIn[]): { slot: number | null; form: EditDraft | null } {
  const last = edits.length > 0 ? draftFromEdit(edits[edits.length - 1]!) : null;
  return last ? { slot: edits.length - 1, form: last } : { slot: null, form: null };
}

export function LayerEditor(props: {
  /** Twin identifier used to browse collected device config lines. */
  twin?: string;
  /** Optional initial device, interface and config fields pre-filled from another view. */
  initialDevice?: string;
  initialIface?: string;
  initialKind?: EditFormKind;
  initialSection?: string;
  initialBaseHash?: string;
  initialText?: string;
  /** The layer to change. */
  initialLayer?: LayerOut;
  /** The full edits of `initialLayer`, from the export of its scenario. */
  initialEdits?: readonly EditIn[];
  busy: boolean;
  /**
   * The title is null for no title on a new layer, and an empty string
   * clears the title of `initialLayer`. A promise gives null after the
   * write, else the reason of the refusal, which the error line shows.
   */
  onSubmit: (title: string | null, edits: EditIn[]) => void | Promise<string | null>;
  onCancel: () => void;
}) {
  const editMode = props.initialLayer !== undefined;
  // `edits` holds each edit of the layer in order; the form edits `edits[slot]`, or a new edit with no slot.
  const [edits, setEdits] = useState<EditIn[]>(() => (editMode ? [...(props.initialEdits ?? [])] : []));
  const [init] = useState(() => initialSlot(edits));
  const [slot, setSlot] = useState<number | null>(init.slot);
  const [touched, setTouched] = useState(false);
  const [title, setTitle] = useState(props.initialLayer?.title ?? "");
  const [draft, setDraft] = useState<EditDraft>(
    () =>
      init.form ?? {
        ...emptyDraft(props.initialKind ?? "link-down", props.initialDevice ?? "", props.initialIface ?? ""),
        ...(props.initialSection ? { section: props.initialSection } : {}),
        ...(props.initialBaseHash ? { baseHash: props.initialBaseHash } : {}),
        ...(props.initialText ? { text: props.initialText } : {}),
      },
  );
  const [error, setError] = useState<string | null>(null);
  const [configOpen, setConfigOpen] = useState(false);
  const [deviceListId] = useState(() => `whatif-devices-${++deviceLists}`);
  const [deviceNames, setDeviceNames] = useState<string[]>([]);

  useEffect(() => {
    const twin = props.twin;
    if (!twin) {
      setDeviceNames([]);
      return;
    }
    const controller = new AbortController();
    allRows(twin, "devices", { columns: "device", limit: "500" }, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        const idx = res.columns.indexOf("device");
        if (idx < 0) return;
        const names = [...new Set(res.rows.map((r) => String(r[idx] ?? "")).filter(Boolean))].sort();
        setDeviceNames(names);
      })
      .catch(() => {
        if (!controller.signal.aborted) setDeviceNames([]);
      });
    return () => controller.abort();
  }, [props.twin]);

  const patch = (next: Partial<EditDraft>) => {
    setDraft((d) => ({ ...d, ...next }));
    setTouched(true);
    setError(null);
  };

  const changeKind = (kind: EditFormKind) => {
    setDraft((d) => ({
      ...emptyDraft(kind, d.device, d.iface),
      farDevice: d.farDevice,
      farIface: d.farIface,
      vrf: d.vrf,
    }));
    setTouched(true);
    setError(null);
  };

  /** The edits with the form edit in place, or null after an error. */
  const assembled = (): EditIn[] | null => {
    const res = assembleLayer(edits, slot, draft, touched);
    if ("error" in res) {
      setError(res.error);
      return null;
    }
    return res.edits;
  };

  const addAnother = () => {
    const built = buildEditIn(draft);
    if ("error" in built) {
      setError(built.error);
      return;
    }
    setEdits((list) => (slot === null ? [...list, built.edit] : list.map((x, i) => (i === slot ? built.edit : x))));
    setSlot(null);
    setTouched(false);
    setDraft(emptyDraft(draft.kind, draft.device, ""));
  };

  /** Puts the form edit back in its place and loads edit `idx` into the form. */
  const loadStaged = (idx: number) => {
    const next = draftFromEdit(edits[idx]!);
    if (!next) return;
    const list = assembled();
    if (!list) return;
    setEdits(list);
    setSlot(idx);
    setTouched(false);
    setDraft(next);
    setError(null);
  };

  const removeStaged = (idx: number) => {
    setEdits((list) => list.filter((_, j) => j !== idx));
    setSlot((s) => (s !== null && s > idx ? s - 1 : s));
  };

  const submit = (e: Event) => {
    e.preventDefault();
    const list = assembled();
    if (!list) return;
    const written = props.onSubmit(editMode ? title.trim() : title.trim() || null, list);
    if (written) void written.then(setError);
  };

  const k = draft.kind;
  const needsDevice = k !== "fail-devices";
  const needsIface = k === "link-down" || k === "link-add" || k === "link-override" || k === "ospf-cost";
  const isConfigEdit = k === "merge-snippet" || k === "replace-section" || k === "patch-stanza";
  const canBrowseConfig = Boolean(props.twin && draft.device.trim() && isConfigEdit);

  return (
    <>
      <form class="whatif-editor" onSubmit={submit}>
        <label class="whatif-field">
          <span class="t-label">Title</span>
          <input {...NO_FILL}
            type="text"
            class="t-value"
            value={title}
            placeholder="Optional layer title"
            onInput={(e) => setTitle(e.currentTarget.value)}
          />
        </label>
        <label class="whatif-field">
          <span class="t-label">Edit kind</span>
          <select class="t-body" value={k} onChange={(e) => changeKind(e.currentTarget.value as EditFormKind)}>
            {EDIT_GROUPS.map((g) => (
              <optgroup key={g.label} label={g.label}>
                {g.items.map((it) => (
                  <option key={it.kind} value={it.kind}>
                    {it.label}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
        </label>

        {needsDevice ? (
          <label class="whatif-field">
            <span class="t-label">{k === "link-add" || k === "fail-links" ? "Near device" : "Device"}</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              list={deviceNames.length ? deviceListId : undefined}
              value={draft.device}
              placeholder="core1"
              onInput={(e) => patch({ device: e.currentTarget.value })}
            />
          </label>
        ) : null}

        {needsIface ? (
          <label class="whatif-field">
            <span class="t-label">{k === "link-add" ? "Near interface" : "Interface"}</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.iface}
              placeholder="Ethernet1/1"
              onInput={(e) => patch({ iface: e.currentTarget.value })}
            />
          </label>
        ) : null}

        {k === "link-add" || k === "fail-links" ? (
          <label class="whatif-field">
            <span class="t-label">Far device</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              list={deviceNames.length ? deviceListId : undefined}
              value={draft.farDevice}
              placeholder="core2"
              onInput={(e) => patch({ farDevice: e.currentTarget.value })}
            />
          </label>
        ) : null}

        {k === "link-add" ? (
          <label class="whatif-field">
            <span class="t-label">Far interface</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.farIface}
              placeholder="Ethernet1/1"
              onInput={(e) => patch({ farIface: e.currentTarget.value })}
            />
          </label>
        ) : null}

        {k === "link-override" || k === "ospf-cost" ? (
          <label class="whatif-field">
            <span class="t-label">{k === "link-override" ? "MTU" : "OSPF cost"}</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.numberValue}
              placeholder={k === "link-override" ? "1500" : "100"}
              onInput={(e) => patch({ numberValue: e.currentTarget.value })}
            />
          </label>
        ) : null}

        {k === "session-down" || k === "session-up" ? (
          <>
            <label class="whatif-field">
              <span class="t-label">Protocol</span>
              <select class="t-body" value={draft.protocol} onChange={(e) => patch({ protocol: e.currentTarget.value as "bgp" | "ospf" })}>
                <option value="bgp">bgp</option>
                <option value="ospf">ospf</option>
              </select>
            </label>
            <label class="whatif-field">
              <span class="t-label">VRF</span>
              <input {...NO_FILL} type="text" class="t-value" value={draft.vrf} placeholder="default" onInput={(e) => patch({ vrf: e.currentTarget.value })} />
            </label>
            <label class="whatif-field">
              <span class="t-label">{draft.protocol === "bgp" ? "Neighbor" : "Interface"}</span>
              <input {...NO_FILL}
                type="text"
                class="t-value"
                value={draft.neighbor}
                placeholder={draft.protocol === "bgp" ? "198.51.100.1" : "Ethernet1/1"}
                onInput={(e) => patch({ neighbor: e.currentTarget.value })}
              />
            </label>
          </>
        ) : null}

        {k === "external-route" ? (
          <>
            <label class="whatif-field">
              <span class="t-label">Action</span>
              <select class="t-body" value={draft.routeVerb} onChange={(e) => patch({ routeVerb: e.currentTarget.value as "inject" | "withdraw" })}>
                <option value="inject">inject</option>
                <option value="withdraw">withdraw</option>
              </select>
            </label>
            <label class="whatif-field">
              <span class="t-label">VRF</span>
              <input {...NO_FILL} type="text" class="t-value" value={draft.vrf} placeholder="default" onInput={(e) => patch({ vrf: e.currentTarget.value })} />
            </label>
            <label class="whatif-field">
              <span class="t-label">Neighbor</span>
              <input {...NO_FILL} type="text" class="t-value" value={draft.neighbor} placeholder="198.51.100.1" onInput={(e) => patch({ neighbor: e.currentTarget.value })} />
            </label>
            <label class="whatif-field">
              <span class="t-label">Prefix</span>
              <input {...NO_FILL} type="text" class="t-value" value={draft.prefix} placeholder="203.0.113.0/24" onInput={(e) => patch({ prefix: e.currentTarget.value })} />
            </label>
            {draft.routeVerb === "inject" ? (
              <label class="whatif-field">
                <span class="t-label">Attributes</span>
                <input {...NO_FILL}
                  type="text"
                  class="t-value"
                  value={draft.routeAttrs}
                  placeholder="local-pref 200"
                  onInput={(e) => patch({ routeAttrs: e.currentTarget.value })}
                />
              </label>
            ) : null}
          </>
        ) : null}

        {k === "fail-devices" ? (
          <label class="whatif-field">
            <span class="t-label">Devices</span>
            <input {...NO_FILL}
              type="text"
              class="t-value"
              value={draft.devicesList}
              placeholder="core1,core2"
              onInput={(e) => patch({ devicesList: e.currentTarget.value })}
            />
          </label>
        ) : null}

        {isConfigEdit ? (
          <label class="whatif-field">
            <span class="t-label">Section</span>
            <input {...NO_FILL} type="text" class="t-value" value={draft.section} placeholder="config" onInput={(e) => patch({ section: e.currentTarget.value })} />
          </label>
        ) : null}

        {canBrowseConfig ? (
          <div class="whatif-config-bar">
            <button type="button" onClick={() => setConfigOpen(true)}>
              Browse config
            </button>
          </div>
        ) : null}

        {k === "replace-section" ? (
          <label class="whatif-field">
            <span class="t-label">Base hash</span>
            <input {...NO_FILL} type="text" class="t-value" value={draft.baseHash} placeholder="BLAKE3 hex" onInput={(e) => patch({ baseHash: e.currentTarget.value })} />
          </label>
        ) : null}

        {k === "patch-stanza" ? (
          <>
            <label class="whatif-field">
              <span class="t-label">Operation</span>
              <select class="t-body" value={draft.patchOp} onChange={(e) => patch({ patchOp: e.currentTarget.value as PatchOp })}>
                <option value="set">set</option>
                <option value="delete">delete</option>
                <option value="insert-before">insert-before</option>
                <option value="insert-after">insert-after</option>
              </select>
            </label>
            <label class="whatif-field">
              <span class="t-label">Stanza path</span>
              <input {...NO_FILL}
                type="text"
                class="t-value"
                value={draft.stanzaPath}
                placeholder="firewall / name GUEST-DC / rule 20"
                onInput={(e) => patch({ stanzaPath: e.currentTarget.value })}
              />
            </label>
          </>
        ) : null}

        {k === "add-device" ? (
          <label class="whatif-field">
            <span class="t-label">Vendor</span>
            <select class="t-body" value={draft.vendor} onChange={(e) => patch({ vendor: e.currentTarget.value as EditDraft["vendor"] })}>
              <option value="vyos">vyos</option>
              <option value="nxos">nxos</option>
              <option value="iosxr">iosxr</option>
              <option value="iosxe">iosxe</option>
            </select>
          </label>
        ) : null}

        {k === "merge-snippet" || k === "replace-section" || k === "add-device" || (k === "patch-stanza" && draft.patchOp !== "delete") ? (
          <label class="whatif-field">
            <span class="t-label">Config text</span>
            <textarea
              class="t-value whatif-textarea"
              value={draft.text}
              spellcheck={false}
              placeholder="Paste vendor config lines or JSON"
              onInput={(e) => patch({ text: e.currentTarget.value })}
            />
          </label>
        ) : null}

        {edits.some((_, idx) => idx !== slot) ? (
          <ul class="whatif-staged">
            {edits.map((s, idx) =>
              idx === slot ? null : (
                <li key={idx} class="whatif-staged-item">
                  <span class="t-value">{editSummary(s)}</span>
                  {draftFromEdit(s) ? (
                    <button type="button" class="ghost" onClick={() => loadStaged(idx)}>
                      Edit
                    </button>
                  ) : null}
                  <button type="button" class="icon small" aria-label="Remove staged edit" onClick={() => removeStaged(idx)}>
                    <Icon name="remove" size={SIZE.iconSmall} />
                  </button>
                </li>
              ),
            )}
          </ul>
        ) : null}

        {error ? <div class="c-drop t-body">{error}</div> : null}

        <div class="whatif-editor-actions group">
          <button type="submit" class="primary" disabled={props.busy}>
            {props.initialLayer ? "Save layer" : "Add layer"}
          </button>
          <button type="button" onClick={addAnother} disabled={props.busy}>
            <span class="with-icon">
              <Icon name="add" size={SIZE.iconSmall} />
              Bundle edit
            </span>
          </button>
          <button type="button" onClick={props.onCancel} disabled={props.busy}>
            Cancel
          </button>
        </div>
        {deviceNames.length ? (
          <datalist id={deviceListId}>
            {deviceNames.map((name) => (
              <option key={name} value={name} />
            ))}
          </datalist>
        ) : null}
      </form>
      {configOpen && canBrowseConfig && props.twin ? (
        <ConfigDialog
          twin={props.twin}
          device={draft.device}
          onClose={() => setConfigOpen(false)}
          onUseSnippet={(section, text) => patch({ kind: "merge-snippet", section, text })}
          onUsePatch={(section, text) => patch({ kind: "patch-stanza", section, text })}
          onUseReplace={(section, hash, text) => patch({ kind: "replace-section", section, baseHash: hash ?? "", text })}
        />
      ) : null}
    </>
  );
}
