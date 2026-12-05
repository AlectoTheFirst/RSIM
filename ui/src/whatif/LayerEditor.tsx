// Composer of a layer of a draft or a named scenario with each edit kind of
// `EDIT_GROUPS` and multi-edit bundles. With `initialLayer`, it changes the
// edits and the title of that layer.
import { useState } from "preact/hooks";
import { Icon } from "../page/Icon";
import { SIZE } from "../theme";
import { ConfigSources } from "./ConfigSources";
import {
  EDIT_GROUPS,
  type EditDraft,
  type EditFormKind,
  type EditIn,
  type LayerOut,
  type PatchOp,
  buildEditIn,
  draftFromEdit,
  editSummary,
  emptyDraft,
} from "./model";

/** The staged edits and the form of a layer: the last edit that has a form goes to the form. */
function initialState(edits: readonly EditIn[]): { staged: EditIn[]; form: EditDraft | null } {
  const last = edits.length > 0 ? draftFromEdit(edits[edits.length - 1]!) : null;
  return last ? { staged: edits.slice(0, -1), form: last } : { staged: [...edits], form: null };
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
  onSubmit: (title: string | null, edits: EditIn[]) => void;
  onCancel: () => void;
}) {
  const [init] = useState(() => initialState(props.initialLayer ? (props.initialEdits ?? []) : []));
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
  const [staged, setStaged] = useState<EditIn[]>(init.staged);
  const [error, setError] = useState<string | null>(null);
  const [configOpen, setConfigOpen] = useState(false);

  const patch = (next: Partial<EditDraft>) => {
    setDraft((d) => ({ ...d, ...next }));
    setError(null);
  };

  const changeKind = (kind: EditFormKind) => {
    setDraft((d) => ({
      ...emptyDraft(kind, d.device, d.iface),
      farDevice: d.farDevice,
      farIface: d.farIface,
      vrf: d.vrf,
    }));
    setError(null);
  };

  const stageCurrent = (): EditIn | null => {
    const res = buildEditIn(draft);
    if ("error" in res) {
      setError(res.error);
      return null;
    }
    return res.edit;
  };

  const addAnother = () => {
    const edit = stageCurrent();
    if (!edit) return;
    setStaged((s) => [...s, edit]);
    setDraft(emptyDraft(draft.kind, draft.device, ""));
  };

  /** Loads staged edit `idx` into the form; a valid form edit takes its place in the list. */
  const loadStaged = (idx: number) => {
    const next = draftFromEdit(staged[idx]!);
    if (!next) return;
    const current = buildEditIn(draft);
    setStaged((list) => {
      const out = [...list];
      if ("edit" in current) out.splice(idx, 1, current.edit);
      else out.splice(idx, 1);
      return out;
    });
    setDraft(next);
    setError(null);
  };

  const submit = (e: Event) => {
    e.preventDefault();
    let edits = staged;
    if (staged.length === 0) {
      const single = stageCurrent();
      if (!single) return;
      edits = [single];
    } else {
      const extra = buildEditIn(draft);
      if ("edit" in extra) edits = [...staged, extra.edit];
    }
    props.onSubmit(title.trim() || null, edits);
  };

  const k = draft.kind;
  const needsDevice = k !== "fail-devices";
  const needsIface = k === "link-down" || k === "link-add" || k === "link-override" || k === "ospf-cost";
  const isConfigEdit = k === "merge-snippet" || k === "replace-section" || k === "patch-stanza";
  const canBrowseConfig = Boolean(props.twin && draft.device.trim() && isConfigEdit);

  return (
    <form class="whatif-editor" onSubmit={submit}>
      <label class="whatif-field">
        <span class="t-label">Title</span>
        <input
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
          <input
            type="text"
            class="t-value"
            value={draft.device}
            placeholder="core1"
            onInput={(e) => patch({ device: e.currentTarget.value })}
          />
        </label>
      ) : null}

      {needsIface ? (
        <label class="whatif-field">
          <span class="t-label">{k === "link-add" ? "Near interface" : "Interface"}</span>
          <input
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
          <input
            type="text"
            class="t-value"
            value={draft.farDevice}
            placeholder="core2"
            onInput={(e) => patch({ farDevice: e.currentTarget.value })}
          />
        </label>
      ) : null}

      {k === "link-add" ? (
        <label class="whatif-field">
          <span class="t-label">Far interface</span>
          <input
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
          <input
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
            <input type="text" class="t-value" value={draft.vrf} placeholder="default" onInput={(e) => patch({ vrf: e.currentTarget.value })} />
          </label>
          <label class="whatif-field">
            <span class="t-label">{draft.protocol === "bgp" ? "Neighbor" : "Interface"}</span>
            <input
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
            <input type="text" class="t-value" value={draft.vrf} placeholder="default" onInput={(e) => patch({ vrf: e.currentTarget.value })} />
          </label>
          <label class="whatif-field">
            <span class="t-label">Neighbor</span>
            <input type="text" class="t-value" value={draft.neighbor} placeholder="198.51.100.1" onInput={(e) => patch({ neighbor: e.currentTarget.value })} />
          </label>
          <label class="whatif-field">
            <span class="t-label">Prefix</span>
            <input type="text" class="t-value" value={draft.prefix} placeholder="203.0.113.0/24" onInput={(e) => patch({ prefix: e.currentTarget.value })} />
          </label>
          {draft.routeVerb === "inject" ? (
            <label class="whatif-field">
              <span class="t-label">Attributes</span>
              <input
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
          <input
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
          <input type="text" class="t-value" value={draft.section} placeholder="config" onInput={(e) => patch({ section: e.currentTarget.value })} />
        </label>
      ) : null}

      {canBrowseConfig ? (
        <div class="whatif-section">
          <div class="whatif-config-bar">
            <button type="button" onClick={() => setConfigOpen((v) => !v)}>
              {configOpen ? "Hide config" : "Browse config"}
            </button>
          </div>
          {configOpen && props.twin ? (
            <ConfigSources
              twin={props.twin}
              device={draft.device}
              autoLoad
              onUseSnippet={(section, text) => patch({ kind: "merge-snippet", section, text })}
              onUsePatch={(section, text) => patch({ kind: "patch-stanza", section, text })}
              onUseReplace={(section, hash, text) => patch({ kind: "replace-section", section, baseHash: hash ?? "", text })}
            />
          ) : null}
        </div>
      ) : null}

      {k === "replace-section" ? (
        <label class="whatif-field">
          <span class="t-label">Base hash</span>
          <input type="text" class="t-value" value={draft.baseHash} placeholder="BLAKE3 hex" onInput={(e) => patch({ baseHash: e.currentTarget.value })} />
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
            <input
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

      {staged.length > 0 ? (
        <ul class="whatif-staged">
          {staged.map((s, idx) => (
            <li key={idx} class="whatif-staged-item">
              <span class="t-value">{editSummary(s)}</span>
              {draftFromEdit(s) ? (
                <button type="button" class="ghost" onClick={() => loadStaged(idx)}>
                  Edit
                </button>
              ) : null}
              <button
                type="button"
                class="icon small"
                aria-label="Remove staged edit"
                onClick={() => setStaged((list) => list.filter((_, j) => j !== idx))}
              >
                <Icon name="remove" size={SIZE.iconSmall} />
              </button>
            </li>
          ))}
        </ul>
      ) : null}

      {error ? <div class="c-drop t-body">{error}</div> : null}

      <div class="whatif-editor-actions group">
        <button type="submit" class="primary" disabled={props.busy}>
          {props.initialLayer ? "Save layer" : "Add layer"}
        </button>
        <button type="button" onClick={addAnother} disabled={props.busy}>
          <Icon name="add" size={SIZE.iconSmall} />
          Bundle edit
        </button>
        <button type="button" onClick={props.onCancel} disabled={props.busy}>
          Cancel
        </button>
      </div>
    </form>
  );
}
