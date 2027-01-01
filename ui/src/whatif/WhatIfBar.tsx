// The strip below the top bar while a draft or a named scenario is active,
// in each view.
import { NO_FILL } from "../page/nofill";
import { useEffect, useState } from "preact/hooks";
import { listDrafts, listScenarios } from "../api/client";
import { Icon } from "../page/Icon";
import { Pill } from "../page/Pill";
import { Segmented } from "../page/Segmented";
import { SIZE } from "../theme";
import {
  type ScenarioBrief,
  type WhatIfMode,
  type WhatIfSession,
  enabledLayerCount,
  freshnessLabel,
  groupScenarios,
  originLabel,
  rsimCommand,
  scenarioNameError,
  totalLayerCount,
} from "./model";

/** The value of a scenario in the switcher: `draft:<name>` or `named:<name>`. */
function switchValue(kind: "draft" | "named", name: string): string {
  return `${kind}:${name}`;
}

export function WhatIfBar(props: {
  session: WhatIfSession;
  mode: WhatIfMode;
  onMode: (m: WhatIfMode) => void;
  /** Opens a scenario of the switcher. */
  onSwitch: (kind: "draft" | "named", name: string) => void;
  /** Whether the user can promote a draft (`rsim.whatif.write`). */
  canWrite: boolean;
  /** Promotes the draft to the named scenario `name`. */
  onSave: (name: string) => Promise<boolean>;
  onExport: () => void;
  showOpenWhatIf: boolean;
  onOpenWhatIf: () => void;
  /** Removes the draft. */
  onDiscard: () => void;
  onClose: () => void;
  onCopy: (text: string, what: string) => void;
  suites: readonly string[] | "all";
}) {
  const sc = props.session.scenario;
  const isDraft = props.session.kind === "draft";
  const enabled = enabledLayerCount(props.session);
  const total = totalLayerCount(props.session);
  const countText = `${enabled} of ${total} ${total === 1 ? "layer" : "layers"}`;
  const fresh = freshnessLabel(sc.base_state);
  const command = props.suites.length ? rsimCommand(props.session, props.suites === "all" ? [] : props.suites) : "";

  const [scenarios, setScenarios] = useState<ScenarioBrief[]>([]);
  const [drafts, setDrafts] = useState<ScenarioBrief[]>([]);
  const [saveOpen, setSaveOpen] = useState(false);
  const [saveName, setSaveName] = useState("");
  const [saveErr, setSaveErr] = useState<string | null>(null);
  const [armed, setArmed] = useState(false);

  const refresh = () => {
    listScenarios()
      .then((r) => setScenarios(r.scenarios))
      .catch(() => setScenarios([]));
    listDrafts()
      .then((r) => setDrafts(r.scenarios))
      .catch(() => setDrafts([]));
  };

  useEffect(refresh, [sc.scenario]);
  useEffect(() => {
    setSaveOpen(false);
    setSaveErr(null);
    setArmed(false);
  }, [sc.scenario]);

  const groups = groupScenarios(scenarios, drafts, "");
  const current = switchValue(props.session.kind, sc.scenario);
  const listed = groups.some((g) => g.items.some((s) => switchValue(s.origin === "draft" ? "draft" : "named", s.scenario) === current));

  const save = async (e: Event) => {
    e.preventDefault();
    const err = scenarioNameError(saveName);
    if (err) {
      setSaveErr(err);
      return;
    }
    if (await props.onSave(saveName.trim())) {
      setSaveOpen(false);
      setSaveName("");
    }
  };

  return (
    <div class={props.mode === "base" && sc.base_state !== "stale" ? "whatif-bar base-mode" : "whatif-bar"} role="region" aria-label="What-If layer">
      <span class="whatif-bar-title">
        <Icon name="layers" size={SIZE.icon} />
        <span class="strong">What-If</span>
      </span>
      <Pill tone="parameter">{originLabel(sc)}</Pill>
      <select
        aria-label="Scenario"
        class="t-value whatif-bar-switch"
        value={current}
        onFocus={refresh}
        onChange={(e) => {
          const v = e.currentTarget.value;
          const i = v.indexOf(":");
          if (i > 0 && v !== current) props.onSwitch(v.slice(0, i) as "draft" | "named", v.slice(i + 1));
        }}
      >
        {listed ? null : <option value={current}>{sc.scenario}</option>}
        {groups.map((g) => (
          <optgroup key={g.label} label={g.label}>
            {g.items.map((s) => {
              const v = switchValue(s.origin === "draft" ? "draft" : "named", s.scenario);
              return (
                <option key={v} value={v}>
                  {s.scenario}
                </option>
              );
            })}
          </optgroup>
        ))}
      </select>
      <span class="t-index muted">{sc.revision}</span>
      <span class="t-label whatif-bar-meta">{countText}</span>
      {fresh ? <Pill tone={sc.base_state === "stale" ? "drop" : "muted"}>{fresh}</Pill> : null}
      {saveOpen ? (
        <form class="whatif-bar-save group" onSubmit={(e) => void save(e)}>
          <input {...NO_FILL}
            type="text"
            class="t-value"
            aria-label="Scenario name"
            value={saveName}
            placeholder="isp-failover"
            autoFocus
            onInput={(e) => {
              setSaveName(e.currentTarget.value);
              setSaveErr(null);
            }}
          />
          <button type="submit" class="primary">
            Save
          </button>
          <button type="button" onClick={() => setSaveOpen(false)}>
            Cancel
          </button>
          {saveErr ? <span class="t-label c-drop">{saveErr}</span> : null}
        </form>
      ) : null}
      <span class="whatif-bar-end group">
        {sc.base_state === "stale" ? (
          <span role="status">Showing snapshot without layers</span>
        ) : (
          <Segmented<WhatIfMode>
            label="Evaluated twin"
            value={props.mode}
            options={["base", "scenario"]}
            text={(m) => (m === "base" ? "base" : "with layers")}
            onChange={props.onMode}
          />
        )}
        {isDraft && props.canWrite && !saveOpen ? (
          <button type="button" onClick={() => setSaveOpen(true)}>
            Save
          </button>
        ) : null}
        <button type="button" onClick={props.onExport}>
          Export spec JSON
        </button>
        {command ? (
          <button type="button" onClick={() => props.onCopy(command, "rsim command")}>
            <span class="with-icon">
              <Icon name="copy" size={SIZE.iconSmall} />
              Copy command
            </span>
          </button>
        ) : null}
        {props.showOpenWhatIf ? (
          <button type="button" onClick={props.onOpenWhatIf}>
            {sc.base_state === "stale" ? "Open What-If" : "Impact"}
          </button>
        ) : null}
        {isDraft ? (
          <button
            type="button"
            class="danger"
            aria-pressed={armed}
            onClick={() => {
              if (!armed) setArmed(true);
              else {
                setArmed(false);
                props.onDiscard();
              }
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape" && armed) {
                e.preventDefault();
                setArmed(false);
              }
            }}
            onBlur={() => setArmed(false)}
          >
            {armed ? "Confirm discard" : "Discard"}
          </button>
        ) : (
          <button type="button" onClick={props.onClose}>
            Close
          </button>
        )}
      </span>
    </div>
  );
}
