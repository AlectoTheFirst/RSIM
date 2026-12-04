// Persistent amber strip below the top bar when a What-If scenario or
// unnamed link-down session is active across any view.
import { Icon } from "../page/Icon";
import { Segmented } from "../page/Segmented";
import { SIZE } from "../theme";
import { type WhatIfMode, type WhatIfSession, enabledLayerCount, rsimCommand, totalLayerCount } from "./model";

export function WhatIfBar(props: {
  session: WhatIfSession;
  mode: WhatIfMode;
  onMode: (m: WhatIfMode) => void;
  showOpenWhatIf: boolean;
  onOpenWhatIf: () => void;
  onClose: () => void;
  onCopy: (text: string, what: string) => void;
  suites?: readonly string[];
}) {
  const enabled = enabledLayerCount(props.session);
  const total = totalLayerCount(props.session);
  const name = props.session.kind === "named" ? props.session.scenario.scenario : "session link-down";
  const rev = props.session.kind === "named" ? props.session.scenario.revision : null;
  const countText = `${enabled} of ${total} ${total === 1 ? "layer" : "layers"}`;

  return (
    <div class="whatif-bar" role="region" aria-label="What-If layer">
      <span class="whatif-bar-title">
        <Icon name="layers" size={SIZE.icon} />
        <span class="strong">What-If</span>
      </span>
      <span class="whatif-bar-name t-value">{name}</span>
      {rev ? <span class="t-index muted">{rev}</span> : null}
      <span class="t-label whatif-bar-meta">{countText}</span>
      <span class="whatif-bar-end group">
        {props.session.kind === "named" ? (
          <Segmented<WhatIfMode>
            label="Evaluated twin"
            value={props.mode}
            options={["base", "scenario"]}
            text={(m) => (m === "base" ? "base" : "with layers")}
            onChange={props.onMode}
          />
        ) : null}
        <button type="button" onClick={() => props.onCopy(rsimCommand(props.session, props.suites ?? []), "rsim command")}>
          <Icon name="copy" size={SIZE.iconSmall} />
          Copy command
        </button>
        {props.showOpenWhatIf ? (
          <button type="button" onClick={props.onOpenWhatIf}>
            Impact
          </button>
        ) : null}
        <button type="button" onClick={props.onClose}>
          Close
        </button>
      </span>
    </div>
  );
}
