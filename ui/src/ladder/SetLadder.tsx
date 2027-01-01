import { useMemo, useState } from "preact/hooks";
import type { Answer } from "../api/types";
import { parseIp } from "../page/fields";
import { Icon } from "../page/Icon";
import { MenuButton } from "../page/Menu";
import { NO_FILL } from "../page/nofill";
import { VirtualRows } from "../page/VirtualRows";
import { SIZE } from "../theme";
import { BrokenName, OutcomeWord, VerdictText } from "./Ladder";
import type { PathItem } from "./paths";
import { type PartRow, includesSource, packetColumns, packetScope, unknownLabel } from "./setLayout";

/** Each selection identifies a listed branch, even when the row covers several paths. */
export function PartList(props: {
  answer: Answer;
  parts: readonly PartRow[];
  selected: number | null;
  onSelect: (branch: number) => void;
  row: number;
  expanded?: boolean;
}) {
  const { parts, selected, onSelect, answer } = props;
  const at = parts.findIndex((p) => p.branch === selected || (selected !== null && p.branches?.includes(selected)));
  const byIndex = useMemo(() => new Map(answer.branches.map((b) => [b.index, b])), [answer]);
  return (
    <VirtualRows
      id="part"
      label="Forward paths by decision"
      class={props.expanded ? "trace-decisions expanded" : "trace-decisions"}
      count={parts.length}
      estimate={props.row}
      current={at < 0 ? null : at}
      onCurrent={(i) => { if (i !== at) onSelect(parts[i]!.branch); }}
      head={<div class="trace-decision t-label">
        <span>outcome</span><span>source.ip</span><span>destination.ip</span>
        <span>transport and port</span><span>policy or reason</span><span>paths</span>
      </div>}
      headHeight={props.row}
      resetKey={parts}
      row={(i) => {
        const p = parts[i]!;
        const b = byIndex.get(p.branch)!;
        const packets = p.packets ?? b.packets;
        const cols = packetColumns(answer.input, packets);
        const reason = p.kind === "unknown" ? unknownLabel(b.verdict) : p.reason;
        return (
          <div class="trace-decision">
            <span>
              <OutcomeWord kind={p.kind} />
              {p.place ? (
                <span class="t-value">
                  {" "}
                  {p.kind === "deliver" ? "to " : ""}
                  <BrokenName name={p.place} width={SIZE.colFunction} />
                </span>
              ) : null}
              {p.at?.step.device && p.kind !== "exit" ? <span class="t-value"> at {p.at.step.device}</span> : null}
              {p.tunnel ? <span class="t-value"> {p.tunnel}</span> : null}
            </span>
            {cols ? <>
              <span class="t-value">{cols.source}</span>
              <span class="t-value">{cols.destination}</span>
              <span class="t-value">{cols.service}</span>
            </> : <span class="trace-combinations">{packetScope(answer.input, packets)}</span>}
            <span class="muted">{[p.policy, reason].filter(Boolean).join(", ")}</span>
            <span class="t-value">{p.branches?.length ?? 1}</span>
          </div>
        );
      }}
    />
  );
}

interface PickerProps {
  answer: Answer;
  paths: readonly PathItem[];
  selected: PathItem;
  onSelect: (p: PathItem) => void;
  row: number;
}

/** Keep path numbers and endpoints searchable even when a long prefix list becomes a count. */
function Choices(props: PickerProps & { close: () => void }) {
  const [text, setText] = useState("");
  const [highlight, setHighlight] = useState<number | null>(null);
  const items = useMemo(() => {
    const byIndex = new Map(props.answer.branches.map((b) => [b.index, b]));
    return props.paths.map((path) => {
      const packets = byIndex.get(path.ref.branch)!.packets;
      const cols = packetColumns(props.answer.input, packets);
      const scope = cols ? cols.source + " to " + cols.destination + ", " + cols.service : packetScope(props.answer.input, packets);
      const devices = path.devices.join(", ");
      return { path, packets, scope, devices };
    });
  }, [props.paths, props.answer]);
  const filtered = useMemo(() => {
    const q = text.trim().toLowerCase();
    if (!q) return items;
    if (parseIp(q)) return items.filter(({ packets }) => includesSource(packets, q));
    return items.filter(({ path, scope, devices }) =>
      /^\d+$/.test(q) ? path.number === q || String(path.ref.branch + 1) === q :
        path.number === q || devices.toLowerCase().includes(q) || scope.toLowerCase().includes(q));
  }, [items, text]);
  const chosen = filtered.findIndex((item) => item.path.ref.branch === props.selected.ref.branch);
  const at = highlight ?? (chosen < 0 ? 0 : chosen);
  function pick(i: number) {
    if (!filtered[i]) return;
    props.onSelect(filtered[i].path);
    props.close();
  }
  return (
    <div class="trace-choices" onKeyDown={(e) => { if (e.key !== "Escape") e.stopPropagation(); }}>
      <input {...NO_FILL} type="search" aria-label="Find path" placeholder="Source IP, device or path number"
        value={text} onInput={(e) => { setText(e.currentTarget.value); setHighlight(null); }}
        onKeyDown={(e) => {
          if (e.key === "Enter") pick(at);
          else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            setHighlight(Math.max(0, Math.min(filtered.length - 1, at + (e.key === "ArrowDown" ? 1 : -1))));
          } else return;
          e.preventDefault();
        }} />
      {filtered.length ? <VirtualRows id="choice" label="Matching paths" count={filtered.length}
        current={at} onCurrent={setHighlight} onActivate={pick} estimate={props.row} resetKey={filtered}
        row={(i) => {
          const { path, scope, devices } = filtered[i]!;
          return <div class="trace-choice">
            <span class="t-index">{path.number}</span>
            <span><span class="t-value">{scope}</span> <span class="t-label muted">{devices}</span></span>
            <OutcomeWord kind={path.verdict.kind} />
          </div>;
        }} /> : <span class="muted">No matching paths</span>}
    </div>
  );
}

export function PathPicker(props: PickerProps) {
  const p = props.selected;
  const label = p.dir === "reply" ? "Reply path" : "Forward path";
  const branch = props.answer.branches.find((b) => b.index === p.ref.branch)!;
  const cols = packetColumns(props.answer.input, branch.packets);
  const scope = p.dir === "reply" ? cols?.destination : cols?.source;
  const name = <span class="group">{label} {p.number}{scope ? <span class="t-value">{scope}</span> : null}</span>;
  return props.paths.length < 2 ? name : (
    <MenuButton kind="dialog" label={label} align="start" class="trace-path-menu"
      button={<span class="group">{name}<Icon name="menu" /></span>}>
      {(close) => <Choices {...props} close={close} />}
    </MenuButton>
  );
}

function Head(props: { middle: string }) {
  return (
    <div class="list-row list-head t-label">
      <span />
      <span>{props.middle}</span>
      <span>outcome</span>
    </div>
  );
}

/** The paths of a query with more than one path. Arrow up and Arrow down select the path above or below. */
export function PathList(props: { paths: readonly PathItem[]; selected: number | null; onSelect: (i: number) => void; row: number }) {
  return (
    <VirtualRows
      id="path"
      label="Paths"
      class="trace-list"
      count={props.paths.length}
      estimate={props.row}
      current={props.selected}
      onCurrent={props.onSelect}
      head={<Head middle="devices" />}
      headHeight={SIZE.button}
      resetKey={props.paths}
      row={(i) => {
        const p = props.paths[i]!;
        return (
          <div class="list-row">
            <span class="ix t-index">{p.number}</span>
            <span class={`list-devices hops-${p.dir}`}>
              {p.devices.map((d, j) => (
                <>
                  {j ? <span class="hop" aria-hidden="true" /> : null}
                  <span class="t-value">{d}</span>
                </>
              ))}
            </span>
            <span class="list-outcome">
              <VerdictText v={p.verdict} at={p.at} tunnel={p.tunnel} />
            </span>
          </div>
        );
      }}
    />
  );
}
