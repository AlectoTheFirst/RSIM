import { useEffect, useState } from "preact/hooks";
import { putCollection } from "../api/client";
import { Card } from "../page/Card";
import { NO_FILL } from "../page/nofill";
import { toast } from "../page/notes";
import { HISTORY_DAYS, collectionChecked } from "./model";
import { type Write, addKeys } from "./parts";

interface RetentionProps {
  days: number;
  canWrite: boolean;
  write: Write;
}

export function useRetention({ days, canWrite, write }: RetentionProps) {
  const stored = String(days);
  const [text, setText] = useState(stored);
  const [busy, setBusy] = useState(false);
  useEffect(() => setText(stored), [stored]);
  const checked = collectionChecked(text);
  const next = checked.ok ? checked.body.history_days : null;
  const changed = canWrite && next !== days;
  const cancel = () => setText(stored);
  const save = async () => {
    if (!changed || !checked.ok || busy) return;
    setBusy(true);
    try {
      if (await write(() => putCollection(checked.body))) toast("Snapshot retention saved");
    } finally {
      setBusy(false);
    }
  };
  return { text, setText, next, changed, busy, save, cancel };
}

export function CollectionSettings(props: RetentionProps) {
  const { text, setText, next, changed, busy, save, cancel } = useRetention(props);
  if (!props.canWrite) {
    return (
      <Card title="Snapshot retention">
        <span class="t-value">{props.days}</span> {props.days === 1 ? "day" : "days"}
      </Card>
    );
  }
  const unit = next === 1 ? "day" : "days";
  return (
    <Card
      title="Snapshot retention"
      foot={
        changed ? (
          <>
            <button type="button" class="primary" disabled={busy || next === null} onClick={save}>
              Save
            </button>
            <button type="button" disabled={busy} onClick={cancel}>
              Cancel
            </button>
            {next !== null && next < props.days ? (
              <span role="status">The collector can delete snapshots older than {next} {unit} at the next cleanup</span>
            ) : null}
          </>
        ) : null
      }
    >
      <div class="inv-field inv-collection">
        <label class="t-label" for="collection-history_days">Keep snapshots for</label>
        <span class="inv-control">
          <input {...NO_FILL}
            id="collection-history_days"
            class={`t-value inv-number${changed && next !== null ? " param" : ""}`}
            value={text}
            disabled={busy}
            inputMode="numeric"
            autoComplete="off"
            aria-invalid={next === null || undefined}
            aria-describedby="retention-range"
            onInput={(e) => setText(e.currentTarget.value)}
            onKeyDown={addKeys(save, cancel)}
          />
          <span class="t-label">{unit}</span>
        </span>
        <span id="retention-range" class={next === null ? "t-label c-drop" : "t-label"}>
          {next === null ? "Enter a whole number from" : "Range"} {HISTORY_DAYS.min} to {HISTORY_DAYS.max}
        </span>
      </div>
    </Card>
  );
}
