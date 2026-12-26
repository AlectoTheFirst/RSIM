import { useState } from "preact/hooks";
import { Card } from "../page/Card";
import { access } from "../api/access";
import { invalidate, type Json } from "../api/session";

export function AccessControl({admin=false}:{admin?:boolean}) {
  const [busy,setBusy] = useState(false);
  const [text,setText] = useState("");
  const [status,setStatus] = useState("");
  async function change(operation:string) {
    setBusy(true);
    setStatus("");
    try {
      let intent:Json = {operation};
      if (operation === "policy") {
        intent = JSON.parse(text);
        if (!admin || !["service","schedule","confirm_pin","integration","share","remove_factor",
            "review_backup","hold_backup","abandon_backup","expire_backup","abandon_backup_pin","reclaim_service_pin"].includes(String(intent.operation))) {
          setStatus("Select a supported administrative action.");
          return;
        }
      }
      const {value} = await access(intent);
      setStatus("Recorded as " + String(value.handle));
      setText("");
      if (operation === "enterprise" || intent.operation==="remove_factor") invalidate();
    } catch { setStatus("The change could not be confirmed. Check the current state before retrying."); }
    finally { setBusy(false); }
  }
  return <Card title="Account security">
    <div class="admin-form">
      <p>Register two separate device-bound security keys before enabling enterprise access. Each registration needs an offline approval.</p>
      <span class="group">
        <button type="button" disabled={busy} onClick={()=>void change("register")}>Register security key</button>
        {admin && <button type="button" disabled={busy} onClick={()=>void change("enterprise")}>Review enterprise activation</button>}
      </span>
      {admin && <details>
        <summary>Service, backup and access approvals</summary>
        <p>Enter an approved request for a service, schedule, device pin, integration, share, factor or backup. Use only public identifiers and policy values.</p>
        <label class="t-label" for="access-review">Request JSON</label>
        <textarea id="access-review" class="t-query" rows={6} value={text} autoComplete="off" spellcheck={false} onInput={e=>setText(e.currentTarget.value)}/>
        <button type="button" disabled={busy || !text.trim()} onClick={()=>void change("policy")}>Review request</button>
      </details>}
      {status && <p role="status">{status}</p>}
    </div>
  </Card>;
}
