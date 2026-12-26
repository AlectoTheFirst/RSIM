// The press of "Replace the pin": the request of a new SSH host key pin of a
// device, with a toast after the request and the problem of a refusal.
import { useState } from "preact/hooks";
import { replacePin } from "../api/client";
import { toast } from "../page/notes";
import type { SshPin } from "./model";
import { type Refuse, problemOf } from "./parts";

/** True when the user can replace the pin of a device and the device has a pin. */
export function showsReplacePin(canReplacePin: boolean, pin: SshPin | undefined): boolean {
  return canReplacePin && pin !== undefined;
}

/** The state of the button "Replace the pin" of a device: busy from a press to the answer. */
export function useReplacePin(device: string, refuse: Refuse, pin?: SshPin) {
  const [busy, setBusy] = useState(false);
  const [receipt, setReceipt] = useState("");
  const press = async (reviewed = "") => {
    if (busy || receipt) return;
    setBusy(true);
    try {
      const request = await replacePin(device,pin,reviewed);
      setReceipt(JSON.stringify(request,null,2));
      toast(`pin replacement requested for ${device}`);
    } catch (e) {
      refuse(problemOf(e));
    } finally {
      setBusy(false);
    }
  };
  return { busy, press, receipt };
}
