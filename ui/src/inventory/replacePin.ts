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
export function useReplacePin(device: string, refuse: Refuse): { busy: boolean; press: () => Promise<void> } {
  const [busy, setBusy] = useState(false);
  const press = async () => {
    setBusy(true);
    try {
      const name = await replacePin(device);
      toast(`pin replacement requested for ${name}`);
    } catch (e) {
      refuse(problemOf(e));
    } finally {
      setBusy(false);
    }
  };
  return { busy, press };
}
