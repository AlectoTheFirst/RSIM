// The press of "Read sites from a source": the request of a site import of an
// Infrahub device, with a toast after the request and the problem of a refusal.
import { useState } from "preact/hooks";
import { importSites } from "../api/client";
import { toast } from "../page/notes";
import type { ResolvedDevice } from "./model";
import { type Refuse, problemOf } from "./parts";

/** True when the user can write the inventory and request collection and the device is an Infrahub device with `import_sites` on. */
export function showsImportSites(canWrite: boolean, canCollect: boolean, device: ResolvedDevice | undefined): boolean {
  return canWrite && canCollect && device?.vendor === "infrahub" && device.settings.import_sites.value === "on";
}

/** The state of the button "Read sites from a source" of a device: busy from a press to the answer. */
export function useImportSites(device: string, refuse: Refuse): { busy: boolean; press: () => Promise<void> } {
  const [busy, setBusy] = useState(false);
  const press = async () => {
    setBusy(true);
    try {
      const name = await importSites(device);
      toast(`site import requested for ${name}`);
    } catch (e) {
      refuse(problemOf(e));
    } finally {
      setBusy(false);
    }
  };
  return { busy, press };
}
