// Read current site labels only for the devices of the displayed path.
import { ApiProblem, getDeviceSites, tableRows } from "../api/client";

const BATCH = 64;

/** A device's own site wins over the site of its store device on this twin. */
export async function traceSites(twin: string, devices: readonly string[], signal: AbortSignal) {
  const names = [...new Set(devices)];
  const labels = new Map<string, string>();
  let version: string | null = null;
  const read = async (wanted: string[]) => {
    for (let i = 0; i < wanted.length; i += BATCH) {
      const batch = wanted.slice(i, i + BATCH);
      const page = await getDeviceSites(batch, version, signal);
      if (!page.version || (version !== null && version !== page.version)) throw new Error("Inventory changed during site lookup.");
      version = page.version;
      for (const d of page.devices) if (batch.includes(d.name)) labels.set(d.name, d.site);
    }
  };
  await read(names);
  const missing = names.filter((name) => !labels.has(name));
  const aliases = new Map<string, string>();
  let served = twin;
  for (let i = 0; i < missing.length; i += BATCH) {
    const batch = missing.slice(i, i + BATCH);
    const page = await tableRows(served, "devices", {
      device: batch.join(","), columns: "device,store_device", limit: String(batch.length),
    }, signal).catch((error: unknown) => {
      // A transient failure resolving aliases must not hide direct site labels.
      // Discard the whole result on cancellation, stale data or permission changes.
      if (signal.aborted) throw error;
      if (error instanceof TypeError || (error instanceof ApiProblem && error.status >= 500)) return null;
      throw error;
    });
    if (!page) break;
    if (served !== "store" && served !== page.twin.id) throw new ApiProblem(410, "snapshot_replaced", "The devices belong to another snapshot.");
    served = page.twin.id;
    const d = page.columns.indexOf("device");
    const s = page.columns.indexOf("store_device");
    for (const row of page.rows) {
      const name = row[d], store = row[s];
      if (typeof name === "string" && typeof store === "string" && name !== store && batch.includes(name)) aliases.set(name, store);
    }
  }
  const done = new Set(names);
  await read([...new Set(aliases.values())].filter((name) => !done.has(name)));
  const out = new Map<string, string>();
  for (const name of names) {
    const label = labels.get(name) ?? labels.get(aliases.get(name) ?? "");
    if (label) out.set(name, label);
  }
  return out;
}
