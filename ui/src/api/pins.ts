// Display only the current inventory label attached by the installed API.
// The replacement proposal is a public description of an already staged policy.
import type { CurrentPin } from "../inventory/model";
import { ApiProblem, currentSubject, recall, unavailable, type Json } from "./session";

const fields = ["endpoint","previous","previous_policy","fingerprint","policy","history","staged","target"];

function digest(value: unknown, length = 64): value is string {
  return typeof value === "string" && value.length === length && /^[a-f0-9]+$/.test(value) && /[1-9a-f]/.test(value);
}

export function currentPin(row: Json): CurrentPin | null {
  if (row.name === undefined) return null;
  if (typeof row.name !== "string" || !row.name || !digest(row.device,32) ||
      !digest(row.endpoint) || !digest(row.fingerprint) || !Number.isSafeInteger(row.revision) ||
      Number(row.revision) < 1) return unavailable();
  return { identity:row.device, device:row.name, endpoint:row.endpoint, fingerprint:row.fingerprint,
    revision:Number(row.revision), key_type:"SHA-256" };
}

export function proposal(pin:CurrentPin, raw:string): Json {
  const error = new ApiProblem(400, "invalid", "Use the staged policy for this device, current pin and inventory version.");
  if (!raw || raw.length > 4096) throw error;
  let p: Json;
  try { p = JSON.parse(raw); } catch { throw error; }
  const version = recall<number>("inventoryVersion");
  if (!p || Array.isArray(p) || typeof p !== "object" || Object.keys(p).length !== fields.length + 4 ||
      !fields.every(k=>digest(p[k])) || !digest(p.approver,32) || p.approver === currentSubject() ||
      !Number.isSafeInteger(version) || p.inventory_version !== version || p.name !== pin.device ||
      p.device !== pin.identity || p.endpoint !== pin.endpoint || p.previous !== pin.fingerprint ||
      p.fingerprint === p.previous || p.previous_policy === p.policy || p.target === p.staged) throw error;
  return Object.fromEntries([...fields,"device","approver"].map(k=>[k,p[k]]));
}

/** An accepted dispatch returns both its job handle and the digest of the request. */
export function queuedReceipt(value: Json) {
  if (value?.queued !== true || !digest(value.job, 32) || !digest(value.request)) return unavailable();
  return { job: value.job, request: value.request };
}

export function confirmation(value: Json, target: unknown) {
  if (!digest(target)) return unavailable();
  return { operation: "confirm_pin", ...queuedReceipt(value), target } as const;
}
