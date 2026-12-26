import { signOut } from "../api/access";
import { clearSession, stamp } from "../api/session";

// A failed write is ambiguous. Only a new user action may send another one.
// A later lock or sign-in in this browser owns the screen and its controls.
export async function endBrowserSession(): Promise<"confirmed" | "unconfirmed" | "superseded"> {
  clearSession();
  const id = stamp();
  try {
    await signOut();
    return stamp() === id ? "confirmed" : "superseded";
  } catch {
    return stamp() === id ? "unconfirmed" : "superseded";
  }
}
