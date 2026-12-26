import { send } from "../api/request";
import { current, signal, stamp } from "../api/session";
import { toastProblem } from "./notes";

// The browser cannot guarantee erasure of a downloaded file. Only render
// the newly authorized transfer, as inert text, for a bounded interval.
export function review(value:unknown, title:string) {
  const dialog = document.createElement("dialog");
  dialog.className = "auth-review";
  const label = document.createElement("h2");
  label.textContent = title;
  const text = document.createElement("pre");
  text.textContent = typeof value === "string" ? value : JSON.stringify(value,null,2);
  const close = document.createElement("button");
  close.type = "button";
  close.textContent = "Close private view";
  const abort = signal();
  const clear = () => {
    abort.removeEventListener("abort",clear);
    clearTimeout(timer);
    text.textContent = "";
    dialog.close();
    dialog.remove();
  };
  const timer = window.setTimeout(clear,60000);
  abort.addEventListener("abort",clear,{once:true});
  close.onclick = clear;
  dialog.oncancel = clear;
  dialog.append(label,text,close);
  document.body.append(dialog);
  dialog.showModal();
}

export async function saveFile(selector:string, name:string) {
  const id = stamp();
  try {
    const value = await (await send(selector)).json();
    current(id);
    if (typeof value.text === "string") review(value.text,name);
    else if (typeof value.bytes === "string" && String(value.media_type).startsWith("text/"))
      review(new TextDecoder().decode(Uint8Array.from(atob(value.bytes), c=>c.charCodeAt(0))),name);
    else review(value,name);
  } catch {
    if (stamp() === id) toastProblem("Export unavailable");
  }
}
