import { current, currentSubject, exchange, identify, invalidate, signal, stamp, unavailable, type Json } from "./session";

const encoder = new TextEncoder();
const encode = (v: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(v))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
function bytes(text: string) {
  if (!/^[\w-]+$/.test(text)) return unavailable();
  return Uint8Array.from(atob(text.replaceAll("-","+").replaceAll("_","/")), c => c.charCodeAt(0));
}
async function hash(...parts: Uint8Array[]) {
  const data = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) { data.set(part, offset); offset += part.length; }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

type Challenge = {
  attempt: string; challenge: string; subject: string; approval: boolean; review: string | null;
  user_verification: boolean; password_required: boolean; credentials: { id: string; handle: string }[];
};

async function assertion(nonce: Uint8Array<ArrayBuffer>, credentials: {id:string}[], abort: AbortSignal) {
  if (credentials.length === 0) return unavailable();
  const key = await navigator.credentials.get({ signal: abort, publicKey: {
    challenge: nonce, userVerification: "required", timeout: 90000, rpId: location.hostname,
    allowCredentials: credentials.map(c => ({ type: "public-key", id: bytes(c.id) })),
  }});
  if (!(key instanceof PublicKeyCredential) || !(key.response instanceof AuthenticatorAssertionResponse)) return unavailable();
  const r = key.response;
  return { credential: key.id, client_data: encode(r.clientDataJSON), authenticator_data: encode(r.authenticatorData),
    signature: encode(r.signature), user_handle: r.userHandle ? encode(r.userHandle) : null };
}

async function register(c: Challenge, abort: AbortSignal) {
  const nonce = bytes(c.challenge);
  const created = await navigator.credentials.create({ signal: abort, publicKey: {
    rp: { id: location.hostname, name: "RSIM" },
    user: { id: bytes(c.subject), name: c.subject, displayName: "RSIM account" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }], challenge: nonce,
    excludeCredentials: c.credentials.map(k => ({ type: "public-key", id: bytes(k.id) })),
    authenticatorSelection: { userVerification: "required", residentKey: "discouraged" },
    timeout: 90000, attestation: "none",
  }});
  if (!(created instanceof PublicKeyCredential) || !(created.response instanceof AuthenticatorAttestationResponse)) return unavailable();
  const r = created.response;
  const spki = r.getPublicKey();
  if (!spki || r.getPublicKeyAlgorithm() !== -7) return unavailable();
  const key = new Uint8Array(spki).slice(-65);
  if (key.length !== 65 || key[0] !== 4) return unavailable();
  const digest = await hash(key, await hash(encoder.encode(created.id)));
  const proof = await hash(encoder.encode("rsim.register.v1\0"), nonce, await hash(new Uint8Array(r.getAuthenticatorData())));
  const confirm = await assertion(proof, [created], abort);
  return { digest, registration: { client_data: encode(r.clientDataJSON), attestation: encode(r.attestationObject), confirm } };
}

// The offline device retains its private key. Only the single-use public
// challenge and its detached signature pass through this view.
type Proof = { password?: string; owner_signature?: string; second_signature?: string; reviewer_signature?: string };
function proofDialog(password: boolean, approval: string | null, abort: AbortSignal, backup: boolean): Promise<Proof> {
  if (!password && !approval) return Promise.resolve({});
  return new Promise((resolve, reject) => {
    const dialog = document.createElement("dialog");
    dialog.className = "auth-review";
    const form = document.createElement("form");
    form.className = "auth-form";
    const title = document.createElement("h2");
    title.textContent = "Confirm access";
    form.append(title);
    const input = (label: string, type: string) => {
      const field = document.createElement("input");
      const name = document.createElement("label");
      name.textContent = label;
      field.required = true;
      field.autocomplete = "off";
      field.type = type;
      name.append(field);
      form.append(name);
      return field;
    };
    const secret = password ? input("Current password", "password") : null;
    if (approval) {
      const info = document.createElement("p");
      info.textContent = "Review this request on the offline approval device. Enter only the signed reply.";
      const challenge = document.createElement("textarea");
      challenge.readOnly = true;
      challenge.value = approval;
      challenge.rows = 7;
      form.append(info, challenge);
    }
    const signature = approval ? input(backup ? "Owner signature" : "One-time signature", "text") : null;
    const second = backup ? input("Second approver signature", "text") : null;
    const reviewer = backup ? input("Independent reviewer signature", "text") : null;
    const ok = document.createElement("button");
    ok.type = "submit";
    ok.className = "auth-submit";
    ok.textContent = "Confirm";
    const back = document.createElement("button");
    back.type = "button";
    back.textContent = "Cancel";
    const close = () => {
      abort.removeEventListener("abort", cancel);
      form.reset();
      dialog.close();
      dialog.remove();
    };
    const cancel = () => { close(); reject(new DOMException("Cancelled", "AbortError")); };
    back.onclick = cancel;
    dialog.oncancel = cancel;
    form.onsubmit = (event) => {
      event.preventDefault();
      const result = { password: secret?.value, owner_signature: signature?.value.trim(),
        second_signature: second?.value.trim(), reviewer_signature: reviewer?.value.trim() };
      close();
      resolve(result);
    };
    form.append(ok,back);
    dialog.append(form);
    document.body.append(dialog);
    abort.addEventListener("abort",cancel,{once:true});
    if (abort.aborted) { cancel(); return; }
    dialog.showModal();
  });
}

export async function access(intent: Json, password?: string, newPassword?: string) {
  const id = stamp();
  const abort = signal();
  const first = await exchange("/v1/auth/access", { intent, password });
  if (first.status !== 202) return unavailable();
  const c: Challenge = await first.json();
  current(id);
  if (!c?.attempt || !c.challenge || !Array.isArray(c.credentials)) return unavailable();
  if (intent.operation !== "login") {
    const subject = Array.from(bytes(c.subject), b=>b.toString(16).padStart(2,"0")).join("");
    if (subject !== currentSubject()) { invalidate(); return unavailable(); }
  }
  const response: Json = { attempt: c.attempt, new_password: newPassword };
  if (c.user_verification) response.assertion = await assertion(bytes(c.challenge), c.credentials, abort);
  let digest = new Uint8Array(32);
  if (intent.operation === "register") {
    const factor = await register(c, abort);
    digest = factor.digest;
    response.registration = factor.registration;
  }
  current(id);
  if (c.approval && !c.review) return unavailable();
  const request = c.approval ? JSON.stringify({review:c.review,new_key:encode(digest.buffer)},null,2) : null;
  const backup = intent.operation === "review_backup";
  if (backup && !request) return unavailable();
  const proof = await proofDialog(c.password_required && password === undefined, request, abort, backup);
  current(id);
  response.owner_signature = proof.owner_signature;
  response.second_signature = proof.second_signature;
  response.reviewer_signature = proof.reviewer_signature;
  const final = await exchange("/v1/auth/access", { intent, password: password ?? proof.password, response });
  if (final.status !== 200) return unavailable();
  const value = await final.json();
  current(id);
  let user;
  try { user = await identify(true); }
  catch (e) { invalidate(); throw e; }
  current(id);
  return { user, value };
}

export async function federation(provider: string) {
  const r = await exchange("/v1/auth/federation/start", { provider });
  const result = await r.json();
  const target = new URL(result.redirect);
  if (target.protocol !== "https:" || target.username || target.password || target.hash) return unavailable();
  location.replace(target.href);
}

export async function signIn(name: string, password: string) {
  return (await access({operation:"login",account:name}, password)).user;
}
export async function setUp(name: string, password: string, credential: string) {
  const r = await exchange("/v1/auth/setup", { name, password, credential });
  if (r.status !== 204) return unavailable();
}
export async function signOut() {
  const r = await exchange("/v1/auth/logout");
  if (r.status !== 204) return unavailable();
}
