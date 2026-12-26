// Every protected view is mounted under a verified, disposable session.
import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { App } from "../App";
import { clearSession, current, identify, onUnauthorized, rememberSearch, stamp } from "../api/session";
import { federation, setUp, signIn } from "../api/access";
import { endBrowserSession } from "./endBrowserSession";
import type { Me } from "../api/types";
import { Card } from "../page/Card";
import { problemText, secondsLeft, waitDetail, waitUntil } from "./model";
import { UserContext } from "./user";
import "./auth.css";

type Phase = { kind:"loading" } | { kind:"signin"; problem?:string; retrySignOut?:boolean } | { kind:"in"; user:Me; generation:number };

/** A problem with the wait of a 429 counted down to 0. */
function useProblem(): [string | null, boolean, (e: unknown) => void, () => void] {
  const [problem, setProblem] = useState<{ detail: string; until: number | null } | null>(null);
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!problem?.until) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [problem]);
  const left = problem?.until ? secondsLeft(problem.until, now) : 0;
  const text = problem ? (problem.until ? (left ? waitDetail(problem.detail, left) : null) : problem.detail) : null;
  const set = (e: unknown) => {
    const t = Date.now();
    setNow(t);
    setProblem({ detail: problemText(e), until: waitUntil(e, t) });
  };
  return [text, left > 0, set, () => setProblem(null)];
}

/** Geometric topology emblem for the sign-in card. */
function BrandMark() {
  return (
    <span class="auth-mark" aria-hidden="true">
      <svg width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
        <path d="M5.5 6.5 14.5 6.5M5.5 6.5 10 14.5M14.5 6.5 10 14.5" />
        <circle cx="5.5" cy="6.5" r="2.2" fill="currentColor" />
        <circle cx="14.5" cy="6.5" r="2.2" fill="currentColor" />
        <circle cx="10" cy="14.5" r="2.2" fill="currentColor" />
      </svg>
    </span>
  );
}
/** A field of a sign-in form: its name above the input, and the message of a refusal below it. */
function Field(props: {
  id: string;
  name: string;
  type: "text" | "password";
  value: string;
  onInput: (v: string) => void;
  autoComplete: string;
  autoFocus?: boolean;
  title?: string;
  message?: string | null;
}) {
  const msg = props.message ? `${props.id}-message` : undefined;
  const attrs = {
    id: props.id,
    autoComplete: props.autoComplete,
    autoFocus: props.autoFocus,
    required: true,
    spellcheck: false,
    title: props.title,
    "aria-invalid": props.message ? true : undefined,
    "aria-describedby": msg,
    value: props.value,
    onInput: (e: { currentTarget: HTMLInputElement }) => props.onInput(e.currentTarget.value),
  };
  return (
    <div class="auth-field">
      <label class="t-label" for={props.id}>
        {props.name}
      </label>
      {props.type === "password" ? <input type="password" {...attrs} /> : <input type="text" class="t-query" {...attrs} />}
      {props.message ? (
        <span id={msg} class="auth-message" role="alert">
          {props.message}
        </span>
      ) : null}
    </div>
  );
}

/** The ground of a page with no frame, and its one card with the emblem, wordmark and title. */
function AuthCard(props: { title: string; children?: ComponentChildren }) {
  return (
    <main class="auth-ground">
      <Card label={props.title} class="auth-card">
        <div class="auth-brand">
          <BrandMark />
          <div class="auth-brand-text">
            <span class="t-wordmark muted">RSIM</span>
            <h1 class="t-title">{props.title}</h1>
          </div>
        </div>
        {props.children}
      </Card>
    </main>
  );
}

function SignInPage(props:{
  message?:string;
  onIn:(user:Me)=>void;
  onSignOut:()=>void;
  retrySignOut?:boolean;
}) {
  const [mode,setMode] = useState<"local"|"sso"|"setup">("local");
  const [name,setName] = useState("");
  const [password,setPassword] = useState("");
  const [credential,setCredential] = useState("");
  const [busy,setBusy] = useState(false);
  const [problem,waiting,setProblem,clear] = useProblem();
  const [message,setMessage] = useState(props.message);
  const select = (kind:typeof mode) => {
    setMode(kind);
    clear();
    setName(""); setPassword(""); setCredential(""); setMessage(undefined);
  };
  const submit = async (e:Event) => {
    e.preventDefault();
    if (busy || waiting) return;
    const id = stamp();
    setBusy(true);
    clear();
    setMessage(undefined);
    try {
      if (mode === "sso") { await federation(name.trim()); return; }
      if (mode === "setup") {
        await setUp(name.trim(),password,credential.trim());
        current(id);
        select("local");
        setMessage("Enrollment complete. Sign in with the new account.");
      } else {
        const user = await signIn(name.trim(),password);
        current(id);
        props.onIn(user);
      }
    } catch (e) {
      if (stamp() === id) setProblem(e);
    } finally { setPassword(""); setCredential(""); setBusy(false); }
  };
  return <AuthCard title={mode === "setup" ? "Enroll first administrator" : "Sign in"}>
    {message && <div role="status" class="auth-message">{message}</div>}
    <form class="auth-form" onSubmit={submit} autoComplete="off">
      <Field id="signin-name" name={mode === "sso" ? "Provider ID" : "User name"} type="text"
             autoComplete="off" autoFocus value={name} onInput={setName}/>
      {mode === "setup" && <Field id="enroll-proof" name="One-time enrollment credential" type="password"
             autoComplete="off" value={credential} onInput={setCredential}/>}
      {mode !== "sso" && <Field id="signin-password" name={mode === "setup" ? "New password" : "Password"} type="password"
             autoComplete={mode === "setup" ? "new-password" : "current-password"} value={password} onInput={setPassword}/>}
      {problem && <div class="auth-alert" role="alert">{problem}</div>}
      <button class="auth-submit" type="submit" disabled={busy || waiting}>
        {mode === "sso" ? "Continue with provider" : mode === "setup" ? "Enroll" : "Sign in"}
      </button>
      {mode !== "local" && <button type="button" class="auth-sso-btn" disabled={busy} onClick={()=>select("local")}>Use a local account</button>}
      {mode === "local" && <>
        <button type="button" class="auth-sso-btn" disabled={busy} onClick={()=>select("sso")}>Single sign-on</button>
        <button type="button" class="auth-sso-btn" disabled={busy} onClick={()=>select("setup")}>First enrollment</button>
      </>}
      {(props.retrySignOut || problem) && (
        <button type="button" class="auth-sso-btn" disabled={busy} onClick={props.onSignOut}>
          {props.retrySignOut ? "Retry sign-out" : "Sign out of this browser"}
        </button>
      )}
    </form>
  </AuthCard>;
}

export function Root({ initial }: { initial:string }) {
  const [phase,setPhase] = useState<Phase>({kind:"loading"});
  const link = useRef(initial);
  const peers = useRef<BroadcastChannel | null>(null);
  const lock = (problem?:string, retrySignOut = false) => {
    clearSession();
    link.current = "";
    setPhase({kind:"signin",problem,retrySignOut});
  };
  const enter = (user:Me) => {
    if (link.current) { rememberSearch(link.current); link.current = ""; }
    setPhase({kind:"in",user,generation:stamp()});
  };
  useEffect(()=>{
    const check = () => {
      clearSession();
      setPhase({kind:"loading"});
      const id = stamp();
      void identify().then(user=>{
        if (stamp()===id) enter(user);
      }).catch(()=>{
        if (stamp()===id) { clearSession(); setPhase({kind:"signin"}); }
      });
    };
    const hide = () => {
      document.documentElement.hidden = true;
      clearSession();
      setPhase({kind:"loading"});
    };
    const resume = () => {
      check();
      // A stale bfcache frame must not be visible before the old tree is unmounted.
      requestAnimationFrame(()=>{ document.documentElement.hidden = false; });
    };
    const show = (event:PageTransitionEvent) => { if (event.persisted) resume(); };
    const move = () => { history.replaceState(null,"","/"); hide(); resume(); };
    onUnauthorized(()=>lock("Access changed. Sign in again."));
    if (typeof BroadcastChannel !== "undefined") {
      peers.current = new BroadcastChannel("rsim.session.v2");
      peers.current.onmessage = ()=>lock("Session changed in another tab.");
    }
    window.addEventListener("pagehide",hide);
    window.addEventListener("pageshow",show);
    window.addEventListener("popstate",move);
    check();
    return ()=>{
      onUnauthorized(null);
      peers.current?.close();
      window.removeEventListener("pagehide",hide);
      window.removeEventListener("pageshow",show);
      window.removeEventListener("popstate",move);
      clearSession();
    };
  },[]);
  useEffect(()=>{
    if (phase.kind!=="in") return;
    const id = phase.generation;
    let active = true;
    const check = () => {
      if (!active || stamp()!==id || document.hidden) return;
      void identify().catch(()=>{ if (active && stamp()===id) lock("Session unavailable. Sign in again."); });
    };
    const timer = window.setInterval(check,30000);
    document.addEventListener("visibilitychange",check);
    return ()=>{ active=false; clearInterval(timer); document.removeEventListener("visibilitychange",check); };
  },[phase]);
  const renderedAt = stamp();
  const leave = async () => {
    // Ignore a second click or a control from a tab that has just locked.
    if (renderedAt !== stamp()) return;
    setPhase({kind:"loading"});
    const ending = endBrowserSession();
    peers.current?.postMessage("lock");
    const result = await ending;
    if (result === "confirmed") lock();
    if (result === "unconfirmed") lock("Local data cleared. Server sign-out was not confirmed.", true);
  };
  if (phase.kind==="loading") return <main class="auth-ground" aria-busy="true"/>;
  if (phase.kind==="signin") return <SignInPage
    key={renderedAt} message={phase.problem} retrySignOut={phase.retrySignOut}
    onSignOut={()=>void leave()}
    onIn={user=>{peers.current?.postMessage("lock"); enter(user);}}
  />;
  return <UserContext.Provider value={phase.user}>
    <App key={phase.generation} user={phase.user} onSignOut={()=>void leave()}/>
  </UserContext.Provider>;
}
