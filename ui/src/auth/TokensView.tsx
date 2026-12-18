// The Tokens view: the API tokens of the signed-in user, the form of a new
// token with the selectable scopes of the user, optional table restrictions,
// the text of a new token one time, and the revoke of a token.
import { NO_FILL } from "../page/nofill";
import { useEffect, useMemo, useState } from "preact/hooks";
import { createToken, listTokens, revokeToken } from "../api/client";
import type { Me, NewToken, TokenInfo } from "../api/types";
import { Card, Empty } from "../page/Card";
import { Icon } from "../page/Icon";
import { Pill } from "../page/Pill";
import { useVirtualRows } from "../page/VirtualRows";
import { toast, toastProblem } from "../page/notes";
import { SIZE } from "../theme";
import {
  ALL_TABLES,
  TOKEN_SCOPE_GROUPS,
  chosenScopes,
  daysValue,
  isoSeconds,
  problemText,
  selectableTokenScopes,
  timeText,
  tokenState,
} from "./model";

type FormProblem = { at: "days" | "scopes" | "tables" | "form"; text: string } | null;

function NewTokenForm(props: { user: Me; onMade: (t: NewToken) => void; onCancel: () => void }) {
  const selectable = useMemo(() => selectableTokenScopes(props.user), [props.user]);
  const federated = props.user.auth_source !== "local";
  const maxDays = federated ? (props.user.sso_token_max_days ?? 30) : null;
  const userTables = props.user.tables ?? null;
  const availableTables = userTables ?? ALL_TABLES;

  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<Set<string>>(() => new Set(selectable));
  const [restrictTables, setRestrictTables] = useState(false);
  const [tables, setTables] = useState<Set<string>>(() => new Set(availableTables));
  const [days, setDays] = useState(() => (maxDays !== null ? String(maxDays) : ""));
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<FormProblem>(null);

  const toggleScope = (s: string) => {
    setProblem(null);
    setScopes((cur) => {
      const next = new Set(cur);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });
  };

  const toggleTable = (t: string) => {
    setProblem(null);
    setTables((cur) => {
      const next = new Set(cur);
      if (next.has(t)) next.delete(t);
      else next.add(t);
      return next;
    });
  };

  const submit = (e: Event) => {
    e.preventDefault();
    const d = daysValue(days, maxDays);
    if (d === "invalid" || (federated && d === null)) {
      setProblem({ at: "days", text: maxDays !== null ? `1 to ${maxDays} days required` : "days not valid" });
      return;
    }
    const chosen = chosenScopes(selectable, scopes);
    if (!chosen.length) {
      setProblem({ at: "scopes", text: "no scope" });
      return;
    }
    let allowedTables: string[] | null = null;
    if (chosen.includes("rsim.twin.tables") && restrictTables) {
      const picked = availableTables.filter((t) => tables.has(t));
      if (!picked.length) {
        setProblem({ at: "tables", text: "select at least one table" });
        return;
      }
      allowedTables = picked;
    }
    setBusy(true);
    setProblem(null);
    createToken({ name: name.trim(), scopes: chosen, allowed_tables: allowedTables, expires_days: d })
      .then(props.onMade)
      .catch((x: unknown) => setProblem({ at: "form", text: problemText(x) }))
      .finally(() => setBusy(false));
  };

  const message = (at: "days" | "scopes" | "tables" | "form", id: string) =>
    problem?.at === at ? (
      <span id={id} class="auth-message" role="alert">
        {problem.text}
      </span>
    ) : null;

  const held = new Set(selectable);
  const groups = TOKEN_SCOPE_GROUPS.map((g) => ({ label: g.label, scopes: g.scopes.filter((s) => held.has(s)) })).filter((g) => g.scopes.length > 0);

  return (
    <Card title="New token">
      <form class="token-form" aria-label="New token" onSubmit={submit}>
        <div class="auth-field">
          <label class="t-label" for="token-name">
            name
          </label>
          <input {...NO_FILL}
            id="token-name"
            type="text"
            class="t-query"
            value={name}
            spellcheck={false}
            autoFocus
            required
            aria-invalid={problem?.at === "form" ? true : undefined}
            aria-describedby={problem?.at === "form" ? "token-form-message" : undefined}
            onInput={(e) => {
              setName(e.currentTarget.value);
              if (problem?.at === "form") setProblem(null);
            }}
          />
          {message("form", "token-form-message")}
        </div>
        <div class="auth-field">
          <span class="t-label" id="token-scopes-label">
            scopes
          </span>
          <div class="token-scope-groups" role="group" aria-labelledby="token-scopes-label" aria-describedby={problem?.at === "scopes" ? "token-scopes-message" : undefined}>
            {groups.map((g) => (
              <div key={g.label} class="token-scope-group">
                <span class="t-label">{g.label}</span>
                <span class="scopes">
                  {g.scopes.map((s) => (
                    <label key={s}>
                      <input type="checkbox" checked={scopes.has(s)} onChange={() => toggleScope(s)} />
                      <span class="t-value">{s}</span>
                    </label>
                  ))}
                </span>
              </div>
            ))}
          </div>
          {message("scopes", "token-scopes-message")}
        </div>
        {scopes.has("rsim.twin.tables") && availableTables.length > 0 ? (
          <div class="auth-field">
            <label class="token-check">
              <input
                type="checkbox"
                checked={restrictTables}
                onChange={(e) => {
                  setRestrictTables(e.currentTarget.checked);
                  if (problem?.at === "tables") setProblem(null);
                }}
              />
              <span class="t-label">Restrict to specific tables</span>
            </label>
            {restrictTables ? (
              <span class="scopes" role="group" aria-label="Allowed tables">
                {availableTables.map((t) => (
                  <label key={t}>
                    <input type="checkbox" checked={tables.has(t)} onChange={() => toggleTable(t)} />
                    <span class="t-value">{t}</span>
                  </label>
                ))}
              </span>
            ) : null}
            {message("tables", "token-tables-message")}
          </div>
        ) : null}
        <div class="auth-field">
          <label class="t-label" for="token-days">
            expiry
          </label>
          <span class="group">
            <input {...NO_FILL}
              id="token-days"
              type="text"
              inputMode="numeric"
              class="t-query token-days"
              value={days}
              placeholder={federated ? String(maxDays) : "no expiry"}
              required={federated}
              aria-invalid={problem?.at === "days" ? true : undefined}
              aria-describedby={problem?.at === "days" ? "token-days-message" : undefined}
              onInput={(e) => {
                setDays(e.currentTarget.value);
                if (problem?.at === "days") setProblem(null);
              }}
            />
            <span class="muted">{maxDays !== null ? `days (max ${maxDays})` : "days"}</span>
          </span>
          {message("days", "token-days-message")}
        </div>
        <span class="group token-actions">
          <button type="submit" disabled={busy}>
            Add token
          </button>
          <button type="button" onClick={props.onCancel}>
            Cancel
          </button>
        </span>
      </form>
    </Card>
  );
}

/**
 * The button that revokes a token: the first press names the token, the
 * second press revokes it, and Escape or a move of the focus cancels.
 */
function RevokeButton(props: { name: string; onRevoke: () => void }) {
  const [armed, setArmed] = useState(false);
  return (
    <button
      type="button"
      class="danger"
      aria-pressed={armed}
      aria-label={`Revoke ${props.name}`}
      onClick={(e) => {
        if (!armed) {
          e.currentTarget.focus();
          setArmed(true);
        } else {
          setArmed(false);
          props.onRevoke();
        }
      }}
      onKeyDown={(e) => {
        if (e.key === "Escape" && armed) {
          e.preventDefault();
          e.stopPropagation();
          setArmed(false);
        }
      }}
      onBlur={() => setArmed(false)}
    >
      {armed ? `Revoke ${props.name}` : "Revoke"}
    </button>
  );
}

const HEADS = ["name", "scopes", "tables", "created", "expires", "last used", "state", ""];

/** The tokens as a table with virtual rows, each row measured. */
function TokenTable(props: { tokens: TokenInfo[]; now: string; onRevoke: (t: TokenInfo) => void }) {
  const v = useVirtualRows({ count: props.tokens.length, estimate: SIZE.button + 2 * SIZE.buttonGap, head: SIZE.button });
  const { first, end, padTop, padBottom } = v.window;
  const rows: preact.JSX.Element[] = [];
  for (let i = first; i < end; i++) {
    const t = props.tokens[i]!;
    const state = tokenState(t, props.now);
    rows.push(
      <div key={t.id} ref={v.measure(i)} class="token-row" role="row" aria-rowindex={i + 2}>
        <span class="t-value" role="cell">
          {t.name}
        </span>
        <span class="t-value" role="cell">
          {t.scopes.join(", ")}
        </span>
        <span class={t.allowed_tables ? "t-value" : "muted"} role="cell">
          {t.allowed_tables ? t.allowed_tables.join(", ") : "all"}
        </span>
        <span class="t-value" role="cell">
          {timeText(t.created_at, "")}
        </span>
        <span class={t.expires_at ? "t-value" : "muted"} role="cell">
          {timeText(t.expires_at, "never")}
        </span>
        <span class={t.last_used_at ? "t-value" : "muted"} role="cell">
          {timeText(t.last_used_at, "never")}
        </span>
        <span role="cell">{state === "active" ? <Pill tone="deliver">active</Pill> : <span class="muted">{state}</span>}</span>
        <span role="cell">{state === "active" ? <RevokeButton name={t.name} onRevoke={() => props.onRevoke(t)} /> : null}</span>
      </div>,
    );
  }
  return (
    <div ref={v.boxRef} class="token-box" onScroll={v.onScroll} role="table" aria-label="API tokens" aria-rowcount={props.tokens.length + 1}>
      <div class="token-row token-head t-label" role="row" aria-rowindex={1}>
        {HEADS.map((h) => (
          <span role="columnheader">{h}</span>
        ))}
      </div>
      <div style={{ height: `${padTop}px` }} />
      {rows}
      <div style={{ height: `${padBottom}px` }} />
    </div>
  );
}

export function TokensView(props: { user: Me }) {
  const [tokens, setTokens] = useState<TokenInfo[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [made, setMade] = useState<NewToken | null>(null);

  const reload = () =>
    listTokens()
      .then((t) => {
        setTokens(t);
        setProblem(null);
      })
      .catch((e: unknown) => setProblem(problemText(e)));

  useEffect(() => {
    void reload();
  }, []);

  const revoke = (t: TokenInfo) => {
    revokeToken(t.id)
      .then(() => {
        toast(`${t.name} revoked`);
        return reload();
      })
      .catch((e: unknown) => toastProblem(problemText(e)));
  };

  const copy = (text: string) =>
    navigator.clipboard
      .writeText(text)
      .then(() => toast("token copied"))
      .catch(() => toastProblem("token not copied"));

  const now = isoSeconds(Date.now());
  return (
    <>
      {made ? (
        <Card
          title={made.info.name}
          foot={
            <>
              <button type="button" onClick={() => copy(made.token)}>
                <span class="with-icon">
                  <Icon name="copy" />
                  Copy token
                </span>
              </button>
              <button type="button" onClick={() => setMade(null)}>
                Hide token
              </button>
            </>
          }
        >
          <span class="t-value token-text">{made.token}</span>
        </Card>
      ) : null}
      {adding ? (
        <NewTokenForm
          user={props.user}
          onCancel={() => setAdding(false)}
          onMade={(t) => {
            setMade(t);
            setAdding(false);
            void reload();
          }}
        />
      ) : null}
      <Card
        title="My API tokens"
        head={
          <span class="page-actions">
            <button type="button" aria-pressed={adding} onClick={() => setAdding(!adding)}>
              <span class="with-icon">
                <Icon name="add" />
                Add token
              </span>
            </button>
          </span>
        }
        flush
        fill
        class="token-card"
      >
        {problem ? (
          <Empty problem>{problem}</Empty>
        ) : !tokens ? (
          <Empty>loading</Empty>
        ) : !tokens.length ? (
          <Empty>no token</Empty>
        ) : (
          <TokenTable tokens={tokens} now={now} onRevoke={revoke} />
        )}
      </Card>
    </>
  );
}
