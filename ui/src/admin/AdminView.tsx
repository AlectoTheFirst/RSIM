// The Settings view: administration of users, access tiers, SSO providers,
// group mappings, API tokens, authentication settings, Git sources and audit
// events.
import { NO_FILL } from "../page/nofill";
import { useEffect, useState } from "preact/hooks";
import {
  createGroupMapping,
  deleteGithubSource,
  deleteGroupMapping,
  deleteSsoProvider,
  deleteTier,
  deleteUser,
  getAuthSettings,
  getSecretKey,
  listAdminTokens,
  listAuthEvents,
  listGithubSources,
  listGroupMappings,
  listSsoProviders,
  listTiers,
  listUsers,
  putAuthSettings,
  putGithubSource,
  putGroupMapping,
  putSsoProvider,
  putTier,
  putUser,
  revokeAdminToken,
  syncGithubSource,
} from "../api/client";
import type {
  AccessTier,
  AdminTokenInfo,
  AuthEvent,
  AuthSettings,
  GithubSource,
  GroupMapping,
  Me,
  SsoProtocol,
  SsoProvider,
  User,
} from "../api/types";
import { ALL_TABLES, TOKEN_SCOPE_GROUPS, TOKEN_SCOPES, isoSeconds, problemText, timeText, tokenState } from "../auth/model";
import { Card, Empty, PageHead } from "../page/Card";
import { Icon } from "../page/Icon";
import { Pill } from "../page/Pill";
import { Tabs } from "../page/Tabs";
import { toast, toastProblem } from "../page/notes";
import { type GithubFields, githubBody, githubFields, webhookUrl } from "./github";
import "./admin.css";

type AdminTab = "users" | "tiers" | "groups" | "providers" | "tokens" | "github" | "settings" | "events";

const ADMIN_TABS: readonly { id: AdminTab; label: string }[] = [
  { id: "users", label: "Users" },
  { id: "tiers", label: "Access tiers" },
  { id: "groups", label: "Group mappings" },
  { id: "providers", label: "SSO providers" },
  { id: "tokens", label: "API tokens" },
  { id: "github", label: "GitHub" },
  { id: "settings", label: "Settings" },
  { id: "events", label: "Events" },
];

/** Two-press destructive button that cancels on Escape or blur. */
function ArmedButton(props: { label: string; name: string; onConfirm: () => void }) {
  const [armed, setArmed] = useState(false);
  return (
    <button
      type="button"
      class="danger"
      aria-pressed={armed}
      aria-label={`${props.label} ${props.name}`}
      onClick={(e) => {
        if (!armed) {
          e.currentTarget.focus();
          setArmed(true);
        } else {
          setArmed(false);
          props.onConfirm();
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
      {armed ? `${props.label} ${props.name}` : props.label}
    </button>
  );
}

/** Splits PEM certificates from a single textarea value. */
function parsePemCertificates(raw: string): string[] {
  const matches = raw.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
  if (matches && matches.length > 0) return matches.map((s) => s.trim());
  const trimmed = raw.trim();
  return trimmed ? [trimmed] : [];
}

function UsersTab(props: { currentUser: Me; tiers: AccessTier[]; onChanged: () => void }) {
  const [users, setUsers] = useState<User[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [editing, setEditing] = useState<User | "new" | null>(null);
  const [name, setName] = useState("");
  const [tier, setTier] = useState("read-all");
  const [password, setPassword] = useState("");
  const [ownTokens, setOwnTokens] = useState(false);
  const [disabled, setDisabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  const reload = () =>
    listUsers()
      .then((list) => {
        setUsers(list);
        setProblem(null);
      })
      .catch((e: unknown) => setProblem(problemText(e)));

  useEffect(() => {
    void reload();
  }, []);

  const openNew = () => {
    setEditing("new");
    setName("");
    setTier(props.tiers.some((t) => t.name === "read-all") ? "read-all" : (props.tiers[0]?.name ?? "read-all"));
    setPassword("");
    setOwnTokens(false);
    setDisabled(false);
    setFormErr(null);
  };

  const openEdit = (u: User) => {
    setEditing(u);
    setName(u.name);
    setTier(u.tier ?? props.tiers[0]?.name ?? "read-all");
    setPassword("");
    setOwnTokens(u.manage_own_api_keys);
    setDisabled(u.disabled);
    setFormErr(null);
  };

  const isLocalEdit = editing === "new" || (editing !== null && editing.auth_source === "local");

  const save = (e: Event) => {
    e.preventDefault();
    const targetName = editing === "new" ? name.trim() : editing!.name;
    if (!targetName) {
      setFormErr("user name is required");
      return;
    }
    setBusy(true);
    setFormErr(null);
    putUser(targetName, {
      tier: isLocalEdit ? tier : null,
      password: isLocalEdit && password ? password : null,
      disabled,
      manage_own_api_keys: isLocalEdit ? ownTokens : null,
    })
      .then(() => {
        toast(`${targetName} saved`);
        setEditing(null);
        props.onChanged();
        return reload();
      })
      .catch((x: unknown) => setFormErr(problemText(x)))
      .finally(() => setBusy(false));
  };

  const remove = (u: User) => {
    deleteUser(u.name)
      .then(() => {
        toast(`${u.name} deleted`);
        if (editing !== "new" && editing?.name === u.name) setEditing(null);
        return reload();
      })
      .catch((x: unknown) => toastProblem(problemText(x)));
  };

  return (
    <>
      {editing !== null ? (
        <Card title={editing === "new" ? "New local user" : `Edit ${editing.name}`}>
          <form class="admin-form" onSubmit={save}>
            <div class="admin-form-grid">
              {editing === "new" ? (
                <div class="admin-field">
                  <label class="t-label" for="admin-user-name">
                    User name
                  </label>
                  <input
                    id="admin-user-name"
                    type="text"
                    class="t-query"
                    value={name}
                    required
                    spellcheck={false}
                    autoFocus
                    onInput={(e) => setName(e.currentTarget.value)}
                  />
                </div>
              ) : null}
              {isLocalEdit ? (
                <>
                  <div class="admin-field">
                    <label class="t-label" for="admin-user-tier">
                      Access tier
                    </label>
                    <select id="admin-user-tier" class="t-value" value={tier} onChange={(e) => setTier(e.currentTarget.value)}>
                      {props.tiers.map((t) => (
                        <option key={t.name} value={t.name}>
                          {t.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div class="admin-field">
                    <label class="t-label" for="admin-user-password">
                      {editing === "new" ? "Password" : "New password"}
                    </label>
                    <input
                      id="admin-user-password"
                      type="password"
                      value={password}
                      required={editing === "new"}
                      placeholder={editing === "new" ? "" : "unchanged"}
                      autoComplete="new-password"
                      onInput={(e) => setPassword(e.currentTarget.value)}
                    />
                  </div>
                  <label class="admin-check">
                    <input type="checkbox" checked={ownTokens} onChange={(e) => setOwnTokens(e.currentTarget.checked)} />
                    <span>Manage own API keys</span>
                  </label>
                </>
              ) : null}
              <label class="admin-check">
                <input type="checkbox" checked={disabled} onChange={(e) => setDisabled(e.currentTarget.checked)} />
                <span>Disabled</span>
              </label>
            </div>
            {formErr ? (
              <span class="auth-message" role="alert">
                {formErr}
              </span>
            ) : null}
            <span class="group">
              <button type="submit" disabled={busy}>
                Save
              </button>
              <button type="button" onClick={() => setEditing(null)}>
                Cancel
              </button>
            </span>
          </form>
        </Card>
      ) : null}
      <Card
        title="Users"
        head={
          <span class="page-actions">
            <button type="button" onClick={openNew}>
              <span class="with-icon">
                <Icon name="add" />
                Add local user
              </span>
            </button>
          </span>
        }
        flush
        fill
      >
        {problem ? (
          <Empty problem>{problem}</Empty>
        ) : !users ? (
          <Empty>loading</Empty>
        ) : !users.length ? (
          <Empty>no user</Empty>
        ) : (
          <div class="admin-table-wrap" role="table" aria-label="Users">
            <div class="admin-row users admin-head t-label" role="row">
              <span role="columnheader">name</span>
              <span role="columnheader">source</span>
              <span role="columnheader">tiers</span>
              <span role="columnheader">own tokens</span>
              <span role="columnheader">state</span>
              <span role="columnheader">created</span>
              <span role="columnheader" />
            </div>
            {users.map((u) => (
              <div key={u.name} class="admin-row users" role="row">
                <span class="t-value" role="cell">
                  {u.name}
                </span>
                <span class="t-value" role="cell">
                  {u.provider ? `${u.auth_source} (${u.provider})` : u.auth_source}
                </span>
                <span class="t-value" role="cell">
                  {u.tiers.length ? u.tiers.join(", ") : u.tier ?? "none"}
                </span>
                <span class={u.manage_own_api_keys ? "t-value" : "muted"} role="cell">
                  {u.manage_own_api_keys ? "yes" : "no"}
                </span>
                <span role="cell">
                  {u.disabled ? <Pill tone="drop">disabled</Pill> : <Pill tone="deliver">active</Pill>}
                </span>
                <span class="t-value" role="cell">
                  {timeText(u.created_at, "")}
                </span>
                <span class="admin-actions" role="cell">
                  <button type="button" onClick={() => openEdit(u)}>
                    Edit
                  </button>
                  {u.name !== props.currentUser.name ? (
                    <ArmedButton label="Delete" name={u.name} onConfirm={() => remove(u)} />
                  ) : null}
                </span>
              </div>
            ))}
          </div>
        )}
      </Card>
    </>
  );
}

function TiersTab(props: { tiers: AccessTier[] | null; problem: string | null; reload: () => Promise<void> }) {
  const [editing, setEditing] = useState<AccessTier | "new" | null>(null);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<Set<string>>(() => new Set(["rsim.twin.query", "rsim.twin.topology"]));
  const [restrictTables, setRestrictTables] = useState(false);
  const [tables, setTables] = useState<Set<string>>(() => new Set(ALL_TABLES));
  const [defaultOwnTokens, setDefaultOwnTokens] = useState(false);
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  const openNew = () => {
    setEditing("new");
    setName("");
    setScopes(new Set(["rsim.twin.query", "rsim.twin.topology"]));
    setRestrictTables(false);
    setTables(new Set(ALL_TABLES));
    setDefaultOwnTokens(false);
    setFormErr(null);
  };

  const openEdit = (t: AccessTier) => {
    setEditing(t);
    setName(t.name);
    setScopes(new Set(t.scopes));
    setRestrictTables(t.allowed_tables != null);
    setTables(new Set(t.allowed_tables ?? ALL_TABLES));
    setDefaultOwnTokens(t.default_own_tokens);
    setFormErr(null);
  };

  const toggleScope = (s: string) => {
    setFormErr(null);
    setScopes((cur) => {
      const next = new Set(cur);
      if (next.has(s)) next.delete(s);
      else next.add(s);
      return next;
    });
  };

  const toggleTable = (t: string) => {
    setFormErr(null);
    setTables((cur) => {
      const next = new Set(cur);
      if (next.has(t)) next.delete(t);
      else next.add(t);
      return next;
    });
  };

  const save = (e: Event) => {
    e.preventDefault();
    const targetName = editing === "new" ? name.trim() : editing!.name;
    const chosenScopes = TOKEN_SCOPES.filter((s) => scopes.has(s));
    if (!targetName) {
      setFormErr("tier name is required");
      return;
    }
    if (!chosenScopes.length) {
      setFormErr("select at least one scope");
      return;
    }
    let allowedTables: string[] | null = null;
    if (chosenScopes.includes("rsim.twin.tables") && restrictTables) {
      const chosenTables = ALL_TABLES.filter((t) => tables.has(t));
      if (!chosenTables.length) {
        setFormErr("select at least one table");
        return;
      }
      allowedTables = chosenTables;
    }
    setBusy(true);
    setFormErr(null);
    putTier(targetName, {
      scopes: chosenScopes,
      allowed_tables: allowedTables,
      default_own_tokens: defaultOwnTokens,
    })
      .then(() => {
        toast(`${targetName} saved`);
        setEditing(null);
        return props.reload();
      })
      .catch((x: unknown) => setFormErr(problemText(x)))
      .finally(() => setBusy(false));
  };

  const remove = (t: AccessTier) => {
    deleteTier(t.name)
      .then(() => {
        toast(`${t.name} deleted`);
        if (editing !== "new" && editing?.name === t.name) setEditing(null);
        return props.reload();
      })
      .catch((x: unknown) => toastProblem(problemText(x)));
  };

  return (
    <>
      {editing !== null ? (
        <Card title={editing === "new" ? "New access tier" : `Edit ${editing.name}`}>
          <form class="admin-form" onSubmit={save}>
            <div class="admin-form-grid">
              {editing === "new" ? (
                <div class="admin-field">
                  <label class="t-label" for="admin-tier-name">
                    Tier name
                  </label>
                  <input {...NO_FILL}
                    id="admin-tier-name"
                    type="text"
                    class="t-query"
                    value={name}
                    required
                    spellcheck={false}
                    autoFocus
                    onInput={(e) => setName(e.currentTarget.value)}
                  />
                </div>
              ) : null}
              <label class="admin-check">
                <input type="checkbox" checked={defaultOwnTokens} onChange={(e) => setDefaultOwnTokens(e.currentTarget.checked)} />
                <span>Default own API tokens</span>
              </label>
            </div>
            <div class="admin-field admin-field-wide">
              <span class="t-label">Scopes</span>
              <div class="token-scope-groups">
                {TOKEN_SCOPE_GROUPS.map((g) => (
                  <div key={g.label} class="token-scope-group">
                    <span class="t-label">{g.label}</span>
                    <span class="admin-checks">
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
            </div>
            {scopes.has("rsim.twin.tables") ? (
              <div class="admin-field admin-field-wide">
                <label class="admin-check">
                  <input type="checkbox" checked={restrictTables} onChange={(e) => setRestrictTables(e.currentTarget.checked)} />
                  <span>Restrict to specific tables</span>
                </label>
                {restrictTables ? (
                  <span class="admin-checks">
                    {ALL_TABLES.map((t) => (
                      <label key={t}>
                        <input type="checkbox" checked={tables.has(t)} onChange={() => toggleTable(t)} />
                        <span class="t-value">{t}</span>
                      </label>
                    ))}
                  </span>
                ) : null}
              </div>
            ) : null}
            {formErr ? (
              <span class="auth-message" role="alert">
                {formErr}
              </span>
            ) : null}
            <span class="group">
              <button type="submit" disabled={busy}>
                Save
              </button>
              <button type="button" onClick={() => setEditing(null)}>
                Cancel
              </button>
            </span>
          </form>
        </Card>
      ) : null}
      <Card
        title="Access tiers"
        head={
          <span class="page-actions">
            <button type="button" onClick={openNew}>
              <span class="with-icon">
                <Icon name="add" />
                Add tier
              </span>
            </button>
          </span>
        }
        flush
        fill
      >
        {props.problem ? (
          <Empty problem>{props.problem}</Empty>
        ) : !props.tiers ? (
          <Empty>loading</Empty>
        ) : !props.tiers.length ? (
          <Empty>no access tier</Empty>
        ) : (
          <div class="admin-table-wrap" role="table" aria-label="Access tiers">
            <div class="admin-row tiers admin-head t-label" role="row">
              <span role="columnheader">name</span>
              <span role="columnheader">type</span>
              <span role="columnheader">scopes</span>
              <span role="columnheader">tables</span>
              <span role="columnheader">own tokens</span>
              <span role="columnheader" />
            </div>
            {props.tiers.map((t) => (
              <div key={t.name} class="admin-row tiers" role="row">
                <span class="t-value" role="cell">
                  {t.name}
                </span>
                <span role="cell">
                  {t.built_in ? <Pill tone="action">built-in</Pill> : <Pill tone="parameter">custom</Pill>}
                </span>
                <span class="t-value" role="cell">
                  {t.scopes.join(", ")}
                </span>
                <span class={t.allowed_tables ? "t-value" : "muted"} role="cell">
                  {t.allowed_tables ? t.allowed_tables.join(", ") : t.scopes.includes("rsim.twin.tables") ? "all" : "none"}
                </span>
                <span class={t.default_own_tokens ? "t-value" : "muted"} role="cell">
                  {t.default_own_tokens ? "default" : "opt-in"}
                </span>
                <span class="admin-actions" role="cell">
                  {!t.built_in ? (
                    <>
                      <button type="button" onClick={() => openEdit(t)}>
                        Edit
                      </button>
                      <ArmedButton label="Delete" name={t.name} onConfirm={() => remove(t)} />
                    </>
                  ) : null}
                </span>
              </div>
            ))}
          </div>
        )}
      </Card>
    </>
  );
}

function GroupMappingsTab(props: { providers: SsoProvider[]; tiers: AccessTier[] }) {
  const [mappings, setMappings] = useState<GroupMapping[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [editing, setEditing] = useState<GroupMapping | "new" | null>(null);
  const [provider, setProvider] = useState("");
  const [externalGroup, setExternalGroup] = useState("");
  const [tier, setTier] = useState("read-all");
  const [ownTokens, setOwnTokens] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  const reload = () =>
    listGroupMappings()
      .then((list) => {
        setMappings(list);
        setProblem(null);
      })
      .catch((e: unknown) => setProblem(problemText(e)));

  useEffect(() => {
    void reload();
  }, []);

  const openNew = () => {
    setEditing("new");
    setProvider(props.providers[0]?.slug ?? "");
    setExternalGroup("");
    setTier(props.tiers.some((t) => t.name === "read-all") ? "read-all" : (props.tiers[0]?.name ?? "read-all"));
    setOwnTokens(false);
    setEnabled(true);
    setFormErr(null);
  };

  const openEdit = (m: GroupMapping) => {
    setEditing(m);
    setProvider(m.provider);
    setExternalGroup(m.external_group);
    setTier(m.tier);
    setOwnTokens(m.manage_own_api_keys);
    setEnabled(m.enabled);
    setFormErr(null);
  };

  const save = (e: Event) => {
    e.preventDefault();
    if (!provider) {
      setFormErr("select an SSO provider");
      return;
    }
    if (!externalGroup.trim()) {
      setFormErr("external group is required");
      return;
    }
    setBusy(true);
    setFormErr(null);
    const body = {
      provider,
      external_group: externalGroup.trim(),
      tier,
      manage_own_api_keys: ownTokens,
      enabled,
    };
    const req = editing === "new" ? createGroupMapping(body) : putGroupMapping(editing!.id, body);
    req
      .then(() => {
        toast("group mapping saved");
        setEditing(null);
        return reload();
      })
      .catch((x: unknown) => setFormErr(problemText(x)))
      .finally(() => setBusy(false));
  };

  const remove = (m: GroupMapping) => {
    deleteGroupMapping(m.id)
      .then(() => {
        toast(`${m.external_group} deleted`);
        if (editing !== "new" && editing?.id === m.id) setEditing(null);
        return reload();
      })
      .catch((x: unknown) => toastProblem(problemText(x)));
  };

  return (
    <>
      {editing !== null ? (
        <Card title={editing === "new" ? "New group mapping" : `Edit ${editing.external_group}`}>
          <form class="admin-form" onSubmit={save}>
            <div class="admin-form-grid">
              <div class="admin-field">
                <label class="t-label" for="admin-gm-provider">
                  SSO provider
                </label>
                <select id="admin-gm-provider" class="t-value" value={provider} onChange={(e) => setProvider(e.currentTarget.value)}>
                  {props.providers.map((p) => (
                    <option key={p.slug} value={p.slug}>
                      {p.display_name} ({p.slug})
                    </option>
                  ))}
                </select>
              </div>
              <div class="admin-field">
                <label class="t-label" for="admin-gm-group">
                  IdP group
                </label>
                <input {...NO_FILL}
                  id="admin-gm-group"
                  type="text"
                  class="t-query"
                  value={externalGroup}
                  required
                  spellcheck={false}
                  autoFocus
                  onInput={(e) => setExternalGroup(e.currentTarget.value)}
                />
              </div>
              <div class="admin-field">
                <label class="t-label" for="admin-gm-tier">
                  Access tier
                </label>
                <select id="admin-gm-tier" class="t-value" value={tier} onChange={(e) => setTier(e.currentTarget.value)}>
                  {props.tiers.map((t) => (
                    <option key={t.name} value={t.name}>
                      {t.name}
                    </option>
                  ))}
                </select>
              </div>
              <label class="admin-check">
                <input type="checkbox" checked={ownTokens} onChange={(e) => setOwnTokens(e.currentTarget.checked)} />
                <span>Manage own API keys</span>
              </label>
              <label class="admin-check">
                <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.currentTarget.checked)} />
                <span>Enabled</span>
              </label>
            </div>
            {formErr ? (
              <span class="auth-message" role="alert">
                {formErr}
              </span>
            ) : null}
            <span class="group">
              <button type="submit" disabled={busy}>
                Save
              </button>
              <button type="button" onClick={() => setEditing(null)}>
                Cancel
              </button>
            </span>
          </form>
        </Card>
      ) : null}
      <Card
        title="Group mappings"
        head={
          props.providers.length > 0 ? (
            <span class="page-actions">
              <button type="button" onClick={openNew}>
                <span class="with-icon">
                  <Icon name="add" />
                  Add mapping
                </span>
              </button>
            </span>
          ) : undefined
        }
        flush
        fill
      >
        {problem ? (
          <Empty problem>{problem}</Empty>
        ) : !mappings ? (
          <Empty>loading</Empty>
        ) : !mappings.length ? (
          <Empty>no group mapping</Empty>
        ) : (
          <div class="admin-table-wrap" role="table" aria-label="Group mappings">
            <div class="admin-row groups admin-head t-label" role="row">
              <span role="columnheader">provider</span>
              <span role="columnheader">IdP group</span>
              <span role="columnheader">tier</span>
              <span role="columnheader">own tokens</span>
              <span role="columnheader">state</span>
              <span role="columnheader" />
            </div>
            {mappings.map((m) => (
              <div key={m.id} class="admin-row groups" role="row">
                <span class="t-value" role="cell">
                  {m.provider}
                </span>
                <span class="t-value" role="cell">
                  {m.external_group}
                </span>
                <span class="t-value" role="cell">
                  {m.tier}
                </span>
                <span class={m.manage_own_api_keys ? "t-value" : "muted"} role="cell">
                  {m.manage_own_api_keys ? "yes" : "no"}
                </span>
                <span role="cell">
                  {m.enabled ? <Pill tone="deliver">enabled</Pill> : <span class="muted">disabled</span>}
                </span>
                <span class="admin-actions" role="cell">
                  <button type="button" onClick={() => openEdit(m)}>
                    Edit
                  </button>
                  <ArmedButton label="Delete" name={m.external_group} onConfirm={() => remove(m)} />
                </span>
              </div>
            ))}
          </div>
        )}
      </Card>
    </>
  );
}

function ProvidersTab(props: { providers: SsoProvider[] | null; problem: string | null; reload: () => Promise<void> }) {
  const [editing, setEditing] = useState<SsoProvider | "new" | null>(null);
  const [slug, setSlug] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [protocol, setProtocol] = useState<SsoProtocol>("oidc");
  const [enabled, setEnabled] = useState(true);
  const [issuerUrl, setIssuerUrl] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [clearSecret, setClearSecret] = useState(false);
  const [oidcScopes, setOidcScopes] = useState("openid profile email groups");
  const [groupClaim, setGroupClaim] = useState("groups");
  const [usernameClaim, setUsernameClaim] = useState("preferred_username");
  const [caFile, setCaFile] = useState("");
  const [idpEntityId, setIdpEntityId] = useState("");
  const [idpSsoUrl, setIdpSsoUrl] = useState("");
  const [spEntityId, setSpEntityId] = useState("");
  const [groupAttribute, setGroupAttribute] = useState("groups");
  const [usernameAttribute, setUsernameAttribute] = useState("NameID");
  const [wantAssertionsSigned, setWantAssertionsSigned] = useState(true);
  const [certsPem, setCertsPem] = useState("");
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  const openNew = () => {
    setEditing("new");
    setSlug("");
    setDisplayName("");
    setProtocol("oidc");
    setEnabled(true);
    setIssuerUrl("");
    setClientId("");
    setClientSecret("");
    setClearSecret(false);
    setOidcScopes("openid profile email groups");
    setGroupClaim("groups");
    setUsernameClaim("preferred_username");
    setCaFile("");
    setIdpEntityId("");
    setIdpSsoUrl("");
    setSpEntityId("");
    setGroupAttribute("groups");
    setUsernameAttribute("NameID");
    setWantAssertionsSigned(true);
    setCertsPem("");
    setFormErr(null);
  };

  const openEdit = (p: SsoProvider) => {
    setEditing(p);
    setSlug(p.slug);
    setDisplayName(p.display_name);
    setProtocol(p.protocol);
    setEnabled(p.enabled);
    setIssuerUrl(p.issuer_url ?? "");
    setClientId(p.client_id ?? "");
    setClientSecret("");
    setClearSecret(false);
    setOidcScopes(p.oidc_scopes);
    setGroupClaim(p.group_claim);
    setUsernameClaim(p.username_claim);
    setCaFile(p.ca_file ?? "");
    setIdpEntityId(p.idp_entity_id ?? "");
    setIdpSsoUrl(p.idp_sso_url ?? "");
    setSpEntityId(p.sp_entity_id ?? "");
    setGroupAttribute(p.group_attribute);
    setUsernameAttribute(p.username_attribute);
    setWantAssertionsSigned(p.want_assertions_signed);
    setCertsPem(p.idp_certificates.join("\n\n"));
    setFormErr(null);
  };

  const save = (e: Event) => {
    e.preventDefault();
    const targetSlug = editing === "new" ? slug.trim() : editing!.slug;
    if (!targetSlug) {
      setFormErr("slug is required");
      return;
    }
    setBusy(true);
    setFormErr(null);
    putSsoProvider(targetSlug, {
      display_name: displayName.trim(),
      protocol,
      enabled,
      issuer_url: protocol === "oidc" ? issuerUrl.trim() || null : null,
      client_id: protocol === "oidc" ? clientId.trim() || null : null,
      client_secret: protocol === "oidc" && clientSecret ? clientSecret : null,
      clear_secret: protocol === "oidc" ? clearSecret : false,
      oidc_scopes: protocol === "oidc" ? oidcScopes.trim() || null : null,
      group_claim: protocol === "oidc" ? groupClaim.trim() || null : null,
      username_claim: protocol === "oidc" ? usernameClaim.trim() || null : null,
      ca_file: protocol === "oidc" ? caFile.trim() || null : null,
      idp_entity_id: protocol === "saml" ? idpEntityId.trim() || null : null,
      idp_sso_url: protocol === "saml" ? idpSsoUrl.trim() || null : null,
      sp_entity_id: protocol === "saml" ? spEntityId.trim() || null : null,
      group_attribute: protocol === "saml" ? groupAttribute.trim() || null : null,
      username_attribute: protocol === "saml" ? usernameAttribute.trim() || null : null,
      want_assertions_signed: protocol === "saml" ? wantAssertionsSigned : null,
      idp_certificates: protocol === "saml" ? parsePemCertificates(certsPem) : [],
    })
      .then(() => {
        toast(`${targetSlug} saved`);
        setEditing(null);
        return props.reload();
      })
      .catch((x: unknown) => setFormErr(problemText(x)))
      .finally(() => setBusy(false));
  };

  const remove = (p: SsoProvider) => {
    deleteSsoProvider(p.slug)
      .then(() => {
        toast(`${p.slug} deleted`);
        if (editing !== "new" && editing?.slug === p.slug) setEditing(null);
        return props.reload();
      })
      .catch((x: unknown) => toastProblem(problemText(x)));
  };

  const copyText = (text: string, label: string) =>
    navigator.clipboard
      .writeText(text)
      .then(() => toast(`${label} copied`))
      .catch(() => toastProblem(`${label} not copied`));

  return (
    <>
      {editing !== null ? (
        <Card title={editing === "new" ? "New SSO provider" : `Edit ${editing.slug}`}>
          <form class="admin-form" onSubmit={save}>
            <div class="admin-form-grid">
              {editing === "new" ? (
                <div class="admin-field">
                  <label class="t-label" for="admin-sso-slug">
                    Slug
                  </label>
                  <input {...NO_FILL}
                    id="admin-sso-slug"
                    type="text"
                    class="t-query"
                    value={slug}
                    required
                    spellcheck={false}
                    autoFocus
                    onInput={(e) => setSlug(e.currentTarget.value)}
                  />
                </div>
              ) : null}
              <div class="admin-field">
                <label class="t-label" for="admin-sso-display">
                  Display name
                </label>
                <input {...NO_FILL}
                  id="admin-sso-display"
                  type="text"
                  value={displayName}
                  required
                  onInput={(e) => setDisplayName(e.currentTarget.value)}
                />
              </div>
              <div class="admin-field">
                <label class="t-label" for="admin-sso-protocol">
                  Protocol
                </label>
                <select
                  id="admin-sso-protocol"
                  class="t-value"
                  value={protocol}
                  onChange={(e) => setProtocol(e.currentTarget.value as SsoProtocol)}
                >
                  <option value="oidc">OIDC</option>
                  <option value="saml">SAML 2.0</option>
                </select>
              </div>
              <label class="admin-check">
                <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.currentTarget.checked)} />
                <span>Enabled</span>
              </label>
            </div>

            {protocol === "oidc" ? (
              <div class="admin-form-grid">
                <div class="admin-field">
                  <label class="t-label" for="admin-sso-issuer">
                    Issuer URL
                  </label>
                  <input {...NO_FILL} id="admin-sso-issuer" type="url" class="t-query" value={issuerUrl} required onInput={(e) => setIssuerUrl(e.currentTarget.value)} />
                </div>
                <div class="admin-field">
                  <label class="t-label" for="admin-sso-client-id">
                    Client ID
                  </label>
                  <input id="admin-sso-client-id" type="text" class="t-query" value={clientId} required spellcheck={false} onInput={(e) => setClientId(e.currentTarget.value)} />
                </div>
                <div class="admin-field">
                  <label class="t-label" for="admin-sso-secret">
                    Client secret
                  </label>
                  <input
                    id="admin-sso-secret"
                    type="password"
                    value={clientSecret}
                    placeholder={editing !== "new" && editing.has_secret ? "unchanged" : ""}
                    autoComplete="new-password"
                    onInput={(e) => setClientSecret(e.currentTarget.value)}
                  />
                </div>
                {editing !== "new" && editing.has_secret ? (
                  <label class="admin-check">
                    <input type="checkbox" checked={clearSecret} onChange={(e) => setClearSecret(e.currentTarget.checked)} />
                    <span>Clear stored secret</span>
                  </label>
                ) : null}
                <div class="admin-field">
                  <label class="t-label" for="admin-sso-scopes">
                    OIDC scopes
                  </label>
                  <input {...NO_FILL} id="admin-sso-scopes" type="text" class="t-query" value={oidcScopes} spellcheck={false} onInput={(e) => setOidcScopes(e.currentTarget.value)} />
                </div>
                <div class="admin-field">
                  <label class="t-label" for="admin-sso-gclaim">
                    Group claim
                  </label>
                  <input {...NO_FILL} id="admin-sso-gclaim" type="text" class="t-query" value={groupClaim} spellcheck={false} onInput={(e) => setGroupClaim(e.currentTarget.value)} />
                </div>
                <div class="admin-field">
                  <label class="t-label" for="admin-sso-uclaim">
                    Username claim
                  </label>
                  <input {...NO_FILL} id="admin-sso-uclaim" type="text" class="t-query" value={usernameClaim} spellcheck={false} onInput={(e) => setUsernameClaim(e.currentTarget.value)} />
                </div>
                <div class="admin-field">
                  <label class="t-label" for="admin-sso-ca">
                    CA file
                  </label>
                  <input {...NO_FILL} id="admin-sso-ca" type="text" class="t-query" value={caFile} spellcheck={false} onInput={(e) => setCaFile(e.currentTarget.value)} />
                </div>
              </div>
            ) : (
              <>
                <div class="admin-form-grid">
                  <div class="admin-field">
                    <label class="t-label" for="admin-sso-idp-entity">
                      IdP entity ID
                    </label>
                    <input {...NO_FILL} id="admin-sso-idp-entity" type="text" class="t-query" value={idpEntityId} required spellcheck={false} onInput={(e) => setIdpEntityId(e.currentTarget.value)} />
                  </div>
                  <div class="admin-field">
                    <label class="t-label" for="admin-sso-idp-sso">
                      IdP SSO URL
                    </label>
                    <input {...NO_FILL} id="admin-sso-idp-sso" type="url" class="t-query" value={idpSsoUrl} required onInput={(e) => setIdpSsoUrl(e.currentTarget.value)} />
                  </div>
                  <div class="admin-field">
                    <label class="t-label" for="admin-sso-sp-entity">
                      SP entity ID
                    </label>
                    <input {...NO_FILL} id="admin-sso-sp-entity" type="text" class="t-query" value={spEntityId} spellcheck={false} onInput={(e) => setSpEntityId(e.currentTarget.value)} />
                  </div>
                  <div class="admin-field">
                    <label class="t-label" for="admin-sso-gattr">
                      Group attribute
                    </label>
                    <input {...NO_FILL} id="admin-sso-gattr" type="text" class="t-query" value={groupAttribute} spellcheck={false} onInput={(e) => setGroupAttribute(e.currentTarget.value)} />
                  </div>
                  <div class="admin-field">
                    <label class="t-label" for="admin-sso-uattr">
                      Username attribute
                    </label>
                    <input {...NO_FILL} id="admin-sso-uattr" type="text" class="t-query" value={usernameAttribute} spellcheck={false} onInput={(e) => setUsernameAttribute(e.currentTarget.value)} />
                  </div>
                  <label class="admin-check">
                    <input type="checkbox" checked={wantAssertionsSigned} onChange={(e) => setWantAssertionsSigned(e.currentTarget.checked)} />
                    <span>Require signed assertions</span>
                  </label>
                </div>
                <div class="admin-field admin-field-wide">
                  <label class="t-label" for="admin-sso-certs">
                    IdP signing certificates (PEM)
                  </label>
                  <textarea
                    id="admin-sso-certs"
                    value={certsPem}
                    spellcheck={false}
                    placeholder="-----BEGIN CERTIFICATE-----"
                    onInput={(e) => setCertsPem(e.currentTarget.value)}
                  />
                </div>
              </>
            )}

            {formErr ? (
              <span class="auth-message" role="alert">
                {formErr}
              </span>
            ) : null}
            <span class="group">
              <button type="submit" disabled={busy}>
                Save
              </button>
              <button type="button" onClick={() => setEditing(null)}>
                Cancel
              </button>
            </span>
          </form>
        </Card>
      ) : null}
      <Card
        title="SSO providers"
        head={
          <span class="page-actions">
            <button type="button" onClick={openNew}>
              <span class="with-icon">
                <Icon name="add" />
                Add provider
              </span>
            </button>
          </span>
        }
        flush
        fill
      >
        {props.problem ? (
          <Empty problem>{props.problem}</Empty>
        ) : !props.providers ? (
          <Empty>loading</Empty>
        ) : !props.providers.length ? (
          <Empty>no SSO provider</Empty>
        ) : (
          <div class="admin-table-wrap" role="table" aria-label="SSO providers">
            <div class="admin-row providers admin-head t-label" role="row">
              <span role="columnheader">slug</span>
              <span role="columnheader">display name</span>
              <span role="columnheader">protocol</span>
              <span role="columnheader">state</span>
              <span role="columnheader">endpoint</span>
              <span role="columnheader" />
            </div>
            {props.providers.map((p) => {
              const endpoint = p.protocol === "oidc" ? (p.issuer_url ?? "") : (p.idp_sso_url ?? "");
              const callbackUrl =
                p.protocol === "oidc"
                  ? new URL(`/v1/auth/sso/${encodeURIComponent(p.slug)}/callback`, window.location.origin).href
                  : new URL(`/v1/auth/sso/${encodeURIComponent(p.slug)}/metadata`, window.location.origin).href;
              return (
                <div key={p.slug} class="admin-row providers" role="row">
                  <span class="t-value" role="cell">
                    {p.slug}
                  </span>
                  <span role="cell">{p.display_name}</span>
                  <span role="cell">
                    <Pill tone="action">{p.protocol.toUpperCase()}</Pill>
                  </span>
                  <span role="cell">
                    {p.enabled ? <Pill tone="deliver">enabled</Pill> : <span class="muted">disabled</span>}
                  </span>
                  <span class="t-value" role="cell">
                    {endpoint}
                  </span>
                  <span class="admin-actions" role="cell">
                    <button
                      type="button"
                      onClick={() => copyText(callbackUrl, p.protocol === "oidc" ? "callback URL" : "metadata URL")}
                    >
                      {p.protocol === "oidc" ? "Copy callback URL" : "Copy metadata URL"}
                    </button>
                    <button type="button" onClick={() => openEdit(p)}>
                      Edit
                    </button>
                    <ArmedButton label="Delete" name={p.slug} onConfirm={() => remove(p)} />
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </Card>
    </>
  );
}

function GithubTab() {
  const [sources, setSources] = useState<GithubSource[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [secrets, setSecrets] = useState(false);
  const [editing, setEditing] = useState<GithubSource | "new" | null>(null);
  const [fields, setFields] = useState<GithubFields>(() => githubFields(null));
  const [busy, setBusy] = useState(false);
  const [syncing, setSyncing] = useState<string | null>(null);
  const [formErr, setFormErr] = useState<string | null>(null);

  const reload = () =>
    listGithubSources()
      .then((list) => {
        setSources(list);
        setProblem(null);
      })
      .catch((x: unknown) => setProblem(problemText(x)));

  useEffect(() => {
    void reload();
    getSecretKey()
      .then((k) => setSecrets(k.present))
      .catch(() => setSecrets(false));
  }, []);

  const set = <K extends keyof GithubFields>(k: K, v: GithubFields[K]) => setFields((f) => ({ ...f, [k]: v }));

  const open = (s: GithubSource | "new") => {
    setEditing(s);
    setFields(githubFields(s === "new" ? null : s));
    setFormErr(null);
  };

  const save = (e: Event) => {
    e.preventDefault();
    const r = githubBody(fields, secrets);
    if (!r.ok) {
      setFormErr(r.error);
      return;
    }
    setBusy(true);
    setFormErr(null);
    putGithubSource(fields.slug, r.body)
      .then(() => {
        toast(`${fields.slug} saved`);
        setEditing(null);
        return reload();
      })
      .catch((x: unknown) => setFormErr(problemText(x)))
      .finally(() => setBusy(false));
  };

  const remove = (s: GithubSource) => {
    deleteGithubSource(s.slug)
      .then(() => {
        toast(`${s.slug} deleted`);
        if (editing !== "new" && editing?.slug === s.slug) setEditing(null);
        return reload();
      })
      .catch((x: unknown) => toastProblem(problemText(x)));
  };

  const sync = (s: GithubSource) => {
    setSyncing(s.slug);
    syncGithubSource(s.slug)
      .then((out) => {
        toast(out.last_error ? `${s.slug} synced with errors` : `${s.slug} synced`);
        return reload();
      })
      .catch((x: unknown) => toastProblem(problemText(x)))
      .finally(() => setSyncing(null));
  };

  const copyWebhook = (s: GithubSource) =>
    navigator.clipboard
      .writeText(webhookUrl(window.location.origin, s.slug))
      .then(() => toast("webhook URL copied"))
      .catch(() => toastProblem("webhook URL not copied"));

  const text = (id: keyof GithubFields, label: string, required = false) => (
    <div class="admin-field">
      <label class="t-label" for={`admin-gh-${id}`}>
        {label}
      </label>
      <input {...NO_FILL}
        id={`admin-gh-${id}`}
        type="text"
        class="t-query"
        value={fields[id] as string}
        required={required}
        spellcheck={false}
        onInput={(e) => set(id, e.currentTarget.value)}
      />
    </div>
  );

  const secret = (id: "token" | "webhookSecret", label: string, stored: boolean) => (
    <div class="admin-field">
      <label class="t-label" for={`admin-gh-${id}`}>
        {label}
      </label>
      <input
        id={`admin-gh-${id}`}
        type="password"
        value={fields[id]}
        placeholder={stored ? "unchanged" : ""}
        autoComplete="new-password"
        onInput={(e) => set(id, e.currentTarget.value)}
      />
    </div>
  );

  return (
    <>
      {editing !== null ? (
        <Card title={editing === "new" ? "New GitHub source" : `Edit ${editing.slug}`}>
          <form class="admin-form" onSubmit={save}>
            <div class="admin-form-grid">
              {editing === "new" ? text("slug", "Slug", true) : null}
              {text("repo", "Repository", true)}
              {text("branch", "Branch")}
              {text("scenariosPath", "Scenario folder")}
              {text("suitesPath", "Suite folder")}
              <label class="admin-check">
                <input type="checkbox" checked={fields.includePrs} onChange={(e) => set("includePrs", e.currentTarget.checked)} />
                <span>Pull request sync</span>
              </label>
              <div class="admin-field">
                <label class="t-label" for="admin-gh-poll">
                  Poll interval
                </label>
                <span class="admin-unit">
                  <input
                    id="admin-gh-poll"
                    type="number"
                    min={0}
                    max={86400}
                    value={fields.pollSeconds}
                    onInput={(e) => set("pollSeconds", e.currentTarget.value)}
                  />
                  <span class="muted">s</span>
                </span>
              </div>
              {text("apiBase", "API base")}
              {secrets ? secret("token", "Token", editing !== "new" && editing.has_token === true) : null}
              {secrets ? secret("webhookSecret", "Webhook secret", editing !== "new" && editing.has_webhook_secret === true) : null}
            </div>
            <div class="admin-field admin-field-wide">
              <label class="t-label" for="admin-gh-ca">
                CA certificates
              </label>
              <textarea
                id="admin-gh-ca"
                value={fields.caPem}
                spellcheck={false}
                placeholder="-----BEGIN CERTIFICATE-----"
                onInput={(e) => set("caPem", e.currentTarget.value)}
              />
            </div>
            {formErr ? (
              <span class="auth-message" role="alert">
                {formErr}
              </span>
            ) : null}
            <span class="group">
              <button type="submit" disabled={busy}>
                Save
              </button>
              <button type="button" onClick={() => setEditing(null)}>
                Cancel
              </button>
            </span>
          </form>
        </Card>
      ) : null}
      <Card
        title="GitHub sources"
        head={
          <span class="page-actions">
            <button type="button" onClick={() => open("new")}>
              <span class="with-icon">
                <Icon name="add" />
                Add source
              </span>
            </button>
          </span>
        }
        flush
        fill
      >
        {problem ? (
          <Empty problem>{problem}</Empty>
        ) : !sources ? (
          <Empty>loading</Empty>
        ) : !sources.length ? (
          <Empty>no GitHub source</Empty>
        ) : (
          <div class="admin-table-wrap" role="table" aria-label="GitHub sources">
            <div class="admin-row github admin-head t-label" role="row">
              <span role="columnheader">slug</span>
              <span role="columnheader">repository</span>
              <span role="columnheader">branch</span>
              <span role="columnheader">folders</span>
              <span role="columnheader">pull requests</span>
              <span role="columnheader">poll interval</span>
              <span role="columnheader">last sync</span>
              <span role="columnheader">commit</span>
              <span role="columnheader">webhook URL</span>
              <span role="columnheader">last error</span>
              <span role="columnheader" />
            </div>
            {sources.map((s) => (
              <div key={s.slug} class="admin-row github" role="row">
                <span class="t-value" role="cell">
                  {s.slug}
                </span>
                <span class="t-value" role="cell">
                  {s.repo}
                </span>
                <span class="t-value" role="cell">
                  {s.branch}
                </span>
                <span class="t-value" role="cell">
                  {s.scenarios_path}
                  <br />
                  {s.suites_path}
                </span>
                <span role="cell">{s.include_prs ? <Pill tone="deliver">on</Pill> : <span class="muted">off</span>}</span>
                <span class="t-value" role="cell">
                  {s.poll_seconds ? `${s.poll_seconds} s` : <span class="muted">off</span>}
                </span>
                <span class="t-value" role="cell">
                  {timeText(s.last_synced_at, "never")}
                </span>
                <span class="t-value" role="cell">
                  {s.last_sha ?? <span class="muted">none</span>}
                </span>
                <span class="t-value" role="cell">
                  {webhookUrl(window.location.origin, s.slug)}
                </span>
                <span class="admin-error" role="cell">
                  {s.last_error ?? <span class="muted">none</span>}
                </span>
                <span class="admin-actions" role="cell">
                  <button type="button" onClick={() => void copyWebhook(s)}>
                    Copy webhook URL
                  </button>
                  <button type="button" disabled={syncing !== null} onClick={() => sync(s)}>
                    {syncing === s.slug ? "Syncing" : "Sync"}
                  </button>
                  <button type="button" onClick={() => open(s)}>
                    Edit
                  </button>
                  <ArmedButton label="Delete" name={s.slug} onConfirm={() => remove(s)} />
                </span>
              </div>
            ))}
          </div>
        )}
      </Card>
    </>
  );
}

function AdminTokensTab() {
  const [tokens, setTokens] = useState<AdminTokenInfo[] | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const reload = () =>
    listAdminTokens()
      .then((list) => {
        setTokens(list);
        setProblem(null);
      })
      .catch((e: unknown) => setProblem(problemText(e)));

  useEffect(() => {
    void reload();
  }, []);

  const revoke = (t: AdminTokenInfo) => {
    revokeAdminToken(t.id)
      .then(() => {
        toast(`${t.name} revoked`);
        return reload();
      })
      .catch((x: unknown) => toastProblem(problemText(x)));
  };

  const now = isoSeconds(Date.now());
  return (
    <Card title="All API tokens" flush fill>
      {problem ? (
        <Empty problem>{problem}</Empty>
      ) : !tokens ? (
        <Empty>loading</Empty>
      ) : !tokens.length ? (
        <Empty>no token</Empty>
      ) : (
        <div class="admin-table-wrap" role="table" aria-label="All API tokens">
          <div class="admin-row tokens admin-head t-label" role="row">
            <span role="columnheader">user</span>
            <span role="columnheader">source</span>
            <span role="columnheader">name</span>
            <span role="columnheader">scopes</span>
            <span role="columnheader">tables</span>
            <span role="columnheader">created</span>
            <span role="columnheader">expires</span>
            <span role="columnheader">state</span>
            <span role="columnheader" />
          </div>
          {tokens.map((t) => {
            const state = tokenState(t, now);
            return (
              <div key={t.id} class="admin-row tokens" role="row">
                <span class="t-value" role="cell">
                  {t.user}
                </span>
                <span class="t-value" role="cell">
                  {t.auth_source}
                </span>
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
                <span role="cell">
                  {state === "active" ? <Pill tone="deliver">active</Pill> : <span class="muted">{state}</span>}
                </span>
                <span class="admin-actions" role="cell">
                  {state === "active" ? <ArmedButton label="Revoke" name={t.name} onConfirm={() => revoke(t)} /> : null}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
}

function SettingsTab() {
  const [settings, setSettings] = useState<AuthSettings | null>(null);
  const [localEnabled, setLocalEnabled] = useState(true);
  const [maxDays, setMaxDays] = useState("30");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [formErr, setFormErr] = useState<string | null>(null);

  useEffect(() => {
    getAuthSettings()
      .then((s) => {
        setSettings(s);
        setLocalEnabled(s.local_enabled);
        setMaxDays(String(s.sso_token_max_days));
        setProblem(null);
      })
      .catch((e: unknown) => setProblem(problemText(e)));
  }, []);

  const save = (e: Event) => {
    e.preventDefault();
    const n = Number(maxDays.trim());
    if (!/^\d+$/.test(maxDays.trim()) || n < 1 || n > 3650) {
      setFormErr("maximum lifetime must be 1 to 3650 days");
      return;
    }
    setBusy(true);
    setFormErr(null);
    putAuthSettings({ local_enabled: localEnabled, sso_token_max_days: n })
      .then((updated) => {
        setSettings(updated);
        setLocalEnabled(updated.local_enabled);
        setMaxDays(String(updated.sso_token_max_days));
        toast("settings saved");
      })
      .catch((x: unknown) => setFormErr(problemText(x)))
      .finally(() => setBusy(false));
  };

  return (
    <Card title="Authentication settings">
      {problem ? (
        <Empty problem>{problem}</Empty>
      ) : !settings ? (
        <Empty>loading</Empty>
      ) : (
        <form class="admin-form" onSubmit={save}>
          <label class="admin-check">
            <input type="checkbox" checked={localEnabled} onChange={(e) => setLocalEnabled(e.currentTarget.checked)} />
            <span>Enable local password sign-in</span>
          </label>
          <div class="admin-field">
            <label class="t-label" for="admin-sso-max-days">
              Maximum API token lifetime for federated users
            </label>
            <span class="group">
              <input {...NO_FILL}
                id="admin-sso-max-days"
                type="text"
                inputMode="numeric"
                class="t-query short"
                value={maxDays}
                required
                onInput={(e) => setMaxDays(e.currentTarget.value)}
              />
              <span class="muted">days</span>
            </span>
          </div>
          {formErr ? (
            <span class="auth-message" role="alert">
              {formErr}
            </span>
          ) : null}
          <span class="group">
            <button type="submit" disabled={busy}>
              Save
            </button>
          </span>
        </form>
      )}
    </Card>
  );
}

function EventsTab() {
  const [events, setEvents] = useState<AuthEvent[] | null>(null);
  const [nextBefore, setNextBefore] = useState<number | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);

  const load = (before?: number | null) => {
    if (before != null) setLoadingMore(true);
    listAuthEvents(before, 100)
      .then((page) => {
        setEvents((prev) => (before != null && prev ? [...prev, ...page.events] : page.events));
        setNextBefore(page.next_before ?? null);
        setProblem(null);
      })
      .catch((e: unknown) => setProblem(problemText(e)))
      .finally(() => setLoadingMore(false));
  };

  useEffect(() => {
    load(null);
  }, []);

  return (
    <Card
      title="Audit events"
      head={
        <span class="page-actions">
          <button type="button" onClick={() => load(null)}>
            Refresh
          </button>
        </span>
      }
      foot={
        nextBefore !== null ? (
          <button type="button" disabled={loadingMore} onClick={() => load(nextBefore)}>
            Load older
          </button>
        ) : undefined
      }
      flush
      fill
    >
      {problem ? (
        <Empty problem>{problem}</Empty>
      ) : !events ? (
        <Empty>loading</Empty>
      ) : !events.length ? (
        <Empty>no event</Empty>
      ) : (
        <div class="admin-table-wrap" role="table" aria-label="Audit events">
          <div class="admin-row events admin-head t-label" role="row">
            <span role="columnheader">time</span>
            <span role="columnheader">event</span>
            <span role="columnheader">actor</span>
            <span role="columnheader">subject</span>
            <span role="columnheader">client</span>
            <span role="columnheader">detail</span>
          </div>
          {events.map((ev) => (
            <div key={ev.id} class="admin-row events" role="row">
              <span class="t-value" role="cell">
                {timeText(ev.at, "")}
              </span>
              <span class="t-value" role="cell">
                {ev.event}
              </span>
              <span class={ev.actor ? "t-value" : "muted"} role="cell">
                {ev.actor ?? ""}
              </span>
              <span class={ev.subject ? "t-value" : "muted"} role="cell">
                {ev.subject ?? ""}
              </span>
              <span class={ev.client ? "t-value" : "muted"} role="cell">
                {ev.client ?? ""}
              </span>
              <span class={ev.detail ? "t-value" : "muted"} role="cell">
                {ev.detail ?? ""}
              </span>
            </div>
          ))}
        </div>
      )}
    </Card>
  );
}

export function AdminView(props: { user: Me }) {
  const [tab, setTab] = useState<AdminTab>("users");
  const [tiers, setTiers] = useState<AccessTier[] | null>(null);
  const [tiersErr, setTiersErr] = useState<string | null>(null);
  const [providers, setProviders] = useState<SsoProvider[] | null>(null);
  const [providersErr, setProvidersErr] = useState<string | null>(null);

  const reloadTiers = () =>
    listTiers()
      .then((list) => {
        setTiers(list);
        setTiersErr(null);
      })
      .catch((e: unknown) => setTiersErr(problemText(e)));

  const reloadProviders = () =>
    listSsoProviders()
      .then((list) => {
        setProviders(list);
        setProvidersErr(null);
      })
      .catch((e: unknown) => setProvidersErr(problemText(e)));

  useEffect(() => {
    void reloadTiers();
    void reloadProviders();
  }, []);

  return (
    <>
      <PageHead tabs={<Tabs label="Settings sections" tabs={ADMIN_TABS} current={tab} onSelect={setTab} />} />
      {tab === "users" ? <UsersTab currentUser={props.user} tiers={tiers ?? []} onChanged={() => void reloadTiers()} /> : null}
      {tab === "tiers" ? <TiersTab tiers={tiers} problem={tiersErr} reload={reloadTiers} /> : null}
      {tab === "groups" ? <GroupMappingsTab providers={providers ?? []} tiers={tiers ?? []} /> : null}
      {tab === "providers" ? <ProvidersTab providers={providers} problem={providersErr} reload={reloadProviders} /> : null}
      {tab === "tokens" ? <AdminTokensTab /> : null}
      {tab === "github" ? <GithubTab /> : null}
      {tab === "settings" ? <SettingsTab /> : null}
      {tab === "events" ? <EventsTab /> : null}
    </>
  );
}
