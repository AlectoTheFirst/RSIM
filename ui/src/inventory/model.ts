// The Inventory page as data: the arrangement of the devices, the rows of
// the device list with the filter and the folded groups, the widths of its
// columns, the state of each inherited cell, the join with the device facts of the twin, the usage of the
// credentials, the hops of the routes and the bodies of the writes.
import type { components } from "../api/schema";
import { timeText } from "../auth/model";

type S = components["schemas"];

export type Inventory = S["Inventory"];
export type Group = S["Group"];
export type Device = S["Device"];
export type Settings = S["Settings"];
export type Credential = S["Credential"];
export type CredentialPut = S["CredentialPut"];
export type CredentialKind = S["CredentialKind"];
export type SecretKeyOut = S["SecretKeyOut"];
export type Route = S["Route"];
export type JumpHost = S["JumpHost"];
export type ResolvedDevice = S["ResolvedDevice"];
export type Origin = S["Origin"];
export type Collection = S["Collection"];
export type Vendors = S["VendorsOut"];
export type Transport = S["CollectorTransport"];
export type Site = S["Site"];
export interface CurrentPin {
  device: string;
  identity: string;
  fingerprint: string;
  endpoint: string;
  revision: number;
  key_type: "SHA-256";
}
export type SshPin = S["SshPin"] | CurrentPin;
export type IgnoredDevice = S["IgnoredDevice"];

export const ARRANGEMENTS = ["device group", "site", "credential"] as const;
export type Arrange = (typeof ARRANGEMENTS)[number];

/** One section of the device table: a group row and its devices. */
export interface Section {
  /** The key of the section: the group, the site or the credential; null for no site or no credential. */
  key: string | null;
  /** The group of the section in the arrangement by device group. */
  group: Group | null;
  /** The record of the site of the section in the arrangement by site; null for a site with no record. */
  site: Site | null;
  devices: ResolvedDevice[];
}

const byName = (a: { name: string }, b: { name: string }) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);

/** The site records by name. */
export function sitesByName(sites: readonly Site[]): Map<string, Site> {
  return new Map(sites.map((s) => [s.name, s]));
}

/**
 * The label of a site: the display name with the name, then the metro and
 * the country with its code, `KTW-1 (ktw-1) - Katowice, Poland (PL)`. A
 * part with no value is left out, and a display name equal to the name
 * prints one time.
 */
export function siteLabel(s: Site): string {
  const head = s.display_name && s.display_name !== s.name ? `${s.display_name} (${s.name})` : s.name;
  const country = s.country ? (s.country_code ? `${s.country} (${s.country_code})` : s.country) : s.country_code;
  const place = [s.metro, country].filter((p) => p).join(", ");
  return place ? `${head} - ${place}` : head;
}

/** The texts of a site record that a filter reads next to the name, in lower case: the display name, the country, the country code and the metro. */
export function siteWords(s: Site): string[] {
  return [s.display_name, s.country, s.country_code, s.metro].flatMap((t) => (t ? [t.toLowerCase()] : []));
}

/**
 * The sections of the devices. By device group, each group in name order,
 * a group with no device included. By site or credential, each key in
 * order, and the devices with none last.
 */
export function arrange(inv: Inventory, devices: readonly ResolvedDevice[], by: Arrange): Section[] {
  const sorted = [...devices].sort(byName);
  const keyOf = (d: ResolvedDevice): string | null =>
    by === "device group" ? d.group : by === "site" ? (d.site ?? null) : (d.settings.credential.value ?? null);
  const parts = new Map<string | null, ResolvedDevice[]>();
  for (const d of sorted) {
    const k = keyOf(d);
    const list = parts.get(k);
    if (list) list.push(d);
    else parts.set(k, [d]);
  }
  if (by === "device group") {
    return [...inv.groups].sort(byName).map((g) => ({ key: g.name, group: g, site: null, devices: parts.get(g.name) ?? [] }));
  }
  const sites = by === "site" ? sitesByName(inv.sites) : NO_SITES;
  const keys = [...parts.keys()].sort((a, b) => (a === null ? 1 : b === null ? -1 : a < b ? -1 : a > b ? 1 : 0));
  return keys.map((k) => ({ key: k, group: null, site: (k === null ? undefined : sites.get(k)) ?? null, devices: parts.get(k)! }));
}

const NO_SITES: ReadonlyMap<string, Site> = new Map();

/**
 * True when the device name, the address or the site holds the text of the
 * filter, in any case. With the site records, the display name, the
 * country, the country code and the metro of the site also count.
 */
export function deviceMatches(d: ResolvedDevice, filter: string, sites: ReadonlyMap<string, Site> = NO_SITES): boolean {
  const q = filter.trim().toLowerCase();
  if (q === "") return true;
  if (d.name.toLowerCase().includes(q) || d.address.toLowerCase().includes(q) || (d.site ?? "").toLowerCase().includes(q)) return true;
  const site = d.site ? sites.get(d.site) : undefined;
  return site !== undefined && siteWords(site).some((w) => w.includes(q));
}

/** The key of a section in the set of folded sections. */
export function foldKey(s: Section): string {
  return s.key === null ? "" : `=${s.key}`;
}

/** A row of the device list: a group row with the count of its devices in the list, or a device row. */
export type ListRow =
  | { kind: "group"; section: Section; fold: string; count: number; folded: boolean }
  | { kind: "device"; device: ResolvedDevice; underGroup: boolean };

/**
 * The rows of the device list: each section with the devices that match the
 * filter, the devices of a folded section left out. With a filter, a
 * section with no matching device is left out. `sites` gives the site
 * records that the filter reads.
 */
export function listRows(sections: readonly Section[], folded: ReadonlySet<string>, filter: string, sites: ReadonlyMap<string, Site> = NO_SITES): ListRow[] {
  const out: ListRow[] = [];
  const q = filter.trim();
  for (const s of sections) {
    const devices = q === "" ? s.devices : s.devices.filter((d) => deviceMatches(d, q, sites));
    if (q !== "" && devices.length === 0) continue;
    const fold = foldKey(s);
    const isFolded = folded.has(fold);
    out.push({ kind: "group", section: s, fold, count: devices.length, folded: isFolded });
    if (isFolded) continue;
    for (const d of devices) out.push({ kind: "device", device: d, underGroup: s.group !== null });
  }
  return out;
}

/** The text of the first cell of a group row: the group, the label of the site or the credential. */
export function sectionText(s: Section, by: Arrange): string {
  if (s.site !== null) return siteLabel(s.site);
  if (s.key !== null) return s.key;
  return by === "site" ? "no site" : "none";
}

/** The widths in characters of the text columns of the device list: the longest text of each column. */
export interface ColumnChars {
  device: number;
  address: number;
  vendor: number;
  site: number;
  credential: number;
  route: number;
  ssh: number;
  trust: number;
}

/** The smallest width of a column in characters: the width of a hatch mark and its words. */
export const MIN_CHARS = 12;

export function columnChars(sections: readonly Section[], by: Arrange, pins: ReadonlyMap<string, SshPin> = NO_PINS): ColumnChars {
  const w: ColumnChars = { device: MIN_CHARS, address: MIN_CHARS, vendor: MIN_CHARS, site: MIN_CHARS, credential: MIN_CHARS, route: MIN_CHARS, ssh: MIN_CHARS, trust: MIN_CHARS };
  const fit = (k: keyof ColumnChars, t: string | null | undefined) => {
    if (t && t.length > w[k]) w[k] = t.length;
  };
  for (const s of sections) {
    fit("device", `${sectionText(s, by)} ${deviceCount(s.devices.length)}`);
    if (s.group) {
      fit("vendor", s.group.vendor);
      fit("credential", s.group.settings.credential);
      fit("route", s.group.settings.route);
      fit("ssh", sshText(s.group.settings.ssh_algorithms, s.group.settings.ssh_mode));
      fit("trust", trustText(s.group.settings.tls_trust, s.group.vendor));
      fit("trust", groupPinText(s.devices, pins));
    }
    for (const d of s.devices) {
      fit("device", d.name);
      fit("address", d.address);
      fit("vendor", d.vendor);
      fit("site", d.site);
      fit("credential", d.settings.credential.value);
      fit("route", d.settings.route.value);
      fit("ssh", sshText(d.settings.ssh_algorithms.value, d.settings.ssh_mode.value));
      fit("trust", d.settings.tls_trust.value);
      const pin = pins.get(d.name);
      if (pin) fit("trust", pinText(pin));
    }
  }
  return w;
}

/** The origin of a setting in an edit: the record when its text is not empty, else the group or the default. */
export function draftOrigin(f: SettingField, draft: Draft, group: Settings | null, own: "device" | "group"): Origin {
  const t = (draft[f.key] ?? "").trim();
  if (t !== "") return own;
  return inherited(f, group).from;
}

/** The device names of a list of names, each one time, that a comma list of a table filter can name. */
export function factNames(names: Iterable<string>): string[] {
  return [...new Set(names)].filter((n) => n !== "" && !n.includes(",")).sort();
}

/** The count of a group row: "1 device", "2 devices". */
export function deviceCount(n: number): string {
  return `${n} ${n === 1 ? "device" : "devices"}`;
}

/**
 * The state of a cell of a setting of a device. Under its group row, a
 * value that the device inherits is a hairline and a value that it sets is
 * an override. In the other arrangements, the value prints, an override in
 * the parameter colour, and a missing value is a hatch.
 */
export type CellState =
  | { kind: "inherit" }
  | { kind: "override"; text: string }
  | { kind: "value"; text: string }
  | { kind: "none" };

export function cellState(text: string | null, origin: Origin, underGroup: boolean): CellState {
  if (origin === "device") return text === null ? { kind: "none" } : { kind: "override", text };
  if (underGroup) return { kind: "inherit" };
  return text === null ? { kind: "none" } : { kind: "value", text };
}

/** The transport of the collector of a vendor, or null for a vendor with no collector. */
export function transportOf(vendors: Vendors | null, vendor: string): Transport | null {
  return vendors?.vendors.find((v) => v.vendor === vendor)?.transport ?? null;
}

/** True when the collector of the vendor is known not to exist. */
export function noCollector(vendors: Vendors | null, vendor: string): boolean {
  return vendors !== null && transportOf(vendors, vendor) === null;
}

/** The text of the SSH settings: the algorithms and the mode, each with its default for none. */
export function sshText(algorithms: string | null | undefined, mode: string | null | undefined): string {
  return `${algorithms ?? "modern"} ${mode ?? "exec"}`;
}

/** The text of the TLS trust, with its default for none. */
export function trustText(trust: string | null | undefined, vendor: string): string {
  return trust ?? fallbackOf(SETTING_FIELDS.find((f) => f.key === "tls_trust")!, vendor);
}

/** The SSH cell of a device: the algorithms and the mode. */
export function sshState(st: ResolvedDevice["settings"], underGroup: boolean): CellState {
  const own = st.ssh_algorithms.origin === "device" || st.ssh_mode.origin === "device";
  return cellState(sshText(st.ssh_algorithms.value, st.ssh_mode.value), own ? "device" : "group", underGroup);
}

/** The trust cell of a device. */
export function trustState(st: ResolvedDevice["settings"], underGroup: boolean): CellState {
  return cellState(st.tls_trust.value, st.tls_trust.origin, underGroup);
}

const NO_PINS: ReadonlyMap<string, SshPin> = new Map();

/** The SSH pins by device name. */
export function pinsByDevice(pins: readonly SshPin[]): Map<string, SshPin> {
  return new Map(pins.map((p) => [p.device, p]));
}

/** The text of an SSH pin: the key type and the fingerprint. */
export function pinText(p: SshPin): string {
  return `${p.key_type} ${p.fingerprint}`;
}

/** The trust cell of a device collected over SSH: the key type and the fingerprint of its pin, or none. */
export function pinState(pin: SshPin | undefined): CellState {
  return pin ? { kind: "value", text: pinText(pin) } : { kind: "none" };
}

/** The trust text of a group collected over SSH: the key types of the pins of its devices in order, each one time, or null when no device has a pin. */
export function groupPinText(devices: readonly ResolvedDevice[], pins: ReadonlyMap<string, SshPin>): string | null {
  const types = [
    ...new Set(
      devices.flatMap((d) => {
        const p = pins.get(d.name);
        return p ? [p.key_type] : [];
      }),
    ),
  ].sort();
  return types.length > 0 ? types.join(", ") : null;
}

/** The facts of a device that the collector reads, from the table `devices` of the twin. */
export interface Facts {
  serial: string | null;
  serialReason: string | null;
  platform: string | null;
  platformReason: string | null;
  collectedAt: string | null;
  collection?: { state: "failed" | "partial" | "unavailable"; sections: string[]; configTime: string | null };
}

/**
 * The facts of each device by name, from the rows of the table `devices`.
 * A device of the store with no row of its own, such as a UniFi console,
 * takes the newest time of the rows of its manifest, with no other fact.
 */
export function factsByName(columns: readonly string[], rows: readonly (readonly unknown[])[]): Map<string, Facts> {
  const at = (n: string) => columns.indexOf(n);
  const text = (r: readonly unknown[], n: string): string | null => {
    const i = at(n);
    const v = i < 0 ? null : r[i];
    return typeof v === "string" && v !== "" ? v : null;
  };
  const collection = (row: readonly unknown[]): Pick<Facts, "collection"> => {
    const state = text(row, "collection_state");
    if (state !== "partial" && state !== "failed" && state !== "unavailable") return {};
    const failed = row[at("failed_sections")];
    const sections = Array.isArray(failed) ? failed.filter((s): s is string => typeof s === "string") : [];
    return { collection: { state, sections, configTime: text(row, "config_collected_at") } };
  };
  const out = new Map<string, Facts>();
  for (const r of rows) {
    const name = text(r, "device");
    if (!name) continue;
    out.set(name, {
      serial: text(r, "serial"),
      serialReason: text(r, "serial_reason"),
      platform: text(r, "platform"),
      platformReason: text(r, "platform_reason"),
      collectedAt: text(r, "collected_at"),
      ...collection(r),
    });
  }
  const consoles = new Map<string, readonly unknown[]>();
  for (const r of rows) {
    const store = text(r, "store_device");
    const at = text(r, "collected_at");
    if (!store || !at || out.has(store)) continue;
    const prev = consoles.get(store);
    if (!prev || at > (text(prev, "collected_at") ?? "")) consoles.set(store, r);
  }
  for (const [store, row] of consoles) {
    out.set(store, {
      serial: null, serialReason: null, platform: null, platformReason: null,
      collectedAt: text(row, "collected_at"), ...collection(row),
    });
  }
  return out;
}

/** The age of a time `YYYY-MM-DDTHH:MM:SSZ` at the time `now` in ms: "2 min ago". */
export function ageText(at: string, now: number): string | null {
  const t = Date.parse(at);
  if (Number.isNaN(t)) return null;
  const s = Math.max(0, Math.floor((now - t) / 1000));
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

/** The cell "last cycle" of a device. */
export type CycleCell = { kind: "no collector"; vendor: string } | { kind: "age"; text: string } | { kind: "failure"; text: string; detail: string } | { kind: "not known" };

export function lastCycle(vendors: Vendors | null, d: ResolvedDevice, facts: Facts | undefined, now: number): CycleCell {
  if (noCollector(vendors, d.vendor)) return { kind: "no collector", vendor: d.vendor };
  if (facts?.collection) {
    const { state, sections, configTime } = facts.collection;
    const details = [facts.collectedAt, sections.join(", "), configTime ? `Last configuration ${configTime}` : null];
    return { kind: "failure", text: state, detail: details.filter(Boolean).join(", ") };
  }
  const age = facts?.collectedAt ? ageText(facts.collectedAt, now) : null;
  return age ? { kind: "age", text: age } : { kind: "not known" };
}

/** An LLDP or CDP record of the twin that names a neighbour with no device. */
export interface SeenRow {
  name: string;
  device: string;
  port: string;
  protocol: string;
}

/** The names and the other names of the devices of the inventory. */
export function deviceNames(devices: readonly Device[]): string[] {
  return devices.flatMap((d) => [d.name, ...(d.other_names ?? [])]);
}

/** The rows of the table `neighbours` whose neighbour is neither a name of `inventory` nor an ignored device, one for each name. */
export function seenRows(columns: readonly string[], rows: readonly (readonly unknown[])[], inventory: readonly string[], ignored: readonly string[] = []): SeenRow[] {
  const at = (n: string) => columns.indexOf(n);
  const names = new Set([...inventory, ...ignored]);
  const out: SeenRow[] = [];
  const done = new Set<string>();
  for (const r of rows) {
    const s = (n: string) => String(r[at(n)] ?? "");
    const name = s("neighbour");
    if (!name || names.has(name) || done.has(name)) continue;
    done.add(name);
    out.push({ name, device: s("device"), port: s("port"), protocol: s("protocol") });
  }
  return out;
}

/** The widths in characters of the columns neighbour, device and port of the devices that the twin sees. */
export function seenChars(seen: readonly SeenRow[]): { name: number; device: number; port: number } {
  const w = { name: MIN_CHARS, device: MIN_CHARS, port: MIN_CHARS };
  for (const s of seen) {
    w.name = Math.max(w.name, s.name.length);
    w.device = Math.max(w.device, s.device.length);
    w.port = Math.max(w.port, s.port.length);
  }
  return w;
}

/** The widths in characters of the columns device, user and time of the ignored devices. */
export function ignoredChars(ignored: readonly IgnoredDevice[]): { name: number; actor: number; at: number } {
  const w = { name: MIN_CHARS, actor: MIN_CHARS, at: MIN_CHARS };
  for (const d of ignored) {
    w.name = Math.max(w.name, d.name.length);
    w.actor = Math.max(w.actor, d.actor.length);
    w.at = Math.max(w.at, timeText(d.at, "").length);
  }
  return w;
}

/** "LLDP" or "CDP" for the protocol word of the table. */
export function protocolWord(p: string): string {
  return p.toUpperCase();
}

/** The device groups whose devices use a credential, in name order. */
export function credentialGroups(inv: Inventory, credential: string): string[] {
  const out = new Set<string>();
  for (const g of inv.groups) if (g.settings.credential === credential) out.add(g.name);
  for (const d of inv.devices) if (d.settings.credential === credential) out.add(d.group);
  return [...out].sort();
}

/** True when a credential is the login of a jump host or of a proxy. */
export function usedByRoutes(inv: Inventory, credential: string): boolean {
  return inv.jump_hosts.some((j) => j.credential === credential) || inv.routes.some((r) => r.proxy_credential === credential);
}

/** The words of the source of a credential: "env file, key", "env URL, key". */
export function secretFrom(c: Credential): string {
  if (c.source === "managed") return `managed ${KIND_WORDS[c.kind ?? "password"]}`;
  return c.source === "env" ? "env file, key" : "env URL, key";
}

/** The words of the kind of a managed credential. */
export const KIND_WORDS: Record<CredentialKind, string> = { password: "password", "ssh-key": "SSH key", "api-key": "API key" };

/** One hop of a route: its words and its value. */
export interface Hop {
  words: string;
  value: string;
}

const SCHEMES: Record<string, string> = { http: "HTTP", socks5: "SOCKS5", socks5h: "SOCKS5h" };

/** The hops of a route: the proxy, then each jump host. An empty list is a direct connection. */
export function hops(inv: Inventory, r: Route): Hop[] {
  const out: Hop[] = [];
  if (r.proxy) {
    const m = /^([a-z0-9]+):\/\/(.*)$/i.exec(r.proxy);
    const scheme = m ? (SCHEMES[m[1]!.toLowerCase()] ?? m[1]!) : "";
    out.push({ words: `${scheme} proxy`.trim(), value: m ? m[2]! : r.proxy });
  }
  for (const name of r.jumps) {
    const j = inv.jump_hosts.find((x) => x.name === name);
    out.push({ words: out.length ? ", then jump host" : "jump host", value: j?.address ?? name });
  }
  return out;
}

/** The credentials of a route: the login of the proxy and of each jump host, each one time, in order. */
export function routeCredentials(inv: Inventory, r: Route): string[] {
  const out: string[] = [];
  const add = (c: string | null | undefined) => {
    if (c && !out.includes(c)) out.push(c);
  };
  add(r.proxy_credential);
  for (const name of r.jumps) add(inv.jump_hosts.find((x) => x.name === name)?.credential);
  return out;
}

/** The stored record of a device, which a write replaces whole. */
export function storedDevice(inv: Inventory, name: string): Device | null {
  return inv.devices.find((d) => d.name === name) ?? null;
}

/** An optional text of an input: null when empty. */
export function optional(text: string): string | null {
  const t = text.trim();
  return t === "" ? null : t;
}

/** True when a trimmed name is the name of one of the records. */
export function nameTaken(records: readonly { name: string }[], name: string): boolean {
  const n = name.trim();
  return records.some((r) => r.name === n);
}

/** The body of a new device. */
export function newDeviceBody(f: { name: string; address: string; group: string; site: string; location: string }): Device {
  return {
    name: f.name.trim(),
    group: f.group,
    address: f.address.trim(),
    site: optional(f.site),
    location: optional(f.location),
    settings: {},
  };
}

/** The body of a new device with the console site and the settings of a draft. */
export function newDeviceChecked(f: Parameters<typeof newDeviceBody>[0], draft: Draft): Checked<Device> {
  const base = newDeviceBody(f);
  const settings = settingsBody({}, draft);
  if (!settings.ok) return settings;
  const out: Device = { ...base, settings: settings.body };
  setOptional(out, "console_site", optional(draft.console_site ?? ""));
  const names = otherNamesOf(draft.other_names ?? "");
  if (names.length > 0) out.other_names = names;
  return { ok: true, body: out };
}

/** The other names of a text: the words between spaces and commas. */
export function otherNamesOf(text: string): string[] {
  return text.split(/[\s,]+/).filter((n) => n !== "");
}

/** The text of the other names of a device. */
export function otherNamesText(names: readonly string[] | null | undefined): string {
  return (names ?? []).join(" ");
}

/** The body of a new group. */
export function newGroupBody(f: { name: string; vendor: string; credential: string; route: string }): Group {
  const settings: Settings = {};
  if (f.credential) settings.credential = f.credential;
  if (f.route) settings.route = f.route;
  return { name: f.name.trim(), vendor: f.vendor.trim(), settings };
}

/** The body of a new group with the description and the other settings of a draft. */
export function newGroupChecked(f: Parameters<typeof newGroupBody>[0], draft: Draft): Checked<Group> {
  const base = newGroupBody(f);
  const settings = settingsBody(base.settings, draft);
  if (!settings.ok) return settings;
  const out: Group = { ...base, settings: settings.body };
  setOptional(out, "description", optional(draft.description ?? ""));
  return { ok: true, body: out };
}

/** The fields of the form of a credential. An empty secret keeps the stored secret. */
export interface CredentialFields {
  source: Credential["source"];
  key: string;
  kind: CredentialKind;
  user: string;
  secret: string;
  passphrase: string;
}

/** The fields of a stored credential, or of a new one; the secret is always empty. */
export function credentialFields(c?: Credential): CredentialFields {
  return {
    source: c?.source ?? "managed",
    key: c?.key ?? "",
    kind: c?.kind ?? "password",
    user: c?.user ?? "",
    secret: "",
    passphrase: "",
  };
}

/**
 * The PUT body of a credential from its form: the stored record, if any,
 * with the fields of the form. A managed credential needs a secret when it
 * is new, when it was not managed and when its kind changes.
 */
export function credentialBody(stored: Credential | undefined, name: string, f: CredentialFields): Checked<CredentialPut> {
  const n = name.trim();
  const refuse = (title: string, detail: string): Checked<CredentialPut> => ({ ok: false, problem: { title, detail } });
  const body: CredentialPut = { name: n, source: f.source, key: null, kind: null, user: null, description: stored?.description ?? null, secret_revision: null, secret: null };
  if (f.source !== "managed") {
    const key = f.key.trim();
    if (!/^[A-Z0-9_]+$/.test(key)) return refuse("key not valid", `the key of ${n}: upper-case letters, digits and _`);
    body.key = key;
    return { ok: true, body };
  }
  body.kind = f.kind;
  if (f.kind !== "api-key") {
    const user = f.user.trim();
    if (!user) return refuse("user empty", `${n} needs a user`);
    body.user = user;
  }
  const keeps = stored?.source === "managed" && stored.kind === f.kind;
  if (f.secret) {
    if (f.kind === "ssh-key" && !/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(f.secret)) {
      return refuse("private key not valid", `${n}: not OpenSSH or PEM`);
    }
    body.secret = { value: f.secret, passphrase: f.kind === "ssh-key" && f.passphrase ? f.passphrase : null };
  } else if (!keeps) {
    return refuse("secret empty", `${n} needs its ${KIND_WORDS[f.kind]}`);
  }
  return { ok: true, body };
}

/** The body of a new route. */
export function newRouteBody(f: { name: string; proxy: string; proxyCredential: string; jumps: readonly string[] }): Route {
  const r: Route = { name: f.name.trim(), jumps: [...f.jumps] };
  const proxy = optional(f.proxy);
  if (proxy) {
    r.proxy = proxy;
    if (f.proxyCredential) r.proxy_credential = f.proxyCredential;
  }
  return r;
}

/** The text of a refused write or of a check before a write: a title, with the detail as the title of its element. */
export interface Problem {
  title: string;
  detail: string;
}

/** A body of a write, or the problem of a check that refuses it. */
export type Checked<T> = { ok: true; body: T } | { ok: false; problem: Problem };

export type SettingKey = keyof Settings & string;

/** The range of the history of the store, in days, of the inventory database. */
export const HISTORY_DAYS = { min: 1, max: 3650 } as const;

/** The body of a write of the settings of the collector from the text of the history. */
export function collectionChecked(text: string): Checked<Collection> {
  const t = text.trim();
  const detail = `history_days from ${HISTORY_DAYS.min} to ${HISTORY_DAYS.max}`;
  if (!/^\d+$/.test(t)) return { ok: false, problem: { title: "history_days not a whole number", detail } };
  const n = Number(t);
  if (n < HISTORY_DAYS.min || n > HISTORY_DAYS.max) return { ok: false, problem: { title: "history out of range", detail } };
  return { ok: true, body: { history_days: n } };
}

/** How a setting is edited and checked, its default, its transport and whether the collector reads it. */
export interface SettingField {
  key: SettingKey;
  /** The name of the setting in the UI. */
  label: string;
  kind: "credential" | "route" | "choice" | "number" | "text";
  /** The values of a choice. */
  choices?: readonly string[];
  /** The range of a number. */
  min?: number;
  max?: number;
  /** The unit of a number. */
  unit?: string;
  /** The text of the default when no resolved device gives it: "none" or "direct" for a setting with no default value. */
  fallback: string;
  /** The default of each vendor whose default is not `fallback`. */
  vendorFallback?: Readonly<Record<string, string>>;
  /** The transport of the setting; null for each transport. */
  transport: Transport | null;
  /** The vendors of the setting; absent for each vendor of the transport. */
  vendors?: readonly string[];
  /** The vendors of the transport that do not use the setting. */
  notVendors?: readonly string[];
  /** True for a setting that the collector does not read. */
  unread?: boolean;
  /** True for a tuning setting shown under the advanced toggle. */
  advanced?: boolean;
}

/** The largest number that the inventory database stores. */
const I32_MAX = 2147483647;

/** The settings of a group or a device, in the order of the settings. */
export const SETTING_FIELDS: readonly SettingField[] = [
  { key: "credential", label: "credential", kind: "credential", fallback: "none", transport: null },
  { key: "route", label: "route", kind: "route", fallback: "direct", transport: null },
  { key: "ssh_algorithms", label: "SSH algorithms", kind: "choice", choices: ["modern", "legacy"], fallback: "modern", transport: "ssh" },
  { key: "ssh_mode", label: "SSH mode", kind: "choice", choices: ["exec", "shell", "connection"], fallback: "exec", transport: "ssh" },
  { key: "ssh_channels", label: "SSH channels", kind: "number", min: 1, max: I32_MAX, fallback: "1", transport: "ssh", vendors: ["nxos", "iosxr", "iosxe"], advanced: true },
  { key: "nxos_json", label: "NX-OS JSON", kind: "choice", choices: ["plain", "native"], fallback: "plain", transport: "ssh", vendors: ["nxos"], advanced: true },
  { key: "tls_trust", label: "TLS trust", kind: "choice", choices: ["pin", "ca", "public", "none"], fallback: "pin", vendorFallback: { velocloud: "public", equinix: "public" }, transport: "https" },
  { key: "tls_ca_file", label: "TLS CA file", kind: "text", fallback: "none", transport: "https" },
  { key: "capture_bgp", label: "BGP sections", kind: "choice", choices: ["off", "sessions", "all"], fallback: "sessions", transport: "ssh" },
  { key: "collection", label: "collection", kind: "choice", choices: ["auto", "manual"], fallback: "auto", transport: null },
  { key: "interval_seconds", label: "interval", kind: "number", min: 60, max: 86400, unit: "s", fallback: "60", vendorFallback: { equinix: "900" }, transport: null },
  { key: "timeout_seconds", label: "device time limit", kind: "number", min: 1, max: 86400, unit: "s", fallback: "45", vendorFallback: { equinix: "900" }, transport: null, advanced: true },
  { key: "section_timeout_seconds", label: "section time limit", kind: "number", min: 1, max: 86400, unit: "s", fallback: "20", transport: null, notVendors: ["equinix"], advanced: true },
  { key: "request_timeout_seconds", label: "request time limit", kind: "number", min: 1, max: 86400, unit: "s", fallback: "60", transport: "https", advanced: true },
  { key: "paged_section_timeout_seconds", label: "paged section time limit", kind: "number", min: 1, max: 86400, unit: "s", fallback: "300", transport: "https", vendors: ["equinix"], advanced: true },
  { key: "retries", label: "retries", kind: "number", min: 0, max: 10, fallback: "0", transport: "https", vendors: ["velocloud", "equinix"], advanced: true },
  { key: "ha", label: "HA", kind: "choice", choices: ["none", "all", "one"], fallback: "none", transport: null, unread: true },
  { key: "orchestrator_release", label: "orchestrator release", kind: "text", fallback: "none", transport: "https", vendors: ["velocloud"] },
  { key: "api_base", label: "API base path", kind: "text", fallback: "/api/sdwan/v2", transport: "https", vendors: ["velocloud"] },
  { key: "concurrency", label: "concurrency", kind: "number", min: 1, max: 16, fallback: "4", transport: "https", vendors: ["velocloud"], advanced: true },
  { key: "refresh_seconds", label: "module refresh", kind: "number", min: 0, max: 86400, unit: "s", fallback: "1800", transport: "https", vendors: ["velocloud"], advanced: true },
  { key: "network_edge", label: "Network Edge", kind: "choice", choices: ["off", "on"], fallback: "off", transport: "https", vendors: ["equinix"] },
  { key: "page_size", label: "page size", kind: "number", min: 1, max: 1000, fallback: "100", transport: "https", vendors: ["equinix"], advanced: true },
  { key: "import_sites", label: "Import sites", kind: "choice", choices: ["off", "on"], fallback: "off", transport: "https", vendors: ["infrahub"] },
];

/** The text of the default of a setting for a vendor. */
export function fallbackOf(f: SettingField, vendor: string): string {
  return f.vendorFallback?.[vendor] ?? f.fallback;
}

/** The text of a stored value in an input: empty for none. */
export function valueText(v: unknown): string {
  return v === null || v === undefined ? "" : String(v);
}

/** The value of the text of a setting: null for an empty text, which inherits. */
export function parseSetting(f: SettingField, text: string): { ok: true; value: string | number | null } | { ok: false; problem: Problem } {
  const t = text.trim();
  if (t === "") return { ok: true, value: null };
  if (f.kind === "number") {
    const range = `${f.label} from ${f.min} to ${f.max}`;
    if (!/^\d+$/.test(t)) return { ok: false, problem: { title: `${f.label} not a whole number`, detail: range } };
    const n = Number(t);
    if (n < f.min! || n > f.max!) return { ok: false, problem: { title: `${f.label} out of range`, detail: range } };
    return { ok: true, value: n };
  }
  if (f.kind === "choice" && !f.choices!.includes(t)) {
    return { ok: false, problem: { title: `${f.label} not known`, detail: f.choices!.join(", ") } };
  }
  return { ok: true, value: t };
}

/** Whether the collector reads a setting of a device of the vendor; each setting for a vendor with no collector. */
export function usedSetting(f: SettingField, vendors: Vendors | null, vendor: string): boolean {
  if (f.unread) return false;
  const t = transportOf(vendors, vendor);
  if (t === null) return true;
  if (f.transport !== null && f.transport !== t) return false;
  if (f.notVendors?.includes(vendor)) return false;
  return !f.vendors || f.vendors.includes(vendor);
}

/** Whether a vendor uses the device `console_site` field. */
export function usesConsoleSite(vendor: string): boolean {
  return vendor === "unifi" || vendor === "velocloud";
}

/** The label of the `console_site` field for a vendor. */
export function consoleSiteLabel(vendor: string): string {
  if (vendor === "unifi") return "UniFi site";
  if (vendor === "velocloud") return "enterprise ID";
  return "console site";
}

/** Credentials compatible with a group or device of `vendor`; excludes proxy URL credentials. */
export function compatibleCredentials(credentials: readonly Credential[], vendors: Vendors | null, vendor: string): Credential[] {
  const t = transportOf(vendors, vendor);
  return credentials.filter((c) => {
    if (c.source === "env-url") return false;
    if (c.source !== "managed" || t === null) return true;
    if (t === "ssh") return c.kind === "password" || c.kind === "ssh-key";
    if (vendor === "velocloud" || vendor === "pve") return c.kind === "api-key";
    if (vendor === "equinix") return c.kind === "password";
    return c.kind === "password" || c.kind === "api-key";
  });
}

/** Whether a setting is shown given the current draft and group values. */
export function visibleSetting(
  f: SettingField,
  vendors: Vendors | null,
  vendor: string,
  draft: Draft,
  group: Settings | null,
  defaults: SettingDefaults = {},
): boolean {
  if (!usedSetting(f, vendors, vendor)) return false;
  if ((draft[f.key] ?? "").trim() !== "") return true;
  if (f.key === "tls_ca_file") {
    const trustField = SETTING_FIELDS.find((x) => x.key === "tls_trust")!;
    const eff = (draft.tls_trust ?? "").trim() || inherited(trustField, group, defaults, vendor).text;
    return eff === "ca";
  }
  if (f.key === "interval_seconds") {
    const colField = SETTING_FIELDS.find((x) => x.key === "collection")!;
    const eff = (draft.collection ?? "").trim() || inherited(colField, group, defaults, vendor).text;
    return eff !== "manual";
  }
  return true;
}

/** The text of the empty (inherited) option in a setting select. */
export function inheritedChoiceText(from: "group" | "default", text: string): string {
  return from === "group" ? `inherit (${text})` : `default (${text})`;
}

/** The default value of a setting as text, by setting. */
export type SettingDefaults = Partial<Record<SettingKey, string>>;

/** The defaults that the resolved devices give: the value of each setting whose origin is the default, from the devices of the vendors with no default of their own. */
export function settingDefaults(devices: readonly ResolvedDevice[]): SettingDefaults {
  const out: SettingDefaults = {};
  for (const d of devices) {
    for (const f of SETTING_FIELDS) {
      if (f.vendorFallback?.[d.vendor] !== undefined) continue;
      const r = d.settings[f.key as keyof ResolvedDevice["settings"]];
      if (r && r.origin === "default" && r.value !== null && r.value !== undefined && out[f.key] === undefined) out[f.key] = String(r.value);
    }
  }
  return out;
}

/** The value that an empty setting takes: the value of the group, else the default of the vendor, else the default of the resolved devices, else `fallback`. */
export function inherited(f: SettingField, group: Settings | null, defaults: SettingDefaults = {}, vendor = ""): { from: "group" | "default"; text: string } {
  const v = group?.[f.key];
  return v === null || v === undefined ? { from: "default", text: f.vendorFallback?.[vendor] ?? defaults[f.key] ?? f.fallback } : { from: "group", text: String(v) };
}

/** The texts of an edit of a record: one text for each field, an empty text for none. */
export type Draft = Record<string, string>;

/** The texts of the settings. */
export function settingsDraft(s: Settings): Draft {
  const out: Draft = {};
  for (const f of SETTING_FIELDS) out[f.key] = valueText(s[f.key]);
  return out;
}

/** The texts of the fields of a stored device and of its settings. */
export function deviceDraft(d: Device): Draft {
  return {
    address: d.address,
    group: d.group,
    site: valueText(d.site),
    location: valueText(d.location),
    console_site: valueText(d.console_site),
    other_names: otherNamesText(d.other_names),
    ...settingsDraft(d.settings),
  };
}

/** The texts of the fields of a stored group and of its settings. */
export function groupDraft(g: Group): Draft {
  return { vendor: g.vendor, description: valueText(g.description), ...settingsDraft(g.settings) };
}

/** The draft with the texts of `next`, except each text that differs from `before`: an edit that is not written stays. */
export function rebase(draft: Draft, before: Draft, next: Draft): Draft {
  const out: Draft = { ...next };
  for (const [k, v] of Object.entries(draft)) if (v !== before[k]) out[k] = v;
  return out;
}

/** Sets an optional field, or removes it for null. */
function setOptional<T extends object>(o: T, key: string, value: unknown): void {
  const r = o as Record<string, unknown>;
  if (value === null || value === undefined) delete r[key];
  else r[key] = value;
}

/** The stored settings with each setting of the draft whose text differs from the stored text. */
export function settingsBody(stored: Settings, draft: Draft): Checked<Settings> {
  const out: Settings = { ...stored };
  for (const f of SETTING_FIELDS) {
    const text = draft[f.key];
    if (text === undefined || text.trim() === valueText(stored[f.key])) continue;
    const p = parseSetting(f, text);
    if (!p.ok) return p;
    setOptional(out, f.key, p.value);
  }
  return { ok: true, body: out };
}

/** The stored record with each optional text field of the draft whose text differs. */
function optionalFields<T extends object>(out: T, stored: T, draft: Draft, keys: readonly string[]): void {
  const s = stored as Record<string, unknown>;
  for (const k of keys) {
    const text = draft[k];
    if (text === undefined || text.trim() === valueText(s[k])) continue;
    setOptional(out, k, optional(text));
  }
}

/** The body of a write of a stored device: the stored record with only the fields of the draft that differ. */
export function deviceBody(stored: Device, draft: Draft): Checked<Device> {
  const settings = settingsBody(stored.settings, draft);
  if (!settings.ok) return settings;
  const out: Device = { ...stored, settings: settings.body };
  if (draft.address !== undefined && draft.address.trim() !== stored.address) {
    const a = draft.address.trim();
    if (a === "") return { ok: false, problem: { title: "address empty", detail: `${stored.name} needs an address` } };
    out.address = a;
  }
  if (draft.group !== undefined && draft.group !== stored.group) out.group = draft.group;
  optionalFields(out, stored, draft, ["site", "location", "console_site"]);
  if (draft.other_names !== undefined) {
    const names = otherNamesOf(draft.other_names);
    if (names.join(" ") !== otherNamesText(stored.other_names)) setOptional(out, "other_names", names.length > 0 ? names : null);
  }
  return { ok: true, body: out };
}

/** The body of a write of a stored group: the stored record with only the fields of the draft that differ. */
export function groupBody(stored: Group, draft: Draft): Checked<Group> {
  const settings = settingsBody(stored.settings, draft);
  if (!settings.ok) return settings;
  const out: Group = { ...stored, settings: settings.body };
  if (draft.vendor !== undefined && draft.vendor.trim() !== stored.vendor) {
    const v = draft.vendor.trim();
    if (v === "") return { ok: false, problem: { title: "vendor empty", detail: `${stored.name} needs a vendor` } };
    out.vendor = v;
  }
  optionalFields(out, stored, draft, ["description"]);
  return { ok: true, body: out };
}

/** True when 2 bodies are the same record. */
export function sameRecord(a: unknown, b: unknown): boolean {
  return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
}

/** A value with its keys in order and with no null field. */
function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v).sort()) {
      const x = (v as Record<string, unknown>)[k];
      if (x !== null && x !== undefined) out[k] = canonical(x);
    }
    return out;
  }
  return v;
}

/** The fields of a route in an add row or an edit. */
export interface RouteFields {
  proxy: string;
  proxyCredential: string;
  jumps: readonly string[];
}

/** The fields of a stored route. */
export function routeFields(r: Route): RouteFields {
  return { proxy: valueText(r.proxy), proxyCredential: valueText(r.proxy_credential), jumps: [...r.jumps] };
}

/** The body of a write of a stored route; with no proxy, the route has no proxy login. */
export function routeBody(stored: Route, f: RouteFields): Route {
  const out: Route = { ...stored, jumps: [...f.jumps] };
  const proxy = optional(f.proxy);
  setOptional(out, "proxy", proxy);
  setOptional(out, "proxy_credential", proxy ? optional(f.proxyCredential) : null);
  return out;
}

/** The fields of a jump host in an add row or an edit. */
export interface JumpHostFields {
  address: string;
  credential: string;
  ssh_algorithms: JumpHost["ssh_algorithms"];
}

/** The body of a new jump host. */
export function newJumpHostBody(f: JumpHostFields & { name: string }): JumpHost {
  return { name: f.name.trim(), address: f.address.trim(), credential: f.credential, ssh_algorithms: f.ssh_algorithms };
}

/** The body of a write of a stored jump host. */
export function jumpHostBody(stored: JumpHost, f: JumpHostFields): JumpHost {
  return { ...stored, address: f.address.trim(), credential: f.credential, ssh_algorithms: f.ssh_algorithms };
}

/** The routes that name a jump host. */
export function jumpHostRoutes(inv: Inventory, name: string): string[] {
  return inv.routes.filter((r) => r.jumps.includes(name)).map((r) => r.name);
}
