// The full config in the config dialog: the files of the config sections,
// the read of the sections and of the pages of a section by the scope of the
// user, and the text of a `replace-section` edit.
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import { access } from "../src/api/access";
import { browser, json, unavailable } from "./installedBrowser";
import { ApiProblem, CONFIG_PAGE } from "../src/api/client";
import type { ConfigSection, Me } from "../src/api/types";
import { TOKEN_SCOPES, TOKEN_SCOPE_GROUPS, selectableTokenScopes } from "../src/auth/model";
import { UserContext } from "../src/auth/user";
import { CONFIG_SCOPE, type ConfigRead, useDeviceConfig } from "../src/whatif/configRead";
import { type ConfigLine, afterGap, configBody, matchRows, sectionFiles, sectionText } from "../src/whatif/sources";

const me = (scopes: string[]): Me => ({
  name: "ada",
  auth_source: "local",
  via: "session",
  tiers: ["custom"],
  scopes,
  tables: null,
  sso_token_max_days: null,
});

const section = (s: Partial<ConfigSection>): ConfigSection => ({ section: "config", file: "r1/config@0123456789ab", format: "text", lines: 3, ...s });

describe("the files of the config sections", () => {
  it("have the section, the hash and each line of the section as the range, in the order of the answer", () => {
    const files = sectionFiles([
      section({ section: "devices", file: "site-1/devices@aaaaaaaaaaaa", format: "json", lines: 2600 }),
      section({ section: "networks", file: "site-1/networks@bbbbbbbbbbbb", format: "json", lines: 1 }),
    ]);
    expect(files).toEqual([
      { file: "site-1/devices@aaaaaaaaaaaa", section: "devices", hash: "aaaaaaaaaaaa", ranges: [[1, 2600]] },
      { file: "site-1/networks@bbbbbbbbbbbb", section: "networks", hash: "bbbbbbbbbbbb", ranges: [[1, 1]] },
    ]);
  });

  it("have no range for a section with no line", () => {
    expect(sectionFiles([section({ lines: 0 })])).toEqual([{ file: "r1/config@0123456789ab", section: "config", hash: "0123456789ab", ranges: [] }]);
    expect(sectionFiles([])).toEqual([]);
  });
});

describe("the text of a replace-section edit", () => {
  it("is the text of each line of the section, with a secret as the dialog shows it", () => {
    const lines: ConfigLine[] = [
      { number: 1, text: "hostname r1" },
      { number: 2, text: "" },
      { number: 3, text: "router bgp 64512" },
      { number: 4, text: "  neighbor 192.0.2.2" },
      { number: 5, text: "    password 3 fake-secret-1" },
    ];
    expect(sectionText(lines)).toBe("hostname r1\n\nrouter bgp 64512\n  neighbor 192.0.2.2\n    password 3 fake-secret-1");
    expect(sectionText([])).toBe("");
  });
});

describe("the scope of the full config in the forms of a tier and of a token", () => {
  it("is a scope of the group Twin", () => {
    expect(TOKEN_SCOPE_GROUPS.find((g) => g.label === "Twin")?.scopes).toContain(CONFIG_SCOPE);
    expect(TOKEN_SCOPES.filter((s) => s === CONFIG_SCOPE)).toEqual(["rsim.twin.config"]);
  });

  it("is one of 16 scopes, each in the list one time", () => {
    expect(TOKEN_SCOPES).toHaveLength(16);
    expect(new Set(TOKEN_SCOPES).size).toBe(16);
  });

  it("is a scope of a new token of a user who has it", () => {
    expect(selectableTokenScopes(me(["rsim.tokens.own", "rsim.twin.config", "rsim.twin.query"]))).toEqual(["rsim.twin.query", "rsim.twin.config"]);
    expect(selectableTokenScopes(me(["rsim.tokens.own", "rsim.twin.query"]))).toEqual(["rsim.twin.query"]);
  });
});

// Replace the proof exchange, keeping the real target preparation and the
// request that binds each page to the snapshot.
vi.mock("../src/api/access", () => ({ access: vi.fn(), signIn: vi.fn(), signOut: vi.fn(), setUp: vi.fn() }));

/** The line `n` of the config of r1. The BGP stanza is in the lines 2,001 to 2,003. */
const text = (n: number) => (n === 1 ? "hostname r1" : n === 2001 ? "router bgp 64512" : n === 2002 ? "  neighbor 192.0.2.2" : n === 2003 ? "    password 3 fake-secret-1" : `vlan ${n}`);

const R1 = "r1/config@0123456789ab";
const TOTAL = 2003;
const snapshot = "snapshot-2026-12-10-080000";
const twin = { id: snapshot };
const full = me(["rsim.twin.sources", CONFIG_SCOPE, "rsim.twin.tables"]);
const firstTarget = "a".repeat(64);
const nextTarget = "b".repeat(64);
const container = { childNodes: [] } as unknown as HTMLElement;

function sections(total = TOTAL) {
  return json({ twin, device: "r1", sections: [section({ file: R1, lines: total })] });
}

function page(first: number, total = TOTAL, file = R1) {
  const [device, name] = file.split("@")[0]!.split("/");
  const last = first + CONFIG_PAGE - 1;
  const end = Math.min(last, total);
  const lines: ConfigLine[] = [];
  for (let n = first; n <= end; n++) lines.push({ number: n, text: text(n) });
  return {
    twin, config: {
      device, section: name, file, format: "text", total_lines: total, first_line: first, last_line: last,
      lines, next_line: end < total ? end + 1 : null,
    },
  };
}

function pages(first: number, target: string, total = TOTAL, file = R1) {
  return [json({ target }), json(page(first, total, file))];
}

function list(device = "r1") {
  return { operation: "listConfigSections", arguments: { device } };
}

function pageCalls(first: number, section = "config", device = "r1") {
  const args = { device, section, lines: String(first) + "-" + (first + CONFIG_PAGE - 1) };
  return [
    { operation: "prepareUnmask", snapshot, arguments: args },
    { operation: "getConfigText", snapshot, arguments: args },
  ];
}

const spans = () => json({ columns: ["provenance"], rows: [[[R1 + ":1-1"]], [[R1 + ":40-40"]]] });
const masked = [{ number: 1, text: "hostname r1" }, { number: 40, text: "vlan 40" }];
const source = () => json({ source: { lines: masked } });
const maskedCalls = [
  { operation: "queryTable", arguments: { table: "functions", filters: { device: ["r1"] }, columns: ["provenance"], limit: 1000 } },
  { operation: "getSourceLines", arguments: { file: R1, lines: "1-40" } },
];

describe("the read of the config dialog by the scope of the user", () => {
  let read: ConfigRead;
  let api: ReturnType<typeof browser>;
  function Probe(props: { device: string; reveal: boolean }) {
    read = useDeviceConfig("store", props.device, props.reveal);
    return null;
  }
  const body = () => configBody(read.error, read.busy, read.lines.length, read.lines.length);
  const settled = () => vi.waitFor(() => expect(read.busy).toBe(false));

  async function mount(user: Me | null | undefined, reveal: boolean, device = "r1") {
    const probe = h(Probe, { device, reveal });
    await act(() => render(user === undefined ? probe : h(UserContext.Provider, { value: user }, probe), container));
    await settled();
  }

  async function signedIn(user = full) {
    api = browser();
    await api.authenticate(["queryTable", "getSourceLines", "listConfigSections", "prepareUnmask", "getConfigText"], user.scopes);
  }

  afterEach(async () => {
    await act(() => render(null, container));
    vi.clearAllMocks();
  });

  it("masks by default, then verifies each unmasked page against its original snapshot", async () => {
    await signedIn();
    api.reply(spans(), source(), sections(), ...pages(1, firstTarget), ...pages(2001, nextTarget));
    await mount(full, false);
    expect(api.calls()).toEqual(maskedCalls);
    expect(read.lines).toEqual(masked);
    expect(read.whole).toBe(false);
    expect(access).not.toHaveBeenCalled();
    await mount(full, true);
    expect(api.calls()).toEqual([...maskedCalls, list(), ...pageCalls(1), ...pageCalls(2001)]);
    expect(vi.mocked(access).mock.calls).toEqual([
      [{ operation: "unmask", target: firstTarget }], [{ operation: "unmask", target: nextTarget }],
    ]);
    expect(read.error).toBeNull();
    expect(read.files).toEqual([{ file: R1, section: "config", hash: "0123456789ab", ranges: [[1, TOTAL]] }]);
    expect(read.selectedFile).toBe(R1);
    expect(read.lines).toHaveLength(TOTAL);
    expect(read.lines.map((l) => l.number)).toEqual(Array.from({ length: TOTAL }, (_, i) => i + 1));
    expect(read.lines.some((_, i) => afterGap(read.lines, i))).toBe(false);
    expect(read.whole).toBe(true);
    expect(read.truncated).toBe(false);
  });

  it("has each line of each page in the search, and the whole section as the text of a replace-section edit", async () => {
    await signedIn();
    api.reply(sections(), ...pages(1, firstTarget), ...pages(2001, nextTarget));
    await mount(full, true);
    expect(matchRows(read.lines, "bgp")).toEqual([2000]);
    expect(matchRows(read.lines, "fake-secret-1")).toEqual([2002]);
    expect(matchRows(read.lines, "hostname")).toEqual([0]);
    const edit = sectionText(read.lines).split("\n");
    expect(edit).toHaveLength(TOTAL);
    expect(edit.slice(-3)).toEqual(["router bgp 64512", "  neighbor 192.0.2.2", "    password 3 fake-secret-1"]);
  });

  it("makes no requests without an authenticated session, even if asked to reveal", async () => {
    api = browser();
    for (const user of [null, undefined]) {
      await mount(user, true);
      expect(read.error).toBe("Access unavailable.");
      expect(read.lines).toEqual([]);
      expect(read.whole).toBe(false);
      await act(() => render(null, container));
    }
    expect(api.calls()).toEqual([]);
    expect(access).not.toHaveBeenCalled();
  });

  it("reads only masked spans without config permission", async () => {
    const user = me(["rsim.twin.topology", "rsim.twin.tables", "rsim.twin.sources"]);
    await signedIn(user);
    api.reply(spans(), source());
    await mount(user, true);
    expect(api.calls()).toEqual(maskedCalls);
    expect(read.lines).toEqual(masked);
    expect(read.whole).toBe(false);
    expect(access).not.toHaveBeenCalled();
  });

  it("cannot unmask with config permission alone", async () => {
    const user = me([CONFIG_SCOPE, "rsim.twin.tables"]);
    await signedIn(user);
    api.reply(spans(), json({ detail: "private source" }, 403));
    await mount(user, true);
    expect(api.calls()).toEqual(maskedCalls);
    expect(access).not.toHaveBeenCalled();
    expect(read.error).toBe("Access unavailable.");
    expect(read.lines).toEqual([]);
    expect(read.whole).toBe(false);
  });

  it("reads one page for exactly 2,000 lines", async () => {
    await signedIn();
    api.reply(sections(2000), ...pages(1, firstTarget, 2000));
    await mount(full, true);
    expect(api.calls()).toEqual([list(), ...pageCalls(1)]);
    expect(read.lines).toHaveLength(2000);
    expect(read.whole).toBe(true);
  });

  it("selects the second section and reads both of its pages", async () => {
    const device = "site-1";
    const devices = "site-1/devices@aaaaaaaaaaaa";
    const networks = "site-1/networks@bbbbbbbbbbbb";
    await signedIn();
    api.reply(json({ twin, device, sections: [
      section({ section: "devices", file: devices, lines: 2 }),
      section({ section: "networks", file: networks, lines: 2001 }),
    ] }), ...pages(1, firstTarget, 2, devices), ...pages(1, nextTarget, 2001, networks), ...pages(2001, "c".repeat(64), 2001, networks));
    await mount(full, true, device);
    expect(read.files?.map(f => f.section)).toEqual(["devices", "networks"]);
    expect(read.selectedFile).toBe(devices);
    expect(read.lines).toHaveLength(2);
    await act(() => read.select(networks));
    await settled();
    expect(api.calls()).toEqual([
      list(device), ...pageCalls(1, "devices", device), ...pageCalls(1, "networks", device), ...pageCalls(2001, "networks", device),
    ]);
    expect(read.selectedFile).toBe(networks);
    expect(read.lines).toHaveLength(2001);
    expect(read.whole).toBe(true);
  });

  it("distinguishes a concealed miss from an empty list and an empty section", async () => {
    await signedIn();
    api.reply(json({ code: "no_source_text", detail: "private device" }, 404),
      json({ twin, device: "r1", sections: [] }), sections(0), ...pages(1, firstTarget, 0));
    await mount(full, true);
    expect(read.error).toBe(unavailable);
    expect(read.files).toEqual([]);
    expect(body()).toBe("problem");
    await act(() => read.reload());
    await settled();
    expect(read.error).toBeNull();
    expect(body()).toBe("no-text");
    expect(access).not.toHaveBeenCalled();
    await act(() => read.reload());
    await settled();
    expect(read.error).toBeNull();
    expect(body()).toBe("no-text");
    expect(read.whole).toBe(true);
    expect(api.calls()).toEqual([list(), list(), list(), ...pageCalls(1)]);
  });

  it("shows a safe refusal without requesting an unmask", async () => {
    await signedIn();
    api.reply(json({ code: "forbidden", detail: "this route needs the scope rsim.twin.config" }, 403));
    await mount(full, true);
    expect(read.error).toBe("Access unavailable.");
    expect(body()).toBe("problem");
    expect(api.calls()).toEqual([list()]);
    expect(access).not.toHaveBeenCalled();
  });

  it("never fetches a page when its unmask proof is refused", async () => {
    await signedIn();
    api.reply(sections(), json({ target: firstTarget }));
    vi.mocked(access).mockRejectedValueOnce(new ApiProblem(403, "unavailable", "Access unavailable."));
    await mount(full, true);
    expect(access).toHaveBeenCalledExactlyOnceWith({ operation: "unmask", target: firstTarget });
    expect(api.calls()).toEqual([list(), pageCalls(1)[0]]);
    expect(read.error).toBe("Access unavailable.");
    expect(read.lines).toEqual([]);
    expect(read.whole).toBe(false);
  });

  it("discards the first page when the second request fails", async () => {
    await signedIn();
    api.reply(sections(), ...pages(1, firstTarget), json({ target: nextTarget }), new Response("<html></html>", { status: 504 }));
    await mount(full, true);
    expect(read.error).toBe(unavailable);
    expect(body()).toBe("problem");
    expect(read.lines).toEqual([]);
    expect(read.whole).toBe(false);
  });

  it("discards every line if the file changes between pages", async () => {
    await signedIn();
    api.reply(sections(), ...pages(1, firstTarget), ...pages(2001, nextTarget, TOTAL, "r1/config@ffffffffffff"));
    await mount(full, true);
    expect(read.error).toBe("config changed during the read");
    expect(read.lines).toEqual([]);
    expect(read.whole).toBe(false);
  });

  it("does not mark a truncated page as a whole section for replacement", async () => {
    await signedIn();
    const partial = page(1);
    partial.config.next_line = null;
    api.reply(sections(), json({ target: firstTarget }), json(partial));
    await mount(full, true);
    expect(read.error).toBe("config changed during the read");
    expect(read.lines).toEqual([]);
    expect(read.whole).toBe(false);
  });

  it("refuses a repeated line across the page boundary", async () => {
    await signedIn();
    const repeated = page(2001);
    repeated.config.lines[0]!.number = 2000;
    api.reply(sections(), ...pages(1, firstTarget), json({ target: nextTarget }), json(repeated));
    await mount(full, true);
    expect(read.error).toBe("config changed during the read");
    expect(read.lines).toEqual([]);
    expect(read.whole).toBe(false);
  });

  it("rediscovers the sections after an explicit retry and then holds the full section", async () => {
    await signedIn();
    api.reply(new Response("<html></html>", { status: 502 }), sections(), ...pages(1, firstTarget), ...pages(2001, nextTarget));
    await mount(full, true);
    expect(body()).toBe("problem");
    await act(() => read.reload());
    await settled();
    expect(read.error).toBeNull();
    expect(read.lines).toHaveLength(TOTAL);
    expect(read.whole).toBe(true);
    expect(api.calls()).toEqual([list(), list(), ...pageCalls(1), ...pageCalls(2001)]);
  });
});
