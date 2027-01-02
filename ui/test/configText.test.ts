// The full config in the config dialog: the files of the config sections,
// the read of the sections and of the pages of a section by the scope of the
// user, and the text of a `replace-section` edit.
import { checkCases } from "./cases";
import { h, render } from "preact";
import { act } from "preact/test-utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CONFIG_PAGE } from "../src/api/client";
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
  it("have the section, the hash and each line of the section as the range, in the order of the answer", checkCases([
    ["have the section, the hash and each line of the section as the range, in the order of the answer", () => {
      const files = sectionFiles([
        section({ section: "devices", file: "site-1/devices@aaaaaaaaaaaa", format: "json", lines: 2600 }),
        section({ section: "networks", file: "site-1/networks@bbbbbbbbbbbb", format: "json", lines: 1 }),
      ]);
      expect(files).toEqual([
        { file: "site-1/devices@aaaaaaaaaaaa", section: "devices", hash: "aaaaaaaaaaaa", ranges: [[1, 2600]] },
        { file: "site-1/networks@bbbbbbbbbbbb", section: "networks", hash: "bbbbbbbbbbbb", ranges: [[1, 1]] },
      ]);
    }],
    ["have no range for a section with no line", () => {
      expect(sectionFiles([section({ lines: 0 })])).toEqual([{ file: "r1/config@0123456789ab", section: "config", hash: "0123456789ab", ranges: [] }]);
      expect(sectionFiles([])).toEqual([]);
    }],
  ]));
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
    expect([...TOKEN_SCOPES].sort()).toEqual([
      "rsim.admin", "rsim.inventory.collect", "rsim.inventory.pins", "rsim.inventory.read", "rsim.inventory.write",
      "rsim.mcp", "rsim.twin.claims", "rsim.twin.config", "rsim.twin.coverage", "rsim.twin.export", "rsim.twin.query",
      "rsim.twin.sources", "rsim.twin.tables", "rsim.twin.topology", "rsim.whatif.read", "rsim.whatif.write",
    ]);
    expect(TOKEN_SCOPES).not.toContain("rsim.tokens.own");
  });

  it("is a scope of a new token of a user who has it", () => {
    expect(selectableTokenScopes(me(["rsim.tokens.own", "rsim.twin.config", "rsim.twin.query"]))).toEqual(["rsim.twin.query", "rsim.twin.config"]);
    expect(selectableTokenScopes(me(["rsim.tokens.own", "rsim.twin.query"]))).toEqual(["rsim.twin.query"]);
  });
});

const real = globalThis.fetch;
/** The path of each request, in the order of the requests. */
let sent: string[] = [];

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": status === 200 ? "application/json" : "application/problem+json" } });

/** Answers each request with the answer of `answer` for its path. */
function serve(answer: (path: string) => Response) {
  sent = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const path = String(input);
    sent.push(path);
    return answer(path);
  }) as typeof fetch;
}

/** The line `n` of the config of r1. The BGP stanza is in the lines 2,001 to 2,003. */
const text = (n: number) => (n === 1 ? "hostname r1" : n === 2001 ? "router bgp 64512" : n === 2002 ? "  neighbor 192.0.2.2" : n === 2003 ? "    password 3 fake-secret-1" : `vlan ${n}`);

/** The answer of the config text of a section of `total` lines for the parameter `lines` of `path`. */
function page(path: string, file: string, total: number, cursor?: number | null): Response {
  const q = new URLSearchParams(path.slice(path.indexOf("?") + 1));
  const [first, last] = q.get("lines")!.split("-").map(Number) as [number, number];
  const end = Math.min(last, first + CONFIG_PAGE - 1, total);
  const lines: ConfigLine[] = [];
  for (let n = first; n <= end; n++) lines.push({ number: n, text: text(n) });
  const config = { device: q.get("device"), section: q.get("section"), file, format: "text", total_lines: total, first_line: first, last_line: last, lines, next_line: first <= end && end < total ? end + 1 : null };
  return json({ config: cursor === undefined ? config : { ...config, next_line: cursor } });
}

const R1 = "r1/config@0123456789ab";
const TOTAL = 2003;

/** A server with the config of r1 of `TOTAL` lines, and the table `functions` with the spans of 2 lines. */
function r1(path: string): Response {
  if (path.includes("/config/sections")) return json({ sections: [section({ file: R1, lines: TOTAL })] });
  if (path.includes("/config?")) return page(path, R1, TOTAL);
  if (path.includes("/tables/functions/rows")) return json({ columns: ["provenance"], rows: [[[`${R1}:1-1`]], [[`${R1}:40-40`]]] });
  if (path.includes("/sources")) {
    return json({
      source: {
        lines: [
          { number: 1, text: "hostname r1" },
          { number: 40, text: "vlan 40" },
        ],
      },
    });
  }
  throw new Error(`no answer for ${path}`);
}

// A container that holds a component that renders no element.
const container = { childNodes: [] } as unknown as HTMLElement;

afterEach(async () => {
  await act(() => render(null, container));
  globalThis.fetch = real;
});

describe("the read of the config dialog by the scope of the user", () => {
  let read: ConfigRead;
  function Probe(props: { twin: string; device: string }) {
    read = useDeviceConfig(props.twin, props.device);
    return null;
  }

  const body = () => configBody(read.error, read.busy, read.lines.length, read.lines.length);

  /** Renders the read of `device` for `user`, or with no sign-in for `undefined`, and waits for its end. */
  async function settle(user: Me | null | undefined, device = "r1") {
    const probe = h(Probe, { twin: "store", device });
    await act(() => render(user === undefined ? probe : h(UserContext.Provider, { value: user }, probe), container));
    await vi.waitFor(() => expect(read.busy).toBe(false));
  }

  const SECTIONS = "/v1/twins/store/config/sections?device=r1";
  const pageUrl = (first: number, sec = "config", device = "r1") => `/v1/twins/store/config?device=${device}&section=${sec}&lines=${first}-${first + 1999}`;

  it("reads the sections and each page of the first section for a user with the scope rsim.twin.config", async () => {
    serve(r1);
    await settle(me(["rsim.twin.topology", "rsim.twin.config"]));
    expect(sent).toEqual([SECTIONS, pageUrl(1), pageUrl(2001)]);
    expect(read.error).toBeNull();
    expect(read.files).toEqual([{ file: R1, section: "config", hash: "0123456789ab", ranges: [[1, TOTAL]] }]);
    expect(read.selectedFile).toBe(R1);
    expect(read.lines).toHaveLength(TOTAL);
    expect(read.lines.map((l) => l.number)).toEqual(Array.from({ length: TOTAL }, (_, i) => i + 1));
    expect(read.lines.some((_, i) => afterGap(read.lines, i))).toBe(false);
    expect(read.whole).toBe(true);
    expect(read.truncated).toBe(false);
  });

  it.each([null, 1, 2002])("refuses an incomplete section at cursor %s and reloads all lines", async (cursor) => {
    serve((path) => path === SECTIONS ? r1(path) : page(path, R1, TOTAL, cursor));
    await settle(me(["rsim.twin.config"]));
    expect(sent).toEqual([SECTIONS, pageUrl(1)]);
    expect(read).toMatchObject({ lines: [], whole: false, error: "Incomplete config section" });
    serve(r1);
    await act(() => read.reload());
    await vi.waitFor(() => expect(read.whole).toBe(true));
    expect(sent).toEqual([SECTIONS, pageUrl(1), pageUrl(2001)]);
    expect(read.lines).toEqual(Array.from({ length: TOTAL }, (_, i) => ({ number: i + 1, text: text(i + 1) })));
    expect(read.error).toBeNull();
  });

  it("has each line of each page in the search, and the whole section as the text of a replace-section edit", async () => {
    serve(r1);
    await settle(me(["rsim.twin.config"]));
    expect(matchRows(read.lines, "bgp")).toEqual([2000]);
    expect(matchRows(read.lines, "fake-secret-1")).toEqual([2002]);
    expect(matchRows(read.lines, "hostname")).toEqual([0]);
    const edit = sectionText(read.lines).split("\n");
    expect(edit).toHaveLength(TOTAL);
    expect(edit.slice(-3)).toEqual(["router bgp 64512", "  neighbor 192.0.2.2", "    password 3 fake-secret-1"]);
  });

  it("reads the sections on a server with no sign-in", async () => {
    serve(r1);
    await settle(null);
    expect(sent).toEqual([SECTIONS, pageUrl(1), pageUrl(2001)]);
    expect(read.whole).toBe(true);
    serve(r1);
    await act(() => render(null, container));
    await settle(undefined);
    expect(sent).toEqual([SECTIONS, pageUrl(1), pageUrl(2001)]);
  });

  it("reads the lines of the function spans for a user with no scope rsim.twin.config, and does not hold the whole section", async () => {
    serve(r1);
    await settle(me(["rsim.twin.topology", "rsim.twin.tables", "rsim.twin.sources"]));
    expect(sent).toEqual([
      "/v1/twins/store/tables/functions/rows?device=r1&columns=provenance&limit=1000",
      `/v1/twins/store/sources?file=${encodeURIComponent(R1)}&lines=1-40`,
    ]);
    expect(read.lines).toEqual([
      { number: 1, text: "hostname r1" },
      { number: 40, text: "vlan 40" },
    ]);
    expect(read.whole).toBe(false);
  });

  it("reads one page for a section of 2,000 lines", async () => {
    serve((path) => (path.includes("/config/sections") ? json({ sections: [section({ file: R1, lines: 2000 })] }) : page(path, R1, 2000)));
    await settle(me(["rsim.twin.config"]));
    expect(sent).toEqual([SECTIONS, pageUrl(1)]);
    expect(read.lines).toHaveLength(2000);
    expect(read.whole).toBe(true);
  });

  it("reads the pages of the selected section of a device with 2 sections", async () => {
    const files: Record<string, [string, number]> = { devices: ["site-1/devices@aaaaaaaaaaaa", 2], networks: ["site-1/networks@bbbbbbbbbbbb", 2001] };
    serve((path) => {
      if (path.includes("/config/sections")) {
        return json({ sections: Object.entries(files).map(([name, [file, lines]]) => section({ section: name, file, format: "json", lines })) });
      }
      const [file, total] = files[new URLSearchParams(path.slice(path.indexOf("?") + 1)).get("section")!]!;
      return page(path, file, total);
    });
    await settle(me(["rsim.twin.config"]), "site-1");
    expect(read.files?.map((f) => f.section)).toEqual(["devices", "networks"]);
    expect(read.selectedFile).toBe("site-1/devices@aaaaaaaaaaaa");
    expect(read.lines).toHaveLength(2);
    await act(() => read.select("site-1/networks@bbbbbbbbbbbb"));
    await vi.waitFor(() => expect(read.busy).toBe(false));
    expect(sent.slice(2)).toEqual([pageUrl(1, "networks", "site-1"), pageUrl(2001, "networks", "site-1")]);
    expect(read.selectedFile).toBe("site-1/networks@bbbbbbbbbbbb");
    expect(read.lines).toHaveLength(2001);
    expect(read.whole).toBe(true);
  });

  it("shows the mark of a device with no config text for a device with no source text, with no section and with a section of no line", async () => {
    serve(() => json({ code: "no_source_text", title: "No source text", detail: "fw9 is not a device of the snapshot of the twin store" }, 404));
    await settle(me(["rsim.twin.config"]));
    expect(read.error).toBeNull();
    expect(read.files).toEqual([]);
    expect(body()).toBe("no-text");

    serve(() => json({ sections: [] }));
    await act(() => read.reload());
    await vi.waitFor(() => expect(read.busy).toBe(false));
    expect(body()).toBe("no-text");

    serve((path) => (path.includes("/config/sections") ? json({ sections: [section({ file: R1, lines: 0 })] }) : page(path, R1, 0)));
    await act(() => read.reload());
    await vi.waitFor(() => expect(read.busy).toBe(false));
    expect(read.error).toBeNull();
    expect(body()).toBe("no-text");
    expect(read.whole).toBe(true);
  });

  it("shows the problem of a refused read of the sections", async () => {
    serve(() => json({ code: "forbidden", title: "Forbidden", detail: "this route needs the scope rsim.twin.config" }, 403));
    await settle(me(["rsim.twin.config"]));
    expect(read.error).toBe("this route needs the scope rsim.twin.config");
    expect(body()).toBe("problem");
    expect(sent).toEqual([SECTIONS]);
  });

  it("shows the problem of a failed read of the second page, and holds no line", async () => {
    serve((path) => (path.includes("lines=2001-") ? new Response("<html></html>", { status: 504 }) : r1(path)));
    await settle(me(["rsim.twin.config"]));
    expect(read.error).toBe("HTTP 504");
    expect(body()).toBe("problem");
    expect(read.lines).toEqual([]);
    expect(read.whole).toBe(false);
  });

  it("shows a problem for a page of another file than the file of the section, and holds no line", async () => {
    serve((path) => (path.includes("lines=2001-") ? page(path, "r1/config@ffffffffffff", TOTAL) : r1(path)));
    await settle(me(["rsim.twin.config"]));
    expect(read.error).toBe("config changed during the read");
    expect(read.lines).toEqual([]);
    expect(read.whole).toBe(false);
  });

  it("reads the sections again after a failed read, and then holds the whole section", async () => {
    serve(() => new Response("<html></html>", { status: 502 }));
    await settle(me(["rsim.twin.config"]));
    expect(body()).toBe("problem");
    serve(r1);
    await act(() => read.reload());
    await vi.waitFor(() => expect(read.busy).toBe(false));
    expect(read.error).toBeNull();
    expect(read.lines).toHaveLength(TOTAL);
    expect(read.whole).toBe(true);
  });
});
