// The site records of the inventory in the field Site of the map and in the
// device list of the inventory: the labels, the options, the filter and the
// scope of a site.
import { checkCases } from "./cases";
import { describe, expect, it } from "vitest";
import { type Inventory, type ResolvedDevice, type Site, arrange, columnChars, deviceCount, deviceMatches, foldKey, listRows, sectionText, siteLabel, sitesByName } from "../src/inventory/model";
import { type ScopeApi, resolveScope, scopeOf, scopeSearch, siteOptions, sitesOf } from "../src/topology/scope";
import { site } from "./topologyEstates";

const KTW: Site = {
  name: "ktw-1",
  display_name: "KTW-1",
  region: "EMEA",
  region_code: "emea",
  country: "Poland",
  country_code: "PL",
  timezone: "Europe/Warsaw",
  metro: "Katowice",
  metro_code: "ktw",
  source: "infrahub:infrahub-01",
};
const WAW: Site = { name: "waw-2", display_name: "WAW-2", country: "Poland", country_code: "PL", metro: "Warsaw", source: "infrahub:infrahub-01" };
const FRA: Site = { name: "fra-1", display_name: "FRA-1", country: "Germany", country_code: "DE", source: "infrahub:infrahub-01" };
const RECORDS = sitesByName([FRA, KTW, WAW]);

const DEVICES = [
  { name: "core-01", site: "ktw-1" },
  { name: "acc-01", site: "ktw-1" },
  { name: "core-02", site: "waw-2" },
  { name: "edge-01", site: "fra-1" },
  { name: "edge-02", site: "lab" },
  { name: "acc-02" },
];
const SITES = sitesOf(DEVICES);

describe("the label of a site", () => {
  it("has the display name with the name, the metro and the country with its code", checkCases([
    ["has the display name with the name, the metro and the country with its code", () => {
      expect(siteLabel(KTW)).toBe("KTW-1 (ktw-1) - Katowice, Poland (PL)");
    }],
    ["leaves out each part with no value", () => {
      expect(siteLabel(FRA)).toBe("FRA-1 (fra-1) - Germany (DE)");
      expect(siteLabel({ name: "lab", source: "manual" })).toBe("lab");
      expect(siteLabel({ name: "lab", display_name: "lab", metro: "Katowice", source: "manual" })).toBe("lab - Katowice");
      expect(siteLabel({ name: "lab", display_name: "Lab", country_code: "PL", source: "manual" })).toBe("Lab (lab) - PL");
      expect(siteLabel({ name: "lab", display_name: null, country: "Poland", country_code: null, source: "manual" })).toBe("lab - Poland");
    }],
  ]));
});

describe("the options of the field Site", () => {
  const names = (text: string) => siteOptions(SITES, text, 1, RECORDS).list;

  it("gives each site of the inventory devices with no text", checkCases([
    ["gives each site of the inventory devices with no text", () => {
      expect(names("")).toEqual(["fra-1", "ktw-1", "lab", "waw-2"]);
    }],
    ["matches the name of a site with and with no record", () => {
      expect(names("ktw-1")).toEqual(["ktw-1"]);
      expect(names("LA")).toEqual(["lab"]);
    }],
  ]));

  it("matches the country, the country code, the metro and the display name, in any case", checkCases([
    ["matches the country, the country code, the metro and the display name, in any case", () => {
      expect(names("poland")).toEqual(["ktw-1", "waw-2"]);
      expect(names("Pol")).toEqual(["ktw-1", "waw-2"]);
      expect(names("pl")).toEqual(["ktw-1", "waw-2"]);
      expect(names("DE")).toEqual(["fra-1"]);
      expect(names("Katowice")).toEqual(["ktw-1"]);
      expect(names(" warsaw ")).toEqual(["waw-2"]);
      expect(names("WAW-")).toEqual(["waw-2"]);
      const places = sitesByName([{ ...KTW, display_name: "Head office" }, FRA, WAW]);
      expect(siteOptions(SITES, " HEad ", 1, places).list).toEqual(["ktw-1"]);
    }],
    ["matches no region, no time zone and no text inside a word", () => {
      expect(names("emea")).toEqual([]);
      expect(names("europe")).toEqual([]);
      expect(names("land")).toEqual([]);
    }],
  ]));

  it("matches only the name with no site records", () => {
    expect(siteOptions(SITES, "poland", 1).list).toEqual([]);
    expect(siteOptions(SITES, "ktw", 1).list).toEqual(["ktw-1"]);
  });

  it("gives one page of the sites of a country at a time", () => {
    const many = Array.from({ length: 60 }, (_, i) => `pl-${String(i).padStart(2, "0")}`);
    const records = sitesByName(many.map((name) => ({ name, country: "Poland", country_code: "PL", source: "manual" })));
    expect(siteOptions(many, "poland", 1, records)).toEqual({ list: many.slice(0, 50), more: true });
    expect(siteOptions(many, "poland", 2, records)).toEqual({ list: many, more: false });
  });
});

/** A fake API on a topology: the devices of the table `devices` by name and the topology of a device list. */
function fakeApi(): ScopeApi {
  const t = site();
  const names = t.nodes.map((n) => n.id);
  return {
    deviceTotal: async () => names.length,
    devicesWhere: async (column, values, limit) => {
      const d = column === "device" ? names.filter((n) => values.includes(n)) : [];
      return { devices: d.slice(0, limit), total: d.length };
    },
    topology: async (p) => {
      const keep = new Set((p["device"] ?? "").split(","));
      return { ...t, nodes: t.nodes.filter((n) => keep.has(n.id)), edges: t.edges.filter((e) => keep.has(e.from) && keep.has(e.to)) };
    },
    endpointCounts: async () => new Map(),
    outside: async () => [],
    paths: async () => [],
  };
}

describe("the scope of a site with a record", () => {
  it("reads the name of the site from the URL and draws the devices of the site", checkCases([
    ["reads the name of the site from the URL and draws the devices of the site", async () => {
      const scope = scopeOf("?view=topology&site=ktw-1");
      expect(scope).toEqual({ kind: "site", site: "ktw-1" });
      const r = await resolveScope(scope, fakeApi(), DEVICES, null);
      expect(r.state === "draw" && r.devices).toEqual(["acc-01", "core-01"]);
    }],
    ["writes the name of a chosen option into the URL", () => {
      const [chosen] = siteOptions(SITES, "katowice", 1, RECORDS).list;
      expect(scopeSearch("?view=topology", { kind: "site", site: chosen! })).toBe("?view=topology&site=ktw-1");
    }],
    ["draws no device for a text of the URL that is the country of a site", async () => {
      expect(await resolveScope(scopeOf("?view=topology&site=Poland"), fakeApi(), DEVICES, null)).toEqual({ state: "none" });
    }],
  ]));
});

const r = <T>(value: T) => ({ value, origin: "default" as const });

function resolved(name: string, siteName: string | null): ResolvedDevice {
  return {
    name,
    group: "g-nxos",
    vendor: "nxos",
    address: "192.0.2.99",
    site: siteName,
    settings: {
      credential: r(null),
      route: r(null),
      ssh_algorithms: r("modern"),
      ssh_mode: r("exec"),
      ssh_channels: r(1),
      nxos_json: r("plain"),
      tls_trust: r("pin"),
      tls_ca_file: r(null),
      capture_bgp: r("sessions"),
      timeout_seconds: r(45),
      section_timeout_seconds: r(20),
      request_timeout_seconds: r(60),
      paged_section_timeout_seconds: r(300),
      retries: r(0),
      ha: r("none"),
      interval_seconds: r(60),
      orchestrator_release: r(null),
      api_base: r(null),
      concurrency: r(4),
      refresh_seconds: r(1800),
      network_edge: r("off"),
      page_size: r(100),
      collection: r("auto"),
      branch: r("main"),
      schema_profile: r("auto"),
      facility_filter: r(null),
      import_sites: r("off"),
    },
  };
}

const INV: Inventory = {
  version: 1,
  credentials: [],
  jump_hosts: [],
  routes: [],
  groups: [{ name: "g-nxos", vendor: "nxos", settings: {} }],
  devices: [],
  bindings: { fabric_ports: [], edge_devices: [] },
  collection: { history_days: 30 },
  sites: [FRA, KTW, WAW],
};

const LEAF_1 = resolved("leaf-01", "ktw-1");
const LEAF_2 = resolved("leaf-02", "fra-1");
const LEAF_3 = resolved("leaf-03", "lab");
const LEAF_4 = resolved("leaf-04", null);
const RESOLVED = [LEAF_1, LEAF_2, LEAF_3, LEAF_4];

describe("the device list by site", () => {
  const bySite = () => arrange(INV, RESOLVED, "site");

  it("keeps the name of the site as the key of a section and gives its record", checkCases([
    ["keeps the name of the site as the key of a section and gives its record", () => {
      const s = bySite();
      expect(s.map((x) => [x.key, x.site?.name ?? null, x.devices.map((d) => d.name)])).toEqual([
        ["fra-1", "fra-1", ["leaf-02"]],
        ["ktw-1", "ktw-1", ["leaf-01"]],
        ["lab", null, ["leaf-03"]],
        [null, null, ["leaf-04"]],
      ]);
      expect(s.map(foldKey)).toEqual(["=fra-1", "=ktw-1", "=lab", ""]);
    }],
    ["prints the label of a site with a record, the name of a site with none and the words for no site", () => {
      expect(bySite().map((x) => sectionText(x, "site"))).toEqual(["FRA-1 (fra-1) - Germany (DE)", "KTW-1 (ktw-1) - Katowice, Poland (PL)", "lab", "no site"]);
    }],
    ["sizes the device column by the label of a site", () => {
      expect(columnChars(bySite(), "site").device).toBe(`KTW-1 (ktw-1) - Katowice, Poland (PL) ${deviceCount(1)}`.length);
    }],
  ]));

  it("gives no site record to a section of another arrangement", () => {
    expect(arrange(INV, RESOLVED, "device group").map((x) => [sectionText(x, "device group"), x.site])).toEqual([["g-nxos", null]]);
    expect(arrange(INV, RESOLVED, "credential").every((x) => x.site === null)).toBe(true);
  });
});

describe("the filter of the device list with the site records", () => {
  it("finds a device by the display name, the country, the country code and the metro of its site, in any case", checkCases([
    ["finds a device by the display name, the country, the country code and the metro of its site, in any case", () => {
      expect(deviceMatches(LEAF_1, "KTW-1", RECORDS)).toBe(true);
      expect(deviceMatches(LEAF_1, "poland", RECORDS)).toBe(true);
      expect(deviceMatches(LEAF_1, "pl", RECORDS)).toBe(true);
      expect(deviceMatches(LEAF_1, " katowice ", RECORDS)).toBe(true);
      expect(deviceMatches(LEAF_1, "germany", RECORDS)).toBe(false);
      expect(deviceMatches(LEAF_1, "emea", RECORDS)).toBe(false);
      expect(deviceMatches(LEAF_3, "poland", RECORDS)).toBe(false);
      expect(deviceMatches(LEAF_4, "poland", RECORDS)).toBe(false);
    }],
    ["reads only the device with no site records", () => {
      expect(deviceMatches(LEAF_1, "poland")).toBe(false);
      expect(deviceMatches(LEAF_1, "ktw")).toBe(true);
    }],
  ]));

  it("keeps the sections of the sites of a country", () => {
    const sections = arrange(INV, RESOLVED, "site");
    const rows = listRows(sections, new Set(), "germany", RECORDS);
    expect(rows.map((x) => (x.kind === "group" ? `group ${x.section.key} ${x.count}` : `device ${x.device.name}`))).toEqual(["group fra-1 1", "device leaf-02"]);
    expect(listRows(sections, new Set(), "germany")).toEqual([]);
  });
});
