import { describe, expect, it } from "vitest";
import { stepUrl } from "../src/api/client";
import { explainCommand, rsimCommand as queryRsimCommand } from "../src/page/query";
import {
  type BlastCause,
  type ImpactOut,
  type PacketSetJson,
  type PathChange,
  type ResultChange,
  type ScenarioOut,
  type SummaryResultJson,
  type SweepOut,
  type WhatIfSession,
  activeDownTargets,
  activeTwinId,
  buildBlastQueryBody,
  buildEditIn,
  causeSummaryStats,
  defaultCategory,
  editSummary,
  emptyBlastDraft,
  emptyDraft,
  enabledLayerCount,
  filterByQuery,
  filterPathChanges,
  groupResultChanges,
  impactCounts,
  impactKindOf,
  isPairDown,
  isSymmetryIrrelevant,
  layerKindLabel,
  packetSetDiffSummary,
  packetSetSummary,
  parseEditsOverlay,
  routeSideText,
  rsimCommand,
  scenarioNameError,
  summaryResultKind,
  summaryResultText,
  sweepCounts,
} from "../src/whatif/model";
import {
  chunkSpanRanges,
  extractConfigFiles,
  filterConfigLines,
  parseSourceFile,
  selectedLinesText,
} from "../src/whatif/sources";

const sampleScenario = (layers: ScenarioOut["layers"]): ScenarioOut => ({
  rsim_json: 1,
  kind: "scenario",
  scenario: "isp-failover",
  base: "snapshot-2026-12-04-070000",
  revision: "r2",
  twin: { id: "snapshot-2026-12-04-070000~isp-failover~abc123", base: "snapshot-2026-12-04-070000", snapshot: "2026-12-04T07:00:00Z", layers: [] },
  layers,
  revisions: [
    { revision: "r1", action: "create", author: "admin", base: "snapshot-2026-12-04-070000", twin: "snapshot-2026-12-04-070000" },
    {
      revision: "r2",
      action: "add-layer",
      author: "admin",
      base: "snapshot-2026-12-04-070000",
      twin: "snapshot-2026-12-04-070000~isp-failover~abc123",
    },
  ],
  previews: [
    {
      layer: 2,
      edit: 1,
      device: "fw-01",
      stanzas_added: [],
      stanzas_modified: [["firewall", "name GUEST-DC"]],
      stanzas_removed: [["firewall", "name GUEST-DC", "rule 20"]],
      unhandled_lines: [],
      impact_domains: ["Filter"],
    },
  ],
});

describe("scenario names and session twin resolution", () => {
  it("validates scenario names against the API grammar", () => {
    expect(scenarioNameError("dc-move-2")).toBeNull();
    expect(scenarioNameError("a".repeat(63))).toBeNull();
    expect(scenarioNameError("")).not.toBeNull();
    expect(scenarioNameError("a".repeat(64))).not.toBeNull();
    expect(scenarioNameError("Upper")).not.toBeNull();
    expect(scenarioNameError("a b")).not.toBeNull();
    expect(scenarioNameError("a/b")).not.toBeNull();
  });

  it("switches between base twin and scenario twin by mode", () => {
    const sc = sampleScenario([
      { layer: 1, title: "Uplink down", enabled: true, author: "admin", etag: "e1", edits: ["link-down core1:eth0"] },
      { layer: 2, title: "Policy cleanup", enabled: false, author: "admin", etag: "e2", edits: ["merge-snippet fw-01/config abc"] },
    ]);
    const session: WhatIfSession = { kind: "named", scenario: sc };
    expect(enabledLayerCount(session)).toBe(1);
    expect(activeTwinId("snapshot-2026-12-04-070000", session, "scenario")).toBe(sc.twin.id);
    expect(activeTwinId("snapshot-2026-12-04-070000", session, "base")).toBe("snapshot-2026-12-04-070000");
    expect(activeDownTargets(session, "scenario")).toEqual([]);
  });

  it("formats rsim impact commands for named and unnamed sessions", () => {
    const named: WhatIfSession = { kind: "named", scenario: sampleScenario([]) };
    expect(rsimCommand(named, ["edge"])).toBe("rsim impact store:<data> --scenario isp-failover --scenarios <scenarios> --suite edge");

    const unnamed: WhatIfSession = {
      kind: "unnamed",
      base: "snapshot-2026-12-04-070000",
      downs: [
        { id: 1, target: "core1:eth0", enabled: true },
        { id: 2, target: "core1:eth1", enabled: false },
      ],
    };
    expect(activeDownTargets(unnamed, "scenario")).toEqual(["core1:eth0"]);
    expect(activeDownTargets(unnamed, "base")).toEqual([]);
    expect(rsimCommand(unnamed)).toBe("rsim impact store:<data> --down core1:eth0");
    expect(stepUrl("snapshot-2026-12-04-070000", "q1", 0, 2, null, ["core1:pppoe0"])).toBe(
      "/v1/twins/snapshot-2026-12-04-070000/queries/q1/branches/0/steps/2?down=core1%3Apppoe0",
    );
    expect(stepUrl("snapshot-2026-12-04-070000", "q1", 0, 2, 1, ["core1:pppoe0"])).toBe(
      "/v1/twins/snapshot-2026-12-04-070000/queries/q1/branches/0/steps/2?reply_of=1&down=core1%3Apppoe0",
    );
    expect(queryRsimCommand("path", "snapshot-2026-12-04-070000", { "destination.ip": "1.1.1.1" }, ["core1:pppoe0"])).toBe(
      "rsim path store:<data folder> --destination.ip 1.1.1.1 --down core1:pppoe0",
    );
    expect(explainCommand("path", "snapshot-2026-12-04-070000", { "destination.ip": "1.1.1.1" }, 0, 2, null, ["core1:pppoe0"])).toBe(
      "rsim explain store:<data folder> --destination.ip 1.1.1.1 --branch 0 --step 2 --down core1:pppoe0",
    );
  });
});

describe("edit builders for all what-if planes", () => {
  it("builds state, semantic, macro and source edits", () => {
    expect(buildEditIn({ ...emptyDraft("link-down", "core1", "eth0") })).toEqual({
      edit: { kind: "state", text: "link-down core1:eth0" },
    });
    expect(buildEditIn({ ...emptyDraft("device-down", "core1") })).toEqual({
      edit: { kind: "state", text: "device-down core1" },
    });
    expect(buildEditIn({ ...emptyDraft("link-add", "r1", "eth1"), farDevice: "r2", farIface: "eth2" })).toEqual({
      edit: { kind: "state", text: "link-add r1:eth1 r2:eth2" },
    });
    expect(buildEditIn({ ...emptyDraft("link-override", "r1", "eth1"), numberValue: "1400" })).toEqual({
      edit: { kind: "state", text: "link-override r1:eth1 mtu 1400" },
    });
    expect(buildEditIn({ ...emptyDraft("session-down", "r1"), protocol: "bgp", vrf: "default", neighbor: "198.51.100.1" })).toEqual({
      edit: { kind: "state", text: "session-down bgp r1 default 198.51.100.1" },
    });
    expect(buildEditIn({ ...emptyDraft("external-route", "r1"), routeVerb: "inject", vrf: "default", neighbor: "198.51.100.1", prefix: "203.0.113.0/24", routeAttrs: "local-pref 200" })).toEqual({
      edit: { kind: "state", text: "external-route inject r1 default 198.51.100.1 203.0.113.0/24 local-pref 200" },
    });
    expect(buildEditIn({ ...emptyDraft("ospf-cost", "r1", "eth0"), numberValue: "250" })).toEqual({
      edit: { kind: "semantic", text: "ospf-cost r1:eth0 250" },
    });
    expect(buildEditIn({ ...emptyDraft("drain-device", "core1") })).toEqual({
      edit: { kind: "macro", text: "drain-device core1" },
    });
    expect(buildEditIn({ ...emptyDraft("fail-devices"), devicesList: "r1, r2" })).toEqual({
      edit: { kind: "macro", text: "fail-selector devices r1,r2" },
    });
    expect(buildEditIn({ ...emptyDraft("fail-links", "r1"), farDevice: "r2" })).toEqual({
      edit: { kind: "macro", text: "fail-selector links r1,r2" },
    });
    expect(buildEditIn({ ...emptyDraft("merge-snippet", "fw-01"), section: "config", text: "no rule 20" })).toEqual({
      edit: { kind: "merge-snippet", device: "fw-01", section: "config", text: "no rule 20" },
    });
    expect(buildEditIn({ ...emptyDraft("patch-stanza", "fw-01"), section: "config", stanzaPath: "firewall / rule 20[0]", patchOp: "delete" })).toEqual({
      edit: {
        kind: "patch-stanza",
        device: "fw-01",
        section: "config",
        path: [{ key: "firewall" }, { key: "rule 20", index: 0 }],
        op: "delete",
        text: null,
      },
    });
    expect(buildEditIn({ ...emptyDraft("add-device", "sw-new"), vendor: "nxos", text: "hostname sw-new\n" })).toEqual({
      edit: { kind: "add-device", device: "sw-new", vendor: "nxos", text: "hostname sw-new\n" },
    });
  });

  it("rejects incomplete or out-of-range edit drafts", () => {
    expect("error" in buildEditIn(emptyDraft("link-down", "core1", ""))).toBe(true);
    expect("error" in buildEditIn({ ...emptyDraft("ospf-cost", "r1", "eth0"), numberValue: "0" })).toBe(true);
    expect("error" in buildEditIn({ ...emptyDraft("link-override", "r1", "eth0"), numberValue: "30" })).toBe(true);
    expect("error" in buildEditIn({ ...emptyDraft("fail-links", "r1"), farDevice: "r1" })).toBe(true);
  });

  it("summarises edits and layer kinds", () => {
    expect(editSummary({ kind: "state", text: "link-down r1:eth0" })).toBe("link-down r1:eth0");
    expect(editSummary({ kind: "merge-snippet", device: "fw-01", section: "config", text: "x" })).toBe("merge-snippet fw-01/config");
    expect(layerKindLabel(["ospf-cost r1:eth0 100"])).toBe("OSPF cost");
    expect(layerKindLabel(["merge-snippet fw-01/config abc"])).toBe("Config edit");
  });
});

describe("topology overlay extraction and impact summaries", () => {
  it("extracts downed links, downed devices and edited devices from enabled layers only", () => {
    const sc = sampleScenario([
      { layer: 1, title: null, enabled: true, author: "a", etag: "1", edits: ["link-down core1:eth0", "ospf-cost core2:eth1 50"] },
      { layer: 2, title: null, enabled: false, author: "a", etag: "2", edits: ["device-down edge1"] },
      { layer: 3, title: null, enabled: true, author: "a", etag: "3", edits: ["fail-selector links sw1,sw2", "drain-device acc1"] },
    ]);
    const ov = parseEditsOverlay({ kind: "named", scenario: sc });
    expect(ov.downPorts.get("core1")?.has("eth0")).toBe(true);
    expect(ov.downDevices.has("acc1")).toBe(true);
    expect(ov.downDevices.has("edge1")).toBe(false);
    expect(ov.editedDevices.has("core2")).toBe(true);
    expect(ov.editedDevices.has("fw-01")).toBe(true);

    expect(isPairDown(ov, "core1", "core2", [{ a: { port: "eth0" }, b: { port: "eth1" } }])).toBe(true);
    expect(isPairDown(ov, "core1", "core2", [{ a: { port: "eth9" }, b: { port: "eth1" } }])).toBe(false);
    expect(isPairDown(ov, "sw2", "sw1", [])).toBe(true);
    expect(isPairDown(ov, "acc1", "sw1", [])).toBe(true);
  });

  it("counts confirmed, regressions, uncertain causes and unchanged scope", () => {
    const report: ImpactOut = {
      rsim_json: 1,
      kind: "impact",
      topology: "store",
      twin: { id: "snap~s~1", base: "snap", snapshot: null, layers: [] },
      against: { id: "snap", base: "snap", snapshot: null, layers: [] },
      suites: ["edge"],
      confirmed: {
        routes: [
          {
            change: "changed",
            device: "core1",
            vrf: "default",
            prefix: "10.20.0.0/24",
            function: "core1/fib/default",
            before: { kind: "ospf", next_hops: ["10.0.0.1"], unknown: null },
            after: { kind: "ospf", next_hops: ["10.0.0.2"], unknown: null },
          },
        ],
        routes_total: 1,
        sessions: [],
        convergence: [],
        assertions: [
          {
            suite: "edge",
            assertion: "dns-reachable",
            claim: "reachability",
            expect: "confirmed",
            claim_before: "confirmed",
            claim_after: "refuted",
            before: "pass",
            after: "fail",
            rows: [],
          },
        ],
        symmetry: [
          {
            suite: "edge",
            assertion: "web-flow",
            before: "symmetric",
            after: "asymmetric",
            regression: true,
            detail: "return crosses fw-02",
          },
        ],
      },
      uncertain: [
        {
          cause: "S4",
          reason: "spanning tree state not known after link down",
          needs: "spanning tree state",
          routes: [],
          routes_total: 0,
          sessions: [],
          convergence: [],
          ports: ["sw1:eth1", "sw2:eth1"],
          unhandled: [],
          assertions: [],
          symmetry: [],
        },
      ],
      unchanged: {
        compared: ["routes", "sessions"],
        devices: ["acc-01", "acc-02"],
        vrfs: [{ device: "core1", vrf: "mgmt" }],
      },
    };
    const c = impactCounts(report);
    expect(c.confirmedRoutes).toBe(1);
    expect(c.confirmedAssertions).toBe(1);
    expect(c.confirmedSymmetry).toBe(1);
    expect(c.confirmedTotal).toBe(3);
    expect(c.regressions).toBe(2);
    expect(c.uncertainCauses).toBe(1);
    expect(c.uncertainItems).toBe(2);
    expect(c.unchangedDevices).toBe(2);
    expect(defaultCategory(report)).toBe("assertions");
    expect(routeSideText(report.confirmed.routes[0]!.before)).toBe("ospf -> 10.0.0.1");
    expect(filterByQuery(report.confirmed.routes, "10.20", (r) => [r.prefix, r.device]).length).toBe(1);
    expect(filterByQuery(report.confirmed.routes, "missing", (r) => [r.prefix, r.device]).length).toBe(0);
  });
});

describe("blast radius and sweep helpers", () => {
  it("builds and validates blast-radius and sweep request bodies", () => {
    expect("error" in buildBlastQueryBody(emptyBlastDraft(), "blast")).toBe(true);

    const blast = buildBlastQueryBody(
      {
        ...emptyBlastDraft(),
        sourceIp: "10.0.0.0/24",
        destinationIp: "10.20.0.0/24",
        transport: "tcp",
        destinationPort: "443",
        reply: false,
        limit: "25",
      },
      "blast",
    );
    expect(blast).toEqual({
      body: {
        "source.ip": "10.0.0.0/24",
        "destination.ip": "10.20.0.0/24",
        "network.transport": "tcp",
        "destination.port": "443",
        reply: false,
        limit: 25,
      },
    });

    const sweep = buildBlastQueryBody(
      {
        ...emptyBlastDraft(),
        destinationIp: "10.20.0.1",
        devices: "core1, core2",
        links: "core1:eth0, core2:eth1",
        members: "10",
      },
      "sweep",
    );
    expect(sweep).toEqual({
      body: {
        "destination.ip": "10.20.0.1",
        devices: ["core1", "core2"],
        links: ["core1:eth0", "core2:eth1"],
        members: 10,
      },
    });

    expect("error" in buildBlastQueryBody({ ...emptyBlastDraft(), destinationIp: "10.0.0.1", limit: "0" }, "blast")).toBe(true);
    expect("error" in buildBlastQueryBody({ ...emptyBlastDraft(), destinationIp: "10.0.0.1", members: "-2" }, "sweep")).toBe(true);
    expect("error" in buildBlastQueryBody({ ...emptyBlastDraft(), destinationIp: "10.0.0.1", links: "core1" }, "sweep")).toBe(true);
    expect("error" in buildBlastQueryBody({ ...emptyBlastDraft(), destinationIp: "10.0.0.1", ingress: "core1:eth0" }, "blast")).toBe(true);
    expect(buildBlastQueryBody({ ...emptyBlastDraft(), destinationIp: "10.0.0.1", ingress: "core1/eth0" }, "blast")).toEqual({
      body: { "destination.ip": "10.0.0.1", ingress: "core1/eth0" },
    });
  });

  it("formats packet sets, summary results and sweep counts", () => {
    const sampleHeader = {
      "source.ip": { in: ["10.0.0.0/24"] },
      "destination.ip": { in: ["10.20.0.0/24"] },
      "network.iana_number": { known: 6 },
      "destination.port": { known: 443 },
      "source.port": "unknown",
      "source.mac": "unknown",
      "destination.mac": "unknown",
      "network.vlan.id": "absent",
      dscp: "unknown",
      ecn: "unknown",
      fragment: "unknown",
      icmp_code: "unknown",
      icmp_type: "unknown",
      l2_priority: "unknown",
      mpls_tc: "unknown",
      encap: [],
    } as unknown as PacketSetJson["members"][number]["original"];
    const packetSet: PacketSetJson = { members: [{ original: sampleHeader, current: sampleHeader }] };
    expect(packetSetSummary(packetSet)).toBe(
      "source.ip=10.0.0.0/24, destination.ip=10.20.0.0/24, network.transport=tcp, destination.port=443",
    );
    expect(packetSetSummary({ members: [] })).toBe("empty");

    const fullRangeHeader = {
      ...sampleHeader,
      "source.mac": { in: [["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"]] },
      "destination.mac": { in: [["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"]] },
      "network.vlan.id": { in: [[0, 4095]] },
      l2_priority: { in: [[0, 7]] },
      dscp: { in: [[0, 63]] },
      ecn: { in: [[0, 3]] },
      "source.port": { in: [[0, 65535]] },
      tcp_flags: { in: [[0, 255]] },
    } as unknown as PacketSetJson["members"][number]["original"];
    const comparedSet: PacketSetJson = { members: [{ original: fullRangeHeader, current: fullRangeHeader }] };
    expect(packetSetSummary(comparedSet)).toBe(
      "source.ip=10.0.0.0/24, destination.ip=10.20.0.0/24, network.transport=tcp, destination.port=443",
    );
    const narrowedHeader = {
      ...fullRangeHeader,
      "source.ip": { known: "10.0.0.5" },
    } as unknown as PacketSetJson["members"][number]["original"];
    const narrowedSet: PacketSetJson = { members: [{ original: narrowedHeader, current: narrowedHeader }] };
    expect(packetSetDiffSummary(comparedSet, narrowedSet)).toBe("source.ip=10.0.0.5");
    expect(packetSetDiffSummary(comparedSet, comparedSet)).toBe(
      "source.ip=10.0.0.0/24, destination.ip=10.20.0.0/24, network.transport=tcp, destination.port=443",
    );

    const deliver: SummaryResultJson = {
      kind: "same",
      verdict: { kind: "deliver", destination: { endpoint: "app-01", device: "leaf1" } },
    };
    const drop: SummaryResultJson = {
      kind: "same",
      verdict: { kind: "drop", reason: { code: "acl_deny", detail: "rule 20" } },
    };
    const mixed: SummaryResultJson = { kind: "depends_on_path" };
    expect(summaryResultKind(deliver)).toBe("deliver");
    expect(summaryResultText(deliver)).toBe("deliver app-01");
    expect(summaryResultText(drop)).toBe("drop (rule 20)");
    expect(summaryResultText(mixed)).toBe("depends on path");
    expect(summaryResultText(null)).toBe("none");

    const sweepOut: SweepOut = {
      rsim_json: 1,
      kind: "sweep",
      topology: "store",
      twin: { id: "snap", base: "snap", snapshot: null, layers: [] },
      query: { topology: "store", "destination.ip": "10.20.0.0/24" },
      links_total: 4,
      members: [
        {
          layer: "link-down r1:eth0",
          device: "r1",
          interface: "eth0",
          far: ["r2:eth0"],
          result: "changed",
          detail: null,
          changed: [],
          changed_total: 2,
          paths: { added: 0, removed: 0, changed: 1 },
          symmetry: { before: "symmetric", after: "asymmetric", regressions: [], regressions_total: 1 },
        },
        {
          layer: "link-down r1:eth1",
          device: "r1",
          interface: "eth1",
          far: ["r3:eth0"],
          result: "same",
          detail: null,
          changed: [],
          changed_total: 0,
          paths: { added: 0, removed: 0, changed: 0 },
          symmetry: { before: "symmetric", after: "symmetric", regressions: [], regressions_total: 0 },
        },
        {
          layer: "link-down r1:eth2",
          device: "r1",
          interface: "eth2",
          far: [],
          result: "refused",
          detail: "unknown interface",
          changed: [],
          changed_total: 0,
          paths: { added: 0, removed: 0, changed: 0 },
          symmetry: null,
        },
      ],
    };
    expect(sweepCounts(sweepOut)).toEqual({ changed: 1, same: 1, refused: 1, regressions: 1 });
  });
});

describe("config source discovery and window chunking", () => {
  it("parses file sections and blob hashes and merges provenance ranges", () => {
    expect(parseSourceFile("par-core1/config@abcdef123456")).toEqual({ section: "config", hash: "abcdef123456" });
    expect(parseSourceFile("par-core1/routing")).toEqual({ section: "routing", hash: null });

    const files = extractConfigFiles(
      ["provenance"],
      [
        [["par-core1/acl@111:10-20", "par-core1/config@abc:5-12", "par-core1/routes#row:1"]],
        [["par-core1/config@abc:13-30", "par-core1/config@abc:100-110"]],
      ],
    );
    expect(files.map((f) => f.section)).toEqual(["config", "acl"]);
    expect(files[0]).toEqual({
      file: "par-core1/config@abc",
      section: "config",
      hash: "abc",
      ranges: [
        [5, 30],
        [100, 110],
      ],
    });
  });

  it("chunks ranges into windows of at most 200 lines and filters/selects lines", () => {
    expect(
      chunkSpanRanges(
        [
          [1, 50],
          [80, 150],
          [400, 850],
        ],
        200,
      ),
    ).toEqual([
      [1, 150],
      [400, 599],
      [600, 799],
      [800, 850],
    ]);

    const lines = [
      { number: 10, text: "interface Ethernet1/1" },
      { number: 11, text: "  ip ospf cost 100" },
      { number: 12, text: "  no shutdown" },
    ];
    expect(filterConfigLines(lines, "ospf").map((l) => l.number)).toEqual([11]);
    expect(filterConfigLines(lines, "12").map((l) => l.number)).toEqual([12]);
    expect(selectedLinesText(lines, new Set([12, 10]))).toBe("interface Ethernet1/1\n  no shutdown");
  });
});

describe("blast radius summary grouping and filters", () => {
  const pkt = (srcIp: string): PacketSetJson => {
    const h = {
      "source.ip": srcIp.includes("/") ? { in: [srcIp] } : { known: srcIp },
      "destination.ip": { known: "1.1.1.1" },
      "destination.port": { known: 53 },
      encap: [],
    } as unknown as PacketSetJson["members"][number]["original"];
    return { members: [{ original: h, current: h }] };
  };

  const compared = pkt("192.0.2.0/24");

  it("classifies verdict transitions by impact severity", () => {
    expect(impactKindOf("deliver", "drop")).toBe("broken");
    expect(impactKindOf("exit", "none")).toBe("broken");
    expect(impactKindOf("exit", "unknown")).toBe("unverified");
    expect(impactKindOf("deliver", "deliver")).toBe("rerouted");
    expect(impactKindOf("deliver", "exit")).toBe("changed");
    expect(impactKindOf("drop", "deliver")).toBe("recovered");
    expect(impactKindOf("drop", "unknown")).toBe("changed");
  });

  it("groups ResultChange rows by verdict transition ordered by severity", () => {
    const r = (kind: string, detail?: string): SummaryResultJson => ({
      kind: "same",
      verdict: { kind, destination: null, reason: detail ? { code: "r", detail } : null },
      verdict_kind: kind,
    });
    const rows: ResultChange[] = [
      { packets: pkt("192.0.2.10"), before: r("drop"), after: r("unknown", "no host") },
      { packets: pkt("192.0.2.1"), before: r("exit", "wan"), after: r("unknown", "no host") },
      { packets: pkt("192.0.2.2"), before: r("exit", "wan"), after: r("unknown", "no host") },
      { packets: pkt("192.0.2.3"), before: r("deliver"), after: r("drop", "acl") },
    ];
    const grouped = groupResultChanges(compared, rows);
    expect(grouped.map((g) => [g.impact, g.beforeKind, g.afterKind, g.items.length])).toEqual([
      ["broken", "deliver", "drop", 1],
      ["unverified", "exit", "unknown", 2],
      ["changed", "drop", "unknown", 1],
    ]);
    expect(grouped[0]!.packetsSummary).toBe("source.ip=192.0.2.3");
    expect(grouped[1]!.packetsSummary).toBe("2 packet sets");
    expect(grouped[1]!.beforeText).toBe("exit wan");
  });

  it("counts causes by impact kind and detects irrelevant symmetry", () => {
    const mk = (impact: BlastCause["impact"]): BlastCause => ({
      impact,
      before: "exit",
      after: "unknown",
      before_devices: ["sw1"],
      after_devices: ["sw1"],
      flow_count: 1,
      entry_points: ["sw1/port1"],
      entry_points_total: 1,
      packets: compared,
    });
    expect(causeSummaryStats([mk("broken"), mk("unverified"), mk("unverified"), mk("rerouted")])).toEqual({
      total: 4,
      broken: 1,
      unverified: 2,
      rerouted: 1,
      recovered: 0,
      changed: 0,
    });
    expect(isSymmetryIrrelevant({ before: "not delivered", after: "unknown", regressions: [], regressions_total: 0 })).toBe(true);
    expect(isSymmetryIrrelevant({ before: "symmetric", after: "asymmetric", regressions: [], regressions_total: 0 })).toBe(false);
    expect(isSymmetryIrrelevant({ before: "not delivered", after: "asymmetric", regressions: [], regressions_total: 1 })).toBe(false);
  });

  it("filters raw path changes by kind and reason text", () => {
    const mkPath = (change: PathChange["change"], index: number, detail: string): PathChange => ({
      change,
      first_step: change === "changed" ? 2 : null,
      reply_changed: false,
      before: change === "changed" ? { index, devices: ["sw1"], verdict: { kind: "exit", destination: null, reason: null }, step: null } : null,
      path: {
        index,
        devices: ["sw1"],
        verdict: { kind: "unknown", destination: null, reason: { code: "unknown", detail } },
        step: null,
      },
    });
    const list = [
      mkPath("changed", 0, "no known host on port/2"),
      mkPath("added", 1, "flood copy on port/4"),
      mkPath("removed", 2, "old uplink"),
    ];
    expect(filterPathChanges(list, "added", "").map((p) => p.path.index)).toEqual([1]);
    expect(filterPathChanges(list, "all", "port/2").map((p) => p.path.index)).toEqual([0]);
    expect(filterPathChanges(list, "changed", "port/4")).toEqual([]);
  });
});
