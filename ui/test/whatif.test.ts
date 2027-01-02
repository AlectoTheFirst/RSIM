import { checkCases } from "./cases";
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
  type EditIn,
  type ScenarioBrief,
  type WhatIfSession,
  EDIT_GROUPS,
  EDIT_KINDS,
  activeTwinId,
  assembleLayer,
  buildBlastQueryBody,
  buildEditIn,
  causeSummaryStats,
  defaultCategory,
  draftFromEdit,
  draftOfTwin,
  editSummary,
  emptyBlastDraft,
  emptyDraft,
  enabledLayerCount,
  filterByQuery,
  filterPathChanges,
  freshnessLabel,
  groupResultChanges,
  groupScenarios,
  impactCounts,
  impactKindOf,
  isPairDown,
  isSymmetryIrrelevant,
  layerKindLabel,
  matchesScenarioView,
  originLabel,
  packetSetDiffSummary,
  packetSetSummary,
  parseEditsOverlay,
  routeSideText,
  rsimCommand,
  scenarioNameError,
  scenarioViewLabel,
  sessionEditable,
  sessionOf,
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
    expect(scenarioNameError("d-0123456789abcdef")).toBe("this name is reserved for drafts");
    expect(scenarioNameError("d-0123456789abcdeg")).toBeNull();
    expect(draftOfTwin("snapshot-2026-12-04-070000~shared.d-0123456789abcdef~abcdef012345")).toBeNull();
    expect(scenarioNameError("a".repeat(63))).toBeNull();
    expect(scenarioNameError("")).not.toBeNull();
    expect(scenarioNameError("a".repeat(64))).not.toBeNull();
    expect(scenarioNameError("Upper")).not.toBeNull();
    expect(scenarioNameError("a b")).not.toBeNull();
    expect(scenarioNameError("a/b")).not.toBeNull();
    expect(scenarioNameError("dc_move")).not.toBeNull();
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
  });

  it("checks saved revision, disabled positions and draft origin even when the model stays the same", () => {
    const sc = sampleScenario([{ layer: 1, title: null, enabled: false, author: "admin", etag: "e1", edits: ["device-down r1"] }]);
    const view = { scenario: sc.scenario, revision: sc.revision, origin: "workspace" as const, layers_total: 1, disabled_layers: [1] };
    expect(matchesScenarioView(sc, view)).toBe(true);
    expect(scenarioViewLabel(view)).toBe("workspace isp-failover r2, disabled layers 1");
    expect(matchesScenarioView(sc, undefined)).toBe(false);
    expect(matchesScenarioView({ ...sc, revision: "r3" }, view)).toBe(false);
    expect(matchesScenarioView(sc, { ...view, disabled_layers: [2] })).toBe(false);
    expect(matchesScenarioView(sc, { ...view, origin: "draft" })).toBe(false);
    expect(matchesScenarioView({ ...sc, origin: "draft" }, { ...view, origin: "draft" })).toBe(true);
  });

  it("makes a draft session from a scenario of the origin draft", () => {
    const draft = { ...sampleScenario([]), scenario: "d-0123456789abcdef", origin: "draft" as const };
    expect(sessionOf(draft).kind).toBe("draft");
    expect(sessionOf(sampleScenario([])).kind).toBe("named");
    expect(sessionOf({ ...sampleScenario([]), origin: "github_pr" }).kind).toBe("named");
    expect(draftOfTwin("snapshot-2026-12-04-070000~d-0123456789abcdef~abc123")).toBe("d-0123456789abcdef");
    expect(draftOfTwin("snapshot-2026-12-04-070000~isp-failover~abc123")).toBeNull();
    expect(draftOfTwin("snapshot-2026-12-04-070000")).toBeNull();
  });

  it("gives the edit rights of a session by origin and scope", () => {
    const draft = sessionOf({ ...sampleScenario([]), origin: "draft" });
    const workspace = sessionOf(sampleScenario([]));
    const pr = sessionOf({ ...sampleScenario([]), origin: "github_pr", pr_number: 42 });
    expect(sessionEditable(draft, false)).toBe(true);
    expect(sessionEditable(workspace, false)).toBe(false);
    expect(sessionEditable(workspace, true)).toBe(true);
    expect(sessionEditable(pr, true)).toBe(false);
    expect(sessionEditable(sessionOf({ ...sampleScenario([]), origin: "github_branch" }), true)).toBe(false);
    expect(sessionEditable(null, true)).toBe(false);
  });

  it("labels the origin and the freshness of a scenario", () => {
    expect(originLabel({ origin: "draft" })).toBe("draft");
    expect(originLabel({})).toBe("workspace");
    expect(originLabel({ origin: "workspace" })).toBe("workspace");
    expect(originLabel({ origin: "github_pr", pr_number: 42 })).toBe("PR #42");
    expect(originLabel({ origin: "github_branch" })).toBe("github");
    expect(freshnessLabel("current")).toBe("current");
    expect(freshnessLabel("previous")).toBe("previous");
    expect(freshnessLabel("stale")).toBe("needs rebase");
    expect(freshnessLabel(null)).toBeNull();
  });

  it("groups the scenario list by origin and filters it", () => {
    const brief = (scenario: string, extra: Partial<ScenarioBrief> = {}): ScenarioBrief => ({
      scenario,
      base: "snapshot-2026-12-04-070000",
      layers: 1,
      revision: "r1",
      twin: `snapshot-2026-12-04-070000~${scenario}~abc`,
      ...extra,
    });
    const shared = [
      brief("zeta"),
      brief("alpha", { author: "ops" }),
      brief("edge", { origin: "github_branch", source_sha: "0123456789abcdef" }),
      brief("edge--pr-42", { origin: "github_pr", pr_number: 42 }),
    ];
    const drafts = [brief("d-0123456789abcdef", { origin: "draft" })];
    const groups = groupScenarios(shared, drafts, "");
    expect(groups.map((g) => g.label)).toEqual(["Open PRs", "Repository", "Workspace", "Draft"]);
    expect(groups[2]!.items.map((s) => s.scenario)).toEqual(["alpha", "zeta"]);
    expect(groupScenarios(shared, drafts, "#42").map((g) => g.label)).toEqual(["Open PRs"]);
    expect(groupScenarios(shared, drafts, "OPS").flatMap((g) => g.items.map((s) => s.scenario))).toEqual(["alpha"]);
    expect(groupScenarios([], [], "")).toEqual([]);
  });

  it("formats rsim impact commands for named and draft sessions", () => {
    const named: WhatIfSession = { kind: "named", scenario: sampleScenario([]) };
    expect(rsimCommand(named, ["edge"])).toBe("rsim impact store:<data> --scenario isp-failover --scenarios <scenarios> --suite edge");

    const downs: WhatIfSession = {
      kind: "draft",
      scenario: sampleScenario([
        { layer: 1, enabled: true, author: "admin", etag: "e1", edits: ["link-down core1:eth0"] },
        { layer: 2, enabled: false, author: "admin", etag: "e2", edits: ["link-down core1:eth1"] },
      ]),
    };
    expect(rsimCommand(downs)).toBe("rsim impact store:<data> --down core1:eth0");
    const drain: WhatIfSession = {
      kind: "draft",
      scenario: sampleScenario([{ layer: 1, enabled: true, author: "admin", etag: "e1", edits: ["drain-device core1"] }]),
    };
    expect(rsimCommand(drain)).toBe("");
    expect(rsimCommand({ kind: "draft", scenario: sampleScenario([]) })).toBe("");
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

describe("the layer composer", () => {
  it("offers the 15 edit kinds", () => {
    expect(EDIT_KINDS).toEqual([
      "link-down",
      "device-down",
      "link-add",
      "link-override",
      "session-down",
      "session-up",
      "external-route",
      "ospf-cost",
      "drain-device",
      "fail-devices",
      "fail-links",
      "merge-snippet",
      "patch-stanza",
      "replace-section",
      "add-device",
    ]);
    expect(EDIT_GROUPS.map((g) => [g.label, g.items.map((item) => item.kind)])).toEqual([
      ["State", ["link-down", "device-down", "link-add", "link-override", "session-down", "session-up", "external-route"]],
      ["Semantic & macro", ["ospf-cost", "drain-device", "fail-devices", "fail-links"]],
      ["Config & topology", ["merge-snippet", "patch-stanza", "replace-section", "add-device"]],
    ]);
  });

  it("loads each edit of a layer back into the form and builds the same edit", () => {
    const edits: EditIn[] = [
      { kind: "state", text: "link-down core1:Ethernet1/1" },
      { kind: "state", text: "device-down core1" },
      { kind: "state", text: "link-add r1:eth1 r2:eth2" },
      { kind: "state", text: "link-override r1:eth1 mtu 1400" },
      { kind: "state", text: "session-down bgp r1 default 198.51.100.1" },
      { kind: "state", text: "session-up ospf r1 blue eth0" },
      { kind: "state", text: "external-route inject r1 default 198.51.100.1 203.0.113.0/24 local-pref 200" },
      { kind: "state", text: "external-route withdraw r1 default 198.51.100.1 203.0.113.0/24" },
      { kind: "semantic", text: "ospf-cost r1:eth0 250" },
      { kind: "macro", text: "drain-device core1" },
      { kind: "macro", text: "fail-selector devices r1,r2" },
      { kind: "macro", text: "fail-selector links r1,r2" },
      { kind: "merge-snippet", device: "fw-01", section: "config", text: "no rule 20" },
      { kind: "replace-section", device: "fw-01", section: "config", base_hash: "abc123", text: "rule 10" },
      {
        kind: "patch-stanza",
        device: "sw-01",
        section: "config",
        path: [{ key: "interface Ethernet1/1" }, { key: "rule 20", index: 1 }],
        op: "set",
        text: "description uplink",
      },
      { kind: "patch-stanza", device: "fw-01", section: "config", path: [{ key: "firewall" }], op: "delete", text: null },
      { kind: "add-device", device: "sw-new", vendor: "nxos", text: "hostname sw-new\n" },
    ];
    const decoded = edits.map(draftFromEdit);
    expect(decoded[2]).toMatchObject({ device: "r1", iface: "eth1", farDevice: "r2", farIface: "eth2" });
    expect(decoded[6]).toMatchObject({ routeVerb: "inject", prefix: "203.0.113.0/24", routeAttrs: "local-pref 200" });
    expect(decoded[7]).toMatchObject({ routeVerb: "withdraw", prefix: "203.0.113.0/24", routeAttrs: "" });
    expect(decoded[13]).toMatchObject({ device: "fw-01", section: "config", baseHash: "abc123" });
    expect(decoded[14]).toMatchObject({
      patchOp: "set", pathSteps: [{ key: "interface Ethernet1/1" }, { key: "rule 20", index: 1 }],
    });
    expect(decoded[15]).toMatchObject({ patchOp: "delete", pathSteps: [{ key: "firewall" }] });
    for (const e of edits) {
      const d = draftFromEdit(e);
      expect(d).not.toBeNull();
      expect(buildEditIn(d!)).toEqual({ edit: e });
    }
  });

  it("keeps the order of a layer when its first edit changes", checkCases([
    ["keeps the order of a layer when its first edit changes", () => {
      const edits: EditIn[] = [
        { kind: "state", text: "link-down r1:eth0" },
        { kind: "state", text: "device-down r2" },
        { kind: "macro", text: "drain-device r3" },
      ];
      const form = { ...draftFromEdit(edits[0]!)!, iface: "eth9" };
      expect(assembleLayer(edits, 0, form, true)).toEqual({
        edits: [{ kind: "state", text: "link-down r1:eth9" }, edits[1], edits[2]],
      });
    }],
    ["refuses a layer whose loaded edit no longer builds", () => {
      const edits: EditIn[] = [
        { kind: "state", text: "link-down r1:eth0" },
        { kind: "state", text: "device-down r2" },
      ];
      const form = { ...draftFromEdit(edits[1]!)!, device: "" };
      expect(assembleLayer(edits, 1, form, true)).toEqual({ error: "device required" });
    }],
  ]));

  it("passes an edit with no form through unchanged", checkCases([
    ["passes an edit with no form through unchanged", () => {
      const shutdown: EditIn = { kind: "semantic", text: "bgp-graceful-shutdown r1 default 198.51.100.1" };
      const edits: EditIn[] = [shutdown, { kind: "state", text: "device-down r2" }];
      const form = { ...draftFromEdit(edits[1]!)!, device: "r3" };
      expect(assembleLayer(edits, 1, form, true)).toEqual({ edits: [shutdown, { kind: "state", text: "device-down r3" }] });
    }],
    ["keeps an edit with no form out of the form", () => {
      expect(draftFromEdit({ kind: "semantic", text: "bgp-graceful-shutdown r1 default 198.51.100.1" })).toBeNull();
      expect(draftFromEdit({ kind: "state", text: "link-down core1" })).toBeNull();
    }],
  ]));

  it("leaves out an unchanged form with no slot after the first edit", () => {
    const edits: EditIn[] = [{ kind: "state", text: "device-down r2" }];
    expect(assembleLayer(edits, null, emptyDraft("device-down", "r2"), false)).toEqual({ edits });
    expect(assembleLayer(edits, null, emptyDraft("device-down", "r3"), true)).toEqual({
      edits: [...edits, { kind: "state", text: "device-down r3" }],
    });
    expect(assembleLayer([], null, emptyDraft("link-down", "r1", ""), false)).toEqual({ error: "device and interface required" });
  });

  it("uses a typed stanza path once the loaded path text changes", () => {
    const d = draftFromEdit({ kind: "patch-stanza", device: "fw-01", section: "config", path: [{ key: "firewall" }], op: "delete", text: null })!;
    expect(buildEditIn({ ...d, stanzaPath: "firewall / rule 30" })).toEqual({
      edit: { kind: "patch-stanza", device: "fw-01", section: "config", path: [{ key: "firewall" }, { key: "rule 30" }], op: "delete", text: null },
    });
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
      { layer: 2, title: null, enabled: true, author: "a", etag: "2", edits: ["merge-snippet fw-01/config abc"] },
      { layer: 4, title: null, enabled: false, author: "a", etag: "4", edits: ["device-down edge1"] },
      { layer: 3, title: null, enabled: true, author: "a", etag: "3", edits: ["fail-selector links sw1,sw2", "drain-device acc1"] },
    ]);
    const ov = parseEditsOverlay({ kind: "named", scenario: sc });
    expect(ov.downPorts.get("core1")?.has("eth0")).toBe(true);
    expect(ov.downDevices.has("acc1")).toBe(true);
    expect(ov.downDevices.has("edge1")).toBe(false);
    expect(ov.editedDevices.has("core2")).toBe(true);
    expect(ov.editedDevices.has("fw-01")).toBe(true);
    const disabled = { ...sc, layers: sc.layers.map((l) => l.layer === 2 ? { ...l, enabled: false } : l) };
    expect(parseEditsOverlay({ kind: "named", scenario: disabled }).editedDevices.has("fw-01")).toBe(false);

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
    const varied = impactCounts({ ...report,
      confirmed: { ...report.confirmed, routes_total: 9, symmetry: [
        ...report.confirmed.symmetry, { ...report.confirmed.symmetry[0]!, regression: false },
      ] },
      uncertain: [{ ...report.uncertain[0]!, routes_total: 4 }],
    });
    expect(varied).toMatchObject({
      confirmedRoutes: 9, confirmedAssertions: 1, confirmedSymmetry: 2, confirmedTotal: 12, regressions: 2,
      uncertainRoutes: 4, uncertainItems: 6,
    });
    expect(c.confirmedAssertions).toBe(1);
    expect(c.confirmedSymmetry).toBe(1);
    expect(c.confirmedTotal).toBe(3);
    expect(c.resolvedUnhandled).toBe(0);
    const resolved = [{ device: "core1", path: "policy", stanzas: 1, lines: 4 }];
    const confirmed = { ...report.confirmed, resolved_unhandled: resolved };
    const counted = impactCounts({ ...report, confirmed });
    expect(counted.resolvedUnhandled).toBe(1);
    expect(counted.confirmedTotal).toBe(4);
    expect(counted.regressions).toBe(2);
    expect(defaultCategory({
      ...report,
      confirmed: { ...confirmed, routes: [], routes_total: 0, assertions: [], symmetry: [] },
    })).toBe("coverage");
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
        unstated: "defaults",
        tcp_flags: "syn",
        "destination.port": "443",
        reply: false,
        limit: 25,
      },
    });

    const selective = (links: string) => buildBlastQueryBody({ ...emptyBlastDraft(), destinationIp: "192.0.2.1", links }, "sweep");
    expect(selective('"AP, East":"port,1", sw:eth1')).toEqual({
      body: { "destination.ip": "192.0.2.1", unstated: "defaults", links: ['"AP, East":"port,1"', "sw:eth1"] },
    });
    for (const invalid of ['"AP, East:eth1', '"AP:East"', 'r1:"p1"x', 'r1:']) expect(selective(invalid)).toHaveProperty("error");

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
        unstated: "defaults",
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
      body: { unstated: "defaults", "destination.ip": "10.0.0.1", ingress: "core1/eth0" },
    });
  });

  it("supports exhaustive and explicit flags in both What-If reports", () => {
    for (const mode of ["blast", "sweep"] as const) {
      const draft = { ...emptyBlastDraft(), sourceIp: "192.0.2.0/24", transport: "tcp" };
      expect(buildBlastQueryBody({ ...draft, unstated: "all" }, mode)).toEqual({
        body: { "source.ip": draft.sourceIp, "network.transport": "tcp", unstated: "all" },
      });
      expect(buildBlastQueryBody({ ...draft, tcpFlags: "syn+ack" }, mode)).toMatchObject({ body: { tcp_flags: "syn+ack" } });
      expect(buildBlastQueryBody({ ...draft, tcpFlags: "any" }, mode)).toMatchObject({ body: { tcp_flags: "0-255" } });
      expect(buildBlastQueryBody({ ...draft, tcpFlags: "bad" }, mode)).toHaveProperty("error");
    }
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
    const translated = { ...sampleHeader, "source.ip": { known: "198.51.100.7" } };
    const packetSet: PacketSetJson = { members: [{ original: sampleHeader, current: translated }] };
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

  it("reserves recovery for delivery and distinguishes an absent flow from a broken path", () => {
    const transitions = [
      ["drop", "deliver", "recovered"], ["unknown", "deliver", "recovered"], ["none", "deliver", "recovered"],
      ["drop", "exit", "changed"], ["unknown", "exit", "changed"], ["none", "exit", "changed"],
      ["exit", "none", "changed"], ["deliver", "none", "changed"],
      ["exit", "drop", "broken"], ["deliver", "drop", "broken"],
      ["exit", "unknown", "unverified"], ["deliver", "unknown", "unverified"],
      ["deliver", "deliver", "changed"], ["unknown", "unknown", "changed"],
      ["deliver", "exit", "changed"], ["drop", "unknown", "changed"],
    ] as const;
    for (const [before, after, impact] of transitions) {
      expect.soft(impactKindOf(before, after), before + " to " + after).toBe(impact);
    }
  });

  it("groups changed reasons separately for two unknown results", () => {
    const r = (detail: string) => ({
      kind: "same", verdict_kind: "unknown",
      verdict: {kind: "unknown", destination: null, reason: {code: "match_unknown", detail}}
    });
    const grouped = groupResultChanges(compared, [{
      packets: compared, before: r("group OFFICE"), after: r("group SALES")
    }]);
    expect(grouped[0]!.impact).toBe("reason_changed");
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
      reason_changed: 0,
      evidence_changed: 0,
      recovered: 0,
      changed: 0,
    });
    const denied = { before: "not delivered", after: "not delivered", regressions: [], regressions_total: 0 };
    expect(isSymmetryIrrelevant(denied)).toBe(true);
    expect(isSymmetryIrrelevant({ ...denied, after: "unknown" })).toBe(false);
    expect(isSymmetryIrrelevant({ ...denied, after: "symmetric" })).toBe(false);
    expect(isSymmetryIrrelevant({ ...denied, incomplete: ["before symmetry"] })).toBe(false);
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

it("shows an unobserved route selection in impact", () => {
  expect(routeSideText({ kind: "ospf", next_hops: ["a", "b"], unknown: null, selection: "one path installed" }))
    .toContain("one path installed");
});
