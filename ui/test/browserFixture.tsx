import "../src/app.css";
import "../src/ladder/ladder.css";
import "../src/tables/tables.css";
import "../src/inventory/inventory.css";
import "../src/coverage/coverage.css";
import "../src/auth/auth.css";
import "../src/admin/admin.css";
import "../src/topology/topology.css";
import "../src/whatif/whatif.css";
import { render } from "preact";
import { useState } from "preact/hooks";
import { Root } from "../src/auth/Gate";
import { QueryBar } from "../src/page/Parts";
import { Chip } from "../src/page/Pill";
import { type Fields } from "../src/page/query";
import { SourceLines } from "../src/tables/RowPanel";
import { TableList } from "../src/tables/TablesView";
import { DEFAULT_PREFS, applyTheme } from "../src/theme";
import { buildGraph } from "../src/topology/graph";
import { layoutMap } from "../src/topology/layout";
import { MapCanvas } from "../src/topology/MapCanvas";
import { pathMarks } from "../src/topology/paths";
import { indexLayout } from "../src/topology/view";
import { WhatIfView } from "../src/whatif/WhatIfView";
import { type WhatIfSession } from "../src/whatif/model";
import { fabric, physical } from "./topologyEstates";

const root = document.getElementById("app")!;
applyTheme({ ...DEFAULT_PREFS, theme: "light" });

function Query({ askIngress }: { askIngress: number }) {
  const [fields, setFields] = useState<Fields>({});
  return <>
    <QueryBar fields={fields} twin="" row={24} found={null} askIngress={askIngress}
      onFields={setFields} onRun={() => {}} firstInput={{ current: null }} />
    <output>{JSON.stringify(fields)}</output>
    <div><Chip column="device" value="leaf-01" onRemove={() => {}} /></div>
  </>;
}

function Tables() {
  const [selected, setSelected] = useState("table-001");
  const catalog = Array.from({ length: 100 }, (_, i) => ({
    name: "table-" + String(i + 1).padStart(3, "0"), description: "Entries " + (i + 1),
    key: [], columns: [], needs: "", verbs: [],
  }));
  const spans = ["edge/config", "leaf/config"].map((file) => ({
    text: file + ":1-120", span: { file, first_line: 1, last_line: 120 },
  }));
  return <div class="tables-layout" style={{ height: "360px", gridTemplateRows: "minmax(0, 1fr)" }}>
    <TableList current={selected} catalog={catalog} onSelect={setSelected} />
    <SourceLines spans={spans} load={async (s) => ({
      ...s, cut: 0, left_out: [],
      lines: Array.from({ length: 120 }, (_, i) => ({ number: i + 1, text: "  " + s.file + " <line " + (i + 1) + ">" })),
    })} />
  </div>;
}

const fixtures = {
  query: (askIngress = 0) => render(<Query askIngress={askIngress} />, root),
  signin: () => render(<Root />, root),
  tables: () => render(<Tables />, root),
  map: (names: string[]) => {
    const { topology } = fabric(1, names.length - 1, 0);
    topology.nodes.forEach((n, i) => { n.device = n.id = n.label = names[i]!; });
    topology.edges = names.slice(1).map((name) => physical(names[0]!, name, [["eth0", "eth1", 1000]]));
    const graph = buildGraph({ topology });
    const layout = layoutMap(graph);
    render(<div style={{ display: "flex", width: "900px", height: "500px" }}>
      <MapCanvas viewKey="names" graph={graph} layout={layout} index={indexLayout(layout)} layer="physical"
        marks={pathMarks(graph, [], null)} selected={null} onSelect={() => {}} vendors={new Map()}
        ports={false} speeds={false} centre={null} />
    </div>, root);
  },
  impact: (session: WhatIfSession, held: string) => render(<WhatIfView twin={held} held={held}
    session={session} onSession={() => { throw new Error("Unexpected scenario change"); }}
    suites="all" onSuites={() => {}} canWrite
    onTracePrefix={() => {}} onTopologyDevice={() => {}} onTables={() => {}} />, root),
};

declare global {
  interface Window { fixtures: typeof fixtures }
}
window.fixtures = fixtures;
