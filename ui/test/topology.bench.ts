// Run with npm exec vitest bench -- --run test/topology.bench.ts.
import { it } from "vitest";
import { buildGraph } from "../src/topology/graph";
import { layoutMap } from "../src/topology/layout";
import { cull, fitView, indexLayout, windowOf, zoomAt } from "../src/topology/view";
import { campus } from "./topologyEstates";

const { topology, counts } = campus();
const graph = buildGraph({ topology, endpoints: counts });
const layout = layoutMap(graph);
const index = indexLayout(layout);
const view = fitView(layout, 1100, 700);
const far = windowOf(view, 1100, 700);
const near = windowOf(zoomAt(view, 8, 550, 350), 1100, 700);

it("measures repeated campus operations", async ({ bench }) => {
  await bench("layout", () => { layoutMap(graph); }).run();
  await bench("index", () => { indexLayout(layout); }).run();
  await bench("cull at fit", () => { cull(index, far, "physical"); }).run();
  await bench("cull after zoom", () => { cull(index, near, "physical"); }).run();
}, 60_000);
