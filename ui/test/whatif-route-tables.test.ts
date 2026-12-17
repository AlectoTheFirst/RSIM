import { expect, it } from "vitest";
import { type RouteChange, filterByQuery, routeFields, routeTable } from "../src/whatif/model";

it("distinguishes removals of the same local prefix in the same VRF by lookup table", () => {
  const routes: RouteChange[] = ["route", "route-table-14", "route-table-22"].map((lookup) => ({
    device: "edge", vrf: "default", prefix: "192.0.2.1/32", change: "removed",
    function: "edge/" + lookup, before: { kind: "local", next_hops: [] },
  }));
  expect(routes.map(routeTable)).toEqual(["main", "14", "22"]);
  expect(filterByQuery(routes, "table 14", routeFields)).toEqual([routes[1]]);
  expect(filterByQuery(routes, "edge/route-table-22", routeFields)).toEqual([routes[2]]);
  expect(filterByQuery(routes, "default", routeFields)).toEqual(routes);
  expect(routeTable({ ...routes[0]!, function: "edge/custom/route" })).toBe("edge/custom/route");
});
