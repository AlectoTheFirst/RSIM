import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

declare const __RSIM_VERSION__: string;

it("builds the UI with the release tag of the Helm chart", () => {
  const chart = readFileSync(new URL("../../deploy/helm/rsim/Chart.yaml", import.meta.url), "utf8");
  const version = chart.match(/^appVersion:\s*["']?([^"'\s]+)/m)?.[1];
  expect(version).toBeDefined();
  expect(__RSIM_VERSION__).toBe(`v${version}`);
});
