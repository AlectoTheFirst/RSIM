/// <reference types="node" />
// The entry point picker of the ingress field: the stage of a text, the
// device list with the found entry point first, the entry interfaces of a
// device, the table requests, and the answer whose ingress is not found.
import { inBrowser } from "./browser";
import { checkCases } from "./cases";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { PathAnswer } from "../src/api/types";
import { ingressHint, noIngress } from "../src/ladder/layout";
import { BASE_FIELDS } from "../src/page/fields";
import {
  ENTRY_FORMS,
  FOUND,
  deviceOptions,
  entryInterface,
  ingressRequests,
  ingressStage,
  interfaceOptions,
} from "../src/page/pick";

function golden(name: string): PathAnswer {
  const url = new URL(`../../crates/rsim-cli/tests/golden/${name}.json`, import.meta.url);
  return JSON.parse(readFileSync(url, "utf8")) as PathAnswer;
}

const DEVICES = [{ device: "r1", vendor: "vyos" }, { device: "r2" }, { device: "sw1", vendor: "nxos" }];

const FUNCTIONS = [
  { function: "r1/in/eth0" },
  { function: "r1/in/eth1" },
  { function: "r1/in/ge-0/0/1" },
  { function: "r1/out/eth0" },
  { function: "r1/route" },
  { function: "r10/in/eth0" },
  { function: "r1/in/eth0" },
  { function: "sw1/host/port/1" },
  { function: "sw1/host/port/12" },
  { function: "sw1/port/1/in" },
  { function: "ap1/host/wlan/Guest Net" },
  { function: "ap1/unplaced/h1" },
];

describe("ingress field", () => {
  it("opens the advanced ingress input on request and writes the selected entry", async () => {
    expect(BASE_FIELDS.has("ingress")).toBe(false);
    await inBrowser(async (page) => {
      await page.evaluate(() => window.fixtures.query());
      const input = page.getByLabel("ingress", { exact: true });
      expect(await input.count()).toBe(0);
      await page.evaluate(() => window.fixtures.query(1));
      await input.waitFor();
      await page.waitForSelector("#q-ingress:focus");
      await input.fill("r1/eth0");
      await input.press("Tab");
      expect(await input.inputValue()).toBe("r1/eth0");
      expect(JSON.parse(await page.locator("output").innerText())).toMatchObject({ ingress: "r1/eth0" });
    });
  }, 30_000);
});

describe("ingress stage", () => {
  it("is the device list for a text with no slash", () => {
    expect(ingressStage("")).toEqual({ stage: "device", text: "" });
    expect(ingressStage(" r1 ")).toEqual({ stage: "device", text: "r1" });
  });

  it("is the interface list of the device before the first slash", () => {
    expect(ingressStage("r1/")).toEqual({ stage: "interface", device: "r1", text: "" });
    expect(ingressStage("r1/ge-0/0")).toEqual({ stage: "interface", device: "r1", text: "ge-0/0" });
  });
});

describe("device list", () => {
  it("has the found entry point first, labelled found, then each device with its vendor", () => {
    const list = deviceOptions(DEVICES, "r2/eth3", "");
    expect(list.map((o) => [o.name, o.detail, o.value, o.done])).toEqual([
      ["r2/eth3", FOUND, "r2/eth3", true],
      ["r1", "vyos", "r1/", false],
      ["r2", "", "r2/", false],
      ["sw1", "nxos", "sw1/", false],
    ]);
    expect(FOUND).toBe("found");
  });

  it("filters by a prefix of the name with no regard to case, the found entry point too", () => {
    expect(deviceOptions(DEVICES, "r2/eth3", "S").map((o) => o.name)).toEqual(["sw1"]);
    expect(deviceOptions(DEVICES, "r2/eth3", "r2").map((o) => o.name)).toEqual(["r2/eth3", "r2"]);
  });

  it("has no found item when the answer found none, and each device once, at most max", () => {
    expect(deviceOptions([...DEVICES, { device: "r1" }], null, "").map((o) => o.name)).toEqual(["r1", "r2", "sw1"]);
    expect(deviceOptions(DEVICES, null, "", 2)).toHaveLength(2);
  });
});

describe("interface list", () => {
  it("is the part after <device>/in/ of the functions of the device, each once, in name order", checkCases([
    ["is the part after <device>/in/ of the functions of the device, each once, in name order", () => {
      const list = interfaceOptions(FUNCTIONS, "r1/");
      expect(list.map((o) => o.name)).toEqual(["eth0", "eth1", "ge-0/0/1"]);
      expect(list.map((o) => o.value)).toEqual(["r1/eth0", "r1/eth1", "r1/ge-0/0/1"]);
      expect(list.every((o) => o.done && o.detail === "")).toBe(true);
    }],
    ["is empty in the device stage", () => {
      expect(interfaceOptions(FUNCTIONS, "r1")).toEqual([]);
    }],
  ]));

  it("is the part after <device>/host/ of the host functions of a switch port or a wireless network", () => {
    expect(interfaceOptions(FUNCTIONS, "sw1/").map((o) => o.value)).toEqual(["sw1/port/1", "sw1/port/12"]);
    expect(interfaceOptions(FUNCTIONS, "sw1/port/12").map((o) => o.value)).toEqual(["sw1/port/12"]);
    expect(interfaceOptions(FUNCTIONS, "ap1/wlan/g").map((o) => o.value)).toEqual(["ap1/wlan/Guest Net"]);
  });

  it("filters by the text after the slash, and an interface name keeps its slashes", () => {
    expect(interfaceOptions(FUNCTIONS, "r1/ge").map((o) => o.value)).toEqual(["r1/ge-0/0/1"]);
    expect(interfaceOptions(FUNCTIONS, "r1/ge-0/0").map((o) => o.value)).toEqual(["r1/ge-0/0/1"]);
  });
});

describe("entry interface", () => {
  it("is the interface of a name of each entry form, and null for a name of another form", () => {
    expect(ENTRY_FORMS).toEqual(["in", "host"]);
    expect(entryInterface("r1", "r1/in/eth0")).toBe("eth0");
    expect(entryInterface("sw1", "sw1/host/port/1")).toBe("port/1");
    expect(entryInterface("sw1", "sw1/port/1/in")).toBeNull();
    expect(entryInterface("ap1", "ap1/unplaced/h1")).toBeNull();
    expect(entryInterface("r1", "r10/in/eth0")).toBeNull();
    expect(entryInterface("r1", "r1/in/")).toBeNull();
  });
});

describe("ingress table request", () => {
  it("asks for the devices by prefix, or the first page with no text", () => {
    expect(ingressRequests(ingressStage(""), 10)).toEqual([{ table: "devices", params: { limit: "10" } }]);
    expect(ingressRequests(ingressStage("fra"), 10)).toEqual([{ table: "devices", params: { "device.prefix": "fra", limit: "10" } }]);
  });

  it("asks for the entry functions of the device once for each form, by the prefix <device>/<form>/<text>", () => {
    expect(ingressRequests(ingressStage("r1/ge"), 10)).toEqual([
      { table: "functions", params: { device: "r1", kind: "ingress", "function.prefix": "r1/in/ge", columns: "function", limit: "10" } },
      { table: "functions", params: { device: "r1", kind: "ingress", "function.prefix": "r1/host/ge", columns: "function", limit: "10" } },
    ]);
  });
});

describe("no ingress", () => {

  it("is true for an answer with a run whose ingress is not found", checkCases([
    ["is true for an answer with a run whose ingress is not found", () => {
      const a = golden("mini-enterprise").answer;
      const missing = {
        ...a.ingress[0]!,
        found: false,
        device: null,
        interface: null,
        function: null,
        resolved_by: null,
        reason: { code: "unknown_attribute", detail: "no ingress: no attachment record and no edge network holds the source address" },
      };
      const b = { ...a, ingress: [missing] };
      expect(noIngress(b)).toBe(true);
      expect(ingressHint(b)).toBeNull();
      expect(noIngress({ ...a, ingress: [...a.ingress, missing] })).toBe(true);
    }],
    ["is false for an answer whose runs found their entry point", () => {
      const a = golden("mini-enterprise").answer;
      expect(noIngress(a)).toBe(false);
      expect(ingressHint(a)).not.toBeNull();
    }],
  ]));
});

it("keeps a device with slashes separate from its port hierarchy", () => {
  for (const device of ["Core/SW1", "ent/transport/public", "lab/node/pve1", "lab/edge/br"]) {
    const entry = deviceOptions([{ device }], null, "")[0]!;
    expect(ingressStage(entry.value)).toEqual({ stage: "interface", device, text: "" });
    const port = interfaceOptions([{ function: `${device}/host/port/4` }], entry.value)[0]!;
    expect(ingressStage(port.value)).toEqual({ stage: "interface", device, text: "port/4" });
    expect(port.value).toBe((device === "Core/SW1" ? "Core%2FSW1" : device) + "/port/4");
  }
});
