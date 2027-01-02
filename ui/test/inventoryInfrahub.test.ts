// The setting `import_sites` of an Infrahub group or device in the settings
// of the Inventory page.
import { checkCases } from "./cases";
import { describe, expect, it } from "vitest";
import { type Device, type Group, type Vendors, SETTING_FIELDS, deviceBody, deviceDraft, draftOrigin, groupBody, groupDraft, inherited, parseSetting, usedSetting, visibleSetting } from "../src/inventory/model";

const VENDORS: Vendors = {
  vendors: [
    { vendor: "equinix", transport: "https" },
    { vendor: "infrahub", transport: "https" },
    { vendor: "unifi", transport: "https" },
    { vendor: "vyos", transport: "ssh" },
  ],
};

const FIELD = SETTING_FIELDS.find((f) => f.key === "import_sites")!;
const GROUP: Group = { name: "g-infrahub", vendor: "infrahub", settings: { credential: "cred-a" } };
const DEVICE: Device = { name: "infrahub-01", group: "g-infrahub", address: "192.0.2.40", settings: {} };

describe("the setting import_sites", () => {
  it("has the values of the API schema, off and on, and the default off", () => {
    expect(FIELD.kind).toBe("choice");
    expect(FIELD.choices).toEqual(["off", "on"]);
    expect(inherited(FIELD, null, {}, "infrahub")).toEqual({ from: "default", text: "off" });
    expect(inherited(FIELD, { import_sites: "on" }, {}, "infrahub")).toEqual({ from: "group", text: "on" });
  });

  it("shows for the vendor infrahub and for a vendor with no collector, with no advanced toggle", () => {
    expect(usedSetting(FIELD, VENDORS, "infrahub")).toBe(true);
    expect(visibleSetting(FIELD, VENDORS, "infrahub", {}, null)).toBe(true);
    expect(FIELD.advanced).toBeUndefined();
    expect(usedSetting(FIELD, VENDORS, "equinix")).toBe(false);
    expect(usedSetting(FIELD, VENDORS, "unifi")).toBe(false);
    expect(usedSetting(FIELD, VENDORS, "vyos")).toBe(false);
    expect(usedSetting(FIELD, VENDORS, "othervendor")).toBe(true);
  });

  it("accepts off and on, an empty text inheriting, and refuses each other text", () => {
    expect(parseSetting(FIELD, "on")).toEqual({ ok: true, value: "on" });
    expect(parseSetting(FIELD, "off")).toEqual({ ok: true, value: "off" });
    expect(parseSetting(FIELD, "")).toEqual({ ok: true, value: null });
    expect(parseSetting(FIELD, "yes")).toEqual({ ok: false, problem: { title: "Import sites not known", detail: "off, on" } });
  });

  it("writes on into the settings of a group and keeps the other settings", checkCases([
    ["writes on into the settings of a group and keeps the other settings", () => {
      expect(groupDraft(GROUP).import_sites).toBe("");
      expect(groupBody(GROUP, { ...groupDraft(GROUP), import_sites: "on" })).toEqual({
        ok: true,
        body: { name: "g-infrahub", vendor: "infrahub", settings: { credential: "cred-a", import_sites: "on" } },
      });
    }],
    ["removes the setting of a group for an empty text", () => {
      const on: Group = { ...GROUP, settings: { ...GROUP.settings, import_sites: "on" } };
      expect(groupDraft(on).import_sites).toBe("on");
      expect(groupBody(on, { ...groupDraft(on), import_sites: "" })).toEqual({ ok: true, body: GROUP });
    }],
  ]));

  it("writes the setting of a device, which has the origin device", () => {
    expect(deviceBody(DEVICE, { ...deviceDraft(DEVICE), import_sites: "on" })).toEqual({ ok: true, body: { ...DEVICE, settings: { import_sites: "on" } } });
    expect(draftOrigin(FIELD, { import_sites: "on" }, GROUP.settings, "device")).toBe("device");
    expect(draftOrigin(FIELD, { import_sites: "" }, { import_sites: "on" }, "device")).toBe("group");
    expect(draftOrigin(FIELD, {}, GROUP.settings, "device")).toBe("default");
  });
});
