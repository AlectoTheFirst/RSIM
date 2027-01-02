import { inBrowser } from "./browser";
import { describe, expect, it } from "vitest";
import { NO_FILL } from "../src/page/nofill";

describe("password manager hints", () => {
  it("requests opt-out for each supported manager", () => {
    expect(NO_FILL).toEqual({
      "data-1p-ignore": "",
      "data-bwignore": "",
      "data-lpignore": "true",
      "data-form-type": "other",
    });
  });

  it("marks ordinary text inputs and leaves credentials and non-text controls alone", async () => {
    await inBrowser(async (page) => {
      const hints = () => page.locator("input").evaluateAll((fields) => (fields as HTMLInputElement[]).map((el) => ({
        type: el.type, id: el.id, autocomplete: el.autocomplete,
        hints: Object.fromEntries([...el.attributes].filter((a) => a.name.startsWith("data-")).map((a) => [a.name, a.value])),
      })));
      await page.evaluate(() => window.fixtures.query());
      const text = await hints();
      expect(text.map((i) => i.id)).toEqual(expect.arrayContaining(["q-source-ip", "q-destination-ip"]));
      for (const field of text) expect(field.hints, field.id).toEqual(NO_FILL);
      await page.evaluate(() => window.fixtures.tables());
      expect(await hints()).toEqual([expect.objectContaining({ type: "search", hints: NO_FILL })]);
      await page.route("**/v1/auth/setup", (r) => r.fulfill({ json: { sign_in: true, open: false, local_enabled: true } }));
      await page.route("**/v1/auth/me", (r) => r.fulfill({ status: 401, json: { detail: "sign in" } }));
      await page.evaluate(() => window.fixtures.signin());
      await page.locator("#signin-password").waitFor();
      expect(await hints()).toEqual([
        { id: "signin-name", type: "text", autocomplete: "username", hints: {} },
        { id: "signin-password", type: "password", autocomplete: "current-password", hints: {} },
      ]);
    });
  }, 30_000);
});
