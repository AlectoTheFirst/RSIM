import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { NO_FILL } from "../src/page/nofill";

const src = join(__dirname, "../src");

describe("password manager hints", () => {
  it("requests opt-out for each supported manager", () => {
    expect(NO_FILL).toEqual({
      "data-1p-ignore": "",
      "data-bwignore": "",
      "data-lpignore": "true",
      "data-form-type": "other",
    });
  });

  it("marks ordinary text inputs and leaves credential and non-text controls alone", () => {
    const unexpected: string[] = [];
    for (const file of readdirSync(src, { recursive: true, encoding: "utf8" })) {
      if (!file.endsWith(".tsx")) continue;
      const source = readFileSync(join(src, file), "utf8");
      for (const tag of source.match(/<input\b[\s\S]*?\/>/g) ?? []) {
        const type = tag.match(/\btype="([^"]+)"/)?.[1] ?? "text";
        const credential = file.endsWith("Gate.tsx")
          || /id="admin-(user-name|sso-client-id)"/.test(tag)
          || (file.endsWith("Credentials.tsx") && /aria-label="(key|user)"/.test(tag));
        const ordinary = !credential && ["text", "search", "url"].includes(type);
        if (tag.includes("{...NO_FILL}") !== ordinary) unexpected.push(file + " " + tag.slice(0, 90));
      }
    }
    expect(unexpected).toEqual([]);
  });
});
