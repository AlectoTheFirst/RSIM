// Each text input outside the sign-in and the credential fields has the attributes of NO_FILL.
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = join(__dirname, "../src");

function tsxFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return tsxFiles(p);
    return e.name.endsWith(".tsx") ? [p] : [];
  });
}

/** The fields of a login or a credential, where a password manager fills the value. */
function fillable(file: string, tag: string): boolean {
  if (file === "auth/Gate.tsx") return true;
  if (/type="(checkbox|password)"/.test(tag)) return true;
  return file === "inventory/Credentials.tsx" && /aria-label="(key|user)"/.test(tag);
}

describe("password managers", () => {
  it("leave each other text input alone", () => {
    const missing: string[] = [];
    for (const path of tsxFiles(SRC)) {
      const file = relative(SRC, path);
      for (const tag of readFileSync(path, "utf8").match(/<input\b[\s\S]*?\/>/g) ?? []) {
        if (!fillable(file, tag) && !tag.includes("{...NO_FILL}")) missing.push(`${file}: ${tag.slice(0, 60)}`);
      }
    }
    expect(missing).toEqual([]);
  });
});
