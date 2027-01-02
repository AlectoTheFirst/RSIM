import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { parse } from "postcss";
import values from "postcss-value-parser";

export const SRC = join(__dirname, "../src");

export function declarations(css: string) {
  const all: {
    selector: string; prop: string; value: string; variables: string[]; words: string[]; functions: string[];
  }[] = [];
  parse(css).walkDecls((decl) => {
    if (decl.parent?.type === "atrule" && decl.parent.name === "font-face") return;
    const variables: string[] = [], words: string[] = [], functions: string[] = [];
    values(decl.value).walk((node) => {
      if (node.type === "function") {
        functions.push(node.value.toLowerCase());
        if (node.value.toLowerCase() === "var") {
          const key = node.nodes.find((n) => n.type === "word");
          if (key) variables.push(key.value);
        }
      } else if (node.type === "word" && !node.value.startsWith("--")) words.push(node.value);
    });
    const selector = decl.parent?.type === "rule" ? decl.parent.selector : "";
    all.push({ selector, prop: decl.prop, value: decl.value, variables, words, functions });
  });
  return all;
}

export const styles = readdirSync(SRC, { recursive: true, encoding: "utf8" })
  .filter((file) => file.endsWith(".css"))
  .map((file) => ({ file, rules: declarations(readFileSync(join(SRC, file), "utf8")) }));

/** Return the two custom properties and the share used by an sRGB tint. */
export function tint(value?: string) {
  const match = value?.trim().match(/^color-mix\(\s*in\s+srgb\s*,\s*var\(\s*(--[\w-]+)\s*\)\s+([\d.]+)%\s*,\s*var\(\s*(--[\w-]+)\s*\)\s*\)$/);
  return match && [match[1], Number(match[2]), match[3]];
}
