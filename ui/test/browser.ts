// Isolated Chromium pages. All application requests stay in the test process.
import { join } from "node:path";
import { chromium, type Browser, type Page } from "playwright-core";
import { build } from "vite";
import { afterAll } from "vitest";

async function start() {
  const built = await build({
    configFile: false, logLevel: "silent",
    define: { __RSIM_VERSION__: JSON.stringify("test") },
    oxc: { jsx: { runtime: "automatic", importSource: "preact" } },
    build: { write: false, minify: false, lib: {
      entry: join(__dirname, "browserFixture.tsx"), formats: ["iife"], name: "fixture",
    } },
  });
  const output = (Array.isArray(built) ? built : [built]).flatMap((b) => "output" in b ? b.output : []);
  const js = output.find((o) => o.type === "chunk");
  const css = output.find((o) => o.type === "asset" && o.fileName.endsWith(".css"));
  if (!js || css?.type !== "asset" || typeof css.source !== "string") throw new Error("Missing browser fixture bundle");
  return { js: js.code, css: css.source };
}

let browser: Browser | undefined;
let bundle: ReturnType<typeof start> | undefined;
afterAll(async () => { await browser?.close(); });

export async function inBrowser(run: (page: Page) => Promise<void>) {
  bundle ??= start();
  if (!browser) {
    try {
      browser = await chromium.launch();
    } catch (error) {
      try {
        browser = await chromium.launch({ channel: "chrome" });
      } catch (fallback) {
        throw new AggregateError([error, fallback], "Install Chromium with npm --prefix ui exec -- playwright-core install --only-shell chromium, or provide Google Chrome");
      }
    }
  }
  const page = await browser.newPage();
  const errors: Error[] = [];
  page.on("pageerror", (e) => errors.push(e));
  page.setDefaultTimeout(5000);
  try {
    const { js, css } = await bundle;
    await page.route("**/*", (route) => route.request().isNavigationRequest()
      ? route.fulfill({ contentType: "text/html", body: '<!doctype html><div id="app"></div>' })
      : route.fulfill({ status: 404, json: {} }));
    await page.goto("https://rsim.test");
    await page.addStyleTag({ content: css });
    await page.addScriptTag({ content: js });
    await page.evaluate(() => document.fonts.ready.then(() => undefined));
    await run(page);
  } finally {
    await page.close();
    if (errors.length) throw new AggregateError(errors, errors.map(String).join("\n"));
  }
}
