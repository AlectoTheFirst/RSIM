import { readFileSync } from "node:fs";
import { defineConfig } from "vitest/config";

// The release workflow checks the GitHub tag against the workspace version.
const manifest = readFileSync(new URL("../Cargo.toml", import.meta.url), "utf8");
const workspacePackage = manifest.split(/^\[workspace\.package\]\s*$/m)[1]?.split(/^\[/m)[0];
const version = workspacePackage?.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
if (!version) throw new Error("Missing workspace.package.version in Cargo.toml");

// The file names are fixed, so that rsim-api embeds each file by its name.
export default defineConfig({
  define: { __RSIM_VERSION__: JSON.stringify(`v${version}`) },
  oxc: { jsx: { runtime: "automatic", importSource: "preact" } },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
    rolldownOptions: {
      output: {
        entryFileNames: "assets/app.js",
        chunkFileNames: "assets/[name].js",
        assetFileNames: "assets/app[extname]",
      },
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    proxy: { "/v1": { target: "http://127.0.0.1:8787", changeOrigin: true } },
  },
  test: {
    include: ["test/**/*.test.ts"],
  },
});
