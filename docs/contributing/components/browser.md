# Browser UI

## Shared controls and styles

Use the [Preact components](../../../ui/src/page/) for page controls, cards and selection panels. Follow the [product text rules](../writing.md#product-text). Keep the top bar on one row and let the view links scroll. Put page actions in [`PageHead`](../../../ui/src/page/Card.tsx). Omit a heading that repeats the selected view.

Define colours, type and sizes in [the theme](../../../ui/src/theme.ts). Use CSS custom properties from the theme or the component's TSX styles. Import view stylesheets in [main.tsx](../../../ui/src/main.tsx). Add map colours to `MAP_COLOURS` and derive their tints through `MAP_TINTS`. Save only the overrides for each scheme. Check the [CSS](../../../ui/test/css.test.ts), [map colours](../../../ui/test/mapColours.test.ts) and [map styles](../../../ui/test/topologyLook.test.ts).

- Spread [`NO_FILL`](../../../ui/src/page/nofill.ts) on ordinary text, search and URL inputs. Leave sign-in and credential fields available for [autofill](../../../ui/test/nofill.test.ts).
- Preserve pointer and keyboard resizing and the saved [panel width](../../../ui/test/panelWidth.test.ts). Let fields handle Escape before the [panel](../../../ui/src/page/Panel.tsx). Restore focus when the panel or [dialog](../../../ui/src/page/Dialog.tsx) closes.
- Use [virtual rows](../../../ui/src/page/VirtualRows.tsx) for long lists. Respect the selected row height or measure variable rows. Check [scrolling and keyboard selection](../../../ui/test/frame.test.ts), including the 50,000-row case. Increase the [picker limit](../../../ui/src/page/pick.ts) by 50 when the last option comes into view.

## Access and requests

Use [`navFor`](../../../ui/src/page/frame.ts) for the permitted views, including What-If and admin Settings. Check scopes and [table permissions](../../../ui/src/auth/model.ts) before offering actions or fetching related data. The account menu shows access tiers. “My API tokens” requires `rsim.tokens.own`. Exclude this session-only scope from token grants. Show a new token only once.

Send requests through the [API client](../../../ui/src/api/client.ts) with the same-origin session cookie. A 401 from a view returns to sign-in. Setup, sign-in, sign-out and session checks handle expected 401 responses separately. Check [authentication](../../../ui/test/auth.test.ts) and [retries](../../../ui/test/client.test.ts). Limit retries for a busy server to 503 responses with `too_many_queries`. Respect `Retry-After`.

Show a [failed read](../../../ui/test/failedRead.test.ts) separately from an empty result. Use the problem detail, then the title, the HTTP reason phrase or `HTTP <status>`. Discard late responses for a previous selection.

## Snapshots and What-If

Keep the [URL pin](../../../ui/src/page/url.ts) separate from the twin used for requests. Live links omit `twin`. In Live mode, [the app](../../../ui/src/App.tsx) queries the held snapshot of the store and uses `store` before the first build. Keep an open trace on its answer's snapshot across refreshes. Open its topology with the same snapshot, query and selected branch. Check [reuse of query results](../../../ui/test/queryPerformance.test.ts) across queries, snapshots and ordered layers.

Use [`pollDelay`](../../../ui/src/page/poll.ts) for the twin list. Poll every 30 seconds, or every 2 seconds during a build and for 60 seconds after a local “Collect now”. Pause polling in a hidden tab and refresh immediately when the tab becomes visible. Check [snapshot polling and selection](../../../ui/test/snapshot.test.ts).

On 410 `snapshot_replaced`, clear the affected pin and keep any unrelated valid pin. Use `onNewestRun` to decide which requests can retry on `store`. Never redirect a trace step, source lookup or scenario revision to another snapshot. When a [scenario base expires](../../../ui/test/scenarioSnapshot.test.ts), retain the draft with “needs rebase” and show the selected snapshot without layers or overlays.

Use the [scenario model](../../../ui/src/whatif/model.ts) to check edit rights by origin and scope. GitHub scenarios are read-only. Preserve the [order of edits](../../../ui/test/whatif.test.ts), including edits without a form. On a [refused layer write](../../../ui/test/panelEdit.test.ts), keep the editor open with its values and show the problem detail. For an action outside the editor, use [`toastProblem`](../../../ui/src/page/notes.ts).

## Device configuration

Keep the two [configuration reads](../../../ui/src/whatif/configRead.ts) separate. With `rsim.twin.config` or when sign-in is disabled, the dialog reads whole sections, including secrets in clear text. Follow pagination and reject a page if the file identity changes. Offer “Use full section” only for a complete read. Preserve the section hash for replacement.

Without full access, the masked view uses `rsim.twin.sources` and the provenance spans from the `functions` table. Request masked lines from `/sources` in at most 16 windows of 200 lines per file. Mark gaps and truncation. Preserve file order when using selected lines in a snippet or stanza patch. Check the [read modes](../../../ui/test/configText.test.ts), [search and selection](../../../ui/test/configDialog.test.ts) and [API access tests](../../../crates/rsim-api/tests/integration/config.rs).

## Queries and trace evidence

Require source and destination IP addresses. Use [`queryMode`](../../../ui/src/page/fields.ts) to recognise values accepted only by set queries. A host prefix can be a path value. For `tcp_flags`, `syn+ack` and `0` work in a path query. The mask `18` selects set mode. Use commas between list values. Check [field validation](../../../ui/test/fields.test.ts) and preserve [connection defaults](../../../ui/test/traceFlags.test.ts), explicit flags and [an empty flag list](../../../ui/test/zeroFlags.test.ts) through replay and command export.

Use the engine summary for packet outcomes. [Decision groups](../../../ui/src/ladder/setLayout.ts) describe listed paths only. Mark a partial listing and preserve the original address and service pairs, policy decisions and branch indices. Associate reply paths, sessions and reasons with their forward branch. Check [decision grouping](../../../ui/test/traceDecisions.test.ts) and [evidence in each direction](../../../ui/test/traceEvidence.test.ts).

Collapse only [complete flood groups](../../../ui/src/ladder/paths.ts) with the same original packets. Keep winning delivery or exit paths. For a dead end, preserve the winning reason and port count. Leave incomplete, split and cut groups expanded. Check that [showing the copies](../../../ui/test/paths.test.ts) restores the raw paths in answer order.

Check the forward and reply summaries for an external exit, including exits outside the path listing. Show the delivery boundary once and keep the selected device and interface. Preserve the most specific source span and distinguish matches from rewrites. In the [ladder](../../../ui/test/layout.test.ts) and [set details](../../../ui/test/setLayout.test.ts), display TPIDs in hexadecimal. Apply `0x8100` only when a VLAN tag has an ID and omits the TPID.

## Topology

Resolve [scope](../../../ui/src/topology/scope.ts) in order of device, site, query paths and whole twin. If neighbours push a query over `MAX_DRAWN` (300 devices), try the paths alone. Check [scope limits and expansion](../../../ui/test/topology.test.ts). Use the current inventory for [site labels and search](../../../ui/test/topologySites.test.ts), even on a pinned snapshot. Store the site name in the URL.

Keep [graph construction](../../../ui/src/topology/graph.ts) and [layout](../../../ui/src/topology/layout.ts) independent of rendering. Check deterministic placement, orthogonal links and [viewport culling](../../../ui/test/topologyLayout.test.ts). Keep physical hops and the dashed external boundary visible under [overlay tunnels](../../../ui/test/uiPolish.test.ts). In the [underlay](../../../ui/test/topologyUnderlay.test.ts), reuse physical routes for matching pairs and preserve state colours on selection.

## Tables and inventory

Preserve [table filters, sort order and hidden columns](../../../ui/test/tables.test.ts) in the URL. Export the filtered rows in sort order with the visible columns in CSV and Parquet. Open the row panel only for [forms with individual records](../../../ui/test/tables-form.test.ts). Keep the source spans of the selected record. In [Coverage](../../../ui/test/coverage.test.ts), keep the page and selected device in the URL and show that device's unhandled paths.

Read device facts for visible [inventory rows](../../../ui/src/inventory/InventoryView.tsx). Keep the manifest time separate from the last successful configuration time. Show failed, partial and unavailable collection states. Include affected sections in the tooltip and omit collector and parser messages. Check [inventory handling](../../../ui/test/inventory.test.ts) for a store device represented by several rows and for 10,000 devices.

Build writes from the [stored record](../../../ui/src/inventory/model.ts) and change only edited fields. Save a device or group draft in one PUT. Clear a setting to inherit its value. Validate numeric ranges before saving. An empty secret keeps an existing managed credential's secret only when the kind stays the same.

- Offer [SSH pin replacement](../../../ui/test/replacePin.test.ts) only for a device with a pin and a user with `rsim.inventory.pins`.
- Offer [site imports](../../../ui/test/importSites.test.ts) for Infrahub devices with `import_sites` enabled and a user with `rsim.inventory.write`.
- Accept 1 to 3650 whole days for `history_days`. Keep refused [retention edits](../../../ui/test/retention.test.ts) available for correction.

## Build and test

After `npm ci --prefix ui`, install the headless Chromium shell with `ui/node_modules/.bin/playwright-core install --only-shell chromium`. The [browser tests](../../../ui/test/browser.ts) can also use an installed Google Chrome. They serve the UI bundle and API fixtures locally. CI installs Chromium and its Linux dependencies before running Vitest.

Run the relevant test first, for example `npm --prefix ui test -- test/configText.test.ts`. Run `npm --prefix ui test` for the suite and `npm --prefix ui run build` for the type check and Vite build.

After an [OpenAPI](../../../crates/rsim-api/openapi.json) change, regenerate the TypeScript schema and query fields with `npm --prefix ui run api`. Verify both with `npm --prefix ui run api:check`.

Build the UI before rebuilding `rsim-api`. Keep [Vite output names](../../../ui/vite.config.ts) aligned with the [build script](../../../crates/rsim-api/build.rs) and [embedded files](../../../crates/rsim-api/src/ui.rs). Check [asset serving, content security policy and origin handling](../../../crates/rsim-api/tests/integration/ui.rs).
