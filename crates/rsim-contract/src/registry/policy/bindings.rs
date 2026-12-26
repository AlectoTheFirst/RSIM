// Explicit route inventory. The registry and OpenAPI parity tests cover both directions.
#[rustfmt::skip]
pub const ROUTES:&[Route]=&[
    route!("DELETE", "/v1/admin/groups/{id}", "deleteGroupMapping", "", "deleteGroupMapping"),
    route!("DELETE", "/v1/admin/sso/providers/{slug}", "deleteSsoProvider", "", "deleteSsoProvider"),
    route!("DELETE", "/v1/admin/tiers/{name}", "deleteTier", "", "deleteTier"),
    route!("DELETE", "/v1/admin/tokens/{id}", "revokeAnyToken", "", "revokeAnyToken"),
    route!("DELETE", "/v1/admin/users/{name}", "deleteUser", "", "deleteUser"),
    route!("DELETE", "/v1/auth/tokens/{id}", "revokeToken", "", "revokeToken"),
    route!("DELETE", "/v1/drafts/{draft}", "deleteDraft", "", "deleteDraft"),
    route!("DELETE", "/v1/drafts/{draft}/layers/{n}", "deleteDraftLayer", "", "deleteDraftLayer"),
    route!("DELETE", "/v1/github-sources/{slug}", "deleteGithubSource", "", "deleteGithubSource"),
    route!("DELETE", "/v1/inventory/bindings/edge-devices/{account}/{edge_device}", "deleteEdgeDeviceBinding", "", "deleteEdgeDeviceBinding"),
    route!("DELETE", "/v1/inventory/bindings/fabric-ports/{account}/{fabric_port}", "deleteFabricPortBinding", "", "deleteFabricPortBinding"),
    route!("DELETE", "/v1/inventory/credentials/{credential}", "deleteCredential", "", "deleteCredential"),
    route!("DELETE", "/v1/inventory/devices/{device}", "deleteDevice", "", "deleteDevice"),
    route!("DELETE", "/v1/inventory/groups/{group}", "deleteGroup", "", "deleteGroup"),
    route!("DELETE", "/v1/inventory/ignored-devices/{device}", "stopIgnoringDevice", "", "stopIgnoringDevice"),
    route!("DELETE", "/v1/inventory/jump-hosts/{jump_host}", "deleteJumpHost", "", "deleteJumpHost"),
    route!("DELETE", "/v1/inventory/routes/{route}", "deleteRoute", "", "deleteRoute"),
    route!("DELETE", "/v1/inventory/sites/{site}", "deleteSite", "", "deleteSite"),
    route!("DELETE", "/v1/scenarios/{scenario}", "deleteScenario", "", "deleteScenario"),
    route!("DELETE", "/v1/scenarios/{scenario}/layers/{n}", "deleteLayer", "deleteLayer", "deleteLayer"),
    route!("DELETE", "/v1/suites/{suite}", "deleteSuite", "", "deleteSuite"),
    route!("GET", "/v1", "getEntry", "", "getEntry"),
    route!("GET", "/v1/admin/events", "listAuthEvents", "", "listAuthEvents"),
    route!("GET", "/v1/admin/groups", "listGroupMappings", "", "listGroupMappings"),
    route!("GET", "/v1/admin/settings", "getAuthSettings", "", "getAuthSettings"),
    route!("GET", "/v1/admin/sso/providers", "listSsoProviders", "", "listSsoProviders"),
    route!("GET", "/v1/admin/tiers", "listTiers", "", "listTiers"),
    route!("GET", "/v1/admin/tokens", "listAllTokens", "", "listAllTokens"),
    route!("GET", "/v1/admin/users", "listUsers", "", "listUsers"),
    route!("GET", "/v1/auth/me", "getMe", "", "getMe"),
    route!("GET", "/v1/auth/setup", "getSetup", "", "getSetup"),
    route!("GET", "/v1/auth/tokens", "listTokens", "", "listTokens"),
    route!("GET", "/v1/claims", "listClaims", "listClaims", "listClaims"),
    route!("GET", "/v1/drafts", "listDrafts", "", "listDrafts"),
    route!("GET", "/v1/drafts/{draft}", "getDraft", "", "getDraft"),
    route!("GET", "/v1/drafts/{draft}/export", "exportDraft", "", "exportDraft"),
    route!("GET", "/v1/github-sources", "listGithubSources", "", "listGithubSources"),
    route!("GET", "/v1/inventory", "getInventory", "", "getInventory"),
    route!("GET", "/v1/inventory/audit", "listAudit", "", "listAudit"),
    route!("GET", "/v1/inventory/bindings", "listBindings", "", "listBindings"),
    route!("GET", "/v1/inventory/collection", "getCollection", "", "getCollection"),
    route!("GET", "/v1/inventory/credentials", "listCredentials", "", "listCredentials"),
    route!("GET", "/v1/inventory/devices", "listDevices", "", "inventoryDevices"),
    route!("GET", "/v1/inventory/devices/{device}", "getDevice", "", "getDevice"),
    route!("GET", "/v1/inventory/groups", "listGroups", "", "listGroups"),
    route!("GET", "/v1/inventory/groups/{group}", "getGroup", "", "getGroup"),
    route!("GET", "/v1/inventory/ignored-devices", "listIgnoredDevices", "", "listIgnoredDevices"),
    route!("GET", "/v1/inventory/jump-hosts", "listJumpHosts", "", "listJumpHosts"),
    route!("GET", "/v1/inventory/routes", "listRoutes", "", "listRoutes"),
    route!("GET", "/v1/inventory/secret-key", "getSecretKey", "", "getSecretKey"),
    route!("GET", "/v1/inventory/sites", "listSites", "", "listSites"),
    route!("GET", "/v1/inventory/ssh-pins", "listSshPins", "", "listSshPins"),
    route!("GET", "/v1/inventory/vendors", "listVendors", "", "listVendors"),
    route!("GET", "/v1/openapi.json", "getOpenApi", "", "getOpenApi"),
    route!("GET", "/v1/scenarios", "listScenarios", "listScenarios", "listScenarios"),
    route!("GET", "/v1/scenarios/{scenario}", "getScenario", "getScenario", "getScenario"),
    route!("GET", "/v1/scenarios/{scenario}/export", "exportScenario", "", "exportScenario"),
    route!("GET", "/v1/suites", "listSuites", "listSuites", "listSuites"),
    route!("GET", "/v1/tables", "listTables", "listTables", "listTables"),
    route!("GET", "/v1/twins", "listTopologies", "listTopologies", "listTopologies"),
    route!("GET", "/v1/twins/{twin}", "getTwin", "", "getTwin"),
    route!("GET", "/v1/twins/{twin}/claims/{claim}", "runClaim", "runClaim", "runClaim"),
    route!("GET", "/v1/twins/{twin}/claims/{claim}/diff", "diffClaim", "", "diffClaim"),
    route!("GET", "/v1/twins/{twin}/config", "getConfigText", "getConfigText", "getConfigText"),
    route!("GET", "/v1/twins/{twin}/config/sections", "listConfigSections", "listConfigSections", "listConfigSections"),
    route!("GET", "/v1/twins/{twin}/coverage", "getCoverage", "", "getCoverage"),
    route!("GET", "/v1/twins/{twin}/impact", "getImpact", "getImpact", "getImpact"),
    route!("GET", "/v1/twins/{twin}/queries/{qid}", "getQuery", "", "getQuery"),
    route!("GET", "/v1/twins/{twin}/queries/{qid}/branches/{branch}/steps/{step}", "getStep", "", "getStep"),
    route!("GET", "/v1/twins/{twin}/queries/{qid}/branches/{b}/steps/{s}", "", "getStep", "getStep"),
    route!("GET", "/v1/twins/{twin}/queries/{qid}/claims/{claim}", "runQueryClaim", "", "runQueryClaim"),
    route!("GET", "/v1/twins/{twin}/queries/{qid}/diff", "diffQuery", "", "diffQuery"),
    route!("GET", "/v1/twins/{twin}/queries/{qid}/topology", "getPathDrawing", "", "getPathDrawing"),
    route!("GET", "/v1/twins/{twin}/search", "searchTwin", "searchTwin", "searchTwin"),
    route!("GET", "/v1/twins/{twin}/sources", "getSourceLines", "", "getSourceLines"),
    route!("GET", "/v1/twins/{twin}/suites/{suite}", "runSuite", "runSuite", "runSuite"),
    route!("GET", "/v1/twins/{twin}/tables/devices/rows", "", "listDevices", "listDevices"),
    route!("GET", "/v1/twins/{twin}/tables/{table}/diff", "diffTable", "", "diffTable"),
    route!("GET", "/v1/twins/{twin}/tables/{table}/export", "exportTable", "", "exportTable"),
    route!("GET", "/v1/twins/{twin}/tables/{table}/lpm", "lpmTable", "", "lpmTable"),
    route!("GET", "/v1/twins/{twin}/tables/{table}/rows", "queryTable", "queryTable", "queryTable"),
    route!("GET", "/v1/twins/{twin}/tables/{table}/summary", "summarizeTable", "", "summarizeTable"),
    route!("GET", "/v1/twins/{twin}/tables/{table}/top", "topTable", "", "topTable"),
    route!("GET", "/v1/twins/{twin}/tables/{table}/unique", "uniqueTable", "", "uniqueTable"),
    route!("GET", "/v1/twins/{twin}/topology", "getTopology", "getTopology", "getTopology"),
    route!("PATCH", "/v1/drafts/{draft}", "patchDraft", "", "patchDraft"),
    route!("PATCH", "/v1/drafts/{draft}/layers/{n}", "changeDraftLayer", "", "changeDraftLayer"),
    route!("PATCH", "/v1/scenarios/{scenario}", "patchScenario", "rebaseScenario", "patchScenario"),
    route!("PATCH", "/v1/scenarios/{scenario}/layers/{n}", "changeLayer", "changeLayer", "changeLayer"),
    route!("POST", "/mcp", "mcpMessage", "", "mcpMessage"),
    route!("POST", "/v1/admin/groups", "createGroupMapping", "", "createGroupMapping"),
    route!("POST", "/v1/auth/login", "signIn", "", "signIn"),
    route!("POST", "/v1/auth/logout", "signOut", "", "signOut"),
    route!("POST", "/v1/auth/setup", "setUp", "", "setUp"),
    route!("POST", "/v1/auth/tokens", "createToken", "", "createToken"),
    route!("POST", "/v1/drafts", "createDraft", "", "createDraft"),
    route!("POST", "/v1/drafts/{draft}/layers", "addDraftLayer", "", "addDraftLayer"),
    route!("POST", "/v1/drafts/{draft}/promote", "promoteDraft", "", "promoteDraft"),
    route!("POST", "/v1/drafts/{draft}/revert", "revertDraft", "", "revertDraft"),
    route!("POST", "/v1/github-sources/{slug}/sync", "syncGithubSource", "", "syncGithubSource"),
    route!("POST", "/v1/inventory/devices/{device}/collect", "collectDevice", "", "collectDevice"),
    route!("POST", "/v1/inventory/devices/{device}/import-sites", "importSites", "", "importSites"),
    route!("POST", "/v1/inventory/devices/{device}/replace-pin", "replacePin", "", "replacePin"),
    route!("POST", "/v1/inventory/groups/{group}/collect", "collectGroup", "", "collectGroup"),
    route!("POST", "/v1/scenarios", "createScenario", "createScenario", "createScenario"),
    route!("POST", "/v1/scenarios/import", "importScenario", "", "importScenario"),
    route!("POST", "/v1/scenarios/{scenario}/clone", "cloneScenario", "cloneScenario", "cloneScenario"),
    route!("POST", "/v1/scenarios/{scenario}/layers", "addLayer", "addLayer", "addLayer"),
    route!("POST", "/v1/scenarios/{scenario}/revert", "revertScenario", "revertScenario", "revertScenario"),
    route!("POST", "/v1/twins/{twin}/batch", "runBatch", "", "runBatch"),
    route!("POST", "/v1/twins/{twin}/blast-radius", "blastRadius", "blastRadius", "blastRadius"),
    route!("POST", "/v1/twins/{twin}/queries", "createQuery", "runPathQuery", "createQuery"),
    route!("POST", "/v1/twins/{twin}/queries", "createQuery", "runSetQuery", "createQuery"),
    route!("POST", "/v1/twins/{twin}/sweep", "sweepLinks", "sweepLinks", "sweepLinks"),
    route!("POST", "/v1/webhooks/github/{slug}", "githubWebhook", "", "githubWebhook"),
    route!("PUT", "/v1/admin/groups/{id}", "putGroupMapping", "", "putGroupMapping"),
    route!("PUT", "/v1/admin/settings", "putAuthSettings", "", "putAuthSettings"),
    route!("PUT", "/v1/admin/sso/providers/{slug}", "putSsoProvider", "", "putSsoProvider"),
    route!("PUT", "/v1/admin/tiers/{name}", "putTier", "", "putTier"),
    route!("PUT", "/v1/admin/users/{name}", "putUser", "", "putUser"),
    route!("PUT", "/v1/github-sources/{slug}", "putGithubSource", "", "putGithubSource"),
    route!("PUT", "/v1/inventory/bindings/edge-devices/{account}/{edge_device}", "putEdgeDeviceBinding", "", "putEdgeDeviceBinding"),
    route!("PUT", "/v1/inventory/bindings/fabric-ports/{account}/{fabric_port}", "putFabricPortBinding", "", "putFabricPortBinding"),
    route!("PUT", "/v1/inventory/collection", "putCollection", "", "putCollection"),
    route!("PUT", "/v1/inventory/credentials/{credential}", "putCredential", "", "putCredential"),
    route!("PUT", "/v1/inventory/devices/{device}", "putDevice", "", "putDevice"),
    route!("PUT", "/v1/inventory/groups/{group}", "putGroup", "", "putGroup"),
    route!("PUT", "/v1/inventory/ignored-devices/{device}", "ignoreDevice", "", "ignoreDevice"),
    route!("PUT", "/v1/inventory/jump-hosts/{jump_host}", "putJumpHost", "", "putJumpHost"),
    route!("PUT", "/v1/inventory/routes/{route}", "putRoute", "", "putRoute"),
    route!("PUT", "/v1/inventory/sites/{site}", "putSite", "", "putSite"),
    route!("PUT", "/v1/suites/{suite}", "putSuite", "", "putSuite"),
];

#[rustfmt::skip]
pub fn operation(name:&str)->Option<Policy> {
    Some(match name {
        "signIn" =>
            rule!([], Caller, Identity, Exchange, None, SignIn, Live),
        "setUp" | "getSetup" =>
            rule!([], Caller, Identity, Exchange, Witness, SignIn, Setup),
        "getMe" | "getEntry" | "getOpenApi" | "capabilities" =>
            rule!([], Caller, Read, Principal, None, Activity, Live),
        "signOut" =>
            rule!([], Caller, Identity, Session, None, Activity, Live),
        "listTokens" =>
            rule!([OWN], Caller, Read, Session, None, Activity, Live),
        "createToken" | "revokeToken" =>
            rule!([OWN], Caller, Identity, Session, Fresh, Activity, Live),
        "mcpMessage" =>
            rule!([MCP], Tool, Read, Principal, None, Activity, Live),
        "listTopologies" | "getTwin" =>
            rule!([Q], Twin, Read, Principal, None, Activity, Live),
        "listClaims" | "listSuites" =>
            rule!([CLAIMS], Catalogue, Read, Principal, None, Activity, Live),
        "getTopology" =>
            rule!([TOPO], Twin, Read, Principal, None, Activity, Live),
        "getCoverage" =>
            rule!([COVER], Twin, Read, Principal, None, Activity, Live),
        "listTables" | "searchTwin" =>
            rule!([TABLES], TableSet, Read, Principal, None, Activity, Live),
        "listDevices" | "diffTable" | "lpmTable" | "queryTable" | "summarizeTable" | "topTable" | "uniqueTable" =>
            rule!([TABLES], Table, Read, Principal, None, Activity, Live),
        "exportTable" =>
            rule!([TABLES, EXPORT], Table, Export, Principal, Transfer, Transfer, Live),
        "getSourceLines" | "listConfigSections" =>
            rule!([SOURCES], Span, Read, Principal, None, Activity, Live),
        "getConfigText" =>
            rule!([CONFIG, SOURCES], Span, Read, Session, Unmask, Activity, Live),
        "getImpact" | "blastRadius" | "sweepLinks" =>
            rule!([WHATIF, Q], Twin, Read, Principal, None, Activity, Live),
        "runClaim" | "diffClaim" | "runSuite" =>
            rule!([CLAIMS, Q], Twin, Read, Principal, None, Activity, Live),
        "runQueryClaim" =>
            rule!([CLAIMS, Q], Reference, Read, Principal, None, Activity, Live),
        "getPathDrawing" =>
            rule!([TOPO, Q], Reference, Read, Principal, None, Activity, Live),
        "getQuery" | "getStep" | "diffQuery" =>
            rule!([Q], Reference, Read, Principal, None, Activity, Live),
        "createQuery" | "runPathQuery" | "runSetQuery" =>
            rule!([Q], Query, Read, Principal, None, Activity, Live),
        "runBatch" =>
            rule!([], Batch, Read, Principal, None, Activity, Live),
        "listDrafts" | "getDraft" =>
            rule!([WHATIF], Draft, Read, Principal, None, Activity, Live),
        "exportDraft" =>
            rule!([WHATIF, EXPORT], Draft, Export, Principal, Transfer, Transfer, Live),
        "listScenarios" | "getScenario" =>
            rule!([WHATIF], Workspace, Read, Principal, None, Activity, Live),
        "exportScenario" =>
            rule!([WHATIF, EXPORT], Workspace, Export, Principal, Transfer, Transfer, Live),
        "deleteSuite" | "putSuite" =>
            rule!([WRITE, WHATIF, CLAIMS], Workspace, Write, Principal, None, Activity, Live),
        "listGithubSources" =>
            rule!([WHATIF], Integration, Read, Principal, None, Activity, Live),
        "syncGithubSource" =>
            rule!([WRITE, WHATIF], Integration, Dispatch, Principal, Grant, Transfer, Live),
        "githubWebhook" =>
            rule!([], Integration, Dispatch, Signed, Grant, Transfer, Live),
        "putGithubSource" | "deleteGithubSource" =>
            rule!([ADMIN, WRITE], Integration, Write, Session, Witness, Activity, Live),
        "collectDevice" | "collectGroup" =>
            rule!([COLLECT], Inventory, Dispatch, Principal, Grant, Transfer, Live),
        "importSites" =>
            rule!([EDIT, COLLECT], Inventory, Dispatch, Principal, Grant, Transfer, Live),
        "replacePin" =>
            rule!([PINS, EDIT], Inventory, Write, Session, Witness, Activity, Live),
        "putCredential" | "deleteCredential" =>
            rule!([EDIT], Inventory, Write, Session, Witness, Activity, Live),
        "getSecretKey" =>
            rule!([ADMIN], Inventory, Read, Session, Fresh, Activity, Live),
        "listSavedQueries" | "getSavedQuery" =>
            rule!([WHATIF, Q], Workspace, Read, Principal, None, Activity, Live),
        "putSavedQuery" | "deleteSavedQuery" =>
            rule!([WRITE, WHATIF, Q], Workspace, Write, Principal, None, Activity, Live),
        "prepareApproval" =>
            rule!([ADMIN], Caller, Read, Session, None, Activity, Live),
        "prepareUnmask" =>
            rule!([CONFIG, SOURCES], Span, Read, Session, None, Activity, Live),
        "deleteGroupMapping" | "deleteSsoProvider" | "deleteTier" | "revokeAnyToken" | "deleteUser" | "createGroupMapping" | "putGroupMapping" | "putAuthSettings" | "putSsoProvider" | "putTier" | "putUser" =>
            rule!([ADMIN], Admin, Identity, Session, Witness, Activity, Live),
        "deleteDraft" | "deleteDraftLayer" | "patchDraft" | "changeDraftLayer" | "createDraft" | "addDraftLayer" | "promoteDraft" | "revertDraft" =>
            rule!([WRITE, WHATIF], Draft, Write, Principal, None, Activity, Live),
        "deleteEdgeDeviceBinding" | "deleteFabricPortBinding" | "deleteDevice" | "deleteGroup" | "stopIgnoringDevice" | "deleteJumpHost" | "deleteRoute" | "deleteSite" | "putEdgeDeviceBinding" | "putFabricPortBinding" | "putCollection" | "putDevice" | "putGroup" | "ignoreDevice" | "putJumpHost" | "putRoute" | "putSite" =>
            rule!([EDIT], Inventory, Write, Principal, None, Activity, Live),
        "deleteScenario" | "deleteLayer" | "patchScenario" | "rebaseScenario" | "changeLayer" | "createScenario" | "importScenario" | "cloneScenario" | "addLayer" | "revertScenario" =>
            rule!([WRITE, WHATIF], Workspace, Write, Principal, None, Activity, Live),
        "listAuthEvents" | "listGroupMappings" | "getAuthSettings" | "listSsoProviders" | "listTiers" | "listAllTokens" | "listUsers" =>
            rule!([ADMIN], Admin, Read, Principal, None, Activity, Live),
        "getInventory" | "listAudit" | "listBindings" | "getCollection" | "listCredentials" | "inventoryDevices" | "getDevice" | "listGroups" | "getGroup" | "listIgnoredDevices" | "listJumpHosts" | "listRoutes" | "listSites" | "listSshPins" | "listVendors" =>
            rule!([INV], Inventory, Read, Principal, None, Activity, Live),
        _=>return None,
    })
}
