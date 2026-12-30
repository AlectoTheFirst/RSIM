//! Site projections for the map and trace.
use super::{
    ApiRoute, InventoryHandle, Problem, Request, Response, allow, from_error, json_out, problem,
    schema,
};
use rsim_inventory::{
    Principal, SCOPE_INVENTORY_READ, SCOPE_TWIN_TABLES,
    site_read::{SiteAssignments, SiteNames},
};

const VERSION: (&str, &str) = ("version", "Inventory version returned by the first request");
pub(crate) const SCOPES: &[&str] = &[SCOPE_INVENTORY_READ, SCOPE_TWIN_TABLES];
pub(crate) const ROUTES: &[ApiRoute] = &[
    ApiRoute {
        method: "get",
        path: "/v1/inventory/site-names",
        id: "siteNames",
        summary: "Find assigned sites by name, display name, country or metro",
        query: &[
            (
                "q",
                "Text at the start of a name, country, country code or metro",
            ),
            (
                "offset",
                "Number of matching names to skip. Each page holds up to 50. Supply version after the first page.",
            ),
            VERSION,
        ],
        body: &[],
        ok: (200, &[schema::<SiteNames>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/site-members",
        id: "siteMembers",
        summary: "Count site members and list them for sites of up to 300 devices",
        query: &[("site", "Exact site name"), VERSION],
        body: &[],
        ok: (200, &[schema::<SiteAssignments>]),
    },
    ApiRoute {
        method: "get",
        path: "/v1/inventory/device-sites",
        id: "deviceSites",
        summary: "Read the site labels of selected devices",
        query: &[
            (
                "device",
                "Inventory device name. Repeat for up to 64 names.",
            ),
            VERSION,
        ],
        body: &[],
        ok: (200, &[schema::<SiteAssignments>]),
    },
];

pub(super) fn route(
    h: &InventoryHandle,
    req: &Request,
    kind: &str,
    user: Option<&Principal>,
) -> Result<Response, Problem> {
    allow(req, &["GET"])?;
    if user.is_some_and(|u| !u.allows_table("devices") || !SCOPES.iter().all(|s| u.has(s))) {
        return Err(problem(
            403,
            "forbidden",
            "Site labels require inventory and device table access.".into(),
        ));
    }
    let invalid = |msg: &str| problem(422, "invalid_query", msg.to_owned());
    let mut version = None;
    let mut offset = None;
    let mut prefix = None;
    let mut site = None;
    let mut names = Vec::new();
    for (key, value) in &req.query {
        match (kind, key.as_str()) {
            (_, "version") if version.is_none() => {
                version = Some(
                    value
                        .parse()
                        .map_err(|_| invalid("Invalid inventory version."))?,
                )
            }
            ("site-names", "q") if prefix.is_none() => prefix = Some(value.as_str()),
            ("site-names", "offset") if offset.is_none() => {
                offset = Some(value.parse().map_err(|_| invalid("Invalid site offset."))?)
            }
            ("site-members", "site") if site.is_none() && !value.is_empty() => {
                site = Some(value.as_str())
            }
            ("device-sites", "device") if names.len() < 64 && !value.is_empty() => {
                names.push(value.clone())
            }
            _ => return Err(invalid("Invalid or repeated site parameter.")),
        }
    }
    match kind {
        "site-names" => {
            let offset = offset.unwrap_or_default();
            if offset > 0 && version.is_none() {
                return Err(invalid("Supply the inventory version for the next page."));
            }
            Ok(json_out(
                &h.run(h.db.site_names(prefix.unwrap_or_default(), offset, version))
                    .map_err(from_error)?,
            ))
        }
        "site-members" => {
            let site = site.ok_or_else(|| invalid("Supply a site name."))?;
            Ok(json_out(
                &h.run(h.db.site_members(site, version))
                    .map_err(from_error)?,
            ))
        }
        _ if names.is_empty() => Err(invalid("Supply at least one device name.")),
        _ => Ok(json_out(
            &h.run(h.db.device_sites(&names, version))
                .map_err(from_error)?,
        )),
    }
}
