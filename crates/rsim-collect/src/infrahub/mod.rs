//! The Infrahub source. One device is one branch of one Infrahub instance,
//! with the URL of the instance as its address and an API token, sent as
//! `X-INFRAHUB-KEY`, as its credential.
//!
//! A read takes the schema of the branch (`GET /api/schema?branch=<branch>`),
//! selects the profile of the setting `schema_profile`, and reads each
//! target of the profile with paged GraphQL queries (`POST /graphql/<branch>`,
//! the variables `offset` and `limit`, and the answer field `count`). It
//! sends only queries, never a mutation. The nodes become the 5 sections of
//! [`SECTIONS`]. A schema that does not match the profile, a GraphQL error,
//! a page that ends before `count`, a `count` that changes between pages and
//! each transport error fail all 5 sections, so the device keeps its last
//! snapshot.

pub mod normalize;
pub mod profile;
pub mod query;
pub mod schema;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsim_store::{Class, Format};
use serde_json::Value;
use tokio::time::Instant;

use crate::redact::redact;
use crate::{
    BoxFuture, Device, HttpReply, Https, RawSection, SectionSpec, Source, Timeouts, TransportError,
    Vendor,
};

/// The path of the schema of a branch.
pub const SCHEMA_PATH: &str = "/api/schema";
/// The POST paths of the source: the GraphQL endpoint of a branch.
pub const READ_PATHS: &[&str] = &["/graphql/{branch}"];
/// The sections of a branch, in order.
pub const SECTIONS: [&str; 5] = ["meta", "locations", "devices", "patch_panels", "cables"];
/// The nodes of one page with no setting.
pub const DEFAULT_PAGE_SIZE: u32 = 200;
/// The largest number of nodes of one page.
pub const MAX_PAGE_SIZE: u32 = 1000;
/// The largest number of pages of one target.
pub const MAX_PAGES: u64 = 10_000;

/// The settings of the device of a branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub branch: String,
    /// `auto`, the name of a built-in profile, or a JSON profile.
    pub schema_profile: String,
    /// The nodes of one page, from 1 to [`MAX_PAGE_SIZE`].
    pub page_size: u32,
    /// The `shortname` or the `name` of the one site to read.
    pub facility_filter: Option<String>,
}

impl Default for Instance {
    fn default() -> Instance {
        Instance {
            branch: "main".into(),
            schema_profile: profile::AUTO.into(),
            page_size: DEFAULT_PAGE_SIZE,
            facility_filter: None,
        }
    }
}

/// A path segment with each byte that is not unreserved as a percent
/// escape.
pub fn segment(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The path of the schema of a branch.
pub fn schema_path(branch: &str) -> String {
    format!("{SCHEMA_PATH}?branch={}", segment(branch))
}

/// The GraphQL path of a branch.
pub fn graphql_path(branch: &str) -> String {
    format!("/graphql/{}", segment(branch))
}

fn spec(name: &'static str, command: String) -> SectionSpec {
    SectionSpec {
        name,
        command,
        class: Class::Configuration,
        format: Format::Json,
        volatile: &[],
        extracts: &[],
        keep: &[],
        optional: false,
    }
}

/// The sections of a branch, in order.
pub fn sections(branch: &str) -> Vec<SectionSpec> {
    SECTIONS
        .iter()
        .map(|name| {
            let command = if *name == "meta" {
                format!("GET {}", schema_path(branch))
            } else {
                format!("POST {}", graphql_path(branch))
            };
            spec(name, command)
        })
        .collect()
}

fn command(text: String) -> TransportError {
    TransportError::Command(text)
}

/// The JSON of an answer.
fn json(what: &str, body: &[u8]) -> Result<Value, TransportError> {
    serde_json::from_slice(body)
        .map_err(|e| command(format!("{what}: the answer is not JSON: {e}")))
}

/// The error of an HTTP status.
fn status_error(what: &str, status: u16, text: &str) -> TransportError {
    if status == 401 || status == 403 {
        command(format!("{what}: not authorized: HTTP {status}"))
    } else {
        command(format!("{what}: HTTP {status}: {}", text.trim()))
    }
}

/// The schema of a branch and the plan of the profile of the setting.
pub fn plan(schema: &Value, schema_profile: &str, branch: &str) -> Result<query::Plan, String> {
    let index = schema::Index::parse(schema)?;
    let profile = profile::select(schema_profile, &index, branch)?;
    Ok(query::plan(&index, &profile))
}

/// The Infrahub source.
pub struct InfrahubSource {
    https: Arc<dyn Https>,
    instances: BTreeMap<String, Instance>,
}

impl InfrahubSource {
    pub fn new(https: Arc<dyn Https>) -> InfrahubSource {
        InfrahubSource {
            https,
            instances: BTreeMap::new(),
        }
    }

    /// Sets the settings of a device. A device with no settings takes
    /// [`Instance::default`].
    pub fn with_instance(mut self, device: &str, instance: Instance) -> InfrahubSource {
        self.instances.insert(device.to_string(), instance);
        self
    }

    fn instance(&self, device: &Device) -> Instance {
        self.instances.get(&device.id).cloned().unwrap_or_default()
    }

    /// The nodes of all pages of one target.
    async fn pages(
        &self,
        device: &Device,
        path: &str,
        target: &query::Target,
        limit: u32,
    ) -> Result<Vec<Value>, TransportError> {
        if !query::read_only(&target.query) {
            return Err(command(format!(
                "the query of {} is not a read",
                target.root
            )));
        }
        let what = format!("the read of {}", target.root);
        let mut out: Vec<Value> = Vec::new();
        let mut total: Option<u64> = None;
        for _ in 0..MAX_PAGES {
            let body = query::page_body(&target.query, out.len() as u64, limit);
            let answer = match self
                .https
                .post_read(device, READ_PATHS, path, &body)
                .await?
            {
                HttpReply::Body(b) => json(&what, &b)?,
                HttpReply::Status { status, text } => {
                    return Err(status_error(&what, status, &text));
                }
            };
            if let Some(errors) = answer.get("errors").and_then(Value::as_array)
                && !errors.is_empty()
            {
                let first = errors[0]
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("no message");
                return Err(command(format!(
                    "{what}: GraphQL error: {}",
                    crate::error_text(first.as_bytes())
                )));
            }
            let page = answer
                .get("data")
                .and_then(|d| d.get(&target.root))
                .ok_or_else(|| command(format!("{what}: the answer has no data")))?;
            let count = page
                .get("count")
                .and_then(Value::as_u64)
                .ok_or_else(|| command(format!("{what}: the answer has no count")))?;
            match total {
                Some(t) if t != count => {
                    return Err(command(format!(
                        "{what}: the count changed from {t} to {count} between 2 pages"
                    )));
                }
                _ => total = Some(count),
            }
            let edges = page
                .get("edges")
                .and_then(Value::as_array)
                .ok_or_else(|| command(format!("{what}: the answer has no edges")))?;
            let n = edges.len();
            for e in edges {
                match e.get("node") {
                    Some(node @ Value::Object(_)) => out.push(node.clone()),
                    _ => return Err(command(format!("{what}: an edge has no node"))),
                }
            }
            let got = out.len() as u64;
            if got > count {
                return Err(command(format!(
                    "{what}: the pages gave {got} nodes for the count {count}"
                )));
            }
            if got == count {
                return Ok(out);
            }
            if n < limit as usize {
                return Err(command(format!(
                    "{what}: the pages ended at {got} of {count} nodes"
                )));
            }
        }
        Err(command(format!("{what}: more than {MAX_PAGES} pages")))
    }

    /// The bytes of each section of one read.
    async fn read(
        &self,
        device: &Device,
        instance: &Instance,
    ) -> Result<BTreeMap<&'static str, Vec<u8>>, TransportError> {
        let limit = instance.page_size.clamp(1, MAX_PAGE_SIZE);
        let path = schema_path(&instance.branch);
        let schema = match self.https.get_status(device, &path).await? {
            HttpReply::Body(b) => json("the schema", &b)?,
            HttpReply::Status { status, text } => {
                return Err(status_error("the schema", status, &text));
            }
        };
        let plan = plan(&schema, &instance.schema_profile, &instance.branch).map_err(command)?;
        let graphql = graphql_path(&instance.branch);
        let mut nodes = normalize::Nodes::new();
        for target in &plan.targets {
            nodes.insert(
                target.name,
                self.pages(device, &graphql, target, limit).await?,
            );
        }
        let sections = normalize::normalize(
            &plan,
            &instance.branch,
            &nodes,
            instance.facility_filter.as_deref(),
        )
        .map_err(command)?;
        sections
            .into_iter()
            .map(|(name, mut v)| {
                redact(&mut v);
                serde_json::to_vec(&v)
                    .map(|b| (name, b))
                    .map_err(|e| command(e.to_string()))
            })
            .collect()
    }
}

impl Source for InfrahubSource {
    fn vendor(&self) -> Vendor {
        Vendor::Infrahub
    }

    fn sections(&self, device: &Device) -> Vec<SectionSpec> {
        sections(&self.instance(device).branch)
    }

    /// Reads all sections in the time of one section, or until the deadline
    /// of the device. A failure fails each section with the same error.
    fn fetch<'a>(
        &'a self,
        device: &'a Device,
        timeouts: Timeouts,
    ) -> BoxFuture<'a, Vec<RawSection>> {
        Box::pin(async move {
            let instance = self.instance(device);
            let specs = sections(&instance.branch);
            let mut end = Instant::now() + timeouts.section;
            if let Some(d) = timeouts.deadline {
                end = end.min(d);
            }
            let result = tokio::time::timeout_at(end, self.read(device, &instance))
                .await
                .unwrap_or(Err(TransportError::Timeout));
            specs
                .into_iter()
                .map(|spec| {
                    let result = match &result {
                        Ok(map) => map
                            .get(spec.name)
                            .cloned()
                            .ok_or_else(|| command(format!("no section {}", spec.name))),
                        Err(e) => Err(e.clone()),
                    };
                    RawSection { spec, result }
                })
                .collect()
        })
    }
}
