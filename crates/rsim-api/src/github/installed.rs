//! Installed source configuration, read-only imports and signed callbacks.
//! A Git worker sees just its approved endpoint. A webhook verifier sees
//! only the repository, branch and its own independent signing secret.
use super::{
    GITHUB_API, Github, GithubSource, GithubSourcePut, Reading, api_base, check_ca, check_secret,
    is_branch, is_folder, is_repo, is_scenario_name, signature_ok, source_out,
};
use rsim_contract::{
    registry::policy::Call,
    scenario::{ScenarioMeta, ScenarioOrigin},
};
use rsim_inventory::{
    installation::{
        Collection, Document, Imported, IntegrationWorker, QueryPermit, SourceUpdate, SyncJob,
        WorkspaceKey,
    },
    scoped::Recipients,
    security::Fault,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

type Result<T> = std::result::Result<T, Fault>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Git {
    source: GithubSource,
    base: String,
    token: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Hook {
    repo: String,
    branch: String,
    pulls: bool,
    secret: String,
}
impl Drop for Git {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}
impl Drop for Hook {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

fn invalid<T>(_: T) -> Fault {
    Fault::Forbidden
}
fn encode(v: &impl Serialize) -> Result<Zeroizing<Vec<u8>>> {
    let result = Zeroizing::new(serde_json::to_vec(v).map_err(invalid)?);
    if result.len() > 65504 {
        return Err(Fault::Oversize);
    }
    Ok(result)
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub(crate) fn opaque<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2
        || !text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Fault::Forbidden);
    }
    let mut result = [0; N];
    for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        result[i] =
            u8::from_str_radix(std::str::from_utf8(pair).map_err(invalid)?, 16).map_err(invalid)?;
    }
    Ok(result)
}
pub(crate) fn request_id(call: &Call) -> Result<[u8; 16]> {
    opaque(
        call.arguments
            .get("idempotency_key")
            .and_then(Value::as_str)
            .ok_or(Fault::Forbidden)?,
    )
}

fn update(
    key: &WorkspaceKey,
    name: &str,
    mut put: GithubSourcePut,
    base: &str,
) -> Result<SourceUpdate> {
    let mut git = Git {
        source: GithubSource {
            slug: name.into(),
            repo: put.repo,
            branch: put.branch.unwrap_or_else(|| "main".into()),
            scenarios_path: put.scenarios_path.unwrap_or_else(|| "scenarios".into()),
            suites_path: put.suites_path.unwrap_or_else(|| "suites".into()),
            include_prs: put.include_prs.unwrap_or(true),
            api_base: put.api_base.unwrap_or_else(|| GITHUB_API.into()),
            ca_pem: put.ca_pem,
            poll_seconds: put.poll_seconds.unwrap_or(300),
            has_token: put.token.is_some(),
            has_webhook_secret: put.webhook_secret.is_some(),
            etag: None,
            last_synced_at: None,
            last_sha: None,
            last_error: None,
        },
        base: base.into(),
        token: put.token.take(),
    };
    let hook = put.webhook_secret.take().map(|secret| Hook {
        repo: git.source.repo.clone(),
        branch: git.source.branch.clone(),
        pulls: git.source.include_prs,
        secret,
    });
    let config = &mut git.source;
    if !is_scenario_name(name)
        || !is_repo(&config.repo)
        || !is_branch(&config.branch)
        || !is_folder(&config.scenarios_path)
        || !is_folder(&config.suites_path)
        || !(config.poll_seconds == 0 || (30..=86400).contains(&config.poll_seconds))
        || base.is_empty()
    {
        return Err(Fault::Forbidden);
    }
    config.api_base = api_base(&config.api_base, false).map_err(invalid)?;
    if let Some(pem) = &config.ca_pem {
        check_ca(pem).map_err(invalid)?
    }
    if let Some(token) = &git.token {
        if token.is_empty() {
            return Err(Fault::Forbidden);
        }
        check_secret("token", token).map_err(invalid)?;
    }
    if let Some(h) = &hook {
        if h.secret.len() < 32 || git.token.as_ref() == Some(&h.secret) {
            return Err(Fault::Forbidden);
        }
        check_secret("callback", &h.secret).map_err(invalid)?;
    }
    let target = key.integration_target(&encode(&(config.clone(), base))?);
    Ok(SourceUpdate {
        document: Document {
            name: name.to_string(),
            data: json!({"config":config,"target":hex(&target),"base":base}),
        },
        target,
        interval: config.poll_seconds,
        git: encode(&git)?,
        hook: hook.as_ref().map(encode).transpose()?,
    })
}

pub(crate) async fn execute(
    permit: &QueryPermit,
    key: &WorkspaceKey,
    recipients: &Recipients,
    mut call: Call,
    base: Option<&str>,
) -> Result<Value> {
    let name = call
        .arguments
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let list = call.operation == "listGithubSources";
    if !list && !is_scenario_name(&name) {
        return Err(Fault::Forbidden);
    }
    let wanted = [name.clone()];
    let rows = permit
        .workspace(
            key,
            Collection::GitSource,
            (!list).then_some(wanted.as_slice()),
        )
        .await?;
    if list {
        let mut sources = vec![];
        for row in rows.values() {
            let full = permit.identity().has("rsim.admin") && row.owner() == permit.subject();
            let config: GithubSource =
                serde_json::from_value(row.document.data["config"].clone()).map_err(invalid)?;
            let mut item = serde_json::to_value(source_out(config, full)).map_err(invalid)?;
            item["revision"] = row.revision().into();
            if full {
                item["object"] = hex(&row.object()).into();
                item["target"] = row.document.data["target"].clone();
                item["base"] = row.document.data["base"].clone();
            }
            sources.push(item);
        }
        return Ok(json!({"sources":sources}));
    }
    let old = rows.get(&name);
    let revision = call
        .arguments
        .get("revision")
        .and_then(Value::as_i64)
        .ok_or(Fault::Forbidden)?;
    if revision != old.map_or(0, |r| r.revision()) {
        return Err(Fault::Forbidden);
    }
    if call.operation == "syncGithubSource" {
        let row = old.ok_or(Fault::PrivateMiss)?;
        let target = opaque(
            row.document.data["target"]
                .as_str()
                .ok_or(Fault::Integrity)?,
        )?;
        let job = permit
            .enqueue(
                key,
                request_id(&call)?,
                revision,
                Some((row, target)),
                &call,
            )
            .await?;
        return Ok(json!({"job":hex(&job),"queued":true}));
    }
    let spec = match call.operation.as_str() {
        "putGithubSource" => Some(update(
            key,
            &name,
            serde_json::from_value(call.arguments.remove("value").ok_or(Fault::Forbidden)?)
                .map_err(invalid)?,
            base.ok_or(Fault::Forbidden)?,
        )?),
        "deleteGithubSource" => None,
        _ => return Err(Fault::Forbidden),
    };
    let target = spec.as_ref().map(|v| hex(&v.target));
    let (id, revision) = permit.configure_source(key, recipients, old, spec).await?;
    Ok(json!({"object":hex(&id),"revision":revision,"target":target,"enabled":false}))
}

fn verified(hook: &Hook, body: &[u8], signature: &str) -> bool {
    if !signature_ok(&hook.secret, body, Some(signature)) {
        return false;
    }
    let Ok(data) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    if data["repository"]["full_name"] != hook.repo {
        return false;
    }
    if let Some(pr) = data.get("pull_request") {
        return hook.pulls
            && pr["base"]["repo"]["full_name"] == hook.repo
            && pr["base"]["ref"] == hook.branch
            && matches!(
                data["action"].as_str(),
                Some("opened" | "reopened" | "synchronize" | "closed")
            );
    }
    data["ref"] == format!("refs/heads/{}", hook.branch)
        && data["after"].as_str().is_some_and(super::is_sha)
}

pub async fn callback(
    worker: &IntegrationWorker<'_>,
    handle: &str,
    body: &[u8],
    signature: &str,
) -> Result<bool> {
    let delivery = worker.delivery(opaque(handle)?, body).await?;
    let valid = serde_json::from_slice::<Hook>(delivery.configuration())
        .is_ok_and(|h| verified(&h, body, signature));
    delivery.finish(valid).await
}

fn batch(git: &Git, previous: Option<Imported>, reading: Reading) -> Result<Imported> {
    if !reading.errors.is_empty() {
        return Err(Fault::Integrity);
    }
    let branch = reading.branch.ok_or(Fault::Integrity)?;
    let scenarios = branch.scenarios.ok_or(Fault::Integrity)?;
    let suites = branch.suites.ok_or(Fault::Integrity)?;
    if scenarios.failed || suites.failed || !super::is_sha(&branch.sha) {
        return Err(Fault::Integrity);
    }
    let mut old = BTreeMap::new();
    if let Some(batch) = previous {
        for doc in batch.scenarios {
            let file: super::File =
                serde_json::from_value(doc.data["file"].clone()).map_err(invalid)?;
            if doc.name != file.name || old.insert(doc.name, file).is_some() {
                return Err(Fault::Integrity);
            }
        }
    }
    let mut result = Imported {
        scenarios: vec![],
        suites: vec![],
    };
    let mut seen = BTreeSet::new();
    let mut add = |file: super::Fetched, pull: Option<&super::Pull>| -> Result<()> {
        let (name, origin, author, reference, sha, number, url) = match pull {
            None => (
                file.stem.clone(),
                ScenarioOrigin::GithubBranch,
                &branch.author,
                &git.source.branch,
                &branch.sha,
                None,
                None,
            ),
            Some(p) => (
                super::pr_name(&file.stem, p.number).ok_or(Fault::Forbidden)?,
                ScenarioOrigin::GithubPr,
                &p.author,
                &p.head_ref,
                &p.head_sha,
                Some(u32::try_from(p.number).map_err(invalid)?),
                Some(p.url.clone()),
            ),
        };
        if !seen.insert(name.clone())
            || seen.len() > super::MAX_SCENARIO_FILES
            || !super::is_sha(sha)
        {
            return Err(Fault::Integrity);
        }
        let mut spec =
            super::parse_scenario(&file.text.map_err(invalid)?, &file.stem).map_err(invalid)?;
        spec.name = name.clone();
        let f = match old.remove(&name) {
            Some(mut f) => {
                f.sync_spec(&spec, &git.base, author, "sync")
                    .map_err(invalid)?;
                f
            }
            None => super::File::from_spec(&spec, &git.base, author).map_err(invalid)?,
        };
        f.check().map_err(invalid)?;
        let meta = ScenarioMeta {
            origin,
            updated_at: None,
            source_slug: Some(git.source.slug.clone()),
            source_ref: Some(reference.to_string()),
            source_sha: Some(sha.to_string()),
            pr_number: number,
            pr_url: url,
            sync_error: None,
        };
        result.scenarios.push(Document {
            name,
            data: json!({"file":f,"meta":meta}),
        });
        Ok(())
    };
    for file in scenarios.files {
        add(file, None)?
    }
    if git.source.include_prs {
        let pulls = reading.pulls.ok_or(Fault::Integrity)?;
        if !pulls.complete {
            return Err(Fault::Integrity);
        }
        for mut pull in pulls.pulls {
            for file in pull.files.take().ok_or(Fault::Integrity)? {
                add(file, Some(&pull))?
            }
        }
    }
    for file in suites.files {
        let suite =
            rsim_cli::suites::parse(&file.text.map_err(invalid)?, &file.path).map_err(invalid)?;
        if suite.name != file.stem {
            return Err(Fault::Integrity);
        }
        result.suites.push(Document {
            name: file.stem,
            data: serde_json::to_value(suite).map_err(invalid)?,
        });
    }
    Ok(result)
}

async fn fetch(job: &SyncJob<'_>) -> Result<Imported> {
    let mut git: Git = serde_json::from_slice(job.configuration()).map_err(invalid)?;
    let source = &git.source;
    let host = Url::parse(&api_base(&source.api_base, false).map_err(invalid)?)
        .map_err(invalid)?
        .host_str()
        .ok_or(Fault::Forbidden)?
        .to_string();
    let gh = Github {
        base: &source.api_base,
        host,
        repo: &source.repo,
        token: git.token.take(),
        ca_pem: source.ca_pem.as_deref(),
        test: false,
        job: Some(job),
    };
    let reading = super::read(&gh, source, &BTreeMap::new()).await;
    job.check().await?;
    batch(&git, job.previous()?, reading)
}

/// No partial import, automatic replay or forwarding of an upstream error.
pub async fn sync_once(worker: &IntegrationWorker<'_>) -> Result<bool> {
    let Some(job) = worker.claim().await? else {
        return Ok(false);
    };
    let read = tokio::select! {
        result=fetch(&job)=>result,
        _=job.cancelled()=>return Err(Fault::Authority),
    };
    job.finish(read.as_ref().ok()).await?;
    read.map(|_| true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_signed_event_for_the_approved_branch_can_schedule_work() {
        use aws_lc_rs::hmac;
        let hook = Hook {
            repo: "org/project".into(),
            branch: "main".into(),
            pulls: false,
            secret: "synthetic-secret".repeat(3),
        };
        let body=br#"{"repository":{"full_name":"org/project"},"ref":"refs/heads/main","after":"0123456789abcdef"}"#;
        let signature = format!(
            "sha256={}",
            hex(hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, hook.secret.as_bytes()),
                body
            )
            .as_ref())
        );
        assert!(verified(&hook, body, &signature));
        assert!(!verified(&hook, body, ""));
        assert!(!verified(&hook, &body[..body.len() - 1], &signature));
        let mut other = hook;
        other.branch = "private".into();
        assert!(!verified(&other, body, &signature));
        other.branch = "main".into();
        other.repo = "other/project".into();
        assert!(!verified(&other, body, &signature));
    }
}
