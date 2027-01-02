//! A query POST resolves the store alias. Validate the resource before
//! constructing any further requests, including a claim's query.

use rsim_contract::qid;
use rsim_contract::twin::{ScenarioRef, TwinJson, snapshot_second};
use serde_json::{Map, Value};

use super::Stage;
use crate::app::{App, Screen, Want};
use crate::claim::ClaimStage;
use crate::diff::DiffOf;
use crate::topology::{Piece, Source};

/// Accept exactly the root-relative URL the server would construct for
/// this POST. The authority is always the configured transport's. Only
/// the snapshot of an unresolved store alias can vary.
fn reference(
    value: &Value,
    requested: &str,
    layers: &[String],
    body: &Map<String, Value>,
) -> Option<(String, String)> {
    if value["kind"] != "query_ref" {
        return None;
    }
    let href = value["href"].as_str()?;
    let (twin, _) = href.strip_prefix("/v1/twins/")?.split_once('/')?;
    if requested == "store" {
        snapshot_second(twin)?;
    } else if twin != requested
        || (TwinJson::parse(twin).is_err() && ScenarioRef::parse(twin).is_none())
    {
        return None;
    }
    if !layers.is_empty() {
        snapshot_second(twin)?;
    }
    let mut args = body.clone();
    args.remove("topology");
    args.remove("form");
    let id = qid::of(&Value::Object(args).to_string());
    if value["qid"].as_str()? != id {
        return None;
    }
    let mut expected = format!("/v1/twins/{twin}/queries/{id}");
    for (i, link) in layers.iter().enumerate() {
        expected.push_str(if i == 0 { "?down=" } else { "&down=" });
        expected.push_str(&qid::percent_encode(link));
    }
    (href == expected).then(|| (twin.to_owned(), id))
}

impl App {
    /// Called only for a current generation. A different outstanding
    /// request cannot change a held snapshot or an explicit user pin.
    pub(crate) fn bind_query_reference(&mut self, want: &Want, value: &Value) -> Option<()> {
        let body = match want {
            Want::Query {
                stage: Stage::Post, ..
            } => &self.query.as_ref()?.body,
            Want::Claim {
                stage: ClaimStage::Post,
                ..
            } => &self.claim.as_ref()?.query.as_ref()?.0,
            _ => return Some(()),
        };
        let (twin, id) = reference(value, self.pinned.as_deref()?, &self.layers, body)?;
        if matches!(want, Want::Query { .. }) {
            let view = self.query.as_mut()?;
            view.requested_twin.clone_from(&twin);
            view.qid = Some(id);
        } else {
            self.claim.as_mut()?.qid = Some(id);
        }
        if self.pinned.as_deref() == Some("store") {
            self.newer = self.twins.as_ref().and_then(|list| list.newer_than(&twin));
            self.pinned = Some(twin);
        }
        Some(())
    }

    /// Retiring a query or any resource used to explain it must not
    /// silently re-run the query on another observation.
    pub(crate) fn query_resource(&self, want: &Want) -> bool {
        let screen = match want {
            Want::Query { .. } => Screen::Query,
            Want::Claim { .. } => Screen::Claim,
            Want::Diff { .. } => Screen::Diff,
            Want::Topology { .. } => Screen::Topology,
            _ => return false,
        };
        self.query_view(screen)
    }

    /// A delayed refresh requested by a different view cannot repin a
    /// trace that the user has since opened.
    pub(crate) fn query_view(&self, screen: Screen) -> bool {
        match screen {
            Screen::Query => self.query.is_some(),
            Screen::Claim => self.claim.as_ref().is_some_and(|c| c.query.is_some()),
            Screen::Diff => self
                .diff
                .as_ref()
                .is_some_and(|d| matches!(d.of, DiffOf::Query { .. })),
            Screen::Topology => self
                .topology
                .as_ref()
                .is_some_and(|v| v.source == Source::Query),
            _ => false,
        }
    }

    /// Only the query and its scenario-aware resources include the
    /// ordered down layers. Physical maps and source files use the base.
    pub(crate) fn query_answer_matches(&self, want: &Want, value: &Value) -> bool {
        if matches!(
            want,
            Want::Query {
                stage: Stage::Post,
                ..
            } | Want::Claim {
                stage: ClaimStage::Post,
                ..
            }
        ) {
            return true;
        }
        let Some(pin) = self.pinned.as_deref() else {
            return false;
        };
        let layered = !matches!(
            want,
            Want::Topology {
                piece: Piece::Around | Piece::Twin | Piece::Hosts | Piece::Guests,
                ..
            }
        );
        let layers = if layered { self.layers.as_slice() } else { &[] };
        let Ok(answer) = serde_json::from_value::<TwinJson>(value["twin"].clone()) else {
            return false;
        };
        let pin = if let Want::Claim {
            stage: ClaimStage::Run,
            ..
        } = want
        {
            let Some(claim) = &self.claim else {
                return false;
            };
            let scope = if claim.qid.is_some() {
                "query"
            } else if claim.params.iter().any(|(name, _)| name == "device") {
                "devices"
            } else {
                "twin"
            };
            if value["claim"] != claim.claim || value["scope"] != scope {
                return false;
            }
            if pin == "store" && snapshot_second(&answer.base).is_some() {
                answer.base.as_str()
            } else {
                pin
            }
        } else {
            pin
        };
        if !matches_twin(&answer, pin, layers) {
            return false;
        }
        if let Some(drawing) = value.get("drawing")
            && drawing.get("twin") != value.get("twin")
        {
            return false;
        }
        if let Want::Diff { .. } = want
            && let Some(diff) = &self.diff
            && let DiffOf::Query { qid, .. } = &diff.of
        {
            return value["qid"].as_str() == Some(qid.as_str())
                && value["against"]["id"].as_str() == Some(diff.against.as_str());
        }
        true
    }
}

fn matches_twin(answer: &TwinJson, pin: &str, layers: &[String]) -> bool {
    if layers.is_empty() {
        return answer.id == pin
            && match ScenarioRef::parse(pin) {
                Some(named) => answer.base == named.base,
                None => answer.base == pin && answer.layers.is_empty(),
            };
    }
    let Some(second) = snapshot_second(pin) else {
        return false;
    };
    if answer.base != pin || answer.layers.len() != layers.len() {
        return false;
    }
    let expected = TwinJson::scenario(second * 1000, answer.layers.clone());
    answer.id == expected.id
        && answer.layers.iter().zip(layers).all(|(text, link)| {
            text.strip_prefix("link-down ").is_some_and(|target| {
                target == link
                    || endpoints(target)
                        .zip(endpoints(link))
                        .is_some_and(|(a, b)| a == b)
            })
        })
}

/// The layer text can add JSON quotes around an interface containing a
/// colon or comma. Compare endpoint names in that case, preserving order.
fn endpoints(text: &str) -> Option<(String, String)> {
    let name = |field: &str| {
        if field.starts_with('"') {
            serde_json::from_str::<String>(field).ok()
        } else {
            Some(field.to_owned())
        }
    };
    if text.starts_with('"') {
        let mut names = serde_json::Deserializer::from_str(text).into_iter::<String>();
        let device = names.next()?.ok()?;
        let port = text.get(names.byte_offset()..)?.strip_prefix(':')?;
        return Some((device, name(port)?));
    }
    let (device, port) = text.split_once(':')?;
    Some((name(device)?, name(port)?))
}
