//! Prepare the response while the store can still refuse a layer change.
use super::*;
use crate::service::Buffer;
use rsim_contract::scenario::{BaseState, LayerReceipt, ScenarioMeta};

#[derive(Clone, Copy)]
pub enum LayerMutation<'a> {
    Add(&'a LayerIn),
    Edit {
        layer: usize,
        etag: &'a str,
        /// Deletion when absent.
        change: Option<&'a LayerChange>,
    },
}

impl LayerMutation<'_> {
    // Keep the persisted request identity independent of the requested answer.
    pub(super) fn hash(self) -> String {
        match self {
            Self::Add(body) => request_hash("addLayer", body),
            Self::Edit {
                layer,
                etag,
                change,
            } => {
                let operation = if change.is_some() {
                    "changeLayer"
                } else {
                    "deleteLayer"
                };
                request_hash(operation, &(layer, etag, change))
            }
        }
    }

    pub(super) fn apply(self, file: &mut File, author: &str) -> Result<(), QueryError> {
        match self {
            Self::Add(body) => file.add_layer(author, body),
            Self::Edit {
                layer,
                etag,
                change: Some(body),
            } => file.change_layer(author, layer, etag, body),
            Self::Edit {
                layer,
                etag,
                change: None,
            } => file.delete_layer(author, layer, etag),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LayerReply {
    Full,
    Receipt,
    /// Only confirm a previous write. Never apply the operation to a new scenario
    /// that happens to have the same name.
    Lookup,
}

pub struct LayerRequest<'a> {
    pub name: &'a str,
    pub key: Option<&'a str>,
    pub mutation: LayerMutation<'a>,
    pub reply: LayerReply,
}

pub struct LayerResponse {
    pub bytes: Vec<u8>,
    /// The original layer count supplies the Location of an add, even on replay.
    pub layers: usize,
    pub twin: Option<Loaded>,
}

fn encode(value: &impl serde::Serialize, limit: usize) -> Result<Vec<u8>, QueryError> {
    let mut buffer = Buffer::new(limit);
    serde_json::to_writer(&mut buffer, value).map_err(|e| {
        if buffer.exceeded {
            QueryError::new(
                ErrorCode::ResourceLimit,
                "the layer response exceeds the byte limit",
            )
        } else {
            QueryError::new(ErrorCode::Internal, e.to_string())
        }
    })?;
    Ok(buffer.into_bytes())
}

/// ScenarioOut ends in flattened ScenarioMeta. Keep the serialized history
/// and replace just that suffix when the database returns its commit time.
fn metadata_offset(bytes: &[u8], meta: &ScenarioMeta) -> Result<usize, QueryError> {
    let object = serde_json::to_vec(meta).expect("scenario metadata serializes");
    bytes
        .strip_suffix(&object[1..])
        .map(<[u8]>::len)
        .ok_or_else(|| QueryError::new(ErrorCode::Internal, "missing scenario metadata suffix"))
}

impl Scenarios {
    /// Size the JSON and its transport envelope before an unkeyed write.
    /// Keyed calls can recover the committed revision even if delivery fails.
    pub fn layer_json(
        &self,
        bases: &dyn Bases,
        author: &str,
        request: LayerRequest<'_>,
        limit: usize,
        base_state: impl Fn(&str) -> Option<BaseState>,
        preflight: impl Fn(&str) -> Result<(), QueryError>,
    ) -> Result<LayerResponse, QueryError> {
        let LayerRequest {
            name,
            key,
            mutation,
            reply,
        } = request;
        if reply == LayerReply::Lookup && key.is_none() {
            return Err(invalid("receipt_for requires the original Idempotency-Key"));
        }
        let hash = mutation.hash();
        let mut prepared = None;
        let meta = self.store.publish_revision(
            name,
            name,
            author,
            Select {
                key,
                history: reply == LayerReply::Full,
                receipt: reply != LayerReply::Full,
                ..Select::default()
            },
            &mut |mut view| {
                Self::check_origin(name, view.meta.origin)?;
                let file = &mut view.file;
                // An edit's own success makes its original ETag stale.
                let replay = file.replay(key, &hash)?;
                let index = if let Some(index) = replay {
                    index
                } else {
                    if reply == LayerReply::Lookup {
                        return Err(QueryError::new(
                            ErrorCode::LayerConflict,
                            "no matching layer save is recorded for this scenario",
                        ));
                    }
                    mutation.apply(file, author)?;
                    file.head()
                };

                let (encoded, mut twin) = match reply {
                    LayerReply::Full => {
                        let Written { mut out, twin } = if replay.is_some() {
                            replayed(file, index, bases)?
                        } else {
                            let (out, twin) = built(file, index, bases)?;
                            Written { out, twin }
                        };
                        view.complete(&mut out)?;
                        self.qualify_output(&mut out);
                        out.base_state = base_state(&out.base);
                        out.meta = view.meta.clone();
                        (encode(&out, limit), twin)
                    }
                    LayerReply::Receipt | LayerReply::Lookup => {
                        let twin = if replay.is_none() {
                            validated(file, index, bases)?.1
                        } else {
                            None
                        };
                        let receipt = LayerReceipt {
                            rsim_json: rsim_contract::json::VERSION,
                            kind: "layer_receipt".into(),
                            scenario: file.name.clone(),
                            revision: format!(
                                "r{}",
                                if replay.is_some() {
                                    view.number
                                } else {
                                    view.total + 1
                                }
                            ),
                        };
                        (encode(&receipt, limit), twin)
                    }
                };
                let meta = &view.meta;
                let file = &mut view.file;
                match &encoded {
                    Ok(bytes) if key.is_none() => {
                        preflight(std::str::from_utf8(bytes).expect("JSON is UTF-8"))?;
                    }
                    Err(e) if key.is_none() || e.code != ErrorCode::ResourceLimit => {
                        return Err(e.clone());
                    }
                    _ => {}
                }
                let suffix = match &encoded {
                    Ok(bytes) if reply == LayerReply::Full && meta.updated_at.is_some() => {
                        Some(metadata_offset(bytes, meta)?)
                    }
                    _ => None,
                };
                if let Some(t) = &mut twin {
                    self.qualify(name, &mut t.identity.id);
                }
                let layers = if replay.is_some() {
                    view.slots
                } else {
                    file.revisions[index].layers.len()
                };
                prepared = Some((encoded, suffix, layers, twin));
                if replay.is_some() {
                    return Ok(None);
                }
                file.remember(key, &hash);
                file.check().map_err(invalid)?;
                Ok(Some(view.file))
            },
        )?;
        let (encoded, suffix, layers, twin) = prepared
            .ok_or_else(|| QueryError::new(ErrorCode::Internal, "the layer change did not run"))?;
        let mut bytes = encoded?;
        if let Some(offset) = suffix {
            // The store checked the encoded size before committing.
            let object = serde_json::to_vec(&meta).expect("scenario metadata serializes");
            bytes.truncate(offset);
            bytes.extend_from_slice(&object[1..]);
        }
        Ok(LayerResponse {
            bytes,
            layers,
            twin,
        })
    }
}
