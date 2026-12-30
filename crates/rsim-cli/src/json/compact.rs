//! A dictionary belongs to one immutable answer. Packet descriptions are
//! shared by the renderer. Their addresses are valid keys while retained
//! by the dictionary. Steps are compared with all their evidence.
use super::*;
use std::collections::hash_map::Entry;

#[derive(Default)]
struct Index {
    trace: TraceDictionary,
    packets: HashMap<*const PacketSetJson, usize>,
    spans: HashMap<(String, u32, u32), usize>,
    steps: HashMap<Vec<u8>, usize>,
}

impl Index {
    fn packet(&mut self, value: Arc<PacketSetJson>) -> usize {
        let next = self.trace.packets.len();
        *self.packets.entry(Arc::as_ptr(&value)).or_insert_with(|| {
            self.trace.packets.push(value);
            next
        })
    }

    fn span(&mut self, value: SpanJson) -> usize {
        let next = self.trace.sources.len();
        *self
            .spans
            .entry((value.file.clone(), value.first_line, value.last_line))
            .or_insert_with(|| {
                self.trace.sources.push(value);
                next
            })
    }

    fn step(&mut self, step: TraceStepJson) -> Render<usize> {
        let TraceStepJson {
            index,
            function,
            kind,
            device,
            input,
            output,
            outcome,
            reason,
            provenance,
            delay,
            alternative,
            flood_copy,
            qos,
            rate_condition,
            mtu,
            rib_guard,
            assumption,
        } = step;
        let input = self.packet(input);
        let output = self.packet(output);
        let provenance = provenance.into_iter().map(|s| self.span(s)).collect();
        let value = CompactStepJson {
            index,
            function,
            kind,
            device,
            input,
            output,
            outcome,
            reason,
            provenance,
            delay,
            alternative,
            flood_copy,
            qos,
            rate_condition,
            mtu,
            rib_guard,
            assumption,
        };
        let key = serde_json::to_vec(&value)
            .map_err(|e| QueryError::new(ErrorCode::Internal, e.to_string()))?;
        Ok(match self.steps.entry(key) {
            Entry::Occupied(o) => *o.get(),
            Entry::Vacant(v) => {
                let id = self.trace.steps.len();
                self.trace.steps.push(value);
                *v.insert(id)
            }
        })
    }

    fn collect(&mut self, answer: &mut AnswerJson) -> Render<()> {
        for branch in &mut answer.branches {
            let ids = std::mem::take(&mut branch.steps)
                .into_iter()
                .map(|s| self.step(s))
                .collect::<Render<_>>()?;
            self.trace.branches.push(ids);
        }
        for reply in &mut answer.replies {
            if let Some(answer) = &mut reply.answer {
                self.collect(answer)?;
            }
        }
        Ok(())
    }
}

/// Move the trace out of the listed branches without revisiting the engine.
pub fn compact(mut result: FullResult) -> Render<CompactTraceOut> {
    let mut index = Index::default();
    index.collect(match &mut result {
        FullResult::Path(p) => &mut p.answer,
        FullResult::Set(s) => &mut s.answer,
    })?;
    Ok(CompactTraceOut {
        rsim_json: VERSION,
        kind: "compact_trace".into(),
        result,
        trace: index.trace,
    })
}

#[cfg(all(test, feature = "test-fixtures"))]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dictionary_reconstructs_every_listed_step_and_reply_on_512_paths() {
        let mut model = crate::model::load("leaf-spine").unwrap();
        model.twin = rsim_topologies::fan_stages(3, 8).build().unwrap();
        model.identity.id = "builtin.fan-stages".into();
        model.identity.base = model.identity.id.clone();
        let fields = json!({"topology":"fan-stages","ingress":"r1/eth0","source.ip":"192.0.2.1","source.port":40000,"destination.ip":"198.51.100.1","destination.port":80,"network.transport":"tcp","reply":true});
        let query = crate::args::query(fields.as_object().unwrap(), &[]).unwrap();
        let execution = crate::service::Request::Path(&query)
            .execute(&model)
            .unwrap();
        assert_eq!(execution.answer.branch_count(), 512);
        assert_eq!(execution.answer.reply_of(0).unwrap().branch_count(), 512);
        let full = execution.full().unwrap();
        let original = serde_json::to_vec(&full).unwrap();
        let mut compact = compact(full).unwrap();
        let wire = serde_json::to_vec(&compact).unwrap();
        eprintln!(
            "512 paths, {} full bytes, {} compact bytes, {} steps, {} packets, {} spans",
            original.len(),
            wire.len(),
            compact.trace.steps.len(),
            compact.trace.packets.len(),
            compact.trace.sources.len()
        );
        assert!(wire.len() < original.len());
        fn restore(
            answer: &mut AnswerJson,
            trace: &TraceDictionary,
            ids: &mut std::slice::Iter<'_, Vec<usize>>,
        ) {
            for branch in &mut answer.branches {
                assert!(branch.steps.is_empty());
                for &id in ids.next().unwrap() {
                    let step = &trace.steps[id];
                    let mut row = serde_json::to_value(step).unwrap();
                    row["input"] = json!(trace.packets[step.input]);
                    row["output"] = json!(trace.packets[step.output]);
                    row["provenance"] = json!(
                        step.provenance
                            .iter()
                            .map(|&i| &trace.sources[i])
                            .collect::<Vec<_>>()
                    );
                    branch.steps.push(serde_json::from_value(row).unwrap());
                }
            }
            for reply in &mut answer.replies {
                if let Some(inner) = &mut reply.answer {
                    restore(inner, trace, ids);
                }
            }
        }
        let mut ids = compact.trace.branches.iter();
        let FullResult::Path(result) = &mut compact.result else {
            panic!("expected path")
        };
        restore(&mut result.answer, &compact.trace, &mut ids);
        assert!(ids.next().is_none());
        assert!(original == serde_json::to_vec(&compact.result).unwrap());
    }
}
