//! A dictionary belongs to one immutable answer. Packet descriptions are
//! shared by the renderer. Their addresses are valid keys while retained
//! by the dictionary. Steps are compared with all their evidence.
use super::*;
use std::collections::hash_map::Entry;

#[derive(Default)]
pub(super) struct Index {
    pub(super) trace: TraceDictionary,
    packets: HashMap<*const PacketSetJson, usize>,
    spans: HashMap<(String, u32, u32), usize>,
    steps: HashMap<Vec<u8>, usize>,
    rendered: HashMap<(*const TraceStep, usize), usize>,
}

impl Index {
    /// The same edge can occur at different positions in the listed paths.
    pub(super) fn branch(
        &mut self,
        steps: &[&TraceStep],
        packets: &mut RenderedPackets,
    ) -> Render<()> {
        let mut ids = Vec::with_capacity(steps.len());
        for (i, &step) in steps.iter().enumerate() {
            let key = (std::ptr::from_ref(step), i);
            let id = match self.rendered.get(&key) {
                Some(&id) => id,
                None => {
                    let id = self.step(render_step(i, step, packets)?)?;
                    self.rendered.insert(key, id);
                    id
                }
            };
            ids.push(id);
        }
        self.trace.branches.push(ids);
        Ok(())
    }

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
    Ok(envelope(result, index.trace))
}

pub(crate) fn envelope(result: FullResult, trace: TraceDictionary) -> CompactTraceOut {
    CompactTraceOut {
        rsim_json: VERSION,
        kind: "compact_trace".into(),
        result,
        trace,
    }
}

#[cfg(all(test, feature = "test-fixtures"))]
mod tests {
    use super::*;
    use crate::service::{Execution, Request};
    use serde_json::{Value, json};

    fn same_dictionary(execution: &Execution<'_>) {
        let expected = compact(execution.full().unwrap()).unwrap();
        let direct = execution.compact().unwrap();
        assert!(serde_json::to_vec(&direct).unwrap() == serde_json::to_vec(&expected).unwrap());
    }

    #[test]
    fn a_set_keeps_translated_headers_and_session_evidence_in_both_directions() {
        let model = crate::model::load("mini-enterprise").unwrap();
        let fields = json!({
            "topology": "mini-enterprise", "network.transport": "udp", "reply": true,
            "source.ip": "172.31.10.20", "source.port": "40000-40001",
            "destination.ip": "10.20.0.53", "destination.port": "53,54"
        });
        let query = crate::args::set_query(fields.as_object().unwrap(), &[]).unwrap();
        let execution = Request::Set(&query).execute(&model).unwrap();
        assert!(!execution.answer.replies.is_empty());
        let compact = execution.compact().unwrap();
        let answer = compact.result.answer();
        let trace = &compact.trace;
        assert_eq!(trace.branches.len(), 3);
        let [dns, blocked] = answer.branches.as_slice() else {
            panic!("one DNS and one blocked branch")
        };
        let [reply] = answer.replies.as_slice() else {
            panic!("only DNS has a reply")
        };
        assert_eq!((dns.index, blocked.index), (0, 1));
        assert_eq!(
            (reply.forward_branch, reply.session, reply.ran),
            (0, Some(0), true)
        );
        let [back] = reply.answer.as_ref().unwrap().branches.as_slice() else {
            panic!("one return to the guest")
        };
        assert_eq!(back.index, 0);
        assert_eq!(json!(dns.verdict)["destination"]["endpoint"], "fra01-dns");
        assert_eq!(json!(blocked.verdict)["reason"]["code"], "denied");
        assert_eq!(
            json!(back.verdict)["destination"]["endpoint"],
            "guest-client"
        );
        // Both client ports follow these same two decisions. Only the DNS
        // pair acquires a translation, a session and a return path.
        let ports = json!({"in":[[40000,40001]]});
        let known = |n: u16| json!({"known":n});
        let check = |member: &Value, src: &str, sport: Value, dst: &str, dport: Value| {
            assert_eq!(member["source.ip"], json!({"known":src}));
            assert_eq!(member["destination.ip"], json!({"known":dst}));
            assert_eq!(member["source.port"], sport);
            assert_eq!(member["destination.port"], dport);
        };
        let single = |packets: &PacketSetJson| {
            assert_eq!(packets.members.len(), 1);
            json!(packets.members[0])
        };
        let (client, translated, server) = ("172.31.10.20", "10.20.0.254", "10.20.0.53");
        for (branch, port) in [(dns, 53), (blocked, 54)] {
            let packet = single(&branch.packets);
            check(
                &packet["original"],
                client,
                ports.clone(),
                server,
                known(port),
            );
        }
        let step = |branch: usize, index: usize| &trace.steps[trace.branches[branch][index]];
        let nat = step(0, 8);
        let deny = step(1, 7);
        let lookup = step(2, 12);
        for (step, kind, start, end) in [
            (nat, "translated", 140, 146),
            (deny, "denied", 100, 130),
            (lookup, "session_matched", 1, 1),
        ] {
            assert_eq!(step.reason.code, kind);
            let spans: Vec<_> = step
                .provenance
                .iter()
                .map(|i| &trace.sources[*i])
                .map(|s| (s.file.as_str(), s.first_line, s.last_line))
                .collect();
            assert_eq!(spans, [("fra01-fgt-01.conf", start, end)], "{kind}");
        }
        let packet = |id: usize| single(&trace.packets[id]);
        check(
            &packet(nat.output)["original"],
            client,
            ports.clone(),
            server,
            known(53),
        );
        check(
            &packet(nat.output)["current"],
            translated,
            json!("original"),
            server,
            known(53),
        );
        check(
            &packet(deny.output)["original"],
            client,
            ports.clone(),
            server,
            known(54),
        );
        check(
            &packet(lookup.input)["current"],
            server,
            known(53),
            translated,
            json!("original"),
        );
        check(
            &packet(lookup.output)["current"],
            server,
            known(53),
            client,
            json!("original"),
        );
        check(
            &single(&back.packets)["original"],
            server,
            known(53),
            client,
            ports,
        );
        same_dictionary(&execution);
    }

    #[test]
    fn shared_steps_keep_their_path_positions_and_cached_replies_keep_their_limits() {
        use rsim_engine::RunBody;
        let mut model = crate::model::load("leaf-spine").unwrap();
        let fields = json!({
            "topology": "fan-stages", "ingress": "r1/eth0", "network.transport": "tcp", "reply": true,
            "source.ip": "192.0.2.1", "source.port": 40000, "destination.ip": "198.51.100.1", "destination.port": 80
        });
        let query = crate::args::query(fields.as_object().unwrap(), &[]).unwrap();
        for stages in [1, 5, 12] {
            model.twin = rsim_topologies::fan_stages(stages, 2).build().unwrap();
            let mut execution = Request::Path(&query).execute(&model).unwrap();
            if stages == 1 {
                let RunBody::Walked(nodes) = &mut execution.answer.runs[0].body else {
                    panic!()
                };
                let first = nodes[0].edges[0].next.unwrap();
                nodes[0].edges[0].next = nodes[first].edges[0].next;
                let trace = execution.compact().unwrap().trace;
                let last = |branch: usize| &trace.steps[*trace.branches[branch].last().unwrap()];
                assert_eq!(last(0).function, last(1).function);
                assert_ne!(last(0).index, last(1).index);
            }
            same_dictionary(&execution);
        }
    }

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
        let reference = compact(full).unwrap();
        let mut compact = execution.compact().unwrap();
        let wire = serde_json::to_vec(&compact).unwrap();
        assert!(wire == serde_json::to_vec(&reference).unwrap());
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
