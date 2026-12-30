//! Consume a completed read before polling the next one. Only the encoded
//! section and the location of each part survive until ordering.

use super::*;
use crate::source::read_commands;

#[derive(Default)]
struct Body {
    bytes: Vec<u8>,
    // Final ordinal and length in completion order.
    parts: Vec<(usize, usize)>,
    first_error: Option<TransportError>,
    reachable: bool,
}

impl Body {
    fn append(
        &mut self,
        i: usize,
        rank: usize,
        answer: &RawSection,
        encode: impl FnOnce(&mut Vec<u8>),
    ) {
        match &answer.result {
            Err(e) if unreachable(e) => {
                if i == 0 {
                    self.first_error = Some(e.clone());
                }
            }
            _ => self.reachable = true,
        }
        let start = self.bytes.len();
        encode(&mut self.bytes);
        self.parts.push((rank, self.bytes.len() - start));
    }

    fn finish(mut self) -> Result<Vec<u8>, TransportError> {
        if !self.reachable
            && let Some(e) = self.first_error
        {
            return Err(e);
        }
        order(&mut self.parts, &mut self.bytes, 0);
        Ok(self.bytes)
    }
}

// Split both the index and its variable-length payload at the same rank.
// Rotate the two middle runs in place to avoid a second section-sized buffer.
fn partition(parts: &mut [(usize, usize)], bytes: &mut [u8], pivot: usize) -> (usize, usize) {
    if let [(rank, len)] = parts {
        return if *rank < pivot { (1, *len) } else { (0, 0) };
    }
    let mid = parts.len() / 2;
    let offset = parts[..mid].iter().map(|p| p.1).sum();
    let (a, b) = parts.split_at_mut(mid);
    let (x, y) = bytes.split_at_mut(offset);
    let (left, l) = partition(a, x, pivot);
    let (right, r) = partition(b, y, pivot);
    if left < mid && right > 0 {
        parts[left..mid + right].rotate_left(mid - left);
        bytes[l..offset + r].rotate_left(offset - l);
    }
    (left + right, l + r)
}

fn order(parts: &mut [(usize, usize)], bytes: &mut [u8], first: usize) {
    if parts.is_sorted() {
        return;
    }
    let pivot = first + parts.len() / 2;
    let (i, offset) = partition(parts, bytes, pivot);
    debug_assert_eq!(i, pivot - first);
    order(&mut parts[..i], &mut bytes[..offset], first);
    order(&mut parts[i..], &mut bytes[offset..], pivot);
}

/// JSON keys have lexical order. The device reads peers in numeric order
/// and directions in command order. Keep the two orders independent.
struct Member {
    rank: usize,
    before: Vec<u8>,
    close_vrf: bool,
    close_peer: bool,
}

fn members(peers: &BTreeSet<Peer>) -> Vec<Member> {
    let mut keys: Vec<_> = peers
        .iter()
        .enumerate()
        .map(|(i, p)| (p.vrf.as_str(), p.address.to_string(), i))
        .collect();
    keys.sort_unstable();
    let mut directions = DIRECTIONS;
    directions.sort_unstable();
    let mut members = Vec::new();
    for (n, (vrf, address, i)) in keys.iter().enumerate() {
        let start = n == 0 || keys[n - 1].0 != *vrf;
        let end = n + 1 == keys.len() || keys[n + 1].0 != *vrf;
        for direction in DIRECTIONS {
            let d = directions.iter().position(|&s| s == direction).unwrap();
            let rank = n * DIRECTIONS.len() + d;
            let mut before = Vec::new();
            before.push(if rank == 0 { b'{' } else { b',' });
            if d == 0 {
                if start {
                    serde_json::to_writer(&mut before, vrf).unwrap();
                    before.extend_from_slice(b":{");
                }
                serde_json::to_writer(&mut before, address).unwrap();
                before.extend_from_slice(b":{");
            }
            serde_json::to_writer(&mut before, direction).unwrap();
            before.push(b':');
            let close_peer = d + 1 == directions.len();
            members.push((
                *i,
                Member {
                    rank,
                    before,
                    close_peer,
                    close_vrf: end && close_peer,
                },
            ));
        }
    }
    members.sort_by_key(|m| m.0);
    members.into_iter().map(|m| m.1).collect()
}

fn write_answer(out: &mut Vec<u8>, answer: &RawSection) {
    let (name, value) = match &answer.result {
        Ok(bytes) => (
            "answer",
            serde_json::from_slice::<Value>(bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(bytes).into_owned())),
        ),
        Err(e) => ("failed", Value::String(e.to_string())),
    };
    serde_json::to_writer(out, &std::collections::BTreeMap::from([(name, value)]))
        .expect("a Vec accepts JSON");
}

pub(crate) async fn json<'a, F>(
    spec: &SectionSpec,
    peers: Result<BTreeSet<Peer>, TransportError>,
    command: impl Fn(&str, IpAddr, usize) -> String,
    timeouts: Timeouts,
    serial: bool,
    read: F,
    shape: fn(&mut RawSection),
) -> Result<Vec<u8>, TransportError>
where
    F: Fn(String) -> BoxFuture<'a, Result<Vec<u8>, TransportError>>,
{
    let peers = peers.map_err(|e| unavailable("the session summary", &e))?;
    let members = members(&peers);
    let mut body = Body::default();
    let commands = peers
        .iter()
        .flat_map(|p| {
            let cmd = &command;
            (0..DIRECTIONS.len()).map(move |d| cmd(&p.vrf, p.address, d))
        })
        .collect();
    read_commands(commands, timeouts, serial, read, |i, result| {
        let mut answer = RawSection {
            spec: spec.clone(),
            result,
        };
        shape(&mut answer);
        #[cfg(all(test, feature = "vyos"))]
        fetch_tests::observe(std::slice::from_ref(&answer));
        let m = &members[i];
        body.append(i, m.rank, &answer, |out| {
            out.extend_from_slice(&m.before);
            write_answer(out, &answer);
            if m.close_peer {
                out.push(b'}');
            }
            if m.close_vrf {
                out.push(b'}');
            }
            if m.rank + 1 == members.len() {
                out.push(b'}');
            }
        });
    })
    .await;
    if members.is_empty() {
        return Ok(b"{}".to_vec());
    }
    body.finish()
}

fn unavailable(what: &str, e: &TransportError) -> TransportError {
    if unreachable(e) {
        e.clone()
    } else {
        TransportError::NotFound(format!("{what} failed: {e}"))
    }
}

/// The common head is the intersection of whole lines over successful
/// answers. A single answer never establishes a banner.
pub(super) struct Banner {
    head: Option<Vec<u8>>,
    multiple: bool,
}

impl Banner {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            head: (!enabled).then(Vec::new),
            multiple: false,
        }
    }

    pub(super) fn observe(&mut self, bytes: &[u8]) {
        if let Some(head) = &mut self.head {
            if !head.is_empty() {
                self.multiple = true;
                let shared = head.iter().zip(bytes).take_while(|(a, b)| a == b).count();
                head.truncate(
                    head[..shared]
                        .iter()
                        .rposition(|&c| c == b'\n')
                        .map_or(0, |i| i + 1),
                );
            }
        } else {
            let n = bytes.iter().rposition(|&c| c == b'\n').map_or(0, |i| i + 1);
            self.head = Some(bytes[..n].to_vec());
        }
    }

    fn possible(&self) -> bool {
        self.head.as_ref().is_some_and(|s| !s.is_empty())
    }

    pub(super) fn len(&self) -> usize {
        if self.multiple {
            self.head.as_ref().map_or(0, Vec::len)
        } else {
            0
        }
    }
}

/// Plans read the unstripped answers. Keep offsets of successful parts
/// until the last reply establishes the banner shared by all sections.
pub(super) async fn text<'a, F>(
    spec: &SectionSpec,
    plan: Plan,
    rules: &CliRules,
    banner: &mut Banner,
    timeouts: Timeouts,
    serial: bool,
    read: F,
) -> (Result<Vec<u8>, TransportError>, Vec<usize>)
where
    F: Fn(String) -> BoxFuture<'a, Result<Vec<u8>, TransportError>>,
{
    let parts = match plan.parts {
        Ok(parts) => parts,
        Err(e) => return (Err(unavailable(plan.what, &e)), Vec::new()),
    };
    let mut body = Body::default();
    let mut spans = vec![(0, 0); parts.len()];
    let commands = parts.iter().map(|p| p.command.clone()).collect();
    read_commands(commands, timeouts, serial, read, |i, result| {
        let mut answer = RawSection {
            spec: spec.clone(),
            result,
        };
        rules.apply(std::slice::from_mut(&mut answer), false);
        body.append(i, i, &answer, |bytes| {
            let at = bytes.len();
            bytes.extend_from_slice(plan.line.as_bytes());
            bytes.extend_from_slice(parts[i].head.as_bytes());
            let mut prefix = 0;
            match &answer.result {
                Ok(value) => {
                    bytes.push(b'\n');
                    prefix = bytes.len() - at;
                    banner.observe(value);
                    bytes.extend_from_slice(value);
                    if !value.is_empty() && !value.ends_with(b"\n") {
                        bytes.push(b'\n');
                    }
                }
                Err(_) => bytes.extend_from_slice(b" failed\n"),
            }
            spans[i] = (bytes.len() - at, prefix);
        });
    })
    .await;
    let mut at = 0;
    let mut offsets = Vec::new();
    if banner.possible() {
        for (size, head) in spans {
            if head != 0 {
                offsets.push(at + head);
            }
            at += size;
        }
    }
    (body.finish(), offsets)
}

/// Remove all banners in one forward pass over the combined text.
pub(super) fn strip(bytes: &mut Vec<u8>, offsets: Vec<usize>, len: usize) {
    let mut read = 0;
    let mut write = 0;
    for offset in offsets {
        bytes.copy_within(read..offset, write);
        write += offset - read;
        read = offset + len;
    }
    bytes.copy_within(read.., write);
    bytes.truncate(write + bytes.len() - read);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_store::{Class, Format};
    use std::{sync::Mutex, time::Duration};

    fn spec() -> SectionSpec {
        SectionSpec {
            name: ROUTES,
            command: String::new(),
            class: Class::Observation,
            format: Format::Json,
            volatile: &[],
            extracts: &[],
            keep: &[],
            optional: true,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn completion_order_keeps_failures_and_exact_json() {
        let peers: BTreeSet<_> = ["default", "vrf\"test"]
            .into_iter()
            .flat_map(|vrf| {
                ["192.0.2.2", "192.0.2.10", "2001:db8::1"].map(|ip| Peer {
                    vrf: vrf.to_string(),
                    address: ip.parse().unwrap(),
                })
            })
            .collect();
        let commands = route_parts(&peers, |v, a, d| format!("{v} {a} {d}"));
        let replies: Vec<_> = commands
            .iter()
            .enumerate()
            .map(|(i, part)| RawSection {
                spec: spec(),
                result: match i {
                    2 => Err(TransportError::Command("unsupported".into())),
                    4 => Err(TransportError::Timeout),
                    8 => Ok(vec![0xff; 1024 * 1024]),
                    12 => Ok(Vec::new()),
                    _ => Ok(serde_json::to_vec(&part.head).unwrap()),
                },
            })
            .collect();
        let expected = combine_json(&peers, &replies);
        let sent = Mutex::new(Vec::new());
        let actual = json(
            &spec(),
            Ok(peers),
            |v, a, d| format!("{v} {a} {d}"),
            Duration::from_secs(2).into(),
            false,
            |command| {
                let i = commands.iter().position(|p| p.command == command).unwrap();
                sent.lock().unwrap().push(i);
                let result = replies[i].result.clone();
                Box::pin(async move {
                    tokio::time::sleep(Duration::from_millis(if i == 0 {
                        900
                    } else {
                        (i % 7) as u64
                    }))
                    .await;
                    result
                })
            },
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(
            sent.into_inner().unwrap(),
            (0..replies.len()).collect::<Vec<_>>()
        );
        assert_eq!(actual.len(), expected.len());
        assert!(actual == expected);
    }

    #[tokio::test(start_paused = true)]
    async fn disconnected_and_timed_out_parts_keep_the_first_command_error() {
        for serial in [true, false] {
            let peers = BTreeSet::from([Peer {
                vrf: "default".into(),
                address: "203.0.113.8".parse().unwrap(),
            }]);
            let error = json(
                &spec(),
                Ok(peers),
                |_, _, i| i.to_string(),
                Duration::from_millis(5).into(),
                serial,
                |command| {
                    Box::pin(async move {
                        if command == "0" {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                        Err(TransportError::Connect("offline".into()))
                    })
                },
                |_| {},
            )
            .await
            .unwrap_err();
            assert!(matches!(error, TransportError::Timeout));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn command_budget_is_unchanged_when_the_first_read_stalls() {
        for serial in [false, true] {
            let mut replies = Vec::new();
            let timeout = Timeouts {
                deadline: Some(tokio::time::Instant::now() + Duration::from_millis(15)),
                section: Duration::from_millis(10),
            };
            read_commands(
                vec!["first".into(), "second".into(), "third".into()],
                timeout,
                serial,
                |_| {
                    Box::pin(async {
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        Ok(vec![1])
                    })
                },
                |i, r| replies.push((i, r)),
            )
            .await;
            replies.sort_by_key(|v| v.0);
            assert!(matches!(replies[0].1, Err(TransportError::Timeout)));
            assert!(matches!(replies[1].1, Err(TransportError::Timeout)));
            if serial {
                assert!(
                    matches!(&replies[2].1, Err(TransportError::Connect(e)) if e.contains("2 commands"))
                );
            } else {
                assert!(matches!(replies[2].1, Err(TransportError::Timeout)));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn late_banner_difference_keeps_earlier_lines_and_failures() {
        let mut banner = Banner::new(true);
        banner.observe(b"banner\nlonger\nconfig\n");
        let parts: Vec<_> = (0..5)
            .map(|i| Part {
                command: i.to_string(),
                head: i.to_string(),
            })
            .collect();
        let mut answers: Vec<_> = [
            "banner\nlonger\none",
            "banner\nlonger\n",
            "% Invalid input\n",
            "banner\nlonger\ntwo",
            "banner\nother\n",
        ]
        .iter()
        .map(|v| RawSection {
            spec: spec(),
            result: Ok(v.as_bytes().to_vec()),
        })
        .collect();
        let p = Plan {
            parts: Ok(parts.clone()),
            what: "summary",
            line: VRF_LINE,
        };
        let (body, offsets) = text(
            &spec(),
            p,
            &CliRules::CISCO,
            &mut banner,
            Duration::from_secs(1).into(),
            false,
            |cmd| {
                let result = answers[cmd.parse::<usize>().unwrap()].result.clone();
                Box::pin(async move { result })
            },
        )
        .await;
        let mut actual = body.unwrap();
        assert_eq!(banner.len(), b"banner\n".len());
        strip(&mut actual, offsets, banner.len());
        CliRules::CISCO.apply(&mut answers, true);
        assert_eq!(actual, combine_text(VRF_LINE, &parts, &answers));
    }
}
