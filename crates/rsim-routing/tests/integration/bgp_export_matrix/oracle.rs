//! At each of the three speakers either exit may win or no route may
//! exist. Check all 27 assignments against the three simultaneous choices.
use super::*;
use rsim_routing::bgp::AsPath;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Exit {
    Absent,
    Source,
    Sink,
}

fn stable(return_available: bool) -> Vec<[Exit; 3]> {
    use Exit::*;
    let choices = [Absent, Source, Sink];
    let mut stable = Vec::new();
    for left in choices {
        for middle in choices {
            for right in choices {
                // The two-AS source beats a three-AS return via transit.
                // A route back to its own neighbour cannot be advertised.
                let at_left = Source;
                let at_mid = if right == Sink {
                    Sink // two ASes via the sink, three via the source
                } else if left == Source {
                    Source
                } else {
                    Absent
                };
                let at_right = if return_available {
                    Sink // one AS directly, four via transit
                } else if middle == Source {
                    Source
                } else {
                    Absent
                };
                if [left, middle, right] == [at_left, at_mid, at_right] {
                    stable.push([left, middle, right]);
                }
            }
        }
    }
    stable
}

#[test]
fn the_three_speaker_choices_match_the_cartesian_reference() {
    use Exit::*;
    for available in [false, true] {
        let answers = stable(available);
        let [answer] = answers.as_slice() else {
            panic!("{answers:?}")
        };
        for shared in [true, false] {
            let (mut lab, _, far) = line(Platform::Iosxe, None, shared);
            lab.input.seeds[0].path.as_path = AsPath::sequence(&[64500, 64499]);
            if available {
                lab.seed("sink", "192.0.2.254", 64504, PREFIX, &[64504], None);
            }
            lab.neighbor_mut("transit", far).subnet = PeerSubnet::Connected(pfx(if shared {
                "192.0.2.0/24"
            } else {
                "198.51.100.0/24"
            }));
            for reversed in [false, true] {
                if reversed {
                    lab.input.processes.reverse();
                    lab.input.sessions.reverse();
                    lab.input.seeds.reverse();
                }
                let actual = lab.run();
                for (speaker, exit) in ["source", "transit", "sink"].into_iter().zip(*answer) {
                    let expected = match (speaker, exit) {
                        ("source", Source) => vec![64500, 64499],
                        ("transit", Source) => vec![64501, 64500, 64499],
                        ("transit", Sink) => vec![64503, 64504],
                        ("sink", Source) => vec![64502, 64501, 64500, 64499],
                        ("sink", Sink) => vec![64504],
                        _ => panic!("{speaker} {exit:?}"),
                    };
                    let selected = best(&actual, speaker, PREFIX).unwrap_or_else(|| {
                        panic!("{speaker} {:?}", state(&actual, speaker, PREFIX))
                    });
                    assert_eq!(selected.best.as_path, AsPath::sequence(&expected));
                    assert!(selected.others.is_empty());
                }
            }
        }
    }
}
