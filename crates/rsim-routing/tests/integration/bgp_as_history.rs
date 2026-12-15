//! The migration and confederation cases use explicit AS choices at each
//! boundary. The incoming AS path is independent of the export calculation.
use crate::bgp_common::*;
use rsim_routing::Platform;
use rsim_routing::bgp::{
    AsPath, AsPathLine, AsSegment, Asn, LocalAs, Offer, Reason, SegmentKind, SessionKind, export,
    receive,
};

const P: &str = "203.0.113.0/24";

#[test]
fn explicit_dual_as_with_replacement_preserves_the_tail_and_rejects_either_identity() {
    let mut lab = Lab::default();
    let router = lab.router("border", Platform::Iosxe, 64501, "192.0.2.1");
    let mut peer = neighbor("192.0.2.2", 64502, "192.0.2.1");
    peer.local_as = Some(LocalAs {
        asn: Asn(64496),
        no_prepend: true,
        replace_as: true,
        dual_as: true,
    });
    assert_eq!(router.session_kind(&peer), SessionKind::Ebgp);
    for tail in [64503, 64496, 64501] {
        let path = ebgp("192.0.2.2", &[64502, tail]);
        let got = receive(router, &peer, None, &key(P), &path);
        if tail == 64503 {
            let Offer::Path(known) = got else {
                panic!("{got:?}")
            };
            assert_eq!(known.as_path.to_string(), "64502 64503");
        } else {
            assert_eq!(got, Offer::None);
        }
    }
    // A row whose historical tail was not collected cannot prove a
    // loop-free path just because the peer ASN is available.
    let mut partial = ebgp("192.0.2.2", &[64502]);
    partial.as_path_known = false;
    assert!(
        matches!(receive(router,&peer,None,&key(P),&partial),Offer::Unknown(u) if u.reason==Reason::PathAttributesNotCollected)
    );
    let out = export(
        router,
        &peer,
        ip("192.0.2.1"),
        &key(P),
        &ibgp("192.0.2.9", &[64504, 64503]),
    );
    let Offer::Path(path) = out else {
        panic!("{out:?}")
    };
    assert_eq!(path.as_path.to_string(), "64496 64504 64503");
    assert_eq!(
        AsPathLine::regex(10, true, "^64496_64504_64503$").matches(&path.as_path),
        Some(true)
    );
}

fn segment(kind: SegmentKind, asns: &[u32]) -> AsSegment {
    AsSegment {
        kind,
        asns: asns.iter().copied().map(Asn).collect(),
    }
}

#[test]
fn a_confederation_member_and_the_public_identity_have_separate_loop_domains() {
    let mut lab = Lab::default();
    let router = lab.router("border", Platform::Iosxe, 65001, "192.0.2.1");
    router.confederation_id = Some(Asn(64500));
    router.confederation_peers.insert(Asn(65002));
    let member = neighbor("192.0.2.2", 65002, "192.0.2.1");
    let external = neighbor("192.0.2.3", 64501, "192.0.2.1");
    assert_eq!(router.session_kind(&member), SessionKind::ConfedEbgp);
    assert_eq!(router.session_kind(&external), SessionKind::Ebgp);
    for kind in [SegmentKind::ConfedSequence, SegmentKind::ConfedSet] {
        for tail in [65001, 65003] {
            let mut path = ebgp("192.0.2.2", &[64502, 64503]);
            path.as_path
                .segments
                .insert(0, segment(kind, &[65004, tail]));
            // A member-to-member update starts with the sending member's
            // sequence even when a historical set follows it (RFC 5065 section 5).
            path.as_path
                .segments
                .insert(0, segment(SegmentKind::ConfedSequence, &[65002]));
            let offer = receive(router, &member, None, &key(P), &path);
            if tail == 65001 {
                assert_eq!(offer, Offer::None);
                continue;
            }
            let Offer::Path(accepted) = offer else {
                panic!("{offer:?}")
            };
            assert_eq!(accepted.as_path.len(), 2);
            let out = export(router, &external, ip("192.0.2.1"), &key(P), &accepted);
            let Offer::Path(sent) = out else {
                panic!("{out:?}")
            };
            assert_eq!(sent.as_path.to_string(), "64500 64502 64503");
        }
    }
    for tail in [65001, 64500] {
        let path = ebgp("192.0.2.3", &[64501, tail]);
        let got = receive(router, &external, None, &key(P), &path);
        assert_eq!(matches!(got, Offer::Path(_)), tail == 65001, "{got:?}");
        assert_eq!(got == Offer::None, tail == 64500);
    }
}

#[test]
fn confederation_prepend_splits_a_full_sequence_at_the_visible_pattern_boundary() {
    for old in [254, 255] {
        let mut path = AsPath::sequence(&[64501, 64502]);
        path.segments
            .insert(0, segment(SegmentKind::ConfedSequence, &vec![65002; old]));
        let prefixed = path.prepend_confed(Asn(65001));
        // The three separators are the close delimiter, space and open
        // delimiter between two leading confederation sequences.
        let boundary = AsPathLine::regex(10, true, "^_65001_ _65002_");
        assert_eq!(boundary.matches(&prefixed), Some(old == 255));
        assert_eq!(prefixed.len(), 2);
        assert_eq!(prefixed.segments.len(), if old == 255 { 3 } else { 2 });
        assert!(prefixed.segments.iter().all(|s| s.asns.len() <= 255));
        assert_eq!(prefixed.without_confed(), AsPath::sequence(&[64501, 64502]));
    }
}

#[test]
fn regular_prepend_handles_multiple_full_sequences_without_reversing_chunks() {
    for size in [1, 2, 255, 256, 512] {
        let added: Vec<_> = (0..size).map(|i| Asn(100_000 + i)).collect();
        let member = segment(SegmentKind::ConfedSequence, &[65001]);
        let tail = segment(SegmentKind::Set, &[64500, 64501]);
        let first = segment(SegmentKind::Sequence, &[64503; 255]);
        let path = AsPath {
            segments: vec![member.clone(), first.clone(), tail.clone()],
        };
        let prepended = path.prepend(&added);
        assert_eq!(prepended.len(), size + 256);
        assert_eq!(prepended.segments.first(), Some(&member));
        assert_eq!(prepended.segments.last(), Some(&tail));
        assert_eq!(prepended.segments.len(), 3 + added.len().div_ceil(255));
        let parts = &prepended.segments[1..prepended.segments.len() - 2];
        assert!(
            parts
                .iter()
                .all(|s| s.kind == SegmentKind::Sequence && (1..=255).contains(&s.asns.len()))
        );
        assert_eq!(
            parts
                .iter()
                .flat_map(|s| s.asns.iter().copied())
                .collect::<Vec<_>>(),
            added
        );
        assert_eq!(prepended.segments[prepended.segments.len() - 2], first);
        assert_eq!(
            AsPathLine::regex(10, true, "_64503_").matches(&prepended),
            Some(true)
        );
    }
}
