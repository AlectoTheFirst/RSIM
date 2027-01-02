//! Numeric AS-path prepends in an IOS XR policy at the receiving peer.
use rsim_ingest::estate::{Input, assemble};
use rsim_routing::bgp::{
    AsPath, Asn, BgpPath, Offer, Peer, Reason, RouteKey, SessionKind, receive,
};

fn import(argument: &str) -> Offer {
    let config = format!(
        "hostname edge
route-policy IN
  prepend as-path {argument}
  pass
end-policy
!
router bgp 64500
 bgp router-id 192.0.2.1
 address-family ipv4 unicast
 !
 neighbor 192.0.2.2
  remote-as 64501
  address-family ipv4 unicast
   route-policy IN in
  !
 !
!
"
    );
    let estate = assemble(vec![Input::Iosxr {
        name: "edge".into(),
        file: "edge/config".into(),
        config: config.into_bytes(),
        collected: Default::default(),
        sections: Default::default(),
    }]);
    let build = estate.bgp_routing.unwrap();
    let router = build
        .input
        .processes
        .iter()
        .find(|p| p.vrf == "default")
        .unwrap();
    let address = "192.0.2.2".parse::<std::net::IpAddr>().unwrap();
    let neighbor = &router.neighbors[&address];
    assert_eq!(neighbor.import_policy.as_deref(), Some("IN"));
    assert!(!router.policy.policies["IN"].spans.is_empty());
    let peer = Peer {
        address: Some(address),
        router_id: None,
        asn: Asn(64501),
        kind: SessionKind::Ebgp,
    };
    let route = BgpPath::new(peer, Some(address), AsPath::sequence(&[64501, 64502]));
    receive(
        router,
        neighbor,
        None,
        &RouteKey::unicast("203.0.113.0/24".parse().unwrap()),
        &route,
    )
}

#[test]
fn xr_prepends_the_stated_as_or_the_most_recent_as_once_by_default() {
    for (argument, asn) in [("64503", 64503), ("most-recent", 64501)] {
        for (count, n) in [("", 1), (" 1", 1), (" 62", 62), (" 63", 63)] {
            let text = format!("{argument}{count}");
            let result = import(&text);
            let Offer::Path(path) = result else {
                panic!("{text} {result:?}")
            };
            let mut expected = vec![asn; n];
            expected.extend([64501, 64502]);
            assert_eq!(path.as_path, AsPath::sequence(&expected), "{text}");
        }
    }
}

#[test]
fn xr_out_of_range_prepend_counts_cannot_change_or_empty_the_path() {
    crate::cases::check!(
        xr_out_of_range_prepend_counts_cannot_change_or_empty_the_path_case,
        xr_rejects_reserved_zero_as_in_both_prepend_forms,
    );
}

fn xr_out_of_range_prepend_counts_cannot_change_or_empty_the_path_case() {
    for value in ["64503", "most-recent"] {
        for count in ["64", "0", "4096", "65536", "18446744073709551616"] {
            let text = format!("{value} {count}");
            let result = import(&text);
            assert!(
                matches!(&result,Offer::Unknown(u) if u.reason==Reason::PolicyClauseNotEvaluated),
                "{text} {result:?}"
            );
        }
    }
}

fn xr_rejects_reserved_zero_as_in_both_prepend_forms() {
    for text in ["0", "0 2"] {
        let result = import(text);
        assert!(
            matches!(&result,Offer::Unknown(u) if u.reason==Reason::PolicyClauseNotEvaluated),
            "{text} {result:?}"
        );
    }
}
