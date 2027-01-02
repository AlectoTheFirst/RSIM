//! Isolate one retained field at a time. Shared values count at their full
//! logical size, including string bytes but excluding allocator metadata.
use super::*;

fn boundary(path: &BgpPath, bytes: usize) {
    for cap in [bytes - 1, bytes, bytes + 1] {
        let mut budget = DomainBudget {
            bytes: cap,
            ..Default::default()
        };
        let result = budget.path(path);
        assert_eq!(result.is_ok(), cap >= bytes, "{bytes} at {cap}");
        if cap >= bytes {
            assert_eq!(budget.bytes, cap - bytes);
        }
    }
}

fn seed() -> (BgpInput, Seed, usize) {
    let mut input = tie(&[("203.0.113.0/24", ip4(192, 0, 2, 1))]);
    let seed = input.seeds.remove(0);
    let mut measured = DomainBudget::default();
    measured.path(&seed.path).unwrap();
    (input, seed, DOMAIN_BYTES - measured.bytes)
}

#[test]
fn the_retained_receipt_and_endpoint_names_count_toward_domain_bytes() {
    crate::cases::check!(
        the_retained_receipt_and_endpoint_names_count_toward_domain_bytes_case,
        repeated_provenance_counts_both_logical_file_names_in_the_domain,
    );
}

fn the_retained_receipt_and_endpoint_names_count_toward_domain_bytes_case() {
    let (input, mut seed, base) = seed();
    let process = &input.processes[0];
    seed.path.peer.asn = process.asn;
    seed.path.peer.kind = SessionKind::Ibgp;
    seed.path.record_ibgp_receipt(process, seed.key);
    let cost =
        base + size_of::<crate::bgp::IbgpReceipt>() + process.device.len() + process.vrf.len();
    boundary(&seed.path, cost);
}

fn repeated_provenance_counts_both_logical_file_names_in_the_domain() {
    let (_, mut seed, base) = seed();
    let name = "edge/received";
    let span = SourceSpan::new(name, 1, 1);
    seed.path.spans.extend([span.clone(), span]);
    boundary(
        &seed.path,
        base + 2 * (size_of::<SourceSpan>() + name.len()),
    );
}
