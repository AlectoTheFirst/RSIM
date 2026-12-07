//! Set query benchmark. Each iteration builds its query. Before the
//! measurement, the benchmark prints the parts, the branches and the nodes
//! of each query.

use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use rsim_core::{
    BridgeDomainId, EndpointId, InterfaceId, Mac, NetFunction, PacketSet, PortId, Prefix,
    PrefixTable, SetSpec, SourceSpan, TriePrefixTable,
};
use rsim_engine::{
    AttachmentKind, AttachmentRecord, Endpoint, ExecOptions, Executor, Query, Twin, TwinBuilder,
};
use rsim_functions::{
    Flood, HostMac, HostResolution, MacEntry, MacLookup, PortEgress, PortIngress,
};
use rsim_topologies::*;

fn wide_flood(ports: u8) -> Twin {
    let sw = Dev::new("sw1", generic_router());
    let lan = BridgeDomainId::new("site/lan");
    let net: Prefix = "192.0.2.0/24".parse().unwrap();
    let span = SourceSpan::line("bench", 1);
    let mut fns: Vec<Arc<dyn NetFunction>> = Vec::new();
    let mut flood_ports = Vec::new();
    let mut egress = BTreeMap::new();
    let mut mac_table = BTreeMap::new();
    let mut hosts: TriePrefixTable<HostMac> = TriePrefixTable::new();
    for k in 1..=ports {
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, k));
        let mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, k]);
        hosts.insert(
            Prefix::host(addr),
            HostMac {
                mac,
                spans: vec![span.clone()],
            },
        );
    }
    let mut b = TwinBuilder::new();
    for k in 1..=ports {
        let pname = format!("port/{k}");
        let p = PortId::new(&pname);
        let addr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, k));
        let mac = Mac([0x00, 0x00, 0x5e, 0x00, 0x53, k]);
        let host = format!("h{k}");
        fns.push(Arc::new(HostResolution {
            meta: sw.meta(&format!("host/{pname}"), k as u32, k as u32),
            interface: InterfaceId::new(&pname),
            local: vec![net],
            hosts: hosts.clone(),
            gateway: Vec::new(),
            next: sw.id(&format!("{pname}/in")),
        }));
        fns.push(Arc::new(PortIngress {
            tags: rsim_functions::TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
            meta: sw.meta(&format!("{pname}/in"), 100 + k as u32, 100 + k as u32),
            port: p.clone(),
            native: Some(lan.clone()),
            tagged: BTreeMap::new(),
            next: sw.id("mac"),
        }));
        let out_id = sw.id(&format!("{pname}/out"));
        fns.push(Arc::new(PortEgress {
            stacked: Default::default(),
            mtu: None,
            meta: sw.meta(&format!("{pname}/out"), 200 + k as u32, 200 + k as u32),
            port: p.clone(),
            native: Some(lan.clone()),
            tagged: BTreeMap::new(),
            peers: Vec::new(),
            hosts: BTreeMap::from([(mac, EndpointId::new(&host))]),
        }));
        egress.insert(p.clone(), out_id.clone());
        flood_ports.push((p.clone(), out_id));
        if k <= ports / 2 {
            mac_table.insert(
                mac,
                MacEntry {
                    port: p,
                    spans: vec![span.clone()],
                },
            );
        }
        b.endpoint(Endpoint {
            id: EndpointId::new(&host),
            addresses: vec![addr],
        });
        b.attachment(AttachmentRecord {
            address: addr,
            device: sw.name.as_str().into(),
            interface: InterfaceId::new(&pname),
            kind: AttachmentKind::Client,
            host,
            provenance: vec![span.clone()],
        });
    }
    fns.push(Arc::new(MacLookup {
        stacked: Default::default(),
        meta: sw.meta("mac", 300, 300),
        tables: BTreeMap::from([(lan.clone(), mac_table)]).into(),
        egress,
        flood: sw.id("flood"),
        hairpin: BTreeSet::new(),
        blocked: BTreeMap::new(),
    }));
    fns.push(Arc::new(Flood {
        stacked: Default::default(),
        meta: sw.meta("flood", 301, 301),
        ports: BTreeMap::from([(lan, flood_ports)]),
    }));
    for f in fns {
        b.add_arc(f);
    }
    b.build().unwrap()
}

fn query(twin: &Twin, spec: &SetSpec, reply: bool) -> Query {
    let arena = twin.arena(None);
    let mut q = Query::set(PacketSet::from_spec(&arena, spec));
    q.reply = reply;
    q
}

fn spec(src: &str, dst: &str, protocols: &[(u8, u8)]) -> SetSpec {
    SetSpec {
        src_ip: Some(vec![src.parse().unwrap()]),
        dst_ip: Some(vec![dst.parse().unwrap()]),
        protocol: Some(protocols.to_vec()),
        ..SetSpec::default()
    }
}

fn bench(c: &mut Criterion) {
    let opts = ExecOptions {
        check_contract: false,
        ..ExecOptions::default()
    };
    let mini = mini_enterprise(MiniOpts::default()).build().unwrap();
    let ecmp_twin = ecmp().build().unwrap();
    let chain10 = chain(10, 20, 100).build().unwrap();
    let flood16 = wide_flood(16);
    let cases: Vec<(&str, &Twin, SetSpec, bool)> = vec![
        (
            "mini-enterprise guest /24 to corp /24, tcp and udp, forward",
            &mini,
            spec("172.31.10.0/24", "10.20.0.0/24", &[(6, 6), (17, 17)]),
            false,
        ),
        (
            "mini-enterprise guest /24 to corp /24, tcp and udp, forward+reply",
            &mini,
            spec("172.31.10.0/24", "10.20.0.0/24", &[(6, 6), (17, 17)]),
            true,
        ),
        (
            "ecmp client /24 to server /24, all protocols, forward",
            &ecmp_twin,
            spec("10.1.0.0/24", "10.4.0.0/24", &[(0, 255)]),
            false,
        ),
        (
            "chain of 10 routers, client /24 to server /24, all protocols, forward",
            &chain10,
            spec("10.254.0.0/24", "10.255.0.0/24", &[(0, 255)]),
            false,
        ),
    ];
    for (name, twin, s, reply) in &cases {
        let ex = Executor::with_options(twin, opts);
        let a = ex.run(&query(twin, s, *reply)).unwrap();
        let nodes: usize = a.runs.iter().map(|r| r.input.arena().local_nodes()).sum();
        let members: usize = a.summary.iter().map(|p| p.packets.describe().len()).sum();
        eprintln!(
            "{name}: {} parts, {} members in the parts, {} branches, {} runs, {nodes} nodes",
            a.summary.len(),
            members,
            a.branches().len(),
            a.runs.len()
        );
        c.bench_function(name, |b| {
            b.iter(|| black_box(ex.run(&query(twin, black_box(s), *reply)).unwrap()))
        });
    }

    let flood_name = "wide-flood 16 ports, /27 to /27, tcp, forward";
    let flood_spec = spec("192.0.2.0/27", "192.0.2.0/27", &[(6, 6)]);
    let ex = Executor::with_options(&flood16, opts);
    let a = ex.run(&query(&flood16, &flood_spec, false)).unwrap();
    let nodes: usize = a.runs.iter().map(|r| r.input.arena().local_nodes()).sum();
    let members: usize = a.summary.iter().map(|p| p.packets.describe().len()).sum();
    eprintln!(
        "{flood_name}: {} parts, {} members in the parts, {} branches, {} runs, {nodes} nodes",
        a.summary.len(),
        members,
        a.branches().len(),
        a.runs.len()
    );
    let mut group = c.benchmark_group("wide-flood");
    group.sample_size(10);
    group.bench_function(flood_name, |b| {
        b.iter(|| {
            black_box(
                ex.run(&query(&flood16, black_box(&flood_spec), false))
                    .unwrap(),
            )
        })
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
