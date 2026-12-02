---
paths:
  - "crates/rsim-ingest/src/pve/**"
  - "crates/rsim-ingest/tests/pve*.rs"
  - "crates/rsim-ingest/tests/fixtures/pve/**"
---

# `rsim-ingest`, Proxmox VE

The Proxmox VE module is in `pve/`. A cluster is one store device, and each node is the twin device `<store device>/node/<node>` (`pve::device_name`). `pve::read` reads the sections of `pve::SECTIONS` into a `Cluster`: the nodes of `cluster_status` and `network` with their interfaces, the guests of `resources` with their kind, node, status, template flag and NICs (`net<N>` with the MAC, `bridge`, `tag`, `trunks`, `firewall`, `link_down`, `mtu`, `rate` and the LXC `ip` and `gw`), the interfaces of `guest_interfaces` with no loopback and no link-local address, the datacenter `enable`, the `nftables` option of each node and the `enable` of each guest of `firewall`, and the VNets of `sdn`. An entry `{"gap": ...}` is a gap of its item, and each value keeps the span of its key.

`pve/coverage.rs` classifies the keys of each section, and `port_reason` gives the reason why a guest port is not lowered: a gap of the network of its node, a bridge that is an SDN VNet, a bridge that is not a Linux bridge of the node, a bridge port of a type other than `bridge`, `bond`, `eth` and `vlan`, a key of the option that the reader does not handle (for example `host-tunnel` and `host-managed`), `trunks` on a bridge that is not VLAN-aware, a node with `nftables: 1` when the datacenter firewall is on, a gap of the firewall of the node, and for a NIC with `firewall=1` the datacenter firewall and the guest firewall both on, or a gap of either. `pve/profile.rs` holds the defaults: the datacenter firewall off, the host firewall on, the guest firewall off, the PVID 1 and the VLANs 2 to 4094 of a VLAN-aware bridge. `pve/mask.rs` masks the common secret keys and the keys of a guest config that the collector removes.

`pve/lower.rs` lowers each node `N`. A bridge that is not VLAN-aware has the bridge domain `<store device>/<node>/<bridge>` and `<bridge>v<tag>` for each tag of a guest NIC; a VLAN-aware bridge has `<bridge>/<vid>` for each VLAN. Each port of a bridge is an uplink port with `N/<port>/in` and `N/<port>/out`, and a VLAN device in a bridge is a tag of its raw device. A guest NIC of a guest that is not a template has the port `tap<vmid>i<N>` or `veth<vmid>i<N>`: `N/<port>/check` (`HostPort`) with the state `Down` for a stopped guest or `link_down=1`, `NotLowered` with the reason of `port_reason`, else `Up` with the addresses of the NIC and `N/<port>/in` and `N/<port>/out`. The addresses of a NIC are the addresses of the guest interface with its MAC, else the LXC `ip`; a config address that the guest does not report gives a note. Each NIC is the endpoint `<guest name>-<vmid>-net<N>` with an attachment record of each address and `N/host/<port>` (`HostResolution`), whose host table holds the addresses of the guests of the same bridge domain and its own addresses, whose networks are the networks of its addresses, and whose gateway is the LXC `gw` of a host of the table. `N/mac` holds a row for each NIC in its bridge domains, and `N/flood` sends to the uplink ports and to each guest port that is not down. A bridge with node addresses has `N/host/<bridge>` (`Unplaced`) and `N/<bridge>/check` (`HostPort` with `NotLowered`), both with the reason `layer 3 of node <node> not lowered`, and an attachment record of each address.

`estate::assemble` takes `Input::Pve` and adds the node devices with the vendor `pve`, the MTU of each node interface with `mtu` and of each guest port with `mtu` (1 is the MTU of the bridge), and the functions. `estate::inputs` does not read a `pve` device. `facts::device` gives each node the OS version of `version`, with the platform and the serial `not_read`. The tests use the synthetic sections in `crates/rsim-ingest/tests/fixtures/pve/`.

## Commands

| Task | Command |
|---|---|
| Proxmox VE ingestion tests | `cargo test -p rsim-ingest --test pve` |
