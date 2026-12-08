---
paths:
  - "crates/rsim-ingest/src/unifi/**"
  - "crates/rsim-ingest/tests/unifi*.rs"
  - "crates/rsim-ingest/tests/fixtures/unifi/**"
  - "crates/rsim-ingest/tests/estate.rs"
---

# `rsim-ingest`, UniFi

The UniFi handlers are in `unifi/site.rs`, the coverage rules in `unifi/coverage.rs` and the lowering in `unifi/lower.rs`. A port reads the TPID 0x8100 (`unifi::lower::PORT_TPIDS`), from the "802.1Q VLAN" line of the UniFi switch datasheets and IEEE Std 802.1Q clause 9.3, and a frame with another TPID is `Unknown`. An SSID with one WLAN on an access point has the port `wlan/<ssid>`; an SSID with more than one WLAN there has a port `wlan/<ssid>/wlan-<id>` for each, and a wireless client takes the port of its `radio`. The radio picks the port only if each vap of the SSID names its radio. The native network of a port (`unifi::lower::native_of`) is the enabled network that the port names. A port that names no network, including the uplink port of an access point with no port table, and a port that names a network that is not in the site or that is disabled, have the `AclMatch` `port/<idx>/in` and `port/<idx>/out`, which give `Unknown`, and a flood of each network of the site reaches the port. A client whose network is not the network of its port, whose port has no known native network, whose WLAN has `is_guest`, or whose SSID port its radio does not tell, is not placed: a note names it, and the ingress function `Unplaced` at `unplaced/<endpoint>` makes each packet from it unknown. A client whose port has no known network is not placed and has a note. The router of the uplink keeps the addresses of a VLAN only when the MAC of its sub-interface of that VLAN is the MAC of the port (`links::address_mac`). Another VLAN of the router gives a note and no router address, and its network has no gateway. The host table of the site holds the addresses of the clients, of the router of the uplink, and of the routed far end of each other port of the site with a peer of the join (`External::far_addresses` with the MAC of `External::far_macs`), for the native network and the tagged networks of the port and a port that is up on a device that is on, when the table has no entry of the address. An address of 2 or more routed far ends with different MACs has no entry, with a note. The MAC table of each device has the MAC of such a far end toward its port, in each network of the port of a tag of its addresses, when the device has a port toward it.

A port forwards if it is up, enabled, not disabled by its profile, and its `stp_state` is missing or is `forwarding`. In a scenario, a port that only its `stp_state` keeps from forwarding (`Port::blocked`) goes to `port/<n>/stp-link-down`, which gives `Unknown`, in each network whose spanning tree the layers change.

Each function of a UniFi device has a source span. A function whose rows give no span has the row of the device.

A frame of an SSID port whose WLAN has `l2_isolation` to a wireless client of the WLAN is `Unknown` at the MAC lookup (`MacLookup::blocked`). A frame of a port with `isolation` to a MAC on another isolated port of the device is `Unknown` at `mac/isolated`. A flood copy of an isolated port to another isolated port goes to `flood/isolated/<port>`, which gives `Unknown`.
