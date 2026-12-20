//! The vendor behaviour profile of an Equinix Fabric account.

use rsim_core::SourceSpan;
use rsim_functions::{PortTranslation, RuleAction, UnzonedInterface, VendorProfile};

/// An Equinix Fabric account.
///
/// - The handled port state is `ACTIVE`, a value of the enum `PortState`
///   ("Port lifecycle state") of the Fabric v4 OpenAPI document of
///   `equinix-sdk-go`
///   (<https://github.com/equinix/equinix-sdk-go/blob/bce79e6eaae9cf4ad5476fc0a6837b3dd19d47c2/spec/services/fabricv4/oas3.fetched/openapi.yaml#L54395-L54412>).
///   Each other port state is `Unknown`.
/// - The handled circuit state is `ACTIVE`. The same document has no enum
///   for the `state` of a connection. Its response example `Colo2Sp` of
///   `POST /fabric/v4/connections`
///   (<https://github.com/equinix/equinix-sdk-go/blob/bce79e6eaae9cf4ad5476fc0a6837b3dd19d47c2/spec/services/fabricv4/oas3.fetched/openapi.yaml#L4734-L4743>)
///   and its response example `genericConnectionResponse` of
///   `GET /fabric/v4/connections/{connectionId}`
///   (<https://github.com/equinix/equinix-sdk-go/blob/bce79e6eaae9cf4ad5476fc0a6837b3dd19d47c2/spec/services/fabricv4/oas3.fetched/openapi.yaml#L7227-L7236>)
///   have `state: ACTIVE`. The pull request
///   <https://github.com/equinix/equinix-sdk-go/pull/184> adds the `state`
///   of a connection with the enum `ConnectionState` to the patched
///   document, and the Go model `ConnectionState` at its merge commit
///   (<https://github.com/equinix/equinix-sdk-go/blob/6663b574397ca989b2b4c8b5855de3822a20565f/services/fabricv4/model_connection_state.go#L20>)
///   holds `ACTIVE`. A circuit in the state `ACTIVE` gives a definite
///   result only with the operational status [`OPERATIONAL_UP`], the
///   `equinixStatus` [`CONNECTION_PROVISIONED`], and the `providerStatus`
///   [`CONNECTION_PROVISIONED`] or [`PROVIDER_AVAILABLE`] with the end types
///   of [`PROVIDER_AVAILABLE_ENDS`].
/// - `DEPROVISIONED`, `DELETED` and `CANCELLED` end a circuit. They are
///   values of the enum `EquinixStatus` ("Connection status") of the same
///   document
///   (<https://github.com/equinix/equinix-sdk-go/blob/bce79e6eaae9cf4ad5476fc0a6837b3dd19d47c2/spec/services/fabricv4/oas3.fetched/openapi.yaml#L56263-L56285>).
///   A frame of an ended circuit is `Unknown`.
/// - The handled circuit type is `EVPL_VC`, a value of the enum
///   `ConnectionType` ("Connection type") of the same document
///   (<https://github.com/equinix/equinix-sdk-go/blob/bce79e6eaae9cf4ad5476fc0a6837b3dd19d47c2/spec/services/fabricv4/oas3.fetched/openapi.yaml#L53901-L53920>).
///   Each other circuit type is `Unknown`.
/// - The link protocols `UNTAGGED` and `NULL` are port-based.
/// - A `VD` end with no link protocol is `Unknown`. The Fabric v4 OpenAPI
///   document of `equinix-sdk-go` (`spec/services/fabricv4/oas3.fetched/openapi.yaml`,
///   branch `main`) has `linkProtocol` of `AccessPoint` as optional and
///   states no tagging of a `VD` end with no link protocol.
/// - A Network Edge interface forwards with the status `ASSIGNED` and the
///   operational status `UP`.
/// - The handled state of a device link group is `PROVISIONED`.
/// - A device link group of more than 2 members floods broadcast frames.
///   The forwarding of other frames is unknown.
///
/// The values come from HST `reasoner/_constants.py`, the HST fixtures in
/// `tests/test_equinix_network_edge.py`, the Equinix Network Edge REST API,
/// the Equinix Terraform provider and the decisions of the owner. No capture
/// of an account confirms them. The Equinix lowering reads no field of the
/// [`VendorProfile`].
pub fn profile() -> VendorProfile {
    VendorProfile {
        name: "equinix".to_string(),
        acl_default: RuleAction::Deny,
        firewall_default: RuleAction::Deny,
        unzoned_interface: UnzonedInterface::Unknown,
        snat_port: PortTranslation::Preserve,
        intra_zone_default: None,
        default_vrf: None,
        processing_delay_ns: None,
        source: vec![SourceSpan::line("hst/reasoner/_constants.py", 1)],
    }
}

/// The link protocol of a connection end for the encapsulation of its Fabric
/// port: "Equinix Fabric API v4", Ports and Connections, where the
/// `linkProtocol.type` of a connection end matches the `encapsulation.type`
/// of its port, and an `UNTAGGED` port also takes `NULL`. An end with another
/// pair is `Unknown`.
pub const LINK_PROTOCOLS: &[(&str, &[&str])] = &[
    ("DOT1Q", &["DOT1Q"]),
    ("QINQ", &["QINQ"]),
    ("UNTAGGED", &["UNTAGGED", "NULL"]),
];

/// The TPIDs of a VLAN tag that the ingress of a Network Edge interface
/// reads: none. The gate of the interface takes only untagged frames.
pub const EDGE_PORT_TPIDS: &[u16] = &[];

/// The TPID of a `DOT1Q` port with no `tagProtocolId`: 0x8100, the TPID of
/// an IEEE 802.1Q tag. The `encapsulation.type` `DOT1Q` of a port of the
/// Equinix Fabric API v4 is the IEEE 802.1Q encapsulation, and the IANA
/// registry "IEEE 802 Numbers", table "Ethertypes", gives 8100 as the
/// "Customer VLAN Tag Type (C-Tag, formerly called the Q-Tag)"
/// (<https://www.iana.org/assignments/ieee-802-numbers/ieee-802-numbers.xhtml>).
pub const DOT1Q_TPID: u16 = rsim_core::bits::TPID_8021Q;

/// The outer TPID of a `QINQ` port with no `tagProtocolId`: not known. The
/// schema `PortEncapsulation` of the Fabric v4 OpenAPI document of
/// `equinix-sdk-go` (`spec/services/fabricv4/oas3.fetched/openapi.yaml`,
/// branch `main`) gives `tagProtocolId` with no default, and its `QINQ`
/// examples use `0x88a8` and `0x9100`. Such a port is `Unknown`. The inner
/// tag has the TPID 0x8100.
pub const QINQ_DEFAULT_TPID: Option<u16> = None;

/// The status of a Network Edge device that forwards. A device with another
/// status or with no status is `Unknown`. The Equinix Go SDK `ne-go`
/// (`client.go`, branch `main`,
/// <https://github.com/equinix/ne-go/blob/main/client.go>):
/// "DeviceStateProvisioned Network Edge device was successfully provisioned
/// and is fully operational". No capture of an account confirms it.
pub const DEVICE_STATUS: &str = "PROVISIONED";

/// The allocation status of a Network Edge interface that forwards:
/// `interfaces[].status` of `GET /ne/v1/devices/{uuid}/interfaces` in the
/// Equinix Network Edge REST API and in the Equinix Terraform provider.
/// `AVAILABLE` is a free interface, `RESERVED` is an interface that the
/// platform reserves, and `ASSIGNED` is an interface of a Fabric connection
/// or of a device link group. An interface with another status or with no
/// status is `Unknown`.
pub const INTERFACE_STATUS: &str = "ASSIGNED";

/// The operational status of a Network Edge interface that forwards, case
/// ignored. The device list `GET /ne/v1/devices` gives it as
/// `data[].interfaces[].operationalStatus` in the Equinix Go SDK `ne-go`
/// (`internal/api/device.go`). The OpenAPI of the Equinix Network Edge REST
/// API gives it as `operationStatus` of
/// `GET /ne/v1/devices/{uuid}/interfaces`. The values are `UP` and `DOWN` or
/// `up` and `down`. An interface with another operational status, with no
/// operational status or with 2 keys that differ is `Unknown`.
pub const INTERFACE_OPERATION_STATUS: &str = "UP";

/// The provisioning status of a member of a device link group that forwards:
/// `linkDevices[].status` of `GET /ne/v1/links` in the Equinix Network Edge
/// REST API and in the Equinix Terraform provider. A member with another
/// status or with no status is `Unknown`.
pub const MEMBER_STATUS: &str = "PROVISIONED";

/// The operational status of a Fabric port and of a connection that
/// forwards: `operation.operationalStatus` of `PortOperation` and of
/// `ConnectionOperation` in the Equinix Fabric v4 models of
/// `equinix-sdk-go`. `DOWN` drops frames; `PARTIAL` and an item with no
/// operational status remain `Unknown`.
pub const OPERATIONAL_UP: &str = "UP";

/// The operational status of a Fabric port, connection or Network Edge
/// interface that drops frames.
pub const OPERATIONAL_DOWN: &str = "DOWN";

/// The value of `operation.equinixStatus` and of `operation.providerStatus`
/// of a connection that forwards: `PROVISIONED` of `EquinixStatus`
/// ("Connection status") and of `ProviderStatus` ("Connection provider
/// readiness status") of `ConnectionOperation` in the Equinix Fabric v4
/// models of `equinix-sdk-go` (`services/fabricv4/model_equinix_status.go`
/// and `model_provider_status.go`, <https://github.com/equinix/equinix-sdk-go>).
/// Each other value of `EquinixStatus`, and each other value of
/// `ProviderStatus` than [`PROVIDER_AVAILABLE`], such as `DEPROVISIONING`,
/// `PENDING_APPROVAL` or `NOT_AVAILABLE`, is `Unknown`. The schema
/// `ConnectionOperation` of the Fabric v4 OpenAPI document
/// (`spec/services/fabricv4/oas3.fetched/openapi.yaml` of `equinix-sdk-go`)
/// has no required field and does not give the meaning of a missing
/// `equinixStatus` or `providerStatus`, so a connection with no
/// `equinixStatus` or no `providerStatus` is `Unknown`.
pub const CONNECTION_PROVISIONED: &str = "PROVISIONED";

/// The value of `operation.providerStatus` of a connection with the
/// `equinixStatus` `PROVISIONED` that forwards between the access point
/// types of [`PROVIDER_AVAILABLE_ENDS`]. The schema `ProviderStatus`
/// ("Connection provider readiness status") of the Fabric v4 OpenAPI
/// document (`spec/services/fabricv4/oas3.fetched/openapi.yaml` of
/// `equinix-sdk-go`) lists `AVAILABLE` with no definition of the values.
/// The connection examples of the same document with the type `EVPL_VC`,
/// the state `ACTIVE`, the `equinixStatus` `PROVISIONED` and the
/// `providerStatus` `AVAILABLE` are `coloToColoWithMaintenanceResponse`
/// (`COLO` to `COLO`), `genericConnectionResponse` and `Colo2Sp-LMaaS`
/// (`COLO` to `SP`), and `Vd2Colo-WithGeoScope` (`VD` to `COLO`). Each
/// other value of `ProviderStatus`, and `AVAILABLE` between other access
/// point types, is `Unknown`.
pub const PROVIDER_AVAILABLE: &str = "AVAILABLE";

/// The pairs of access point types, in either order, of an `EVPL_VC`
/// connection with the `providerStatus` [`PROVIDER_AVAILABLE`] that
/// forwards, from the examples of the Fabric v4 OpenAPI document.
pub const PROVIDER_AVAILABLE_ENDS: &[(&str, &str)] =
    &[("COLO", "COLO"), ("COLO", "SP"), ("VD", "COLO")];
