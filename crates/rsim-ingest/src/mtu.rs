//! The MTU of the interfaces of the twin devices that have no collected
//! `links` rows.

use std::collections::BTreeMap;

use rsim_core::SourceSpan;

/// The MTU of an interface: the largest layer 3 packet in bytes, with the
/// span of the value that gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceMtu {
    pub bytes: u64,
    pub span: SourceSpan,
    /// True for the value of a link-override layer. It takes the place of
    /// the collected value.
    pub layer: bool,
}

/// The MTU of each interface, by twin device and interface.
pub type Mtus = BTreeMap<(String, String), InterfaceMtu>;

/// Sets the MTU of each `Egress` of `builder` for which `mtu` gives a value
/// by device and interface. An `Egress` with no value keeps its MTU.
pub(crate) fn attach(
    builder: &mut rsim_engine::TwinBuilder,
    mtu: impl Fn(&str, &str) -> Option<u64>,
) {
    builder.replace(|f| {
        let any: &dyn std::any::Any = f;
        let e = any.downcast_ref::<rsim_functions::Egress>()?;
        let bytes = mtu(e.meta.device.as_str(), e.interface.as_str())?;
        (e.mtu != Some(bytes)).then(|| {
            let mut e = e.clone();
            e.mtu = Some(bytes);
            std::sync::Arc::new(e) as std::sync::Arc<dyn rsim_core::NetFunction>
        })
    });
}
