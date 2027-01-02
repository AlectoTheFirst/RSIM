//! The schemas of the Parquet tables of the collected state.
//!
//! Each table starts with the columns of [`PREFIX_COLUMNS`]: the device, the
//! blob of the section that gave the row, and the index of the row in that
//! section. The schemas are the same for all vendors.

use std::sync::Arc;

use arrow_array::builder::{BooleanBuilder, StringBuilder, UInt64Builder};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{DataType, Field, Schema};

use crate::StoreError;

/// The type of a column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColType {
    Str,
    U64,
    Bool,
}

/// A column of a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Column {
    pub name: &'static str,
    pub ty: ColType,
    pub nullable: bool,
}

const fn col(name: &'static str, ty: ColType, nullable: bool) -> Column {
    Column { name, ty, nullable }
}

/// The schema of a table.
#[derive(Debug, PartialEq, Eq)]
pub struct TableSchema {
    pub name: &'static str,
    pub version: u32,
    /// The columns after the prefix columns.
    pub columns: &'static [Column],
    /// The earlier versions that the reader reads.
    pub older: &'static [OlderSchema],
}

/// An earlier version of a table. Its columns are a subset of the columns
/// of the current version, and each column that it does not have is
/// nullable in the current version.
#[derive(Debug, PartialEq, Eq)]
pub struct OlderSchema {
    pub version: u32,
    /// The columns after the prefix columns.
    pub columns: &'static [Column],
}

/// The value of a cell.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum Cell {
    Null,
    Str(String),
    U64(u64),
    Bool(bool),
}

/// The cells of a row, in the order of the columns after the prefix.
pub type Row = Vec<Cell>;

/// The prefix columns of each table.
pub const PREFIX_COLUMNS: &[Column] = &[
    col("device", ColType::Str, false),
    col("blob", ColType::Str, false),
    col("index", ColType::U64, false),
];

use ColType::{Bool, Str, U64};

/// IPv4 ARP and IPv6 neighbour entries.
pub const NEIGHBOURS: TableSchema = TableSchema {
    name: "neighbours",
    version: 1,
    columns: &[
        col("interface", Str, false),
        col("ip", Str, false),
        col("mac", Str, true),
        col("state", Str, true),
    ],
    older: &[],
};

/// Interface addresses.
pub const ADDRESSES: TableSchema = TableSchema {
    name: "addresses",
    version: 1,
    columns: &[col("interface", Str, false), col("prefix", Str, false)],
    older: &[],
};

const fn link_columns(optional_admin: bool) -> [Column; 7] {
    [
        col("interface", Str, false),
        col("mac", Str, true),
        col("mtu", U64, true),
        col("admin_up", Bool, optional_admin),
        col("oper_state", Str, true),
        col("parent", Str, true),
        col("vlan", U64, true),
    ]
}

/// Link state of the interfaces. Version 1 required an administrative
/// state even when the device supplied only a line protocol.
pub const LINKS: TableSchema = TableSchema {
    name: "links",
    version: 2,
    columns: &link_columns(true),
    older: &[OlderSchema {
        version: 1,
        columns: &link_columns(false),
    }],
};

/// Link speeds in Mbit/s and the duplex.
pub const LINK_SPEEDS: TableSchema = TableSchema {
    name: "link_speeds",
    version: 1,
    columns: &[
        col("interface", Str, false),
        col("mbps", U64, true),
        col("duplex", Str, true),
    ],
    older: &[],
};

/// The columns of version 1 of [`ROUTES`].
const ROUTE_COLUMNS_V1: &[Column] = &[
    col("vrf", Str, false),
    col("prefix", Str, false),
    col("protocol", Str, false),
    col("selected", Bool, false),
    col("distance", U64, true),
    col("metric", U64, true),
    col("next_hop", Str, true),
    col("interface", Str, true),
];

/// The columns of version 2 of [`ROUTES`].
const ROUTE_COLUMNS_V2: &[Column] = &[
    col("vrf", Str, false),
    col("prefix", Str, false),
    col("protocol", Str, false),
    col("selected", Bool, false),
    col("distance", U64, true),
    col("metric", U64, true),
    col("next_hop", Str, true),
    col("interface", Str, true),
    col("kind", Str, true),
];

/// The collected RIB. The column `kind` holds the kind of the next hop of
/// the row: `forward` for a next hop that forwards, and `blackhole`,
/// `reject` or `unreachable` for a next hop that discards the packets. It
/// is null in a row of a vendor whose source does not give the kind, and
/// in a row of version 1. The column `active` holds the `active` flag of
/// the next hop. It is null in a row of a vendor whose source does not
/// give the flag, in a row of a next hop with no such flag, and in a row of
/// version 1 or 2. Version 1 has no columns `kind` and `active`, and
/// version 2 has no column `active`.
pub const ROUTES: TableSchema = TableSchema {
    name: "routes",
    version: 3,
    columns: &[
        col("vrf", Str, false),
        col("prefix", Str, false),
        col("protocol", Str, false),
        col("selected", Bool, false),
        col("distance", U64, true),
        col("metric", U64, true),
        col("next_hop", Str, true),
        col("interface", Str, true),
        col("kind", Str, true),
        col("active", Bool, true),
    ],
    older: &[
        OlderSchema {
            version: 1,
            columns: ROUTE_COLUMNS_V1,
        },
        OlderSchema {
            version: 2,
            columns: ROUTE_COLUMNS_V2,
        },
    ],
};

/// The MAC address table of a switch: the VLAN, the MAC address, the port
/// and the kind of the entry, for example `dynamic` or `static`.
pub const MAC_TABLE: TableSchema = TableSchema {
    name: "mac_table",
    version: 1,
    columns: &[
        col("vlan", U64, false),
        col("mac", Str, false),
        col("port", Str, true),
        col("kind", Str, true),
    ],
    older: &[],
};

/// Client attachment: a client with its access point or switch port.
pub const CLIENTS: TableSchema = TableSchema {
    name: "clients",
    version: 1,
    columns: &[
        col("mac", Str, false),
        col("ip", Str, true),
        col("hostname", Str, true),
        col("network", Str, true),
        col("vlan", U64, true),
        col("wired", Bool, false),
        col("ap_mac", Str, true),
        col("switch_mac", Str, true),
        col("switch_port", U64, true),
    ],
    older: &[],
};

/// The state of each VeloCloud edge of an enterprise.
pub const VELOCLOUD_EDGE_STATE: TableSchema = TableSchema {
    name: "velocloud_edge_state",
    version: 1,
    columns: &[
        col("edge", Str, false),
        col("edge_state", Str, true),
        col("ha_state", Str, true),
    ],
    older: &[],
};

/// The state of each WAN link of a VeloCloud edge.
pub const VELOCLOUD_LINK_STATE: TableSchema = TableSchema {
    name: "velocloud_link_state",
    version: 1,
    columns: &[
        col("edge", Str, false),
        col("link", Str, true),
        col("internal_id", Str, true),
        col("state", Str, true),
        col("link_mode", Str, true),
        col("vpn_state", Str, true),
        col("backup_state", Str, true),
    ],
    older: &[],
};

/// The exits of the overlay route table of a VeloCloud enterprise:
/// `preferred` or `eligible` in the column `selection`.
pub const VELOCLOUD_ROUTE: TableSchema = TableSchema {
    name: "velocloud_route",
    version: 1,
    columns: &[
        col("segment", Str, true),
        col("prefix", Str, false),
        col("exit_type", Str, true),
        col("exit_edge", Str, true),
        col("selection", Str, false),
        col("state", Str, true),
        col("cost", U64, true),
    ],
    older: &[],
};

/// The BGP sessions of the VeloCloud edges of an enterprise.
pub const VELOCLOUD_BGP_SESSION: TableSchema = TableSchema {
    name: "velocloud_bgp_session",
    version: 1,
    columns: &[
        col("edge", Str, true),
        col("neighbour_address", Str, false),
        col("neighbour_as", Str, true),
        col("state", Str, true),
    ],
    older: &[],
};

/// All tables, sorted by name.
pub const TABLES: &[&TableSchema] = &[
    &ADDRESSES,
    &CLIENTS,
    &LINK_SPEEDS,
    &LINKS,
    &MAC_TABLE,
    &NEIGHBOURS,
    &ROUTES,
    &VELOCLOUD_BGP_SESSION,
    &VELOCLOUD_EDGE_STATE,
    &VELOCLOUD_LINK_STATE,
    &VELOCLOUD_ROUTE,
];

/// The schema of a table by name.
pub fn table(name: &str) -> Option<&'static TableSchema> {
    TABLES.iter().copied().find(|t| t.name == name)
}

impl TableSchema {
    /// All columns with the prefix columns.
    pub fn all_columns(&self) -> impl Iterator<Item = &'static Column> + use<> {
        PREFIX_COLUMNS.iter().chain(self.columns.iter())
    }

    pub fn arrow_schema(&self) -> Arc<Schema> {
        arrow_schema_of(self.columns)
    }

    /// The columns of a version of the table after the prefix columns:
    /// the current version or a version of `older`.
    pub fn columns_of(&self, version: u32) -> Option<&'static [Column]> {
        if version == self.version {
            return Some(self.columns);
        }
        self.older
            .iter()
            .find(|o| o.version == version)
            .map(|o| o.columns)
    }

    /// The Arrow schema of a version of the table.
    pub fn arrow_schema_of_version(&self, version: u32) -> Option<Arc<Schema>> {
        self.columns_of(version).map(arrow_schema_of)
    }

    /// The batch of an older version in the schema of the current version.
    /// A column that the older version does not have is null in each row.
    pub fn upgrade(&self, batch: &RecordBatch) -> Result<RecordBatch, StoreError> {
        let n = batch.num_rows();
        let cols: Vec<ArrayRef> = self
            .all_columns()
            .map(|c| match batch.column_by_name(c.name) {
                Some(a) => Ok(a.clone()),
                None if c.nullable => Ok(match c.ty {
                    ColType::Str => {
                        let mut b = StringBuilder::new();
                        (0..n).for_each(|_| b.append_null());
                        Arc::new(b.finish()) as ArrayRef
                    }
                    ColType::U64 => {
                        let mut b = UInt64Builder::with_capacity(n);
                        (0..n).for_each(|_| b.append_null());
                        Arc::new(b.finish())
                    }
                    ColType::Bool => {
                        let mut b = BooleanBuilder::with_capacity(n);
                        (0..n).for_each(|_| b.append_null());
                        Arc::new(b.finish())
                    }
                }),
                None => Err(StoreError::Integrity(format!(
                    "{} has no column {} and the column is not nullable",
                    self.name, c.name
                ))),
            })
            .collect::<Result<_, _>>()?;
        Ok(RecordBatch::try_new(self.arrow_schema(), cols)?)
    }
}

/// The Arrow schema of the prefix columns and `columns`.
fn arrow_schema_of(columns: &[Column]) -> Arc<Schema> {
    let fields: Vec<Field> = PREFIX_COLUMNS
        .iter()
        .chain(columns.iter())
        .map(|c| {
            let ty = match c.ty {
                ColType::Str => DataType::Utf8,
                ColType::U64 => DataType::UInt64,
                ColType::Bool => DataType::Boolean,
            };
            Field::new(c.name, ty, c.nullable)
        })
        .collect();
    Arc::new(Schema::new(fields))
}

impl TableSchema {
    /// Checks that each row has the columns of the table with the right
    /// types.
    pub fn check(&self, rows: &[Row]) -> Result<(), StoreError> {
        for (i, r) in rows.iter().enumerate() {
            if r.len() != self.columns.len() {
                return Err(StoreError::Invalid(format!(
                    "row {i} of {} has {} cells, the table has {} columns",
                    self.name,
                    r.len(),
                    self.columns.len()
                )));
            }
            for (c, v) in self.columns.iter().zip(r) {
                let ok = matches!(
                    (c.ty, v),
                    (ColType::Str, Cell::Str(_))
                        | (ColType::U64, Cell::U64(_))
                        | (ColType::Bool, Cell::Bool(_))
                ) || (c.nullable && *v == Cell::Null);
                if !ok {
                    return Err(StoreError::Invalid(format!(
                        "row {i} of {}: invalid value for column {}",
                        self.name, c.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// The record batch of rows with their prefix cells. Each item is the
    /// device, the blob, and the rows of that section in order.
    pub(crate) fn batch<'a>(
        &self,
        parts: impl Iterator<Item = (&'a str, &'a str, &'a [Row])> + Clone,
    ) -> Result<RecordBatch, StoreError> {
        self.batch_at(parts, 0)
    }

    /// The index counts from the beginning of each source section, even
    /// when a large section spans multiple record batches.
    pub(crate) fn batch_at<'a>(
        &self,
        parts: impl Iterator<Item = (&'a str, &'a str, &'a [Row])> + Clone,
        offset: u64,
    ) -> Result<RecordBatch, StoreError> {
        let n: usize = parts.clone().map(|p| p.2.len()).sum();
        let mut device = StringBuilder::new();
        let mut blob = StringBuilder::new();
        let mut index = UInt64Builder::with_capacity(n);
        for (d, b, rows) in parts.clone() {
            for i in 0..rows.len() {
                device.append_value(d);
                blob.append_value(b);
                index.append_value(offset + i as u64);
            }
        }
        let mut cols: Vec<ArrayRef> = vec![
            Arc::new(device.finish()),
            Arc::new(blob.finish()),
            Arc::new(index.finish()),
        ];
        for (k, c) in self.columns.iter().enumerate() {
            let cells = parts.clone().flat_map(|p| p.2.iter().map(move |r| &r[k]));
            let array: ArrayRef = match c.ty {
                ColType::Str => {
                    let mut b = StringBuilder::new();
                    for v in cells {
                        match v {
                            Cell::Str(s) => b.append_value(s),
                            _ => b.append_null(),
                        }
                    }
                    Arc::new(b.finish())
                }
                ColType::U64 => {
                    let mut b = UInt64Builder::with_capacity(n);
                    for v in cells {
                        match v {
                            Cell::U64(x) => b.append_value(*x),
                            _ => b.append_null(),
                        }
                    }
                    Arc::new(b.finish())
                }
                ColType::Bool => {
                    let mut b = BooleanBuilder::with_capacity(n);
                    for v in cells {
                        match v {
                            Cell::Bool(x) => b.append_value(*x),
                            _ => b.append_null(),
                        }
                    }
                    Arc::new(b.finish())
                }
            };
            cols.push(array);
        }
        Ok(RecordBatch::try_new(self.arrow_schema(), cols)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_list_is_sorted_and_names_are_unique() {
        let names: Vec<&str> = TABLES.iter().map(|t| t.name).collect();
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(names, sorted);
        assert_eq!(
            names,
            [
                "addresses",
                "clients",
                "link_speeds",
                "links",
                "mac_table",
                "neighbours",
                "routes",
                "velocloud_bgp_session",
                "velocloud_edge_state",
                "velocloud_link_state",
                "velocloud_route"
            ]
        );
        assert_eq!(table("routes"), Some(&ROUTES));
    }

    #[test]
    fn each_column_that_an_older_version_lacks_is_nullable() {
        let older: Vec<_> = TABLES
            .iter()
            .flat_map(|t| t.older.iter().map(|o| (t.name, o.version)))
            .collect();
        assert_eq!(older, [("links", 1), ("routes", 1), ("routes", 2)]);
        for t in TABLES {
            for o in t.older {
                assert!(o.version < t.version, "{}", t.name);
                for old in o.columns {
                    assert!(
                        t.columns.iter().any(|c| c.name == old.name),
                        "{} {}",
                        t.name,
                        old.name
                    );
                }
                for c in t.columns {
                    match o.columns.iter().find(|x| x.name == c.name) {
                        Some(x) => {
                            assert_eq!(x.ty, c.ty, "{} {}", t.name, c.name);
                            assert!(!x.nullable || c.nullable, "{} {}", t.name, c.name);
                            if x.nullable != c.nullable {
                                assert_eq!((t.name, o.version, c.name), ("links", 1, "admin_up"));
                            }
                        }
                        None => assert!(c.nullable, "{} {}", t.name, c.name),
                    }
                }
            }
        }
    }

    #[test]
    fn optional_admin_preserves_every_previous_link_cell_and_source() {
        let old = TableSchema {
            name: "links",
            version: 1,
            columns: LINKS.columns_of(1).unwrap(),
            older: &[],
        };
        let row = |admin| {
            vec![
                Cell::Str("Ethernet1/1".into()),
                Cell::Str("00:00:5e:00:53:01".into()),
                Cell::U64(9216),
                admin,
                Cell::Str("down".into()),
                Cell::Null,
                Cell::Null,
            ]
        };
        let previous = [row(Cell::Bool(false)), row(Cell::Bool(true))];
        let parts = std::iter::once(("switch", "original", previous.as_slice()));
        let before = old.batch(parts.clone()).unwrap();
        let after = LINKS.upgrade(&before).unwrap();
        assert_eq!(after, LINKS.batch(parts).unwrap());
        assert_ne!(before.schema(), after.schema());
        let current = [row(Cell::Null)];
        assert!(old.check(&current).is_err());
        assert!(LINKS.check(&current).is_ok());
        assert!(
            LINKS
                .batch(std::iter::once(("switch", "new", current.as_slice())))
                .unwrap()
                .column_by_name("admin_up")
                .unwrap()
                .is_null(0)
        );
    }

    #[test]
    fn a_row_with_a_wrong_cell_is_rejected() {
        crate::cases::check!(
            a_row_with_a_wrong_cell_is_rejected_case,
            invalid_cell_omits_its_value,
        );
    }

    fn a_row_with_a_wrong_cell_is_rejected_case() {
        let ok = vec![Cell::Str("eth0".into()), Cell::U64(1000), Cell::Null];
        assert!(LINK_SPEEDS.check(std::slice::from_ref(&ok)).is_ok());
        let null_ok = vec![Cell::Str("eth0".into()), Cell::Null, Cell::Null];
        assert!(LINK_SPEEDS.check(&[null_ok]).is_ok());
        let bad = vec![Cell::Null, Cell::U64(1000), Cell::Null];
        assert!(LINK_SPEEDS.check(&[bad]).is_err());
        assert!(
            LINK_SPEEDS
                .check(&[vec![Cell::Str("eth0".into())]])
                .is_err()
        );
    }

    fn invalid_cell_omits_its_value() {
        let marker = "synthetic-credential";
        let row = vec![
            Cell::Str("eth0".into()),
            Cell::Str(marker.into()),
            Cell::Null,
        ];
        let error = LINK_SPEEDS.check(&[row]).unwrap_err();
        assert!(error.to_string().contains("row 0"));
        assert!(!format!("{error:?}").contains(marker));
    }
}
