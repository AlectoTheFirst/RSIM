//! The commands of the command line in the syntax of the `rsim` CLI with no
//! twin argument: `tables`, `twins`, `twin <id>`, `quit`, `path [flags]`,
//! `set [flags]`, `claim list`, `claim run <claim> [flags]`, `claim diff
//! <claim> [flags]`, `diff`, `down <device>:<interface>`, `up
//! <device>:<interface>`, `topology [flags]`, `search <text>`, and
//! `[<table>] <verb> [flags]` with the verbs `show`, `summarize`, `unique`,
//! `top`, `lpm`, `describe`, `diff` and `export`.

use serde_json::{Map, Value};

use crate::catalog::{Catalog, TableEntry};

/// The flags of `path`, the fields of a path query. `--no-reply` sets
/// `reply` to false.
pub const PATH_FIELDS: [&str; 22] = [
    "ingress",
    "source.ip",
    "destination.ip",
    "network.iana_number",
    "network.transport",
    "source.port",
    "destination.port",
    "source.mac",
    "destination.mac",
    "network.vlan.id",
    "l2_priority",
    "network.vlan.tpid",
    "network.inner.vlan.id",
    "inner_l2_priority",
    "network.inner.vlan.tpid",
    "tcp_flags",
    "icmp_type",
    "icmp_code",
    "dscp",
    "ecn",
    "fragment",
    "unstated",
];

/// The flags of `set`, the fields of a set query. `--no-reply` sets `reply`
/// to false.
pub const SET_FIELDS: [&str; 21] = [
    "ingress",
    "source.ip",
    "destination.ip",
    "network.iana_number",
    "network.transport",
    "source.port",
    "destination.port",
    "source.mac",
    "destination.mac",
    "network.vlan.id",
    "l2_priority",
    "network.vlan.tpid",
    "network.inner.vlan.id",
    "inner_l2_priority",
    "network.inner.vlan.tpid",
    "tcp_flags",
    "icmp_type",
    "icmp_code",
    "dscp",
    "ecn",
    "fragment",
];

/// The fields of a path query whose value stays a text when it is a
/// number.
const TEXT_FIELDS: [&str; 3] = ["source.ip", "destination.ip", "ingress"];

/// The selection of a table request: the filters in their order, the
/// columns, the sort order and the page size.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sel {
    /// `(<column>, <values>)` and `(<column>.<op>, <value>)`.
    pub filters: Vec<(String, String)>,
    pub columns: Option<Vec<String>>,
    pub sort: Option<Vec<String>>,
    pub limit: Option<usize>,
}

impl Sel {
    /// The selection with only filters.
    pub fn filtered(filters: Vec<(String, String)>) -> Sel {
        Sel {
            filters,
            ..Sel::default()
        }
    }

    /// The query parameters of the filters.
    pub fn filter_query(&self) -> Vec<(String, String)> {
        self.filters.clone()
    }

    /// The query parameters of the route `rows`: the filters, `columns`,
    /// `sort` and `limit`.
    pub fn query(&self) -> Vec<(String, String)> {
        let mut q = self.filter_query();
        if let Some(c) = &self.columns {
            q.push(("columns".into(), c.join(",")));
        }
        if let Some(s) = &self.sort {
            q.push(("sort".into(), s.join(",")));
        }
        if let Some(l) = self.limit {
            q.push(("limit".into(), l.to_string()));
        }
        q
    }

    /// The flags of the selection in the syntax of the command line.
    pub fn flags(&self) -> String {
        let mut out: Vec<String> = self
            .filters
            .iter()
            .map(|(k, v)| format!("--{k} {}", quoted(v)))
            .collect();
        if let Some(c) = &self.columns {
            out.push(format!("--columns {}", c.join(",")));
        }
        if let Some(s) = &self.sort {
            out.push(format!("--sort {}", s.join(",")));
        }
        if let Some(l) = self.limit {
            out.push(format!("--limit {l}"));
        }
        out.join(" ")
    }

    pub fn is_empty(&self) -> bool {
        *self == Sel::default()
    }
}

fn quoted(v: &str) -> String {
    if v.is_empty() || v.contains(char::is_whitespace) {
        format!("\"{v}\"")
    } else {
        v.to_string()
    }
}

/// The form of a table view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Form {
    Show,
    Summarize,
    Unique {
        columns: Vec<String>,
    },
    Top {
        column: String,
        count: Option<usize>,
        ascending: bool,
    },
    Lpm {
        address: String,
        column: Option<String>,
    },
    Describe,
}

impl Form {
    /// The verb of the form in the CLI.
    pub fn verb(&self) -> &'static str {
        match self {
            Form::Show => "show",
            Form::Summarize => "summarize",
            Form::Unique { .. } => "unique",
            Form::Top { .. } => "top",
            Form::Lpm { .. } => "lpm",
            Form::Describe => "describe",
        }
    }

    /// The route of the form under `.../tables/{table}/`, or `None` for
    /// `describe`, which the catalog gives.
    pub fn route(&self) -> Option<&'static str> {
        match self {
            Form::Show => Some("rows"),
            Form::Summarize => Some("summary"),
            Form::Unique { .. } => Some("unique"),
            Form::Top { .. } => Some("top"),
            Form::Lpm { .. } => Some("lpm"),
            Form::Describe => None,
        }
    }

    /// The query parameters of the form, with the selection `sel`.
    pub fn query(&self, sel: &Sel) -> Vec<(String, String)> {
        let mut q = sel.filter_query();
        match self {
            Form::Show => q = sel.query(),
            Form::Summarize | Form::Describe => {}
            Form::Unique { columns } => q.push(("columns".into(), columns.join(","))),
            Form::Top {
                column,
                count,
                ascending,
            } => {
                q.push(("column".into(), column.clone()));
                if let Some(c) = count {
                    q.push(("count".into(), c.to_string()));
                }
                if *ascending {
                    q.push(("ascending".into(), "true".into()));
                }
            }
            Form::Lpm { address, column } => {
                q.push(("address".into(), address.clone()));
                if let Some(c) = column {
                    q.push(("column".into(), c.clone()));
                }
            }
        }
        q
    }

    /// The command text of the form and a selection.
    pub fn text(&self, sel: &Sel) -> String {
        let mut words = vec![self.verb().to_string()];
        match self {
            Form::Unique { columns } => words.push(format!("--columns {}", columns.join(","))),
            Form::Top {
                column,
                count,
                ascending,
            } => {
                words.push(format!("--column {column}"));
                if let Some(c) = count {
                    words.push(format!("--count {c}"));
                }
                if *ascending {
                    words.push("--ascending".into());
                }
            }
            Form::Lpm { address, column } => {
                words.push(address.clone());
                if let Some(c) = column {
                    words.push(format!("--column {c}"));
                }
            }
            _ => {}
        }
        let flags = match self {
            Form::Show => sel.flags(),
            _ => Sel::filtered(sel.filters.clone()).flags(),
        };
        if !flags.is_empty() {
            words.push(flags);
        }
        words.join(" ")
    }
}

/// The file format of an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Csv,
    Parquet,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Csv => "csv",
            Format::Parquet => "parquet",
        }
    }
}

/// A command of the command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Tables,
    Twins,
    Twin(String),
    Quit,
    /// A form of a table.
    View {
        table: String,
        form: Form,
        sel: Sel,
    },
    /// An export of a table.
    Export {
        table: String,
        sel: Sel,
        format: Format,
        to: String,
    },
    /// A path query or a set query: the body of `POST .../queries` and the
    /// flags of the command.
    Query {
        set: bool,
        body: Map<String, Value>,
        flags: String,
    },
    /// `claim list`
    Claims,
    /// `claim run` or, with `diff`, `claim diff`: the claim, the parameters
    /// `device` and `min` in order, and the body and the flags of a path
    /// query.
    Claim {
        claim: String,
        diff: bool,
        params: Vec<(String, String)>,
        query: Option<(Map<String, Value>, String)>,
    },
    /// The difference of the current view.
    Diff,
    /// The difference of the rows of a table.
    TableDiff {
        table: String,
        sel: Sel,
    },
    /// A link-down layer `<device>:<interface>`.
    Down(String),
    /// The removal of a link-down layer.
    Up(String),
    /// The topology view of a scope.
    Topology(Scope),
    /// A search of the tables for a text.
    Search(String),
}

/// The scope of the topology view: the devices, and the device of a
/// neighbourhood with its hops.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scope {
    pub devices: Vec<String>,
    pub around: Option<String>,
    pub hops: Option<u32>,
}

impl Scope {
    pub fn is_empty(&self) -> bool {
        *self == Scope::default()
    }

    /// The parameters `device`, `around` and `hops` of the route
    /// `.../topology`.
    pub fn query(&self) -> Vec<(String, String)> {
        let mut q = Vec::new();
        if !self.devices.is_empty() {
            q.push(("device".into(), self.devices.join(",")));
        }
        if let Some(a) = &self.around {
            q.push(("around".into(), a.clone()));
        }
        if let Some(h) = self.hops {
            q.push(("hops".into(), h.to_string()));
        }
        q
    }

    /// The flags of the scope in the syntax of the command line.
    pub fn flags(&self) -> String {
        self.query()
            .iter()
            .map(|(k, v)| format!("--{k} {}", quoted(v)))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Reads the flags `--device`, `--around` and `--hops` of `topology`.
/// `--hops` needs `--around`.
fn topology(args: &[String]) -> Result<Command, String> {
    let mut s = Scope::default();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(flag) = a.strip_prefix("--") else {
            return Err(format!("{a} is not a flag"));
        };
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("--{flag} has no value"))?
            .clone();
        i += 2;
        match flag {
            "device" => s.devices = list(&value),
            "around" => s.around = Some(value),
            "hops" => {
                s.hops = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--hops {value} is not a number"))?,
                )
            }
            f => return Err(format!("--{f} is not a flag of topology")),
        }
    }
    if s.hops.is_some() && s.around.is_none() {
        return Err("--hops needs --around".into());
    }
    Ok(Command::Topology(s))
}

/// The words of a text. A pair of `"` holds a word with spaces.
pub fn words(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quoted = false;
    for ch in text.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                in_word = true;
            }
            c if c.is_whitespace() && !quoted => {
                if in_word {
                    out.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            c => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if quoted {
        return Err("a \" has no closing \"".into());
    }
    if in_word {
        out.push(word);
    }
    Ok(out)
}

fn list(v: &str) -> Vec<String> {
    v.split(',').map(str::to_string).collect()
}

fn check_columns(t: &TableEntry, names: &[String]) -> Result<(), String> {
    for n in names {
        let n = n.strip_prefix('-').unwrap_or(n);
        if t.column(n).is_none() {
            return Err(format!("{} has no column {n}", t.name));
        }
    }
    Ok(())
}

/// Reads a command. A command with no table name applies to the table
/// `current`.
pub fn parse(text: &str, catalog: &Catalog, current: Option<&str>) -> Result<Command, String> {
    let w = words(text)?;
    let Some(first) = w.first() else {
        return Err("the command is empty".into());
    };
    if first == "path" || first == "set" {
        return query(first == "set", &w[1..]);
    }
    if first == "claim" {
        return claim(&w[1..]);
    }
    if first == "topology" {
        return topology(&w[1..]);
    }
    if first == "search" {
        let q = w[1..].join(" ");
        if q.trim().is_empty() {
            return Err("search needs a text".into());
        }
        return Ok(Command::Search(q));
    }
    match (first.as_str(), w.len()) {
        ("tables", 1) => return Ok(Command::Tables),
        ("twins", 1) => return Ok(Command::Twins),
        ("quit", 1) => return Ok(Command::Quit),
        ("twin", 2) => return Ok(Command::Twin(w[1].clone())),
        ("diff", 1) => return Ok(Command::Diff),
        ("down", 2) => return link(&w[1]).map(Command::Down),
        ("up", 2) => return link(&w[1]).map(Command::Up),
        ("down" | "up", _) => return Err(format!("use {first} <device>:<interface>")),
        _ => {}
    }
    let (table, rest) = match catalog.table(first) {
        Some(t) => (t, &w[1..]),
        None => {
            let name = current.ok_or_else(|| format!("{first} is not a command or a table"))?;
            let t = catalog
                .table(name)
                .ok_or_else(|| format!("{name} is not a table"))?;
            (t, &w[..])
        }
    };
    let (verb, args) = match rest.split_first() {
        Some((v, a)) => (v.as_str(), a),
        None => ("show", rest),
    };
    let verbs = [
        "show",
        "summarize",
        "unique",
        "top",
        "lpm",
        "describe",
        "diff",
        "export",
    ];
    if !verbs.contains(&verb) {
        return Err(format!("{verb} is not a verb of a table"));
    }
    let mut sel = Sel::default();
    let mut unique: Option<Vec<String>> = None;
    let mut column: Option<String> = None;
    let mut count: Option<usize> = None;
    let mut ascending = false;
    let mut format = Format::Csv;
    let mut to: Option<String> = None;
    let mut address: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(flag) = a.strip_prefix("--") else {
            if verb == "lpm" && address.is_none() {
                address = Some(a.clone());
                i += 1;
                continue;
            }
            return Err(format!("{a} is not a flag"));
        };
        if flag == "ascending" && verb == "top" {
            ascending = true;
            i += 1;
            continue;
        }
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("--{flag} has no value"))?
            .clone();
        i += 2;
        match flag {
            "columns" if verb == "unique" => unique = Some(list(&value)),
            "columns" => sel.columns = Some(list(&value)),
            "sort" => sel.sort = Some(list(&value)),
            "limit" => {
                sel.limit = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--limit {value} is not a number"))?,
                )
            }
            "column" if verb == "top" || verb == "lpm" => column = Some(value),
            "count" if verb == "top" => {
                count = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--count {value} is not a number"))?,
                )
            }
            "as" if verb == "export" => {
                format = match value.as_str() {
                    "csv" => Format::Csv,
                    "parquet" => Format::Parquet,
                    _ => return Err(format!("--as {value} is not csv or parquet")),
                }
            }
            "to" if verb == "export" => to = Some(value),
            f => {
                let name = f.split_once('.').map_or(f, |(c, _)| c);
                if table.column(name).is_none() {
                    return Err(format!("{} has no column {name}", table.name));
                }
                sel.filters.push((f.to_string(), value));
            }
        }
    }
    for names in [&sel.columns, &sel.sort, &unique].into_iter().flatten() {
        check_columns(table, names)?;
    }
    if let Some(c) = &column {
        check_columns(table, std::slice::from_ref(c))?;
    }
    let name = table.name.clone();
    let form = match verb {
        "show" => Form::Show,
        "summarize" => Form::Summarize,
        "describe" => Form::Describe,
        "unique" => Form::Unique {
            columns: unique.ok_or("unique needs --columns")?,
        },
        "top" => Form::Top {
            column: column.ok_or("top needs --column")?,
            count,
            ascending,
        },
        "lpm" => Form::Lpm {
            address: address.ok_or("lpm needs an address")?,
            column,
        },
        "diff" => {
            if !sel.filters.is_empty() || sel.sort.is_some() {
                return Err("diff takes only --columns and --limit".into());
            }
            return Ok(Command::TableDiff { table: name, sel });
        }
        _ => {
            return Ok(Command::Export {
                table: name,
                sel,
                format,
                to: to.ok_or("export needs --to")?,
            });
        }
    };
    Ok(Command::View {
        table: name,
        form,
        sel,
    })
}

/// The text of a link-down layer `<device>:<interface>`.
fn link(text: &str) -> Result<String, String> {
    match text.split_once(':') {
        Some((d, i)) if !d.is_empty() && !i.is_empty() => Ok(text.to_string()),
        _ => Err(format!("{text} is not <device>:<interface>")),
    }
}

/// Reads `claim list`, `claim run <claim> [flags]` and `claim diff <claim>
/// [flags]`. `--device` and `--min` are parameters of the claim, and the
/// other flags are the flags of a path query. `claim diff` takes only
/// `--device` and `--min`.
fn claim(args: &[String]) -> Result<Command, String> {
    let usage = || "use claim list, claim run <claim> or claim diff <claim>".to_string();
    let verb = args.first().map(String::as_str);
    match (verb, args.len()) {
        (Some("list"), 1) => return Ok(Command::Claims),
        (Some("run" | "diff"), _) => {}
        _ => return Err(usage()),
    }
    let diff = verb == Some("diff");
    let Some(name) = args.get(1).filter(|n| !n.starts_with("--")) else {
        return Err(format!("claim {} needs a claim", args[0]));
    };
    let mut params = Vec::new();
    let mut rest = Vec::new();
    let mut i = 2;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "--device" | "--min" => {
                let v = args.get(i + 1).ok_or_else(|| format!("{a} has no value"))?;
                if a == "--min" && v.parse::<u64>().is_err() {
                    return Err(format!("--min {v} is not a number"));
                }
                params.push((a[2..].to_string(), v.clone()));
                i += 2;
            }
            f if f.starts_with("--") && f != "--no-reply" => {
                rest.extend(args[i..].iter().take(2).cloned());
                i += 2;
            }
            _ => {
                rest.push(a.clone());
                i += 1;
            }
        }
    }
    let query = match rest.first() {
        None => None,
        Some(f) if diff => return Err(format!("{f} is not a flag of claim diff")),
        Some(_) if params.iter().any(|(k, _)| k == "device") => {
            return Err("a claim runs on a query or on the devices of --device".into());
        }
        Some(_) => Some(query_body(false, &rest)?),
    };
    Ok(Command::Claim {
        claim: name.clone(),
        diff,
        params,
        query,
    })
}

/// Reads the flags of `path` or `set` into the body of a query. A path
/// query takes a number for each field other than the addresses and
/// `ingress`, and `tcp_flags` as a comma list. A set query takes each value
/// as a text and has `mode` `set`.
fn query(set: bool, args: &[String]) -> Result<Command, String> {
    let (body, flags) = query_body(set, args)?;
    Ok(Command::Query { set, body, flags })
}

/// The body of a query and the flags of the command.
pub(crate) fn query_body(
    set: bool,
    args: &[String],
) -> Result<(Map<String, Value>, String), String> {
    let (verb, fields): (&str, &[&str]) = if set {
        ("set", &SET_FIELDS[..])
    } else {
        ("path", &PATH_FIELDS[..])
    };
    let mut body = Map::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let Some(flag) = a.strip_prefix("--") else {
            return Err(format!("{a} is not a flag"));
        };
        if flag == "no-reply" {
            body.insert("reply".into(), Value::Bool(false));
            i += 1;
            continue;
        }
        if !fields.contains(&flag) {
            return Err(format!("--{flag} is not a flag of {verb}"));
        }
        let v = args
            .get(i + 1)
            .ok_or_else(|| format!("--{flag} has no value"))?;
        i += 2;
        let value = match flag {
            _ if set => Value::from(v.as_str()),
            "tcp_flags" => Value::from(v.split(',').collect::<Vec<_>>()),
            f if TEXT_FIELDS.contains(&f) => Value::from(v.as_str()),
            _ => v
                .parse::<u64>()
                .map_or_else(|_| Value::from(v.as_str()), Value::from),
        };
        body.insert(flag.to_string(), value);
    }
    if set {
        body.insert("mode".into(), Value::from("set"));
    }
    let flags = args
        .iter()
        .map(|a| quoted(a.as_str()))
        .collect::<Vec<_>>()
        .join(" ");
    Ok((body, flags))
}
