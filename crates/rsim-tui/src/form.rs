//! The query form of the Trace tab: the fields of a path query or a set
//! query, the popup lists of the choices and of the completion, the
//! validation, the Recent panel and the run of the query.

use std::net::IpAddr;
use std::time::Duration;

use ratatui::buffer::Buffer;
use ratatui::crossterm::event::KeyCode;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::widgets::{Clear, Widget};
use serde_json::{Map, Value};

use crate::app::{App, Job, Want};
use crate::trace::{Row, draw_list, outcome};
use crate::view::{GAP, put, width};

/// The kind of a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An address, or in a set query a list of addresses and prefixes.
    Address,
    /// A number up to the bound, or in a set query a list of numbers and
    /// ranges.
    Number(u32),
    /// A MAC address of 6 hex bytes with colons.
    Mac,
    /// One of the values, the first one is the default.
    Choice(&'static [&'static str]),
    /// `<device>/<interface>`, or empty for the ingress from the attachment
    /// records of the source.
    Ingress,
}

/// A field of the form: the field of the query, the label, the kind, and
/// true for a field of `More fields`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldDef {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: Kind,
    pub more: bool,
}

const fn field(key: &'static str, label: &'static str, kind: Kind, more: bool) -> FieldDef {
    FieldDef {
        key,
        label,
        kind,
        more,
    }
}

/// The fields of the form in their order.
pub const FIELDS: [FieldDef; 16] = [
    field("source.ip", "Source", Kind::Address, false),
    field("destination.ip", "Destination", Kind::Address, false),
    field(
        "network.transport",
        "Transport",
        Kind::Choice(&["any", "tcp", "udp", "icmp", "icmpv6"]),
        false,
    ),
    field("source.port", "Source port", Kind::Number(65535), false),
    field(
        "destination.port",
        "Destination port",
        Kind::Number(65535),
        false,
    ),
    field("ingress", "Ingress", Kind::Ingress, false),
    field("reply", "Reply", Kind::Choice(&["on", "off"]), false),
    field("source.mac", "Source MAC", Kind::Mac, true),
    field("destination.mac", "Destination MAC", Kind::Mac, true),
    field("network.vlan.id", "VLAN", Kind::Number(4095), true),
    field("dscp", "DSCP", Kind::Number(63), true),
    field("ecn", "ECN", Kind::Number(3), true),
    field(
        "fragment",
        "Fragment",
        Kind::Choice(&["any", "unfragmented", "first", "later"]),
        true,
    ),
    field("icmp_type", "ICMP type", Kind::Number(255), true),
    field("icmp_code", "ICMP code", Kind::Number(255), true),
    field(
        "unstated",
        "Unstated fields",
        Kind::Choice(&["defaults", "all"]),
        true,
    ),
];

/// The index of the field Ingress in `FIELDS`.
pub const INGRESS: usize = 5;

/// The TCP flags of the check boxes.
pub const TCP_FLAGS: [&str; 8] = ["syn", "ack", "fin", "rst", "psh", "urg", "ece", "cwr"];

/// The time from the last key to the request of the completion.
pub const DEBOUNCE: Duration = Duration::from_millis(200);

/// The rows of the completion of an address.
pub const ADDRESS_ROWS: usize = 8;

/// The rows of the completion of an ingress.
pub const INGRESS_ROWS: usize = 20;

/// The most queries of the Recent panel.
pub const RECENT: usize = 20;

/// The width of the labels of the form.
const LABEL_W: u16 = 18;

/// The width of the values of the form.
const VALUE_W: u16 = 34;

/// An item of the form that takes the focus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    Mode,
    Field(usize),
    More,
    Flags,
    Run,
    Clear,
    Recent,
}

/// The popup list of a field: the value and the text of each line, and the
/// selected line. A completion list opens with no selected line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Popup {
    pub items: Vec<(String, String)>,
    pub selected: Option<usize>,
}

/// A query of the session.
#[derive(Clone, Debug, PartialEq)]
pub struct Recent {
    pub set: bool,
    pub body: Map<String, Value>,
    pub flags: String,
    pub generation: u64,
    /// The verdicts of the paths, each once, when the answer arrived.
    pub outcome: Option<String>,
}

/// The state of the query form.
#[derive(Clone, Debug, PartialEq)]
pub struct QueryForm {
    /// True for a set query.
    pub set: bool,
    /// The text of each field of `FIELDS`.
    pub values: Vec<String>,
    /// The cursor of each text field, in characters.
    pub cursors: Vec<usize>,
    /// The TCP flags that are on, in the order of `TCP_FLAGS`.
    pub flags: [bool; 8],
    raw_flags: Option<String>,
    original: Map<String, Value>,
    /// The TCP flag with the focus in the item `Flags`.
    pub flag_at: usize,
    pub item: Item,
    /// True while `More fields` is open.
    pub more: bool,
    /// True while the form shows all fields; false for the row of the query.
    pub open: bool,
    /// True while the form has the keys.
    pub active: bool,
    /// True after a run with a field that is not valid.
    pub tried: bool,
    pub popup: Option<Popup>,
    /// The field of a completion request and the time since its last key.
    pub pending: Option<(usize, Duration)>,
    /// The generation of the completion requests.
    pub generation: u64,
    /// The selected row of the Recent panel.
    pub recent_at: usize,
    /// The rows of the items of the last frame, for the mouse.
    pub rows: Vec<(Item, Rect)>,
    /// The cell under the popup list: the left column and the row.
    pub popup_at: Option<(u16, u16)>,
    /// The cursor of the focused text field in the last frame.
    pub cursor_at: Option<(u16, u16)>,
}

impl Default for QueryForm {
    fn default() -> Self {
        QueryForm {
            set: false,
            values: FIELDS.iter().map(default_value).collect(),
            cursors: vec![0; FIELDS.len()],
            flags: [false; 8],
            raw_flags: None,
            original: Map::new(),
            flag_at: 0,
            item: Item::Field(0),
            more: false,
            open: true,
            active: true,
            tried: false,
            popup: None,
            pending: None,
            generation: 0,
            recent_at: 0,
            rows: Vec::new(),
            popup_at: None,
            cursor_at: None,
        }
    }
}

fn default_value(f: &FieldDef) -> String {
    match f.kind {
        Kind::Choice(options) => options[0].to_string(),
        _ => String::new(),
    }
}

/// True if a text is an IP address or a prefix.
fn address_or_prefix(t: &str) -> bool {
    match t.split_once('/') {
        Some((a, len)) => match (a.parse::<IpAddr>(), len.parse::<u8>()) {
            (Ok(IpAddr::V4(_)), Ok(l)) => l <= 32,
            (Ok(IpAddr::V6(_)), Ok(l)) => l <= 128,
            _ => false,
        },
        None => t.parse::<IpAddr>().is_ok(),
    }
}

/// True if a text is a number up to `max`, or with `range` a range `a-b`.
fn number(t: &str, max: u32, range: bool) -> bool {
    let one = |x: &str| x.parse::<u32>().is_ok_and(|n| n <= max);
    match t.split_once('-') {
        Some((a, b)) if range => one(a) && one(b),
        _ => one(t),
    }
}

/// True if a text is a MAC address of 6 hex bytes with colons.
fn mac(t: &str) -> bool {
    let parts: Vec<&str> = t.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// The text of a JSON value of a query body.
fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(a) if a.is_empty() => "0".into(),
        Value::Array(a) => a.iter().map(value_text).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}

fn field_value(f: &FieldDef, body: &Map<String, Value>) -> String {
    let value = match f.key {
        "reply" if body.get("reply") == Some(&Value::Bool(false)) => return "off".into(),
        "reply" => return "on".into(),
        "network.transport" => body.get(f.key).or_else(|| body.get("network.iana_number")),
        key => body.get(key),
    };
    value.map_or_else(|| default_value(f), value_text)
}

fn flag_values(set: bool, value: &Value) -> (Option<String>, [bool; 8]) {
    let text = value_text(value);
    let flags: Vec<_> = text.split(if set { '+' } else { ',' }).collect();
    if flags.iter().all(|f| TCP_FLAGS.contains(f)) {
        (None, TCP_FLAGS.map(|f| flags.contains(&f)))
    } else {
        (Some(text), [false; 8])
    }
}

impl QueryForm {
    /// The items in the order of the focus.
    pub fn items(&self, recent: bool) -> Vec<Item> {
        let mut out = vec![Item::Mode];
        out.extend(
            (0..FIELDS.len())
                .filter(|&i| !FIELDS[i].more)
                .map(Item::Field),
        );
        out.push(Item::More);
        if self.more {
            out.extend(
                (0..FIELDS.len())
                    .filter(|&i| FIELDS[i].more)
                    .map(Item::Field),
            );
            out.push(Item::Flags);
        }
        out.extend([Item::Run, Item::Clear]);
        if recent {
            out.push(Item::Recent);
        }
        out
    }

    /// True if an item is a text field.
    pub fn is_text(&self, item: Item) -> bool {
        matches!(item, Item::Field(i) if !matches!(FIELDS[i].kind, Kind::Choice(_)))
    }

    /// The reason why the value of a field is not valid.
    pub fn invalid(&self, i: usize) -> Option<&'static str> {
        let v = self.values[i].trim();
        if v.is_empty() {
            return (i < 2 && !self.set && self.tried).then_some("required");
        }
        // The API also accepts names for ICMP types and set expressions
        // outside the form's input syntax. Keep those values verbatim.
        if (self.set || FIELDS[i].key == "icmp_type")
            && self.set == self.original.contains_key("mode")
            && self.original.contains_key(FIELDS[i].key)
            && self.values[i] == field_value(&FIELDS[i], &self.original)
        {
            return None;
        }
        let parts: Vec<&str> = if self.set {
            v.split(',').collect()
        } else {
            vec![v]
        };
        let ok = |f: &dyn Fn(&str) -> bool| parts.iter().all(|p| f(p.trim()));
        match FIELDS[i].kind {
            Kind::Address if self.set => {
                (!ok(&address_or_prefix)).then_some("not an address or prefix")
            }
            Kind::Address => v.parse::<IpAddr>().is_err().then_some("not an address"),
            Kind::Number(max) => (!ok(&|p| number(p, max, self.set))).then_some(if max == 65535 {
                "not a port"
            } else {
                "out of range"
            }),
            Kind::Mac => (!ok(&mac)).then_some("not a MAC address"),
            Kind::Ingress => {
                let good = v
                    .split_once('/')
                    .is_some_and(|(d, n)| !d.is_empty() && !n.is_empty());
                (!good).then_some("not device/interface")
            }
            Kind::Choice(_) => None,
        }
    }

    fn unchanged(&self, key: &str) -> bool {
        let key = match key {
            "network.iana_number" => "network.transport",
            "tcp_flags" => {
                return self.original.get(key).is_some_and(|v| {
                    let (raw, flags) = flag_values(self.set, v);
                    self.raw_flags == raw && self.flags == flags
                });
            }
            other => other,
        };
        FIELDS
            .iter()
            .position(|f| f.key == key)
            .is_none_or(|i| self.values[i] == field_value(&FIELDS[i], &self.original))
    }

    /// The flags of the query in the syntax of the command `path` or `set`.
    pub fn args(&self) -> Vec<String> {
        let mut out = Vec::new();
        let same_transport = self.unchanged("network.transport");
        for (i, f) in FIELDS.iter().enumerate() {
            let v = self.values[i].trim();
            if f.key == "network.transport" && same_transport && !self.original.contains_key(f.key)
            {
                continue;
            }
            match f.kind {
                Kind::Choice(options) if f.key == "reply" => {
                    if v != options[0] {
                        out.push("--no-reply".to_string());
                    }
                }
                Kind::Choice(options)
                    if v == options[0]
                        && self.original.get(f.key).and_then(Value::as_str) != Some(v) => {}
                _ if v.is_empty() => {}
                _ => {
                    out.push(format!("--{}", f.key));
                    out.push(v.to_string());
                }
            }
        }
        let on: Vec<&str> = TCP_FLAGS
            .iter()
            .zip(self.flags)
            .filter(|(_, on)| *on)
            .map(|(f, _)| *f)
            .collect();
        if let Some(original) = self.original.get("tcp_flags")
            && self.set == self.original.contains_key("mode")
            && self.unchanged("tcp_flags")
        {
            out.push("--tcp_flags".to_string());
            out.push(value_text(original));
        } else if let Some(flags) = &self.raw_flags {
            out.push("--tcp_flags".to_string());
            out.push(flags.clone());
        } else if !on.is_empty() {
            out.push("--tcp_flags".to_string());
            out.push(on.join(if self.set { "+" } else { "," }));
        }
        for key in crate::command::PATH_FIELDS {
            if key != "tcp_flags"
                && (key != "network.iana_number" || same_transport)
                && !FIELDS.iter().any(|f| f.key == key)
                && let Some(v) = self.original.get(key)
            {
                out.extend([format!("--{key}"), value_text(v)]);
            }
        }
        out
    }

    fn request(&self) -> Result<(Map<String, Value>, String), String> {
        if !self.set
            && self.original.contains_key("mode")
            && self.raw_flags.as_deref().is_some_and(|s| s != "0")
        {
            return Err("Choose TCP flags for one path or keep the set query.".into());
        }
        let (mut body, flags) = crate::command::query_body(self.set, &self.args())?;
        if self.set == self.original.contains_key("mode") {
            for (key, value) in &self.original {
                if self.unchanged(key) {
                    body.insert(key.clone(), value.clone());
                }
            }
        }
        if body.contains_key("reply_tcp_flags")
            && (self.value("reply") == "off"
                || (!self.set && !matches!(self.transport(), "tcp" | "6")))
        {
            return Err(
                "The command specifies TCP reply flags. Keep a TCP reply or edit the command."
                    .into(),
            );
        }
        if !body.contains_key("network.vlan.id")
            && ["l2_priority", "network.vlan.tpid", "network.inner.vlan.id"]
                .iter()
                .any(|key| body.contains_key(*key))
            && self.original.contains_key("network.vlan.id")
        {
            return Err(
                "The command specifies VLAN details. Keep the VLAN or edit the command.".into(),
            );
        }
        Ok((body, flags))
    }

    /// Sets the fields from the body of a query.
    pub fn fill(&mut self, set: bool, body: &Map<String, Value>) {
        self.set = set;
        self.original.clone_from(body);
        for (i, f) in FIELDS.iter().enumerate() {
            self.values[i] = field_value(f, body);
            self.cursors[i] = self.values[i].chars().count();
        }
        (self.raw_flags, self.flags) = body
            .get("tcp_flags")
            .map(|v| flag_values(set, v))
            .unwrap_or_default();
        if FIELDS
            .iter()
            .enumerate()
            .any(|(i, f)| f.more && self.values[i] != default_value(f))
            || self.raw_flags.is_some()
            || self.flags.iter().any(|f| *f)
        {
            self.more = true;
        }
    }

    /// Moves the focus by `by` items.
    fn move_by(&mut self, recent: bool, by: isize) {
        let items = self.items(recent);
        let at = items.iter().position(|i| *i == self.item).unwrap_or(0) as isize;
        let n = items.len() as isize;
        self.item = items[(at + by).rem_euclid(n) as usize];
        self.generation += 1;
        self.popup = None;
        self.pending = None;
    }

    /// Edits the text field `i` with a key, and gives true if the text
    /// changed.
    fn edit(&mut self, i: usize, code: KeyCode) -> bool {
        let mut chars: Vec<char> = self.values[i].chars().collect();
        let c = self.cursors[i].min(chars.len());
        let changed = match code {
            KeyCode::Char(x) => {
                chars.insert(c, x);
                self.cursors[i] = c + 1;
                true
            }
            KeyCode::Backspace if c > 0 => {
                chars.remove(c - 1);
                self.cursors[i] = c - 1;
                true
            }
            KeyCode::Delete if c < chars.len() => {
                chars.remove(c);
                true
            }
            KeyCode::Left => {
                self.cursors[i] = c.saturating_sub(1);
                false
            }
            KeyCode::Right => {
                self.cursors[i] = (c + 1).min(chars.len());
                false
            }
            KeyCode::Home => {
                self.cursors[i] = 0;
                false
            }
            KeyCode::End => {
                self.cursors[i] = chars.len();
                false
            }
            _ => false,
        };
        self.values[i] = chars.into_iter().collect();
        changed
    }

    fn value(&self, key: &str) -> &str {
        FIELDS
            .iter()
            .zip(&self.values)
            .find(|(f, _)| f.key == key)
            .map_or("", |(_, value)| value.as_str())
    }

    fn connection_defaults(&self) -> bool {
        self.value("unstated") != "all"
    }

    fn transport(&self) -> &str {
        if self.value("fragment") == "later" {
            ""
        } else {
            self.value("network.transport")
        }
    }

    /// The displayed value and whether it is a placeholder.
    fn shown(&self, i: usize) -> (String, bool) {
        let v = &self.values[i];
        if v.is_empty() {
            let empty = match FIELDS[i].key {
                "ingress" => "auto",
                _ if !self.connection_defaults() => "any",
                "source.port" if matches!(self.transport(), "tcp" | "udp") => "49152-65535",
                "dscp" | "ecn" => "0",
                "network.vlan.id" => "untagged",
                "icmp_type" if self.transport() == "icmp" => "8",
                "icmp_code" if self.transport() == "icmp" => "0",
                _ => "any",
            };
            (empty.to_string(), true)
        } else {
            if FIELDS[i].key == "fragment" && v == "any" && self.connection_defaults() {
                return ("unfragmented".to_string(), true);
            }
            (v.clone(), false)
        }
    }
}

impl App {
    /// The keys of the query form while it has the keys. `None` for a key
    /// that the form does not take.
    pub(crate) fn form_key(&mut self, code: KeyCode) -> Option<Vec<Job>> {
        let recent = !self.recent.is_empty();
        let f = &mut self.form;
        if let Some(p) = &mut f.popup {
            match code {
                KeyCode::Up => {
                    p.selected = p.selected.and_then(|k| k.checked_sub(1));
                    return Some(Vec::new());
                }
                KeyCode::Down => {
                    let last = p.items.len().saturating_sub(1);
                    p.selected = Some(p.selected.map_or(0, |k| (k + 1).min(last)));
                    return Some(Vec::new());
                }
                KeyCode::Enter if p.selected.is_some() => {
                    let value = p
                        .selected
                        .and_then(|k| p.items.get(k))
                        .map(|(v, _)| v.clone());
                    f.popup = None;
                    if let (Item::Field(i), Some(v)) = (f.item, value) {
                        f.cursors[i] = v.chars().count();
                        f.values[i] = v;
                    }
                    return Some(Vec::new());
                }
                KeyCode::Esc => {
                    f.popup = None;
                    return Some(Vec::new());
                }
                KeyCode::Enter | KeyCode::Tab | KeyCode::BackTab => f.popup = None,
                _ => {}
            }
        }
        let item = f.item;
        let text = f.is_text(item);
        match (code, item) {
            (KeyCode::Esc, _) => {
                f.active = false;
                f.pending = None;
                Some(Vec::new())
            }
            (KeyCode::Down, Item::Recent) => {
                f.recent_at = (f.recent_at + 1).min(self.recent.len().saturating_sub(1));
                Some(Vec::new())
            }
            (KeyCode::Up, Item::Recent) if f.recent_at > 0 => {
                f.recent_at -= 1;
                Some(Vec::new())
            }
            (KeyCode::Tab | KeyCode::Down, _) => {
                f.move_by(recent, 1);
                Some(Vec::new())
            }
            (KeyCode::BackTab | KeyCode::Up, _) => {
                f.move_by(recent, -1);
                Some(Vec::new())
            }
            (KeyCode::Enter, Item::Field(i)) if !text => {
                let Kind::Choice(options) = FIELDS[i].kind else {
                    return Some(Vec::new());
                };
                let selected = options.iter().position(|o| *o == f.values[i]).unwrap_or(0);
                f.popup = Some(Popup {
                    items: options
                        .iter()
                        .map(|o| (o.to_string(), o.to_string()))
                        .collect(),
                    selected: Some(selected),
                });
                Some(Vec::new())
            }
            (KeyCode::Enter, Item::Field(_) | Item::Run) => Some(self.form_run()),
            (KeyCode::Enter | KeyCode::Char(' '), Item::Mode) => {
                f.set = !f.set;
                Some(Vec::new())
            }
            (KeyCode::Left | KeyCode::Right, Item::Mode) => {
                f.set = code == KeyCode::Right;
                Some(Vec::new())
            }
            (KeyCode::Enter | KeyCode::Char(' '), Item::More) => {
                f.more = !f.more;
                Some(Vec::new())
            }
            (KeyCode::Enter | KeyCode::Char(' '), Item::Flags) => {
                f.raw_flags = None;
                f.flags[f.flag_at] = !f.flags[f.flag_at];
                Some(Vec::new())
            }
            (KeyCode::Left, Item::Flags) => {
                f.flag_at = f.flag_at.saturating_sub(1);
                Some(Vec::new())
            }
            (KeyCode::Right, Item::Flags) => {
                f.flag_at = (f.flag_at + 1).min(TCP_FLAGS.len() - 1);
                Some(Vec::new())
            }
            (KeyCode::Enter, Item::Clear) => {
                let recent_at = f.recent_at;
                *f = QueryForm {
                    item: Item::Field(0),
                    recent_at,
                    ..QueryForm::default()
                };
                Some(Vec::new())
            }
            (KeyCode::Enter, Item::Recent) => {
                let r = self.recent.get(f.recent_at)?.clone();
                Some(self.run_query(r.set, r.body, r.flags))
            }
            (KeyCode::Left | KeyCode::Right, Item::Field(i)) if !text => {
                if let Kind::Choice(options) = FIELDS[i].kind {
                    let at = options.iter().position(|o| *o == f.values[i]).unwrap_or(0);
                    let next = if code == KeyCode::Right {
                        (at + 1) % options.len()
                    } else {
                        (at + options.len() - 1) % options.len()
                    };
                    f.values[i] = options[next].to_string();
                }
                Some(Vec::new())
            }
            (KeyCode::Char('x'), _) if !text => {
                f.values.swap(0, 1);
                f.cursors.swap(0, 1);
                Some(Vec::new())
            }
            (
                KeyCode::Char(_)
                | KeyCode::Backspace
                | KeyCode::Delete
                | KeyCode::Left
                | KeyCode::Right
                | KeyCode::Home
                | KeyCode::End,
                Item::Field(i),
            ) if text => {
                if f.edit(i, code) {
                    // Invalidate a response already in flight during the new debounce interval.
                    f.generation += 1;
                    f.popup = None;
                    f.pending = (i < 2 || i == INGRESS).then_some((i, Duration::ZERO));
                }
                Some(Vec::new())
            }
            _ => None,
        }
    }

    /// Runs the query of the form when each field is valid, else moves the
    /// focus to the first field that is not valid.
    pub(crate) fn form_run(&mut self) -> Vec<Job> {
        self.form.tried = true;
        self.form.popup = None;
        self.form.pending = None;
        if let Some(i) = (0..FIELDS.len()).find(|&i| self.form.invalid(i).is_some()) {
            if FIELDS[i].more {
                self.form.more = true;
            }
            self.form.item = Item::Field(i);
            return Vec::new();
        }
        self.form.tried = false;
        match self.form.request() {
            Ok((body, flags)) => self.run_query(self.form.set, body, flags),
            Err(e) => {
                self.error = Some(e);
                Vec::new()
            }
        }
    }

    /// Advances the time of a completion request and gives the request
    /// when the time reaches `DEBOUNCE`.
    pub(crate) fn form_tick(&mut self, dt: Duration) -> Vec<Job> {
        let Some((i, t)) = &mut self.form.pending else {
            return Vec::new();
        };
        *t += dt;
        if *t < DEBOUNCE {
            return Vec::new();
        }
        let i = *i;
        self.form.pending = None;
        let text = self.form.values[i].trim().to_string();
        let Some(twin) = self.pinned.clone() else {
            return Vec::new();
        };
        if text.is_empty() {
            return Vec::new();
        }
        self.form.generation += 1;
        let generation = self.form.generation;
        let mut query = self.down();
        let table = if i == INGRESS {
            let device = text.split('/').next().unwrap_or_default().to_string();
            query.push(("device.contains".to_string(), device));
            query.push(("limit".to_string(), INGRESS_ROWS.to_string()));
            "interfaces"
        } else {
            let key = if text.chars().any(|c| c.is_ascii_digit() || c == ':') {
                "address.contains"
            } else {
                "host.contains"
            };
            query.push((key.to_string(), text));
            query.push(("limit".to_string(), ADDRESS_ROWS.to_string()));
            "attachments"
        };
        vec![self.json(
            Want::Complete {
                generation,
                field: i,
            },
            format!("/v1/twins/{twin}/tables/{table}/rows"),
            query,
        )]
    }

    /// Takes the rows of a completion request: the popup list of the field
    /// when it still has the focus.
    pub(crate) fn complete_done(&mut self, generation: u64, i: usize, value: Value) -> Vec<Job> {
        if generation != self.form.generation || self.form.item != Item::Field(i) {
            return Vec::new();
        }
        let columns: Vec<String> = value["columns"]
            .as_array()
            .map(|c| {
                c.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let at = |row: &Value, name: &str| {
            columns
                .iter()
                .position(|c| c == name)
                .and_then(|k| row.get(k))
                .map(value_text)
                .unwrap_or_default()
        };
        let rows = value["rows"].as_array().cloned().unwrap_or_default();
        let items: Vec<(String, String)> = rows
            .iter()
            .map(|r| {
                let (device, interface) = (at(r, "device"), at(r, "interface"));
                if i == INGRESS {
                    let v = format!("{device}/{interface}");
                    (v.clone(), v)
                } else {
                    let address = at(r, "address");
                    let host = at(r, "host");
                    let label = [address.as_str(), host.as_str(), &device, &interface]
                        .iter()
                        .filter(|x| !x.is_empty())
                        .copied()
                        .collect::<Vec<_>>()
                        .join("  ");
                    (address, label)
                }
            })
            .collect();
        self.form.popup = (!items.is_empty()).then_some(Popup {
            items,
            selected: None,
        });
        Vec::new()
    }

    /// The keys of the key line while the form has the keys.
    pub(crate) fn form_keys(&self) -> Vec<(&'static str, &'static str)> {
        let f = &self.form;
        let mut k = vec![("Tab", "next field")];
        if f.popup.as_ref().is_some_and(|p| p.selected.is_some()) {
            k.push(("Enter", "take"));
        } else {
            match f.item {
                Item::Field(i) if !f.is_text(Item::Field(i)) => k.push(("Enter", "select")),
                Item::Mode | Item::More => k.push(("Enter", "switch")),
                Item::Flags => k.push(("Space", "toggle")),
                Item::Clear => k.push(("Enter", "clear")),
                _ => k.push(("Enter", "run")),
            }
        }
        if !f.is_text(f.item) {
            k.push(("x", "swap source and destination"));
        }
        k.push(("Esc", "leave form"));
        k
    }

    /// The height of the open form.
    pub(crate) fn form_height(&self) -> u16 {
        let more = if self.form.more {
            FIELDS.iter().filter(|f| f.more).count() as u16 + 1
        } else {
            0
        };
        2 + 1 + 7 + 1 + more + 1
    }

    /// Draws the open form in `area` and the Recent panel at its right.
    pub(crate) fn draw_form(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let recent_w = if area.width >= 110 && !self.recent.is_empty() {
            area.width - 76
        } else {
            0
        };
        let form_area = Rect::new(area.x, area.y, area.width - recent_w, area.height);
        let block = self.block("Query", self.form.active);
        let inner = block.inner(form_area);
        block.render(form_area, buf);
        self.form.rows.clear();
        self.form.popup_at = None;
        self.form.cursor_at = None;
        if inner.height == 0 || inner.width < 8 {
            return;
        }
        let right = inner.right().saturating_sub(1);
        let active = self.form.active;
        let focus = |item: Item, f: &QueryForm| active && f.item == item;
        let mut y = inner.y;
        let bottom = inner.bottom();
        let label_style = |on: bool| {
            if on {
                Style::new().fg(t.action_ink).add_modifier(Modifier::BOLD)
            } else {
                Style::new().fg(t.ink_muted)
            }
        };
        // Scroll the focus into short forms, including the single visible row at 24x5.
        let items = self.form.items(!self.recent.is_empty());
        let target = match self.form.item {
            Item::Clear => Item::Run,
            item => item,
        };
        let index = items
            .iter()
            .position(|item| *item == target)
            .unwrap_or_default();
        let start = (index + 1).saturating_sub(usize::from(inner.height));
        if start == 0 && y < bottom {
            let on = focus(Item::Mode, &self.form);
            let mut x = inner.x + 1;
            for (name, set) in [("path", false), ("set", true)] {
                let chosen = self.form.set == set;
                let style = if chosen {
                    Style::new()
                        .bg(t.selected)
                        .fg(t.ink)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::new().fg(t.ink_muted)
                };
                x = put(buf, x, y, right, &format!(" {name} "), style) + 1;
            }
            if on {
                put(buf, x + 1, y, right, "◂▸", Style::new().fg(t.action_ink));
            }
            self.form
                .rows
                .push((Item::Mode, Rect::new(inner.x, y, inner.width, 1)));
            y += 1;
        }
        for item in items.into_iter().skip(start) {
            if y >= bottom {
                break;
            }
            let row = Rect::new(inner.x, y, inner.width, 1);
            let on = focus(item, &self.form);
            match item {
                Item::Mode | Item::Recent => continue,
                Item::Field(i) => {
                    let label_width = LABEL_W.min(inner.width.saturating_sub(7));
                    let vx = inner.x + 1 + label_width;
                    put(
                        buf,
                        inner.x + 1,
                        y,
                        vx - 1,
                        FIELDS[i].label,
                        label_style(on),
                    );
                    let (text, empty) = self.form.shown(i);
                    let bad = self.form.invalid(i).filter(|_| !on || self.form.tried);
                    let fg = if empty { t.ink_muted } else { t.ink };
                    let bg = if on { t.raise } else { t.surface };
                    let vw = VALUE_W.min(right.saturating_sub(vx));
                    buf.set_style(Rect::new(vx, y, vw, 1), Style::new().bg(bg));
                    let shown = if matches!(FIELDS[i].kind, Kind::Choice(_)) && on {
                        format!("{text} ▾")
                    } else {
                        text
                    };
                    put(buf, vx, y, vx + vw, &shown, Style::new().fg(fg).bg(bg));
                    if let Some(reason) = bad {
                        put(
                            buf,
                            vx + vw + GAP,
                            y,
                            right,
                            reason,
                            Style::new().fg(t.drop),
                        );
                        buf.set_style(
                            Rect::new(vx.saturating_sub(1), y, 1, 1),
                            Style::new().fg(t.drop),
                        );
                        put(
                            buf,
                            vx.saturating_sub(1),
                            y,
                            vx,
                            "▌",
                            Style::new().fg(t.drop),
                        );
                    }
                    if on {
                        self.form.popup_at = Some((vx, y + 1));
                        if self.form.is_text(item) && !empty {
                            let before: String = self.form.values[i]
                                .chars()
                                .take(self.form.cursors[i])
                                .collect();
                            self.form.cursor_at =
                                Some(((vx + width(&before) as u16).min(vx + vw), y));
                        } else if self.form.is_text(item) {
                            self.form.cursor_at = Some((vx, y));
                        }
                    }
                }
                Item::More => {
                    let mark = if self.form.more { "▾" } else { "▸" };
                    put(
                        buf,
                        inner.x + 1,
                        y,
                        right,
                        &format!("{mark} More fields"),
                        label_style(on),
                    );
                }
                Item::Flags => {
                    let label = if self.form.connection_defaults()
                        && self.form.transport() == "tcp"
                        && self.form.raw_flags.is_none()
                        && !self.form.flags.contains(&true)
                    {
                        "TCP flags (SYN)"
                    } else {
                        "TCP flags"
                    };
                    put(buf, inner.x + 1, y, right, label, label_style(on));
                    let mut x = inner.x + 1 + LABEL_W;
                    if let Some(raw) = &self.form.raw_flags {
                        put(buf, x, y, right, raw, label_style(on));
                        self.form.rows.push((item, row));
                        y += 1;
                        continue;
                    }
                    for (k, name) in TCP_FLAGS.iter().enumerate() {
                        let mark = if self.form.flags[k] { "■" } else { "□" };
                        let style = if on && self.form.flag_at == k {
                            Style::new().bg(t.selected).fg(t.ink)
                        } else if self.form.flags[k] {
                            Style::new().fg(t.ink)
                        } else {
                            Style::new().fg(t.ink_muted)
                        };
                        x = put(buf, x, y, right, &format!("{mark} {name}"), style) + GAP;
                    }
                }
                Item::Run | Item::Clear => {
                    if item == Item::Clear {
                        continue;
                    }
                    let mut x = inner.x + 1 + LABEL_W;
                    for (b, name) in [(Item::Run, "Run"), (Item::Clear, "Clear")] {
                        let on = focus(b, &self.form);
                        let style = match (on, b) {
                            (true, _) => Style::new()
                                .bg(t.action)
                                .fg(t.ground)
                                .add_modifier(Modifier::BOLD),
                            (false, Item::Run) => Style::new().bg(t.raise).fg(t.action_ink),
                            _ => Style::new().bg(t.raise).fg(t.ink),
                        };
                        let start = x;
                        x = put(buf, x, y, right, &format!(" {name} "), style);
                        self.form
                            .rows
                            .push((b, Rect::new(start, y, x.saturating_sub(start), 1)));
                        x += GAP;
                    }
                    y += 1;
                    continue;
                }
            }
            self.form.rows.push((item, row));
            y += 1;
        }
        if recent_w > 0 {
            let r = Rect::new(
                area.x + area.width - recent_w,
                area.y,
                recent_w,
                area.height,
            );
            self.draw_recent(buf, r);
        }
    }

    /// Draws the Recent panel.
    fn draw_recent(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let on = self.form.active && self.form.item == Item::Recent;
        let block = self.block("Recent", on);
        let inner = block.inner(area);
        block.render(area, buf);
        if inner.height < 2 || inner.width < 8 {
            return;
        }
        let text = |b: &Map<String, Value>, k: &str| b.get(k).map(value_text).unwrap_or_default();
        let rows: Vec<Row> = self
            .recent
            .iter()
            .map(|r| {
                let port = [
                    text(&r.body, "network.transport"),
                    text(&r.body, "destination.port"),
                ]
                .iter()
                .filter(|x| !x.is_empty())
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
                let result = r.outcome.clone().unwrap_or_default();
                let first = result.split(' ').next().unwrap_or_default().to_string();
                let (_, style) = outcome(&first, &t);
                Row::Cells(vec![
                    (text(&r.body, "source.ip"), Style::new().fg(t.ink)),
                    (text(&r.body, "destination.ip"), Style::new().fg(t.ink)),
                    (port, Style::new().fg(t.ink_muted)),
                    (result, style),
                ])
            })
            .collect();
        let selected = on.then_some(self.form.recent_at);
        draw_list(
            buf,
            inner,
            &["Source", "Destination", "Transport", "Outcome"],
            &rows,
            selected,
            0,
            &t,
        );
        self.form.rows.push((
            Item::Recent,
            Rect::new(inner.x, inner.y, inner.width, inner.height),
        ));
    }

    /// Draws the collapsed form: one row with the query.
    pub(crate) fn draw_form_row(&mut self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let block = self.block("Query", false);
        let inner = block.inner(area);
        block.render(area, buf);
        self.form.rows.clear();
        self.form.popup_at = None;
        self.form.cursor_at = None;
        if inner.height == 0 || inner.width < 4 {
            return;
        }
        let command = self.query.as_ref().map(|q| q.command()).unwrap_or_default();
        put(
            buf,
            inner.x + 1,
            inner.y,
            inner.right() - 1,
            &command,
            Style::new().fg(t.parameter),
        );
    }

    /// Draws the popup list of the focused field over the view.
    pub(crate) fn draw_form_popup(&self, buf: &mut Buffer, area: Rect) {
        let t = self.theme;
        let (Some(p), Some((x, y))) = (&self.form.popup, self.form.popup_at) else {
            return;
        };
        let w = p
            .items
            .iter()
            .map(|(_, l)| width(l))
            .max()
            .unwrap_or(0)
            .max(10) as u16
            + 4;
        let w = w.min(area.right().saturating_sub(x));
        let h = (p.items.len() as u16 + 2).min(area.bottom().saturating_sub(y));
        if w < 6 || h < 3 {
            return;
        }
        let r = Rect::new(x, y, w, h);
        Clear.render(r, buf);
        let block = ratatui::widgets::Block::bordered()
            .border_type(ratatui::widgets::BorderType::Rounded)
            .border_style(Style::new().fg(t.action))
            .style(Style::new().bg(t.surface).fg(t.ink));
        let inner = block.inner(r);
        block.render(r, buf);
        let top = p
            .selected
            .unwrap_or(0)
            .saturating_sub(usize::from(inner.height).saturating_sub(1));
        for (k, (_, label)) in p
            .items
            .iter()
            .enumerate()
            .skip(top)
            .take(usize::from(inner.height))
        {
            let yy = inner.y + (k - top) as u16;
            let style = if Some(k) == p.selected {
                Style::new().bg(t.selected).fg(t.ink)
            } else {
                Style::new().bg(t.surface).fg(t.ink)
            };
            buf.set_style(Rect::new(inner.x, yy, inner.width, 1), style);
            put(buf, inner.x + 1, yy, inner.right() - 1, label, style);
        }
    }
}

#[test]
fn preserve_set() {
    for value in ["syn,ack", "syn+ack", "2-16"] {
        let args = [
            "--network.transport",
            "tcp,udp",
            "--tcp_flags",
            value,
            "--l2_priority",
            "3,4",
        ]
        .map(String::from);
        let (body, _) = crate::command::query_body(true, &args).unwrap();
        let expected = serde_json::json!({
            "mode":"set", "network.transport":"tcp,udp", "l2_priority":"3,4", "tcp_flags":value
        });
        assert_eq!(body, *expected.as_object().unwrap());
        let mut form = QueryForm::default();
        form.fill(true, &body);
        assert_eq!(
            crate::command::query_body(true, &form.args()).unwrap().0,
            *expected.as_object().unwrap()
        );
    }
}
