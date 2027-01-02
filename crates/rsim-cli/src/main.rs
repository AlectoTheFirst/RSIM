//! The command `rsim`: path queries and set queries on the twin of a
//! snapshot store.

#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

use std::collections::BTreeMap;

use rsim_cli::tables;
use rsim_contract::args::Form;
use rsim_contract::impact::ImpactOut;
use rsim_contract::scenario::{
    BaseHash, CloneIn, EditIn, LayerChange, LayerIn, RebaseIn, RevertIn, ScenarioIn, ScenarioOut,
};
use rsim_contract::suite::{SuiteOut, SuiteResult};
use rsim_contract::table::Selection;
use std::io::Write;
use std::net::IpAddr;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use rsim_cli::json::{self, ErrorOut};
use rsim_cli::query::{FragmentName, IngressRef, parse_mac};
use rsim_cli::set_query::{
    Ranges, SetInput, parse_fragments, parse_macs, parse_prefixes, parse_tcp_flags,
    parse_transports,
};
use rsim_cli::{IcmpType, Protocol, QueryError, QueryInput, StepRef, TcpFlag, commands, text};
use rsim_core::{Mac, Prefix};
use serde::Serialize;

/// Path queries and set queries on the twin of a snapshot store.
#[derive(Parser, Clone)]
#[command(name = "rsim", version)]
struct Cli {
    /// The output format.
    #[arg(long, value_enum, default_value_t = Format::Text, global = true)]
    format: Format,
    /// With `--format json`: indented JSON.
    #[arg(long, global = true)]
    pretty: bool,
    /// With `--format json`, the form of a path or set answer: summary,
    /// steps or full.
    #[arg(long, value_enum, default_value_t = FormArg::Full, global = true)]
    form: FormArg,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FormArg {
    Summary,
    Steps,
    Full,
}

impl Cli {
    /// The brief form of a JSON answer, or `None` for the full form or
    /// the text output.
    fn brief(&self) -> Option<Form> {
        match (self.format, self.form) {
            (Format::Json, FormArg::Summary) => Some(Form::Summary),
            (Format::Json, FormArg::Steps) => Some(Form::Steps),
            _ => None,
        }
    }
}

#[derive(Subcommand, Clone)]
enum Command {
    /// The catalog of the tables: their columns and verbs.
    Tables,
    /// A table of a twin: `rsim <twin> <table> [show|summarize|unique|top|lpm|describe] [--<column> <values>] [--<column>.<op> <value>] [--columns a,b] [--sort a,-b] [--limit n] [--cursor c] [--down <device>:<interface>]`, or a search of its tables: `rsim <twin> search <text> [--down <device>:<interface>]`, or the config of a device: `rsim <twin> config sections <device>` and `rsim <twin> config show <device> [--section <section>] [--lines a-b]`.
    #[command(external_subcommand)]
    Table(Vec<String>),
    /// The devices, the functions and the endpoints of a topology.
    Devices {
        /// `store:<data folder>` for the newest snapshot of a store.
        topology: String,
    },
    /// Trace a packet and its reply with connection defaults.
    Path {
        #[command(flatten)]
        query: QueryArgs,
        /// Mark an unlinked routed interface as an exit for this query. Repeat for more exits.
        #[arg(long, value_name = "DEVICE:INTERFACE")]
        edge: Vec<String>,
    },
    /// Trace packet sets and replies with connection defaults.
    Set {
        #[command(flatten)]
        query: SetArgs,
        /// Mark an unlinked routed interface as an exit for this query. Repeat for more exits.
        #[arg(long, value_name = "DEVICE:INTERFACE")]
        edge: Vec<String>,
    },
    /// One trace step of the answer of a set query.
    ExplainSet {
        #[command(flatten)]
        query: SetArgs,
        /// The branch index.
        #[arg(long)]
        branch: usize,
        /// The step index in the branch.
        #[arg(long)]
        step: usize,
        /// Select the reply of this forward branch. Then the branch index and
        /// the step index are indexes in the reply.
        #[arg(long)]
        reply_of: Option<usize>,
        /// Add the source lines of each span of the step, with the secrets
        /// masked.
        #[arg(long)]
        source_lines: bool,
    },
    /// The named scenarios of a scenario folder. A write builds the twin of
    /// the new revision on the store, and it writes only the scenario file.
    Scenario {
        /// The scenario folder.
        #[arg(long, global = true)]
        scenarios: Option<String>,
        /// The data folder of the store, for a write.
        #[arg(long, global = true)]
        store: Option<String>,
        /// The author of a layer and of a revision.
        #[arg(long, global = true, default_value = "rsim-cli")]
        author: String,
        #[command(subcommand)]
        action: ScenarioAction,
    },
    /// A guardrail suite on a twin. The exit code is 0 if each assertion
    /// passes, 1 if an assertion fails, and 3 if an assertion is unknown
    /// and none fails.
    Suite {
        topology: String,
        /// The suite file.
        #[arg(long)]
        suite: String,
        #[command(flatten)]
        layers: LayerFlags,
    },
    /// The impact of the layers of a scenario against its base. The exit
    /// code is 0, 1 if an assertion of a suite that passes on the base
    /// fails with the layers, and 3 if the regression is undecided.
    Impact {
        topology: String,
        /// A suite file. The option can repeat.
        #[arg(long)]
        suite: Vec<String>,
        /// The most route changes of each list.
        #[arg(long)]
        limit: Option<usize>,
        #[command(flatten)]
        layers: LayerFlags,
    },
    /// The packets of a set query whose result the layers of a scenario
    /// change, with the changed paths and the regressions of the stateful
    /// symmetry.
    BlastRadius {
        #[command(flatten)]
        query: SetArgs,
        /// The most rows of each list.
        #[arg(long)]
        limit: Option<usize>,
    },
    /// The blast radius of the failure of each link of a twin for a set
    /// query.
    Sweep {
        #[command(flatten)]
        query: SetArgs,
        /// A device whose links fail. The option can repeat. Without it
        /// and without --link, each link of the twin fails.
        #[arg(long)]
        device: Vec<String>,
        /// A link that fails, as <device>:<interface>. The option can
        /// repeat.
        #[arg(long)]
        link: Vec<String>,
        /// Logical links, physical members and legs, or both.
        #[arg(long, default_value = "logical", value_parser = sweep_unit)]
        unit: rsim_contract::blast::SweepUnit,
        /// Simultaneous failures per scenario.
        #[arg(long)]
        depth: Option<usize>,
        /// Count the scenarios without running them.
        #[arg(long)]
        preview: bool,
        /// The most scenarios.
        #[arg(long)]
        members: Option<usize>,
        /// The most rows of each list of a link.
        #[arg(long)]
        limit: Option<usize>,
    },
    /// One trace step of the answer.
    Explain {
        #[command(flatten)]
        query: QueryArgs,
        /// The branch index.
        #[arg(long)]
        branch: usize,
        /// The step index in the branch.
        #[arg(long)]
        step: usize,
        /// Select the reply of this forward branch. Then the branch index and
        /// the step index are indexes in the reply.
        #[arg(long)]
        reply_of: Option<usize>,
        /// Add the source lines of each span of the step, with the secrets
        /// masked.
        #[arg(long)]
        source_lines: bool,
    },
}

#[derive(Args, Clone)]
struct LayerFlags {
    /// A link to take down in a store twin, as <device>:<interface>. The
    /// option can repeat.
    #[arg(long)]
    down: Vec<String>,
    /// A named scenario on a store twin, from the folder of `--scenarios`.
    #[arg(long)]
    scenario: Option<String>,
    /// The scenario folder.
    #[arg(long)]
    scenarios: Option<String>,
}

impl LayerFlags {
    fn layers(&self) -> commands::LayerOptions {
        commands::LayerOptions {
            down: self.down.clone(),
            scenario: self.scenario.clone(),
            scenarios: self.scenarios.clone(),
        }
    }
}

#[derive(Subcommand, Clone)]
enum ScenarioAction {
    /// The scenarios of the folder.
    List,
    /// A scenario with its layers and its revisions.
    Show {
        name: String,
        /// A revision, such as r2.
        #[arg(long)]
        revision: Option<String>,
    },
    /// A scenario with no layer.
    Create {
        name: String,
        /// The snapshot of the base. Without it, the newest snapshot of the
        /// store.
        #[arg(long)]
        base: Option<String>,
    },
    /// A scenario with the base and the layers of another scenario.
    Clone {
        name: String,
        /// The name of the new scenario.
        new: String,
        /// A revision of the source scenario, such as r2.
        #[arg(long)]
        revision: Option<String>,
    },
    /// A layer after the layers of the scenario.
    AddLayer {
        name: String,
        #[arg(long)]
        title: Option<String>,
        /// Add the layer with its toggle off.
        #[arg(long)]
        disabled: bool,
        #[command(flatten)]
        edits: EditArgs,
    },
    /// A change of the title, the edits or the toggle of a layer.
    ChangeLayer {
        name: String,
        /// The layer number, from 1.
        layer: usize,
        /// The ETag of the layer.
        #[arg(long)]
        etag: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        #[arg(long)]
        disable: bool,
        #[command(flatten)]
        edits: EditArgs,
    },
    /// The removal of a layer.
    DeleteLayer {
        name: String,
        /// The layer number, from 1.
        layer: usize,
        /// The ETag of the layer.
        #[arg(long)]
        etag: String,
    },
    /// The move of a scenario to another snapshot.
    Rebase {
        name: String,
        /// The snapshot of the new base.
        #[arg(long)]
        base: String,
        /// The hash of a replaced section in the new base, as
        /// <layer>.<edit>=<hash>. The option can repeat.
        #[arg(long = "base-hash")]
        base_hash: Vec<String>,
    },
    /// A new revision with the base and the layers of an older revision,
    /// or with no layer for `base`.
    Revert { name: String, revision: String },
}

#[derive(Args, Clone)]
struct EditArgs {
    /// An edit: the text of a state layer, a semantic layer or a macro,
    /// such as `link-down r1:eth0`, or the JSON object of an edit. The
    /// option can repeat.
    #[arg(long)]
    edit: Vec<String>,
    /// A file with the JSON list of the edits.
    #[arg(long, conflicts_with = "edit")]
    edits_file: Option<String>,
}

impl EditArgs {
    /// The edits of the options, or `None` with no option.
    fn edits(&self) -> Result<Option<Vec<EditIn>>, QueryError> {
        let invalid = |d: String| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, d);
        if let Some(path) = &self.edits_file {
            let text =
                std::fs::read_to_string(path).map_err(|e| invalid(format!("{path}: {e}")))?;
            return serde_json::from_str(&text)
                .map(Some)
                .map_err(|e| invalid(format!("{path}: {e}")));
        }
        if self.edit.is_empty() {
            return Ok(None);
        }
        self.edit
            .iter()
            .map(|e| {
                if e.trim_start().starts_with('{') {
                    serde_json::from_str(e).map_err(|err| invalid(format!("--edit {e}: {err}")))
                } else {
                    let text = e.clone();
                    let plane = rsim_ingest::scenario::Layer::parse(e).map(|l| l.plane());
                    Ok(match plane {
                        Ok("semantic") => EditIn::Semantic { text },
                        Ok("macro") => EditIn::Macro { text },
                        _ => EditIn::State { text },
                    })
                }
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }
}

#[derive(Args, Clone)]
struct QueryArgs {
    /// `store:<data folder>` for the newest snapshot of a store.
    topology: String,
    /// The ingress point as <device>/<interface>. Without it, the attachment
    /// records of the source address give the ingress.
    #[arg(long)]
    ingress: Option<IngressRef>,
    /// The source address.
    #[arg(long = "source.ip")]
    source_ip: IpAddr,
    /// The destination address.
    #[arg(long = "destination.ip")]
    destination_ip: IpAddr,
    /// The protocol number, 0 to 255.
    #[arg(long = "network.iana_number")]
    iana_number: Option<u8>,
    /// tcp, udp, icmp or icmpv6.
    #[arg(long = "network.transport", value_parser = transport)]
    transport: Option<Protocol>,
    #[arg(long = "source.port")]
    source_port: Option<u16>,
    #[arg(long = "destination.port")]
    destination_port: Option<u16>,
    /// Six hexadecimal bytes with colons.
    #[arg(long = "source.mac", value_parser = parse_mac)]
    source_mac: Option<Mac>,
    /// Six hexadecimal bytes with colons.
    #[arg(long = "destination.mac", value_parser = parse_mac)]
    destination_mac: Option<Mac>,
    /// 0 to 4095.
    #[arg(long = "network.vlan.id", value_parser = clap::value_parser!(u16).range(0..=4095))]
    vlan_id: Option<u16>,
    /// 0 to 7. It needs network.vlan.id.
    #[arg(long = "l2_priority", value_parser = clap::value_parser!(u8).range(0..=7))]
    l2_priority: Option<u8>,
    /// The TPID of the outer tag, 0 to 65535. It needs network.vlan.id.
    #[arg(long = "network.vlan.tpid")]
    vlan_tpid: Option<u16>,
    /// 0 to 4095. It needs network.vlan.id.
    #[arg(long = "network.inner.vlan.id", value_parser = clap::value_parser!(u16).range(0..=4095))]
    inner_vlan_id: Option<u16>,
    /// 0 to 7. It needs network.inner.vlan.id.
    #[arg(long = "inner_l2_priority", value_parser = clap::value_parser!(u8).range(0..=7))]
    inner_l2_priority: Option<u8>,
    /// The TPID of the inner tag, 0 to 65535. It needs network.inner.vlan.id.
    #[arg(long = "network.inner.vlan.tpid")]
    inner_vlan_tpid: Option<u16>,
    /// A comma-separated list of fin, syn, rst, psh, ack, urg, ece, cwr or 0 for no flags.
    #[arg(long = "tcp_flags", value_parser = path_flags)]
    tcp_flags: Option<List<TcpFlag>>,
    /// 0 to 255, echo-request or echo-reply.
    #[arg(long = "icmp_type")]
    icmp_type: Option<IcmpType>,
    #[arg(long = "icmp_code")]
    icmp_code: Option<u8>,
    /// 0 to 63.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=63))]
    dscp: Option<u8>,
    /// 0 to 3.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=3))]
    ecn: Option<u8>,
    /// unfragmented, first or later.
    #[arg(long)]
    fragment: Option<FragmentName>,
    /// Do not run the reply.
    #[arg(long)]
    no_reply: bool,
    /// TCP response flags as a comma-separated list or 0.
    #[arg(long = "reply_tcp_flags", value_parser = path_flags)]
    reply_tcp_flags: Option<List<TcpFlag>>,
    /// Use connection defaults (defaults) or all values (all).
    #[arg(long)]
    unstated: Option<rsim_cli::query::Unstated>,
    /// A link to take down in a store twin, as <device>:<interface>. The
    /// option can repeat.
    #[arg(long)]
    down: Vec<String>,
    /// A named scenario on a store twin, from the folder of `--scenarios`.
    #[arg(long)]
    scenario: Option<String>,
    /// The scenario folder.
    #[arg(long)]
    scenarios: Option<String>,
}

/// The fields of a set query. Each field takes a set: an address, a
/// prefix, a number, a range such as `1-1023`, or a comma list.
#[derive(Args, Clone)]
struct SetArgs {
    /// `store:<data folder>` for the newest snapshot of a store.
    topology: String,
    /// The ingress point as <device>/<interface>.
    #[arg(long)]
    ingress: Option<IngressRef>,
    /// Addresses and prefixes. Without it, the attached addresses of the
    /// ingress, or all addresses.
    #[arg(long = "source.ip", value_parser = |s: &str| parse_prefixes(s, "source.ip").map(List))]
    source_ip: Option<List<Prefix>>,
    #[arg(long = "destination.ip", value_parser = |s: &str| parse_prefixes(s, "destination.ip").map(List))]
    destination_ip: Option<List<Prefix>>,
    #[arg(long = "network.iana_number", value_parser = |s: &str| Ranges::parse(s, "network.iana_number", 255))]
    iana_number: Option<Ranges>,
    /// A comma list of tcp, udp, icmp and icmpv6.
    #[arg(long = "network.transport", value_parser = |s: &str| parse_transports(s).map(List))]
    transport: Option<List<Protocol>>,
    #[arg(long = "source.port", value_parser = |s: &str| Ranges::parse(s, "source.port", 65535))]
    source_port: Option<Ranges>,
    #[arg(long = "destination.port", value_parser = |s: &str| Ranges::parse(s, "destination.port", 65535))]
    destination_port: Option<Ranges>,
    #[arg(long = "source.mac", value_parser = |s: &str| parse_macs(s).map(List))]
    source_mac: Option<List<Mac>>,
    #[arg(long = "destination.mac", value_parser = |s: &str| parse_macs(s).map(List))]
    destination_mac: Option<List<Mac>>,
    #[arg(long = "network.vlan.id", value_parser = |s: &str| Ranges::parse(s, "network.vlan.id", 4095))]
    vlan_id: Option<Ranges>,
    #[arg(long = "l2_priority", value_parser = |s: &str| Ranges::parse(s, "l2_priority", 7))]
    l2_priority: Option<Ranges>,
    #[arg(long = "network.vlan.tpid", value_parser = |s: &str| Ranges::parse(s, "network.vlan.tpid", 65535))]
    vlan_tpid: Option<Ranges>,
    #[arg(long = "network.inner.vlan.id", value_parser = |s: &str| Ranges::parse(s, "network.inner.vlan.id", 4095))]
    inner_vlan_id: Option<Ranges>,
    #[arg(long = "inner_l2_priority", value_parser = |s: &str| Ranges::parse(s, "inner_l2_priority", 7))]
    inner_l2_priority: Option<Ranges>,
    #[arg(long = "network.inner.vlan.tpid", value_parser = |s: &str| Ranges::parse(s, "network.inner.vlan.tpid", 65535))]
    inner_vlan_tpid: Option<Ranges>,
    /// Numbers, ranges, or flag names joined with +, for example syn+ack.
    #[arg(long = "tcp_flags", value_parser = parse_tcp_flags)]
    tcp_flags: Option<Ranges>,
    #[arg(long = "icmp_type", value_parser = |s: &str| Ranges::parse(s, "icmp_type", 255))]
    icmp_type: Option<Ranges>,
    #[arg(long = "icmp_code", value_parser = |s: &str| Ranges::parse(s, "icmp_code", 255))]
    icmp_code: Option<Ranges>,
    #[arg(long, value_parser = |s: &str| Ranges::parse(s, "dscp", 63))]
    dscp: Option<Ranges>,
    #[arg(long, value_parser = |s: &str| Ranges::parse(s, "ecn", 3))]
    ecn: Option<Ranges>,
    /// A comma list of unfragmented, first and later.
    #[arg(long, value_parser = |s: &str| parse_fragments(s).map(List))]
    fragment: Option<List<FragmentName>>,
    /// Do not run the replies.
    #[arg(long)]
    no_reply: bool,
    /// TCP response flags as a comma-separated list or 0.
    #[arg(long = "reply_tcp_flags", value_parser = path_flags)]
    reply_tcp_flags: Option<List<TcpFlag>>,
    /// Use connection defaults (defaults) or all values (all).
    #[arg(long)]
    unstated: Option<rsim_cli::query::Unstated>,
    /// A link to take down in a store twin, as <device>:<interface>. The
    /// option can repeat.
    #[arg(long)]
    down: Vec<String>,
    /// A named scenario on a store twin, from the folder of `--scenarios`.
    #[arg(long)]
    scenario: Option<String>,
    /// The scenario folder.
    #[arg(long)]
    scenarios: Option<String>,
}

impl SetArgs {
    fn layers(&self) -> commands::LayerOptions {
        commands::LayerOptions {
            down: self.down.clone(),
            scenario: self.scenario.clone(),
            scenarios: self.scenarios.clone(),
        }
    }

    fn input(&self) -> SetInput {
        let a = self.clone();
        SetInput {
            topology: a.topology,
            ingress: a.ingress,
            source_ip: a.source_ip.map(|l| l.0),
            destination_ip: a.destination_ip.map(|l| l.0),
            iana_number: a.iana_number,
            transport: a.transport.map(|l| l.0),
            source_port: a.source_port,
            destination_port: a.destination_port,
            source_mac: a.source_mac.map(|l| l.0),
            destination_mac: a.destination_mac.map(|l| l.0),
            vlan_id: a.vlan_id,
            l2_priority: a.l2_priority,
            vlan_tpid: a.vlan_tpid,
            inner_vlan_id: a.inner_vlan_id,
            inner_l2_priority: a.inner_l2_priority,
            inner_vlan_tpid: a.inner_vlan_tpid,
            tcp_flags: a.tcp_flags,
            icmp_type: a.icmp_type,
            icmp_code: a.icmp_code,
            dscp: a.dscp,
            ecn: a.ecn,
            fragment: a.fragment.map(|l| l.0),
            unstated: a.unstated,
            reply: a.no_reply.then_some(false),
            reply_tcp_flags: a.reply_tcp_flags.map(|flags| flags.0),
        }
    }
}

/// A comma list of one CLI flag.
#[derive(Clone, Debug)]
struct List<T>(Vec<T>);

fn sweep_unit(value: &str) -> Result<rsim_contract::blast::SweepUnit, String> {
    serde_json::from_value(serde_json::Value::String(value.to_owned()))
        .map_err(|_| "unit must be logical, physical or both".to_string())
}

fn path_flags(value: &str) -> Result<List<TcpFlag>, String> {
    if value == "0" {
        return Ok(List(Vec::new()));
    }
    value
        .split(',')
        .map(str::parse)
        .collect::<Result<Vec<_>, _>>()
        .map(List)
}

/// A protocol name.
fn transport(s: &str) -> Result<Protocol, String> {
    match s.parse::<Protocol>() {
        Ok(p) if p.name().is_some() => Ok(p),
        _ => Err(format!(
            "network.transport {s:?} is not tcp, udp, icmp or icmpv6"
        )),
    }
}

impl QueryArgs {
    fn layers(&self) -> commands::LayerOptions {
        commands::LayerOptions {
            down: self.down.clone(),
            scenario: self.scenario.clone(),
            scenarios: self.scenarios.clone(),
        }
    }

    fn clone_input(&self) -> QueryInput {
        let a = self.clone();
        QueryInput {
            topology: a.topology,
            ingress: a.ingress,
            source_ip: a.source_ip,
            destination_ip: a.destination_ip,
            iana_number: a.iana_number,
            transport: a.transport,
            source_port: a.source_port,
            destination_port: a.destination_port,
            source_mac: a.source_mac,
            destination_mac: a.destination_mac,
            vlan_id: a.vlan_id,
            l2_priority: a.l2_priority,
            vlan_tpid: a.vlan_tpid,
            inner_vlan_id: a.inner_vlan_id,
            inner_l2_priority: a.inner_l2_priority,
            inner_vlan_tpid: a.inner_vlan_tpid,
            tcp_flags: a.tcp_flags.map(|flags| flags.0),
            icmp_type: a.icmp_type,
            icmp_code: a.icmp_code,
            dscp: a.dscp,
            ecn: a.ecn,
            fragment: a.fragment,
            reply: a.no_reply.then_some(false),
            reply_tcp_flags: a.reply_tcp_flags.map(|flags| flags.0),
            unstated: a.unstated,
        }
    }
}

/// Writes the output and gives the exit code.
fn emit<T: Serialize>(
    cli: &Cli,
    result: Result<T, QueryError>,
    as_text: impl FnOnce(&T) -> String,
) -> ExitCode {
    let (out, err, code) = match (&result, cli.format) {
        (Ok(v), Format::Text) => (as_text(v), String::new(), 0),
        (Ok(v), Format::Json) => (json::to_text(v, cli.pretty) + "\n", String::new(), 0),
        (Err(e), Format::Text) => (String::new(), text::error(e), 1),
        (Err(e), Format::Json) => (
            json::to_text(&ErrorOut::new(e.clone()), cli.pretty) + "\n",
            String::new(),
            1,
        ),
    };
    if let Err(e) = std::io::stdout().lock().write_all(out.as_bytes())
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        let _ = writeln!(
            std::io::stderr().lock(),
            "error: failed to write stdout: {e}"
        );
        return ExitCode::from(2);
    }
    let _ = std::io::stderr().lock().write_all(err.as_bytes());
    ExitCode::from(code)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match &cli.command {
        Command::Tables => emit(&cli, Ok(tables::catalog()), |c| {
            c.tables
                .iter()
                .map(|t| format!("{:<16} {}\n", t.name, t.description))
                .collect()
        }),
        Command::Table(args) => table_command(&cli, args),
        Command::Devices { topology } => {
            let r = commands::load(topology).map(|t| commands::devices(topology, &t));
            emit(&cli, r, text::devices)
        }
        Command::Path { query: q, edge } => {
            let input = q.clone_input();
            let loaded = commands::load_query_twin(&input.topology, &q.layers(), edge);
            match cli.brief() {
                Some(f) => emit(
                    &cli,
                    loaded.and_then(|t| commands::path_brief(&input, &t, f)),
                    |_| String::new(),
                ),
                None => emit(
                    &cli,
                    loaded.and_then(|t| commands::path(&input, &t)),
                    text::path,
                ),
            }
        }
        Command::Set { query: q, edge } => {
            let input = q.input();
            let loaded = commands::load_query_twin(&input.topology, &q.layers(), edge);
            match cli.brief() {
                Some(f) => emit(
                    &cli,
                    loaded.and_then(|t| commands::set_brief(&input, &t, f)),
                    |_| String::new(),
                ),
                None => emit(
                    &cli,
                    loaded.and_then(|t| commands::set(&input, &t)),
                    text::set,
                ),
            }
        }
        Command::ExplainSet {
            query,
            branch,
            step,
            reply_of,
            source_lines,
        } => {
            let input = query.input();
            let at = StepRef {
                reply_of: *reply_of,
                branch: *branch,
                step: *step,
            };
            let r = commands::load_layered(&input.topology, &query.layers()).and_then(|t| {
                let mut o = commands::explain_set(&input, at, &t)?;
                if *source_lines {
                    rsim_cli::sources::attach(&mut o, &t);
                }
                Ok(o)
            });
            emit(&cli, r, text::step)
        }
        Command::Suite {
            topology,
            suite,
            layers,
        } => {
            let r = rsim_cli::suites::read_file(suite).and_then(|s| {
                let t = commands::load_layered(topology, &layers.layers())?;
                rsim_cli::suites::run(topology, &t, &s)
            });
            let code = gate_code(r.as_ref().map(|o| o.result));
            let _ = emit(&cli, r, suite_text);
            code
        }
        Command::Impact {
            topology,
            suite,
            limit,
            layers,
        } => {
            let layers = layers.layers();
            if layers.down.is_empty() && layers.scenario.is_none() {
                return usage_error("impact needs --down or --scenario");
            }
            let r = suite
                .iter()
                .map(|f| rsim_cli::suites::read_file(f))
                .collect::<Result<Vec<_>, _>>()
                .and_then(|suites| {
                    let base = commands::load_base(topology, &layers)?;
                    let t = commands::load_layered_on(topology, &layers, &base)?;
                    rsim_cli::impact::report(topology, &t, &base, &suites, *limit)
                });
            let code = gate_code(r.as_ref().map(rsim_cli::impact::gate));
            let _ = emit(&cli, r, impact_text);
            code
        }
        Command::BlastRadius { query, limit } => {
            let layers = query.layers();
            if layers.down.is_empty() && layers.scenario.is_none() {
                return usage_error("blast-radius needs --down or --scenario");
            }
            let input = query.input();
            let r = if layers.scenario.is_some() {
                commands::load_for_sweep(&input.topology, &layers).and_then(
                    |(twin, base, _, plan)| {
                        rsim_cli::blast::radius_on(
                            &input,
                            twin.as_ref().unwrap_or(&base),
                            &base,
                            *limit,
                            plan.named_plan(),
                            None,
                        )
                    },
                )
            } else {
                commands::load_base(&input.topology, &layers).and_then(|base| {
                    let t = commands::load_layered_on(&input.topology, &layers, &base)?;
                    rsim_cli::blast::radius(&input, &t, &base, *limit)
                })
            };
            emit(&cli, r, text::blast_radius)
        }
        Command::Sweep {
            query,
            device,
            link,
            unit,
            depth,
            preview,
            members,
            limit,
        } => {
            let input = query.input();
            let select = rsim_cli::blast::Selector {
                devices: device.clone(),
                links: link.clone(),
            };
            let r = commands::load_for_sweep(&input.topology, &query.layers()).and_then(
                |(twin, base, data, layers)| {
                    rsim_cli::blast::sweep_with_cap(
                        &input,
                        twin.as_ref().unwrap_or(&base),
                        &base,
                        &data,
                        &layers,
                        &select,
                        *members,
                        *limit,
                        rsim_contract::blast::MEMBER_LIMIT,
                        rsim_contract::blast::MEMBER_LIMIT_MAX,
                        rsim_cli::blast::SweepOptions {
                            unit: *unit,
                            depth: *depth,
                            preview: *preview,
                        },
                    )
                },
            );
            let incomplete = r
                .as_ref()
                .is_ok_and(|sweep| sweep.completion.as_ref().is_some_and(|c| c.incomplete != 0));
            let status = emit(&cli, r, text::sweep);
            if incomplete && status == ExitCode::SUCCESS {
                ExitCode::from(3)
            } else {
                status
            }
        }
        Command::Scenario {
            scenarios,
            store,
            author,
            action,
        } => scenario_command(&cli, scenarios.as_deref(), store.as_deref(), author, action),
        Command::Explain {
            query,
            branch,
            step,
            reply_of,
            source_lines,
        } => {
            let input = query.clone_input();
            let at = StepRef {
                reply_of: *reply_of,
                branch: *branch,
                step: *step,
            };
            let r = commands::load_layered(&input.topology, &query.layers()).and_then(|t| {
                let mut o = commands::explain(&input, at, &t)?;
                if *source_lines {
                    rsim_cli::sources::attach(&mut o, &t);
                }
                Ok(o)
            });
            emit(&cli, r, text::step)
        }
    }
}

/// The exit code of a suite result: 0 for a pass, 1 for a failure or an
/// error, and 3 for an unknown result.
fn gate_code(r: Result<SuiteResult, &QueryError>) -> ExitCode {
    ExitCode::from(match r {
        Ok(SuiteResult::Pass) => 0,
        Ok(SuiteResult::Unknown) => 3,
        Ok(SuiteResult::Fail) | Err(_) => 1,
    })
}

fn suite_text(o: &SuiteOut) -> String {
    let mut t = format!("{} {:?} on {}\n", o.suite, o.result, o.twin.id);
    for a in &o.assertions {
        t.push_str(&format!(
            "{:<8} {} {} expected {:?}, result {:?}\n",
            format!("{:?}", a.result),
            a.name,
            a.claim,
            a.expect,
            a.claim_result
        ));
        for e in &a.evidence {
            t.push_str(&format!(
                "  {:<10} {}  {} {}\n",
                format!("{:?}", e.result),
                e.subject,
                e.reason,
                e.detail
            ));
        }
    }
    t
}

fn impact_text(o: &ImpactOut) -> String {
    use rsim_contract::impact::{
        AssertionChange, ConvergenceChange, RouteChange, RouteSide, SessionChange, SymmetryChange,
    };
    let route = |r: &Option<RouteSide>| match r {
        None => "no route".to_string(),
        Some(RouteSide {
            unknown: Some(why), ..
        }) => format!("unknown ({why})"),
        Some(s) if s.selection.is_some() => format!(
            "{} {} ({})",
            s.kind,
            s.next_hops.join(","),
            s.selection.as_deref().unwrap_or_default()
        ),
        Some(s) if s.next_hops.is_empty() => s.kind.clone(),
        Some(s) => format!("{} {}", s.kind, s.next_hops.join(",")),
    };
    let routes = |t: &mut String, list: &[RouteChange], total: usize| {
        for r in list {
            t.push_str(&format!(
                "  route {} vrf {} {} ({}): {}, before {}\n",
                r.device,
                r.vrf,
                r.prefix,
                r.function,
                route(&r.after),
                route(&r.before)
            ));
        }
        if total > list.len() {
            t.push_str(&format!("  {} of {total} routes\n", list.len()));
        }
    };
    let sessions = |t: &mut String, list: &[SessionChange]| {
        for s in list {
            let state = |x: &Option<rsim_contract::impact::SessionSide>| match x {
                None => "no session".to_string(),
                Some(x) if x.cause.is_empty() => x.state.clone(),
                Some(x) => format!("{} ({})", x.state, x.cause),
            };
            t.push_str(&format!(
                "  {} session {} vrf {} peer {}: {}, before {}\n",
                match (&s.ospf_version, &s.process) {
                    (Some(version), Some(process)) => format!("{version} {process}"),
                    _ => s.protocol.clone(),
                },
                s.device,
                s.vrf,
                s.peer,
                state(&s.after),
                state(&s.before)
            ));
        }
    };
    let convergence = |t: &mut String, list: &[ConvergenceChange]| {
        for c in list {
            t.push_str(&format!(
                "  convergence {}: {}, before {}\n",
                c.scope,
                c.after.as_deref().unwrap_or("none"),
                c.before.as_deref().unwrap_or("none")
            ));
            if !c.detail.is_empty() {
                t.push_str("    ");
                t.push_str(&c.detail);
                t.push('\n');
            }
        }
    };
    let assertions = |t: &mut String, list: &[AssertionChange]| {
        for a in list {
            t.push_str(&format!(
                "  assertion {} {}: {:?}, before {:?}\n",
                a.suite, a.assertion, a.after, a.before
            ));
            for check in &a.validation {
                t.push_str(&format!(
                    "    {} {} {}\n",
                    check.subject, check.reason, check.detail
                ));
            }
        }
    };
    let symmetry = |t: &mut String, list: &[SymmetryChange]| {
        for s in list {
            t.push_str(&format!(
                "  symmetry {} {}: {}, before {}\n",
                s.suite, s.assertion, s.after, s.before
            ));
        }
    };
    let mut t = format!(
        "impact of {} against {}\nconfirmed\n",
        o.twin.id, o.against.id
    );
    if let Some(checks) = &o.acl_validation {
        for (side, list) in [("before", &checks.before), ("after", &checks.after)] {
            for c in list {
                t.push_str(&format!(
                    "  {side} {} IPv4 ACL {}. Check {}.\n",
                    c.device,
                    c.list,
                    c.fields.join(", ")
                ));
            }
        }
    }
    let c = &o.confirmed;
    routes(&mut t, &c.routes, c.routes_total);
    sessions(&mut t, &c.sessions);
    convergence(&mut t, &c.convergence);
    assertions(&mut t, &c.assertions);
    symmetry(&mut t, &c.symmetry);
    for gap in &c.resolved_unhandled {
        t.push_str(&format!(
            "  resolved unhandled {} {} (previously {} stanzas, {} lines)\n",
            gap.device, gap.path, gap.stanzas, gap.lines
        ));
    }
    for u in &o.uncertain {
        t.push_str(&format!("uncertain {}: {}\n", u.cause, u.reason));
        if !u.needs.is_empty() {
            t.push_str(&format!("  needs {}\n", u.needs));
        }
        routes(&mut t, &u.routes, u.routes_total);
        sessions(&mut t, &u.sessions);
        convergence(&mut t, &u.convergence);
        for p in &u.ports {
            t.push_str(&format!("  port {p}\n"));
        }
        for l in &u.unhandled {
            t.push_str(&format!(
                "  unhandled {} {}: {} lines\n",
                l.device, l.path, l.lines
            ));
        }
        assertions(&mut t, &u.assertions);
        symmetry(&mut t, &u.symmetry);
    }
    t.push_str(&format!(
        "unchanged devices: {}\nunchanged VRFs of the devices with a difference: {}\n",
        o.unchanged.devices.len(),
        o.unchanged.vrfs.len()
    ));
    for flow in &o.forwarding {
        let detail = match &flow.changes {
            Some(kinds) => kinds
                .iter()
                .copied()
                .map(text::impact_word)
                .collect::<Vec<_>>()
                .join(", "),
            None => "incomplete comparison of forwarding causes".into(),
        };
        t.push_str(&format!(
            "forwarding {} / {}: {detail}\n",
            flow.suite, flow.assertion
        ));
    }
    if let Some(result) = o.candidate {
        let candidate = match result {
            SuiteResult::Pass => "pass",
            SuiteResult::Fail => "fail",
            SuiteResult::Unknown => "unknown",
        };
        t.push_str(&format!("candidate: {candidate}\n"));
    }
    let gate = match rsim_cli::impact::gate(o) {
        SuiteResult::Pass => "pass",
        SuiteResult::Fail => "fail",
        SuiteResult::Unknown => "unknown",
    };
    t.push_str(&format!("gate: {gate}\n"));
    t
}

/// The text of a scenario: its revision, its twin, its layers with their
/// ETags and edits, the previews of a write and the revisions.
fn scenario_text(o: &ScenarioOut) -> String {
    let mut t = format!(
        "{} {} on {}\ntwin {}\n",
        o.scenario, o.revision, o.base, o.twin.id
    );
    for l in &o.layers {
        t.push_str(&format!(
            "layer {} {} {} {} {}\n",
            l.layer,
            if l.enabled { "on" } else { "off" },
            l.etag,
            l.author,
            l.title.as_deref().unwrap_or_default()
        ));
        for e in &l.edits {
            t.push_str(&format!("  {e}\n"));
        }
    }
    for p in o.previews.iter().flatten() {
        t.push_str(&format!(
            "preview {}.{} {}: {} added, {} modified, {} removed, {} unhandled, {}\n",
            p.layer,
            p.edit,
            p.device,
            p.stanzas_added.len(),
            p.stanzas_modified.len(),
            p.stanzas_removed.len(),
            p.unhandled_lines.len(),
            p.impact_domains.join(",")
        ));
    }
    for r in &o.revisions {
        t.push_str(&format!(
            "{} {} {} {}\n",
            r.revision, r.author, r.action, r.twin
        ));
    }
    t
}

/// `rsim scenario <action>`.
fn scenario_command(
    cli: &Cli,
    scenarios: Option<&str>,
    store: Option<&str>,
    author: &str,
    action: &ScenarioAction,
) -> ExitCode {
    use rsim_cli::scenarios::{Scenarios, StoreBases};
    let Some(folder) = scenarios else {
        return usage_error("--scenarios <folder> is needed");
    };
    let named = match Scenarios::open(folder, store) {
        Ok(s) => s,
        Err(e) => return emit::<()>(cli, Err(e), |_| String::new()),
    };
    let written = |r: Result<rsim_cli::scenarios::Written, QueryError>| {
        emit(cli, r.map(|w| w.out), scenario_text)
    };
    let bases = match (action, store) {
        (ScenarioAction::List | ScenarioAction::Show { .. }, _) => StoreBases(""),
        (_, Some(data)) => StoreBases(data),
        (_, None) => return usage_error("--store <data folder> is needed"),
    };
    match action {
        ScenarioAction::List => emit(cli, named.list(), |o| {
            o.scenarios
                .iter()
                .map(|s| {
                    format!(
                        "{} {} on {}, {} layers, twin {}\n",
                        s.scenario, s.revision, s.base, s.layers, s.twin
                    )
                })
                .collect()
        }),
        ScenarioAction::Show { name, revision } => {
            emit(cli, named.get(name, revision.as_deref()), scenario_text)
        }
        ScenarioAction::Create { name, base } => {
            let body = ScenarioIn {
                name: name.clone(),
                base: base.clone(),
            };
            written(named.create(&bases, author, None, &body))
        }
        ScenarioAction::Clone {
            name,
            new,
            revision,
        } => {
            let body = CloneIn {
                name: new.clone(),
                revision: revision.clone(),
            };
            written(named.clone_as(&bases, author, None, name, &body))
        }
        ScenarioAction::AddLayer {
            name,
            title,
            disabled,
            edits,
        } => {
            let r = edits.edits().and_then(|e| {
                let body = LayerIn {
                    title: title.clone(),
                    enabled: disabled.then_some(false),
                    edits: e.unwrap_or_default(),
                };
                named.add_layer(&bases, author, None, name, &body)
            });
            written(r)
        }
        ScenarioAction::ChangeLayer {
            name,
            layer,
            etag,
            title,
            enable,
            disable,
            edits,
        } => {
            let r = edits.edits().and_then(|e| {
                let body = LayerChange {
                    title: title.clone(),
                    enabled: match (enable, disable) {
                        (true, _) => Some(true),
                        (_, true) => Some(false),
                        _ => None,
                    },
                    edits: e,
                };
                named.change_layer(&bases, author, name, *layer, etag, &body)
            });
            written(r)
        }
        ScenarioAction::DeleteLayer { name, layer, etag } => {
            written(named.delete_layer(&bases, author, name, *layer, etag))
        }
        ScenarioAction::Rebase {
            name,
            base,
            base_hash,
        } => {
            let mut hashes = Vec::new();
            for h in base_hash {
                let parsed = h.split_once('=').and_then(|(at, hash)| {
                    let (layer, edit) = at.split_once('.')?;
                    Some(BaseHash {
                        layer: layer.parse().ok()?,
                        edit: edit.parse().ok()?,
                        base_hash: hash.to_string(),
                    })
                });
                match parsed {
                    Some(b) => hashes.push(b),
                    None => {
                        return usage_error(&format!(
                            "--base-hash {h} is not <layer>.<edit>=<hash>"
                        ));
                    }
                }
            }
            let body = RebaseIn {
                base: base.clone(),
                base_hashes: (!hashes.is_empty()).then_some(hashes),
            };
            written(named.rebase(&bases, author, name, &body))
        }
        ScenarioAction::Revert { name, revision } => {
            let body = RevertIn {
                revision: revision.clone(),
            };
            written(named.revert(&bases, author, None, name, &body))
        }
    }
}

/// The value of a flag of a table command.
fn flag_value<'a>(
    it: &mut std::slice::Iter<'a, String>,
    flag: &str,
) -> Result<&'a String, QueryError> {
    it.next().ok_or_else(|| {
        QueryError::new(
            rsim_cli::ErrorCode::InvalidQuery,
            format!("--{flag} needs a value"),
        )
    })
}

/// The text form of table rows: one line for each row, with aligned
/// columns.
fn rows_text(columns: &[String], rows: &[Vec<serde_json::Value>]) -> String {
    let cell = |v: &serde_json::Value| match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(a) => a
            .iter()
            .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
            .collect::<Vec<_>>()
            .join(" "),
        serde_json::Value::Null => "-".into(),
        other => other.to_string(),
    };
    let cells: Vec<Vec<String>> = rows.iter().map(|r| r.iter().map(cell).collect()).collect();
    let mut width: Vec<usize> = columns.iter().map(String::len).collect();
    for r in &cells {
        for (i, c) in r.iter().enumerate() {
            width[i] = width[i].max(c.chars().count());
        }
    }
    let line = |r: &[String]| -> String {
        let parts: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(i, c)| format!("{c:<w$}", w = width[i]))
            .collect();
        parts.join("  ").trim_end().to_string() + "\n"
    };
    let mut out = line(columns);
    for r in &cells {
        out.push_str(&line(r));
    }
    out
}

/// The parts of a table command: the twin, the table, the verb, the
/// positional arguments, the selection, the other options and the layers of
/// `--down`, `--scenario` and `--scenarios`.
type Parsed = (
    String,
    String,
    String,
    Vec<String>,
    Selection,
    BTreeMap<String, String>,
    commands::LayerOptions,
);

/// `rsim <twin> <table> [verb] [flags]`.
fn table_command(cli: &Cli, args: &[String]) -> ExitCode {
    // The global output flags can also follow the twin.
    let mut own = cli.clone();
    let mut kept = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pretty" => own.pretty = true,
            "--format" => match it.next().map(String::as_str) {
                Some("json") => own.format = Format::Json,
                Some("text") => own.format = Format::Text,
                other => {
                    return usage_error(&format!(
                        "--format {} is not text or json",
                        other.unwrap_or("")
                    ));
                }
            },
            _ => kept.push(a.clone()),
        }
    }
    let cli = &own;
    let args = &kept[..];
    if args.get(1).map(String::as_str) == Some("claim") {
        return claim_command(cli, args);
    }
    if args.get(1).map(String::as_str) == Some("search") {
        return search_command(cli, args);
    }
    if args.get(1).map(String::as_str) == Some("topology") {
        return topology_command(cli, args);
    }
    if args.get(1).map(String::as_str) == Some("config") {
        return config_command(cli, args);
    }
    let usage = |d: String| QueryError::new(rsim_cli::ErrorCode::InvalidQuery, d);
    let parsed = (|| -> Result<Parsed, QueryError> {
        let twin = args
            .first()
            .ok_or_else(|| usage("a twin is needed".into()))?;
        let twin = twin.strip_prefix("builtin.").unwrap_or(twin).to_string();
        let table = args
            .get(1)
            .ok_or_else(|| usage("a table is needed; `rsim tables` lists them".into()))?
            .clone();
        let mut rest = args[2..].iter();
        let mut verb = "show".to_string();
        let mut positional = Vec::new();
        let mut sel = Selection::default();
        let mut opts = BTreeMap::new();
        let mut layers = commands::LayerOptions::default();
        let mut first = true;
        while let Some(a) = rest.next() {
            match a.strip_prefix("--") {
                Some("columns") => {
                    sel.columns = Some(
                        flag_value(&mut rest, "columns")?
                            .split(',')
                            .map(str::to_string)
                            .collect(),
                    );
                }
                Some("sort") => {
                    sel.sort = Some(
                        flag_value(&mut rest, "sort")?
                            .split(',')
                            .map(str::to_string)
                            .collect(),
                    );
                }
                Some("limit") => {
                    let v = flag_value(&mut rest, "limit")?;
                    sel.limit = Some(
                        v.parse()
                            .map_err(|_| usage(format!("--limit {v} is not a number")))?,
                    );
                }
                Some("cursor") => sel.cursor = Some(flag_value(&mut rest, "cursor")?.clone()),
                Some("down") => layers.down.push(flag_value(&mut rest, "down")?.clone()),
                Some("scenario") => {
                    layers.scenario = Some(flag_value(&mut rest, "scenario")?.clone());
                }
                Some("scenarios") => {
                    layers.scenarios = Some(flag_value(&mut rest, "scenarios")?.clone());
                }
                Some(k @ ("column" | "count" | "as")) => {
                    opts.insert(k.to_string(), flag_value(&mut rest, k)?.clone());
                }
                Some("ascending") => {
                    opts.insert("ascending".into(), "true".into());
                }
                Some(k) if k.contains('.') => {
                    sel.typed
                        .insert(k.to_string(), flag_value(&mut rest, k)?.clone());
                }
                Some(k) => {
                    let v = flag_value(&mut rest, k)?;
                    sel.filters
                        .insert(k.to_string(), v.split(',').map(str::to_string).collect());
                }
                None if first => verb = a.clone(),
                None => positional.push(a.clone()),
            }
            first = false;
        }
        Ok((twin, table, verb, positional, sel, opts, layers))
    })();
    let (twin, table, verb, positional, sel, opts, layers) = match parsed {
        Ok(p) => p,
        Err(e) => return usage_error(&e.detail),
    };
    let loaded = match commands::load_layered(&twin, &layers) {
        Ok(l) => l,
        Err(e) => return emit::<()>(cli, Err(e), |_| String::new()),
    };
    match verb.as_str() {
        "show" => emit(cli, tables::show(&twin, &loaded, &table, &sel), |o| {
            rows_text(&o.columns, &o.rows)
        }),
        "top" => {
            let column = opts.get("column").cloned().unwrap_or_default();
            let n = opts.get("count").and_then(|c| c.parse().ok()).unwrap_or(5);
            emit(
                cli,
                tables::top(
                    &twin,
                    &loaded,
                    &table,
                    &column,
                    n,
                    opts.contains_key("ascending"),
                    &sel,
                ),
                |o| rows_text(&o.columns, &o.rows),
            )
        }
        "lpm" => {
            let column = opts
                .get("column")
                .cloned()
                .unwrap_or_else(|| "prefix".into());
            let address = positional.first().cloned().unwrap_or_default();
            emit(
                cli,
                tables::lpm(&twin, &loaded, &table, &column, &address, &sel),
                |o| rows_text(&o.columns, &o.rows),
            )
        }
        "unique" => {
            let columns = sel.columns.clone().unwrap_or_default();
            let mut s = sel.clone();
            s.columns = None;
            emit(
                cli,
                tables::unique(&twin, &loaded, &table, &columns, &s),
                |o| rows_text(&o.columns, &o.rows),
            )
        }
        "summarize" => emit(cli, tables::summarize(&twin, &loaded, &table, &sel), |o| {
            let mut t = format!("{} rows\n", o.total);
            for c in &o.columns {
                t.push_str(&format!(
                    "{:<16} distinct {:<6} nulls {}\n",
                    c.column, c.distinct, c.nulls
                ));
            }
            t
        }),
        "export" => {
            let format = opts.get("as").map_or("csv", String::as_str);
            match tables::export(&loaded, &table, format, &sel) {
                Ok((bytes, _)) => match std::io::stdout().lock().write_all(&bytes) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
                    Err(e) => {
                        let _ = writeln!(
                            std::io::stderr().lock(),
                            "error: failed to write stdout: {e}"
                        );
                        ExitCode::from(2)
                    }
                },
                Err(e) => emit::<()>(cli, Err(e), |_| String::new()),
            }
        }
        "describe" => emit(cli, tables::def(&table), |d| {
            d.columns
                .iter()
                .map(|c| format!("{:<12} {:?}  {}\n", c.name, c.kind, c.description))
                .collect()
        }),
        v => usage_error(&format!(
            "{v} is not a verb; the verbs are show, summarize, unique, top, lpm, export and describe"
        )),
    }
}

/// A usage error of a table command: the text on stderr and the exit code
/// 2, as for the other usage errors.
fn usage_error(detail: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr().lock(), "error: {detail}");
    ExitCode::from(2)
}

/// `rsim <twin> search <text> [--down <device>:<interface>]`. The words of
/// the text join with a space.
fn search_command(cli: &Cli, args: &[String]) -> ExitCode {
    use rsim_contract::table::SearchOp;
    let twin = args[0]
        .strip_prefix("builtin.")
        .unwrap_or(&args[0])
        .to_string();
    let mut words = Vec::new();
    let mut layers = commands::LayerOptions::default();
    let mut rest = args[2..].iter();
    while let Some(a) = rest.next() {
        if matches!(a.as_str(), "--down" | "--scenario" | "--scenarios") {
            let Some(v) = rest.next() else {
                return usage_error(&format!("{a} needs a value"));
            };
            match a.as_str() {
                "--down" => layers.down.push(v.clone()),
                "--scenario" => layers.scenario = Some(v.clone()),
                _ => layers.scenarios = Some(v.clone()),
            }
        } else {
            words.push(a.as_str());
        }
    }
    if words.is_empty() {
        return usage_error("a search text is needed");
    }
    let q = words.join(" ");
    let r = commands::load_layered(&twin, &layers).and_then(|t| tables::search(&twin, &t, &q));
    emit(cli, r, |o| {
        let mut out = String::new();
        for g in &o.groups {
            let filters: Vec<String> = g
                .filters
                .iter()
                .map(|f| {
                    let op = match f.op {
                        SearchOp::Eq => "=",
                        SearchOp::Contains => "contains",
                        SearchOp::InPrefix => "in_prefix",
                        SearchOp::Lpm => "lpm",
                    };
                    format!("{} {op} {}", f.column, f.value)
                })
                .collect();
            out.push_str(&format!(
                "{}: {} {}, {}\n",
                g.table,
                g.total,
                if g.total == 1 { "row" } else { "rows" },
                filters.join(", ")
            ));
            out.push_str(&rows_text(&g.columns, &g.rows));
            out.push('\n');
        }
        out
    })
}

/// `rsim <twin> claim list` and `rsim <twin> claim run <claim> [--device
/// a,b] [--down <device>:<interface>] [the flags of a path query]`. The exit code of a claim is 0 for
/// confirmed, 1 for refuted and 3 for unknown.
fn claim_command(cli: &Cli, args: &[String]) -> ExitCode {
    use rsim_contract::claim::{ClaimArgs, ClaimResult};
    let twin = args[0]
        .strip_prefix("builtin.")
        .unwrap_or(&args[0])
        .to_string();
    match args.get(2).map(String::as_str) {
        Some("list") => {
            return emit(cli, Ok(rsim_cli::claims::catalog()), |c| {
                c.claims
                    .iter()
                    .map(|d| format!("{:<20} {}\n", d.name, d.description))
                    .collect()
            });
        }
        Some("run") => {}
        _ => return usage_error("use `claim list` or `claim run <claim>`"),
    }
    let Some(name) = args.get(3) else {
        return usage_error("`claim run` needs a claim; `claim list` lists them");
    };
    let mut devices = None;
    let mut min = None;
    let mut layers = commands::LayerOptions::default();
    let mut query = serde_json::Map::new();
    let mut rest = args[4..].iter();
    while let Some(a) = rest.next() {
        let Some(flag) = a.strip_prefix("--") else {
            return usage_error(&format!("{a} is not a flag"));
        };
        if flag == "no-reply" {
            query.insert("reply".into(), serde_json::Value::Bool(false));
            continue;
        }
        let Some(v) = rest.next() else {
            return usage_error(&format!("--{flag} needs a value"));
        };
        let value = match flag {
            "device" => {
                devices
                    .get_or_insert_with(Vec::new)
                    .extend(v.split(',').map(str::to_string));
                continue;
            }
            "down" => {
                layers.down.push(v.clone());
                continue;
            }
            "scenario" => {
                layers.scenario = Some(v.clone());
                continue;
            }
            "scenarios" => {
                layers.scenarios = Some(v.clone());
                continue;
            }
            "min" => {
                let Ok(n) = v.parse::<u64>() else {
                    return usage_error(&format!("--min {v} is not a number"));
                };
                min = Some(n);
                continue;
            }
            "tcp_flags" | "reply_tcp_flags" if v == "0" => serde_json::Value::Array(Vec::new()),
            "tcp_flags" | "reply_tcp_flags" => {
                serde_json::Value::from(v.split(',').collect::<Vec<_>>())
            }
            _ => match v.parse::<u64>() {
                Ok(n) if !["source.ip", "destination.ip", "ingress"].contains(&flag) => {
                    serde_json::Value::from(n)
                }
                _ => serde_json::Value::from(v.as_str()),
            },
        };
        query.insert(flag.to_string(), value);
    }
    let a = ClaimArgs {
        topology: twin.clone(),
        claim: name.clone(),
        devices,
        query: (!query.is_empty()).then_some(query),
        min,
    };
    let r =
        commands::load_layered(&twin, &layers).and_then(|t| rsim_cli::claims::run(&twin, &t, &a));
    let code = match &r {
        Ok(o) => match o.result {
            ClaimResult::Confirmed => 0,
            ClaimResult::Refuted => 1,
            ClaimResult::Unknown => 3,
        },
        Err(_) => 1,
    };
    let _ = emit(cli, r, |o| {
        let mut t = format!(
            "{} {:?} on the scope {}: {} confirmed, {} refuted, {} unknown\n",
            o.claim, o.result, o.scope, o.counts.confirmed, o.counts.refuted, o.counts.unknown
        );
        if !o.detail.is_empty() {
            t.push_str(&format!("{}\n", o.detail));
        }
        for e in &o.evidence {
            t.push_str(&format!(
                "{:<10} {}  {} {}\n",
                format!("{:?}", e.result),
                e.subject,
                e.reason,
                e.detail
            ));
        }
        for e in &o.validation {
            t.push_str(&format!(
                "validation {}  {} {}\n",
                e.subject, e.reason, e.detail
            ));
        }
        t
    });
    ExitCode::from(code)
}

/// `rsim <twin> config sections <device>` and `rsim <twin> config show
/// <device> [--section <section>] [--lines a-b]`. The section is `config`
/// and the lines are 1 to 2000 if the flag is not given.
fn config_command(cli: &Cli, args: &[String]) -> ExitCode {
    let twin = args[0]
        .strip_prefix("builtin.")
        .unwrap_or(&args[0])
        .to_string();
    let verb = args.get(2).map(String::as_str);
    if !matches!(verb, Some("sections" | "show")) {
        return usage_error("use `config sections <device>` or `config show <device>`");
    }
    let Some(device) = args.get(3) else {
        return usage_error("a device is needed");
    };
    if verb == Some("sections") {
        if let Some(a) = args.get(4) {
            return usage_error(&format!("{a} is not a flag of config sections"));
        }
        let r = commands::load(&twin).and_then(|t| rsim_cli::config::sections(&twin, &t, device));
        return emit(cli, r, |o| {
            let rows: Vec<Vec<serde_json::Value>> = o
                .sections
                .iter()
                .map(|s| {
                    vec![
                        serde_json::json!(s.section),
                        serde_json::json!(s.format),
                        serde_json::json!(s.lines),
                        serde_json::json!(s.file),
                    ]
                })
                .collect();
            rows_text(
                &["section", "format", "lines", "file"].map(String::from),
                &rows,
            )
        });
    }
    let mut section = "config".to_string();
    let mut range = (1, rsim_contract::source::MAX_CONFIG_LINES);
    let mut rest = args[4..].iter();
    while let Some(a) = rest.next() {
        let Some(v) = rest.next() else {
            return usage_error(&format!("{a} needs a value"));
        };
        match a.as_str() {
            "--section" => section = v.clone(),
            "--lines" => match rsim_cli::sources::parse_range(v) {
                Ok(r) => range = r,
                Err(e) => return usage_error(&e.detail),
            },
            _ => return usage_error(&format!("{a} is not a flag of config show")),
        }
    }
    let r = commands::load(&twin)
        .and_then(|t| rsim_cli::config::text(&twin, &t, device, &section, range.0, range.1));
    emit(cli, r, |o| {
        o.config
            .lines
            .iter()
            .map(|l| format!("{}\n", l.text))
            .collect()
    })
}

/// `rsim <twin> topology [--level device|function] [--layer a,b] [--device
/// a,b] [--around <device> [--hops n]] [--claims c] [--as
/// mermaid|d2|graphml]`.
fn topology_command(cli: &Cli, args: &[String]) -> ExitCode {
    let twin = args[0]
        .strip_prefix("builtin.")
        .unwrap_or(&args[0])
        .to_string();
    let mut view = rsim_contract::args::TopologyViewArgs {
        topology: twin.clone(),
        ..Default::default()
    };
    let mut export = None;
    let mut rest = args[2..].iter();
    let list = |v: &str| Some(v.split(',').map(str::to_string).collect::<Vec<_>>());
    while let Some(a) = rest.next() {
        let Some(v) = rest.next() else {
            return usage_error(&format!("{a} needs a value"));
        };
        match a.as_str() {
            "--level" => view.level = Some(v.clone()),
            "--layer" => view.layers = list(v),
            "--device" => view.devices = list(v),
            "--around" => view.around = Some(v.clone()),
            "--hops" => match v.parse() {
                Ok(h) => view.hops = Some(h),
                Err(_) => return usage_error(&format!("--hops {v} is not a number")),
            },
            "--claims" => view.claims = list(v),
            "--as" => export = Some(v.clone()),
            _ => return usage_error(&format!("{a} is not a flag of topology")),
        }
    }
    let r = commands::load(&twin).and_then(|t| rsim_cli::topology::topology(&twin, &t, &view));
    match (export.as_deref(), r) {
        (Some(f @ ("mermaid" | "d2" | "graphml")), Ok(o)) => {
            let text = match f {
                "mermaid" => o.mermaid(),
                "d2" => o.d2(),
                _ => o.graphml(),
            };
            match std::io::stdout().lock().write_all(text.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
                Err(e) => {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "error: failed to write stdout: {e}"
                    );
                    ExitCode::from(2)
                }
            }
        }
        (Some(f), _) if !["mermaid", "d2", "graphml"].contains(&f) => {
            usage_error(&format!("--as {f} is not mermaid, d2 or graphml"))
        }
        (_, r) => emit(cli, r, |o| {
            let mut t = format!("{} nodes, {} edges\n", o.nodes.len(), o.edges.len());
            for e in &o.edges {
                t.push_str(&format!(
                    "{:<9} {} {} {}\n",
                    e.layer,
                    e.from,
                    if e.layer == "function" { "->" } else { "--" },
                    e.to
                ));
            }
            t
        }),
    }
}

#[test]
fn impact_text_keeps_the_schedule_evidence_of_a_stable_result() {
    use rsim_contract::{impact::ConvergenceChange, table::RowChange, twin::TwinJson};
    let twin = |id: &str| TwinJson {
        id: id.into(),
        base: "base".into(),
        snapshot: None,
        layers: vec![],
    };
    let mut report = ImpactOut::new("lab", twin("edit"), twin("base"));
    let detail =
        "converged, not safe under all timings, synchronous cycle of 2 rounds from round 2";
    report.confirmed.convergence.push(ConvergenceChange {
        change: RowChange::Added,
        scope: "bgp group of 192.0.2.0/24".into(),
        before: None,
        after: Some("converged".into()),
        detail: detail.into(),
    });
    report.confirmed.convergence.push(ConvergenceChange {
        change: RowChange::Added,
        scope: "bgp group of 198.51.100.0/24".into(),
        before: None,
        after: Some("converged".into()),
        detail: String::new(),
    });
    let text = impact_text(&report);
    let lines: Vec<_> = text.lines().collect();
    let first = lines
        .iter()
        .position(|l| *l == "  convergence bgp group of 192.0.2.0/24: converged, before none")
        .expect("stable group");
    assert_eq!(lines[first + 1], format!("    {detail}"));
    assert_eq!(
        lines[first + 2],
        "  convergence bgp group of 198.51.100.0/24: converged, before none"
    );
    assert_eq!(text.matches(detail).count(), 1, "{text}");
}
