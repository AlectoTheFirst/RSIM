//! Installed as rsim. Only command names and a profile path come from argv.
use rsim_client::{Client, Download, Failure, MIGRATION, Result, export_bytes, input, write_json};
use rsim_contract::registry::{
    OPERATIONS,
    policy::{self, Authentication, Call, Destination, Proof, Transfer},
};
use serde_json::{Value, json};
use std::{
    io::{self, IsTerminal},
    path::Path,
    process::ExitCode,
};

fn command(words: &str) -> Option<&'static str> {
    match words {
        "status" => Some("getEntry"),
        "twins" => Some("listTopologies"),
        "table" => Some("queryTable"),
        "export" => Some("exportTable"),
        "capabilities" => Some("capabilities"),
        "query" => Some("createQuery"),
        "replay" => Some("getQuery"),
        _ => OPERATIONS
            .iter()
            .find(|op| {
                op.command
                    .is_some_and(|c| c.strip_prefix("<twin> ").unwrap_or(c) == words)
            })
            .map(|op| op.id),
    }
}
fn parse(words: &str, mut value: Value) -> Result<Call> {
    if words == "invoke" {
        return serde_json::from_value(value).map_err(|_| Failure::Input);
    }
    let id = command(words).ok_or(Failure::Profile)?;
    let fields = value.as_object_mut().ok_or(Failure::Input)?;
    let mut take = |key| {
        fields
            .remove(key)
            .map(|s| s.as_str().map(str::to_owned).ok_or(Failure::Input))
            .transpose()
    };
    Ok(Call {
        operation: id.into(),
        snapshot: take("snapshot")?,
        against: take("against")?,
        arguments: std::mem::take(fields),
    })
}
fn code(op: &str, value: &Value) -> u8 {
    if value.get("error").is_some_and(|x| !x.is_null()) {
        return 1;
    }
    if op == "getImpact" {
        return match value.get("regression") {
            None if value
                .get("suites")
                .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty)) =>
            {
                0
            }
            Some(v) if v == "pass" => 0,
            Some(v) if v == "unknown" => 3,
            _ => 1,
        };
    }
    if matches!(op, "runSuite" | "runClaim" | "runQueryClaim") {
        return match value["result"].as_str() {
            Some("pass" | "confirmed" | "Pass" | "Confirmed") => 0,
            Some("unknown" | "Unknown") => 3,
            _ => 1,
        };
    }
    0
}

fn run() -> Result<u8> {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| Failure::Profile))
        .collect::<Result<_>>()?;
    let out = io::stdout();
    if args == ["--help"] || args == ["-h"] {
        println!(
            "rsim --profile /absolute/profile.json [--json] COMMAND\n{MIGRATION}\nUse invoke for a complete operation object or --openapi for its schema.\nCommands include status, twins, devices, path, set, explain, table, export, claim run, scenario list, suite and capabilities."
        );
        return Ok(0);
    }
    if args == ["--version"] {
        println!("rsim {} (API 2)", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    if args == ["--openapi"] {
        write_json(out.lock(), &policy::installed_schema())?;
        return Ok(0);
    }
    let [profile, path, rest @ ..] = args.as_slice() else {
        return Err(Failure::Profile);
    };
    if profile != "--profile" || !Path::new(path).is_absolute() {
        return Err(Failure::Profile);
    }
    let rest = if rest.first().is_some_and(|w| w == "--json") {
        &rest[1..]
    } else {
        rest
    };
    if rest.is_empty()
        || rest
            .iter()
            .any(|w| w.is_empty() || !w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
    {
        return Err(Failure::Profile);
    }
    let words = rest.join(" ");
    if words != "invoke" && command(&words).is_none() {
        return Err(Failure::Profile);
    }
    let client = Client::open(Path::new(path))?;
    let stdin = io::stdin();
    let value = if stdin.is_terminal() {
        json!({})
    } else {
        input(stdin.lock())?
    };
    let call = parse(&words, value)?;
    let spec = policy::operation(&call.operation).ok_or(Failure::Input)?;
    if spec.authentication != Authentication::Principal
        || call.operation == "mcpMessage"
        || call.arguments.get("topology").is_some_and(|v| v != "store")
    {
        return Err(Failure::Input);
    }
    let transfer = if spec.proof == Proof::Transfer {
        let t: Transfer = serde_json::from_value(
            call.arguments
                .get("transfer")
                .ok_or(Failure::Input)?
                .clone(),
        )
        .map_err(|_| Failure::Input)?;
        if !t.valid() || (t.destination == Destination::Terminal && !out.is_terminal()) {
            return Err(Failure::Input);
        }
        Some(t)
    } else {
        None
    };
    let answer = client.operation(&call)?;
    if let Some(t) = transfer {
        match t.destination {
            Destination::PrivateFile => {
                let file = Download::create(&export_bytes(&answer.value)?, &t)?;
                write_json(
                    out.lock(),
                    &json!({"handle":file.handle(),"expires_in_seconds":t.retention_seconds}),
                )?;
                std::thread::sleep(file.remaining());
            }
            // Never render untrusted terminal control sequences.
            Destination::Terminal => write_json(out.lock(), &answer.value)?,
        }
    } else if call.operation == "createQuery" {
        write_json(
            out.lock(),
            &json!({"rsim_json":2,"kind":"query_ref","qid":answer.reference.ok_or(Failure::Network)?}),
        )?;
    } else {
        write_json(out.lock(), &answer.value)?;
    }
    Ok(code(&call.operation, &answer.value))
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("rsim: request aborted")));
    match run() {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("rsim: {}", e.detail());
            ExitCode::from(
                if matches!(e, Failure::Input | Failure::Profile | Failure::Output) {
                    2
                } else {
                    1
                },
            )
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn impact_exits_with_the_regression_gate() {
        let op = parse("impact", json!({})).unwrap().operation;
        assert_eq!(code(&op, &json!({"suites":[]})), 0);
        for (regression, expected) in [("pass", 0), ("fail", 1), ("unknown", 3)] {
            assert_eq!(
                code(&op, &json!({"candidate":"fail","regression":regression})),
                expected
            );
        }
        assert_eq!(code(&op, &json!({"suites":[{}]})), 1);
    }

    #[test]
    fn command_and_exit_contract() {
        assert_eq!(
            parse("path", json!({"snapshot":"s1","dst":"synthetic"}))
                .unwrap()
                .snapshot
                .as_deref(),
            Some("s1")
        );
        for bad in [
            "show",
            "--store",
            "builtin.any",
            "--token",
            "scenario --dir",
        ] {
            assert!(parse(bad, json!({})).is_err());
        }
        assert_eq!(code("runPathQuery", &json!({"result":"unknown"})), 0);
        assert_eq!(code("runSetQuery", &json!({"result":"drop"})), 0);
        assert_eq!(code("runClaim", &json!({"result":"unknown"})), 3);
        assert_eq!(code("runSuite", &json!({"result":"fail"})), 1);
    }
}
