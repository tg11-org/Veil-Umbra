//! `veil-umbra`: a standalone DNS service built on Unbound.
//!
//! `run` validates `umbra.toml`, generates an Unbound configuration and then
//! becomes Unbound. The other commands are diagnostics for a running service.

#[cfg(not(target_os = "linux"))]
compile_error!("veil-umbra currently supports Linux only");

mod client;
mod config;
mod devices;
mod domain;
mod policy;
mod unbound;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};

use crate::client::{Answer, Transport};
use crate::config::{Config, Mode};
use crate::devices::Devices;
use crate::domain::Domain;
use crate::policy::Rules;

/// Version of the machine-readable output, defined in the Veil repository
/// (docs/protocols/component-contract.md).
const CONTRACT_VERSION: u32 = 1;

#[derive(Parser)]
#[command(
    name = "veil-umbra",
    version,
    about = "Umbra, a privacy-oriented DNS service"
)]
struct Cli {
    /// Configuration file
    #[arg(
        long,
        short,
        global = true,
        env = "VEIL_UMBRA_CONFIG",
        default_value = "/etc/veil-umbra/umbra.toml"
    )]
    config: PathBuf,
    /// Print one JSON object instead of text
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the DNS service in the foreground
    Run,
    /// Validate the configuration and its policy lists
    Check,
    /// Print the Unbound configuration that would be used
    Render,
    /// Apply configuration changes to the running service
    ///
    /// Listener and port changes need a restart instead.
    Reload,
    /// Show whether the service is running, and its configured settings
    Status,
    /// Query a DNS server, by default the local Umbra service
    Query {
        name: String,
        #[arg(default_value = "A")]
        record_type: String,
        /// Server to ask, as address:port
        #[arg(long)]
        server: Option<SocketAddr>,
        #[arg(long, value_enum, default_value = "udp")]
        transport: Transport,
    },
    /// Check UDP, TCP and DNSSEC behavior of the running service
    ///
    /// This resolves the two names below, so their DNS servers see a query.
    Test {
        /// A name in a correctly signed zone
        #[arg(long, default_value = "example.com")]
        signed_name: String,
        /// A name whose DNSSEC signatures are deliberately broken
        #[arg(long, default_value = "dnssec-failed.org")]
        bogus_name: String,
    },
    /// Inspect or clear the cache
    #[command(subcommand)]
    Cache(CacheCommand),
    /// Inspect the DNS policy
    #[command(subcommand)]
    Policy(PolicyCommand),
    /// Show version information
    Version,
}

#[derive(Subcommand)]
enum CacheCommand {
    /// Show cache counters and memory use
    Stats,
    /// Remove a name and its subdomains, or the whole cache
    Flush {
        #[arg(required_unless_present = "all")]
        name: Option<String>,
        #[arg(long, conflicts_with = "name")]
        all: bool,
    },
}

#[derive(Subcommand)]
enum PolicyCommand {
    /// Show which rule applies to a name, without resolving it
    Explain { name: String },
}

/// What a command prints, and whether its checks passed.
struct Report {
    ok: bool,
    text: String,
    data: Value,
}

impl Report {
    fn new(ok: bool, text: impl Into<String>, data: impl Serialize) -> Result<Self> {
        Ok(Self {
            ok,
            text: text.into(),
            data: serde_json::to_value(data)?,
        })
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let report = execute(&cli).unwrap_or_else(|error| {
        let message = format!("{error:#}");
        if !cli.json {
            eprintln!("veil-umbra: {message}");
        }
        Report {
            ok: false,
            text: String::new(),
            data: json!({ "error": message }),
        }
    });
    if cli.json {
        let envelope = json!({
            "contract_version": CONTRACT_VERSION,
            "component": "umbra",
            "ok": report.ok,
            "data": report.data,
        });
        println!("{envelope}");
    } else if !report.text.is_empty() {
        println!("{}", report.text.trim_end());
    }
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn execute(cli: &Cli) -> Result<Report> {
    if matches!(cli.command, Command::Version) {
        let version = env!("CARGO_PKG_VERSION");
        let data = json!({
            "version": version,
            "config_schema_version": config::SCHEMA_VERSION,
        });
        return Report::new(true, format!("veil-umbra {version}"), data);
    }
    // An explicit server needs no local configuration.
    if let Command::Query {
        name,
        record_type,
        server: Some(server),
        transport,
    } = &cli.command
    {
        return report_answer(client::query(*server, name, record_type, *transport)?);
    }

    let config = Config::load(&cli.config)?;
    match &cli.command {
        Command::Version => unreachable!("handled above"),
        Command::Run => {
            // Damaged names must not stop DNS for everyone. "check" and
            // "reload" report them as an error.
            let devices = Devices::load(&config).unwrap_or_else(|error| {
                eprintln!("veil-umbra: starting without device names: {error:#}");
                Devices::default()
            });
            match unbound::exec(&config, &Rules::build(&config)?, &devices)? {}
        }
        Command::Check => check(cli, &config),
        Command::Render => {
            let text = unbound::render(&config, &Rules::build(&config)?, &Devices::load(&config)?)?;
            let data = json!({ "unbound_conf": text });
            Report::new(true, text, data)
        }
        Command::Reload => {
            // Check for a running service before replacing its configuration.
            unbound::control(&config, &["status"])?;
            unbound::prepare(&config, &Rules::build(&config)?, &Devices::load(&config)?)?;
            unbound::control(&config, &["reload"])?;
            Report::new(true, "configuration reloaded", json!({ "reloaded": true }))
        }
        Command::Status => status(&config),
        Command::Query {
            name,
            record_type,
            transport,
            ..
        } => {
            let server = local_server(&config)?;
            report_answer(client::query(server, name, record_type, *transport)?)
        }
        Command::Test {
            signed_name,
            bogus_name,
        } => self_test(&config, signed_name, bogus_name),
        Command::Cache(CacheCommand::Stats) => cache_stats(&config),
        Command::Cache(CacheCommand::Flush { name, .. }) => {
            let target = match name {
                Some(name) => format!("{}.", Domain::parse(name)?),
                None => ".".to_owned(),
            };
            unbound::control(&config, &["flush_zone", &target])?;
            let data = json!({ "flushed": target });
            Report::new(true, format!("flushed {target}"), data)
        }
        Command::Policy(PolicyCommand::Explain { name }) => {
            let decision = Rules::build(&config)?.explain(&Domain::parse(name)?);
            let data = serde_json::to_value(&decision)?;
            let action = data["action"].as_str().unwrap_or_default();
            let mut text = format!("{}: {action}", decision.name);
            if let (Some(rule), Some(source)) = (&decision.rule, &decision.source) {
                text.push_str(&format!(" (rule {rule}, from {source})"));
            }
            Report::new(true, text, data)
        }
    }
}

fn check(cli: &Cli, config: &Config) -> Result<Report> {
    let rules = Rules::build(config)?;
    let devices = Devices::load(config)?;
    unbound::render(config, &rules, &devices)?;
    let blocked = rules.block_rules();
    let notes = notes(config);
    let mut text = format!(
        "{} is valid ({blocked} block rules active)",
        cli.config.display()
    );
    if config.device_names.is_some() {
        text.push_str(&format!("\ndevice names: {}", devices.count()));
    }
    for note in &notes {
        text.push_str(&format!("\nnote: {note}"));
    }
    let data = json!({ "valid": true, "active_block_rules": blocked,
        "device_names": devices.count(), "notes": notes });
    Report::new(true, text, data)
}

/// Facts about a valid configuration that its owner may not expect.
fn notes(config: &Config) -> Vec<&'static str> {
    let policy = &config.policy;
    let unused_rules = !policy.filtering && !(policy.block.is_empty() && policy.list.is_empty());
    [
        (
            config.resolver.mode == Mode::Recursive,
            "recursive mode sends plaintext queries to authoritative servers; \
             the local network and ISP can read them unless they leave through a tunnel",
        ),
        (
            !config.resolver.dnssec,
            "DNSSEC validation is off; forged answers are not detected",
        ),
        (
            config.logging.queries,
            "query logging is on; names and client addresses are written to the log",
        ),
        (
            unused_rules,
            "policy.filtering is false, so block rules have no effect",
        ),
        (
            config.listen.allow_public_recursion,
            "public recursion is allowed; others can use this server to amplify attacks",
        ),
    ]
    .into_iter()
    .filter_map(|(applies, note)| applies.then_some(note))
    .collect()
}

/// Where the diagnostic commands reach the local service.
fn local_server(config: &Config) -> Result<SocketAddr> {
    let mut address = *config
        .listen
        .dns
        .first()
        .context("listen.dns is empty, so this command cannot reach the service")?;
    if address.ip().is_unspecified() {
        address.set_ip(match address {
            SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    Ok(address)
}

fn report_answer(answer: Answer) -> Result<Report> {
    let validated = if answer.authenticated {
        ", DNSSEC validated"
    } else {
        ""
    };
    let mut text = format!(
        "{} {}: {}{validated} ({} ms, {} over {})",
        answer.name,
        answer.record_type,
        answer.status,
        answer.elapsed_ms,
        answer.server,
        answer.transport.label(),
    );
    for record in &answer.records {
        text.push_str(&format!(
            "\n{} {} {} {}",
            record.name, record.ttl, record.record_type, record.data
        ));
    }
    let ok = matches!(answer.status.as_str(), "NOERROR" | "NXDOMAIN");
    Report::new(ok, text, answer)
}

fn status(config: &Config) -> Result<Report> {
    let problem = unbound::control(config, &["status"])
        .err()
        .map(|error| format!("{error:#}"));
    let settings = [
        ("mode", json!(config.resolver.mode)),
        ("dnssec", json!(config.resolver.dnssec)),
        ("cache", json!(config.cache.enabled)),
        ("query_logging", json!(config.logging.queries)),
        ("filtering", json!(config.policy.filtering)),
    ];
    let mut text = match &problem {
        None => "Umbra is running".to_owned(),
        Some(problem) => format!("Umbra is not available: {problem}"),
    };
    for (name, value) in &settings {
        let value = value.as_str().map_or_else(|| value.to_string(), Into::into);
        text.push_str(&format!("\n  {name}: {value}"));
    }
    let running = problem.is_none();
    let data = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "state": if running { "running" } else { "unavailable" },
        "problem": problem,
        "settings": settings.into_iter().collect::<std::collections::BTreeMap<_, _>>(),
        "listen": {
            "dns": config.listen.dns,
            "dot": config.listen.dot,
            "doh": config.listen.doh,
        },
    });
    Report::new(running, text, data)
}

fn cache_stats(config: &Config) -> Result<Report> {
    let stats = unbound::stats(config)?;
    let mut text = String::new();
    let mut data = serde_json::Map::new();
    for (name, key) in [
        ("queries", "total.num.queries"),
        ("hits", "total.num.cachehits"),
        ("misses", "total.num.cachemiss"),
        ("message_entries", "msg.cache.count"),
        ("record_entries", "rrset.cache.count"),
        ("message_bytes", "mem.cache.message"),
        ("record_bytes", "mem.cache.rrset"),
    ] {
        let value = stats.get(key).map(|value| *value as u64);
        let shown = value.map_or_else(|| "unknown".into(), |value| value.to_string());
        text.push_str(&format!("{name}: {shown}\n"));
        data.insert(name.into(), json!(value));
    }
    Report::new(true, text, data)
}

#[derive(Serialize)]
struct CheckResult {
    check: &'static str,
    passed: bool,
    detail: String,
}

fn self_test(config: &Config, signed: &str, bogus: &str) -> Result<Report> {
    let server = local_server(config)?;
    let run = |check, name: &str, transport, expect: fn(&Answer) -> bool| {
        let result = client::query(server, name, "A", transport).and_then(|answer| {
            let summary = format!(
                "{} returned {}{}",
                answer.name,
                answer.status,
                if answer.authenticated {
                    ", validated"
                } else {
                    ""
                }
            );
            ensure!(expect(&answer), "{summary}");
            Ok(summary)
        });
        CheckResult {
            check,
            passed: result.is_ok(),
            detail: result.unwrap_or_else(|error| format!("{error:#}")),
        }
    };
    let resolves: fn(&Answer) -> bool = |answer| answer.status == "NOERROR";
    let mut checks = vec![
        run("resolve over UDP", signed, Transport::Udp, resolves),
        run("resolve over TCP", signed, Transport::Tcp, resolves),
    ];
    if config.resolver.dnssec {
        checks.push(run(
            "accept a valid DNSSEC signature",
            signed,
            Transport::Udp,
            |answer| answer.authenticated,
        ));
        checks.push(run(
            "reject an invalid DNSSEC signature",
            bogus,
            Transport::Udp,
            |answer| answer.status == "SERVFAIL",
        ));
    }
    let mut text = String::new();
    for check in &checks {
        let mark = if check.passed { "PASS" } else { "FAIL" };
        text.push_str(&format!("{mark}  {}: {}\n", check.check, check.detail));
    }
    if !config.resolver.dnssec {
        text.push_str("SKIP  DNSSEC checks: resolver.dnssec is false\n");
    }
    let ok = checks.iter().all(|check| check.passed);
    let data = json!({ "checks": checks, "dnssec_tested": config.resolver.dnssec });
    Report::new(ok, text, data)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[test]
    fn command_line_definition_is_consistent() {
        super::Cli::command().debug_assert();
    }
}
