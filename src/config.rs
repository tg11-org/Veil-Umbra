//! The versioned `umbra.toml` configuration and its validation.
//!
//! Unknown keys are errors. A misspelled privacy setting must never be
//! silently ignored.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::domain::Domain;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(title = "Umbra configuration (umbra.toml), schema version 1")]
pub struct Config {
    /// Must be 1.
    pub schema_version: u32,
    #[serde(default)]
    pub service: Service,
    #[serde(default)]
    pub listen: Listen,
    #[serde(default)]
    pub resolver: Resolver,
    #[serde(default)]
    pub cache: Cache,
    #[serde(default)]
    pub logging: Logging,
    #[serde(default)]
    pub policy: Policy,
    /// Local DNS records. They take precedence over every other rule.
    #[serde(default, rename = "record")]
    pub records: Vec<Record>,
    /// Zones answered only from this file. Unknown names return NXDOMAIN and
    /// are never sent to any other server.
    #[serde(default, rename = "private_zone")]
    pub private_zones: Vec<PrivateZone>,
    /// Zones sent to specific servers instead of the default resolver.
    #[serde(default, rename = "forward")]
    pub forwards: Vec<Forward>,
    /// Names for the clients of a gateway, such as phone.veil. Off when unset.
    pub device_names: Option<DeviceNames>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeviceNames {
    /// The names end with this. Unknown names below it return NXDOMAIN and are
    /// never sent to any other server.
    #[serde(default = "default_device_zone")]
    pub zone: String,
    /// Written by Relay (`names.file` in relay.toml). Clients see only the
    /// names of their own group.
    pub file: PathBuf,
}

fn default_device_zone() -> String {
    "veil".into()
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Service {
    /// Persistent state: the DNSSEC root trust anchor.
    pub state_dir: PathBuf,
    /// Generated resolver configuration and the local control socket.
    pub runtime_dir: PathBuf,
    /// Directory holding the Unbound programs. Searches PATH when unset.
    pub unbound_dir: Option<PathBuf>,
}

impl Default for Service {
    fn default() -> Self {
        Self {
            state_dir: "/var/lib/veil-umbra".into(),
            runtime_dir: "/run/veil-umbra".into(),
            unbound_dir: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Listen {
    /// UDP and TCP DNS listeners, as `address:port`.
    pub dns: Vec<SocketAddr>,
    /// DNS over TLS listeners. All must use the same port.
    pub dot: Vec<SocketAddr>,
    /// DNS over HTTPS listeners, served at `/dns-query`. All must use the same port.
    pub doh: Vec<SocketAddr>,
    /// PEM certificate chain for DoT and DoH.
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for DoT and DoH.
    pub tls_key: Option<PathBuf>,
    /// Client networks allowed to query. Loopback is always allowed.
    #[schemars(with = "Vec<String>")]
    pub allow_from: Vec<IpNet>,
    /// Required before `allow_from` may contain public address space.
    pub allow_public_recursion: bool,
}

impl Default for Listen {
    fn default() -> Self {
        Self {
            dns: vec![
                (Ipv4Addr::LOCALHOST, 53).into(),
                (Ipv6Addr::LOCALHOST, 53).into(),
            ],
            dot: vec![],
            doh: vec![],
            tls_cert: None,
            tls_key: None,
            allow_from: vec![],
            allow_public_recursion: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Resolve from the DNS root. Queries to authoritative servers are
    /// plaintext, because those servers generally do not offer encrypted DNS.
    Recursive,
    /// Send every query to the configured DNS over TLS upstreams.
    EncryptedUpstream,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Resolver {
    pub mode: Mode,
    /// Validate DNSSEC signatures. Invalid answers become SERVFAIL.
    pub dnssec: bool,
    /// Use IPv6 for listening and for outgoing queries.
    pub ipv6: bool,
    /// DNS over TLS servers. Required in, and only valid in, `encrypted-upstream` mode.
    pub upstream: Vec<Upstream>,
    /// Root zone trust anchor, copied to `state_dir` on first start.
    pub trust_anchor: PathBuf,
    /// Root hints file. Uses the hints built into Unbound when unset.
    pub root_hints: Option<PathBuf>,
    /// CA certificates used to verify TLS upstreams.
    pub ca_bundle: PathBuf,
    /// Remove private addresses from public answers (DNS rebinding protection).
    pub rebind_protection: bool,
}

impl Default for Resolver {
    fn default() -> Self {
        Self {
            mode: Mode::Recursive,
            dnssec: true,
            ipv6: true,
            upstream: vec![],
            trust_anchor: "/usr/share/dns/root.key".into(),
            root_hints: None,
            ca_bundle: "/etc/ssl/certs/ca-certificates.crt".into(),
            rebind_protection: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// Server address, as `address:port`. Usually port 853.
    pub address: SocketAddr,
    /// Name the server's TLS certificate must match.
    pub tls_name: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Cache {
    pub enabled: bool,
    /// Upper bound for the message and record caches together.
    pub max_memory_mib: u32,
    /// Longest time, in seconds, a record is kept, whatever its TTL says.
    pub max_ttl: u32,
    /// Longest time, in seconds, a negative answer is kept.
    pub max_negative_ttl: u32,
}

impl Default for Cache {
    fn default() -> Self {
        Self {
            enabled: true,
            max_memory_mib: 16,
            max_ttl: 86_400,
            max_negative_ttl: 3_600,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Logging {
    /// Log every query name, type and client address. Off by default.
    pub queries: bool,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields, default)]
pub struct Policy {
    /// Master switch for block rules. Nothing is blocked while false.
    pub filtering: bool,
    /// Names, with their subdomains, that are never blocked.
    pub allow: Vec<String>,
    /// Names, with their subdomains, that return NXDOMAIN.
    pub block: Vec<String>,
    /// Local list files: one domain per line, or hosts-file format.
    pub list: Vec<PolicyList>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ListAction {
    Allow,
    Block,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyList {
    /// Shown by `policy explain`, for example "ads" or "malware".
    pub name: String,
    pub path: PathBuf,
    pub action: ListAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum RecordType {
    A,
    Aaaa,
    Txt,
    Ptr,
    Mx,
    Srv,
}

impl RecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Txt => "TXT",
            Self::Ptr => "PTR",
            Self::Mx => "MX",
            Self::Srv => "SRV",
        }
    }
}

fn default_record_ttl() -> u32 {
    300
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: RecordType,
    /// Record data in zone-file form, for example "10 mail.home.arpa" for MX.
    pub value: String,
    #[serde(default = "default_record_ttl")]
    pub ttl: u32,
}

impl Record {
    /// Validates the record and returns its zone-file data.
    pub fn rdata(&self) -> Result<String> {
        let value = self.value.trim();
        let fields: Vec<&str> = value.split_whitespace().collect();
        let number = |s: &str| {
            s.parse::<u16>()
                .with_context(|| format!("{s:?} is not a number from 0 to 65535"))
        };
        Ok(match self.record_type {
            RecordType::A => value.parse::<Ipv4Addr>()?.to_string(),
            RecordType::Aaaa => value.parse::<Ipv6Addr>()?.to_string(),
            RecordType::Ptr => format!("{}.", Domain::parse(value)?),
            RecordType::Mx => {
                ensure!(fields.len() == 2, "expected \"preference host\"");
                format!("{} {}.", number(fields[0])?, Domain::parse(fields[1])?)
            }
            RecordType::Srv => {
                ensure!(fields.len() == 4, "expected \"priority weight port host\"");
                format!(
                    "{} {} {} {}.",
                    number(fields[0])?,
                    number(fields[1])?,
                    number(fields[2])?,
                    Domain::parse(fields[3])?
                )
            }
            RecordType::Txt => {
                ensure!(value.len() <= 255, "TXT values are limited to 255 bytes");
                ensure!(
                    value
                        .bytes()
                        .all(|b| (b' '..=b'~').contains(&b) && !matches!(b, b'"' | b'\'' | b'\\')),
                    "TXT values must be printable ASCII without quotes or backslashes"
                );
                format!("\"{value}\"")
            }
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrivateZone {
    pub name: String,
    #[serde(default, rename = "record")]
    pub records: Vec<Record>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    pub zone: String,
    pub servers: Vec<ForwardServer>,
    /// Required to use servers without `tls_name`. Those queries are readable on the network.
    #[serde(default)]
    pub allow_plaintext: bool,
    /// Set to false for internal zones that are unsigned and absent from public DNS.
    #[serde(default = "default_true")]
    pub dnssec: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForwardServer {
    pub address: SocketAddr,
    /// Use DNS over TLS and require a certificate for this name.
    pub tls_name: Option<String>,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("invalid configuration {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        // Check the version first, so a newer file gets a useful message
        // instead of an "unknown field" error.
        #[derive(Deserialize)]
        struct Version {
            schema_version: Option<u32>,
        }
        let version: Version = toml::from_str(text)?;
        match version.schema_version {
            Some(SCHEMA_VERSION) => {}
            Some(other) => bail!(
                "schema_version {other} is not supported; this build supports {SCHEMA_VERSION}"
            ),
            None => bail!("schema_version is missing; set it to {SCHEMA_VERSION}"),
        }
        let config: Self = toml::from_str(text)?;
        config.validate()?;
        Ok(config)
    }

    /// Checks everything that does not need the file system.
    fn validate(&self) -> Result<()> {
        self.validate_listen().context("[listen]")?;
        self.validate_resolver().context("[resolver]")?;
        ensure!(
            (1..=4096).contains(&self.cache.max_memory_mib),
            "[cache] max_memory_mib must be between 1 and 4096"
        );
        for name in self.policy.allow.iter().chain(&self.policy.block) {
            Domain::parse(name).context("[policy]")?;
        }
        for record in &self.records {
            validate_record(record).context("[[record]]")?;
        }
        self.validate_zones()
    }

    fn validate_listen(&self) -> Result<()> {
        let listen = &self.listen;
        let all = || listen.dns.iter().chain(&listen.dot).chain(&listen.doh);
        ensure!(all().next().is_some(), "no listeners are configured");
        let mut seen = BTreeSet::new();
        for address in all() {
            ensure!(address.port() != 0, "{address}: port 0 is not allowed");
            ensure!(seen.insert(address), "{address} is used twice");
            ensure!(
                self.resolver.ipv6 || address.is_ipv4(),
                "{address} is IPv6, but resolver.ipv6 is false"
            );
        }

        // Unbound picks the protocol by port number, so each encrypted
        // protocol needs one port that no other listener uses.
        for (label, group) in [("dot", &listen.dot), ("doh", &listen.doh)] {
            if let Some(first) = group.first() {
                ensure!(
                    group.iter().all(|a| a.port() == first.port()),
                    "all {label} listeners must use the same port"
                );
                ensure!(
                    all().filter(|a| a.port() == first.port()).count() == group.len(),
                    "port {} is used by {label} and by another protocol",
                    first.port()
                );
            }
        }
        if !listen.dot.is_empty() || !listen.doh.is_empty() {
            ensure!(
                listen.tls_cert.is_some() && listen.tls_key.is_some(),
                "dot and doh listeners need tls_cert and tls_key"
            );
        }

        if all().any(|a| !a.ip().is_loopback()) {
            ensure!(
                !listen.allow_from.is_empty(),
                "listening on a non-loopback address requires allow_from"
            );
        }
        if !listen.allow_public_recursion
            && let Some(net) = listen.allow_from.iter().find(|net| !is_private_net(net))
        {
            bail!(
                "allow_from {net} includes public addresses, which makes an open resolver; \
                 narrow it, or set allow_public_recursion = true"
            );
        }
        Ok(())
    }

    fn validate_resolver(&self) -> Result<()> {
        let resolver = &self.resolver;
        match resolver.mode {
            Mode::Recursive => ensure!(
                resolver.upstream.is_empty(),
                "upstream is set, but mode is \"recursive\"; \
                 set mode = \"encrypted-upstream\" to use it"
            ),
            Mode::EncryptedUpstream => ensure!(
                !resolver.upstream.is_empty(),
                "mode \"encrypted-upstream\" needs at least one [[resolver.upstream]]"
            ),
        }
        for upstream in &resolver.upstream {
            Domain::parse(&upstream.tls_name)
                .with_context(|| format!("upstream {} tls_name", upstream.address))?;
            ensure!(
                resolver.ipv6 || upstream.address.is_ipv4(),
                "upstream {} is IPv6, but ipv6 is false",
                upstream.address
            );
        }
        Ok(())
    }

    fn validate_zones(&self) -> Result<()> {
        let mut zones = BTreeSet::new();
        for zone in &self.private_zones {
            let name = Domain::parse(&zone.name).context("[[private_zone]]")?;
            for record in &zone.records {
                let owner =
                    validate_record(record).with_context(|| format!("[[private_zone]] {name}"))?;
                ensure!(
                    owner.self_and_ancestors().any(|n| n == name.as_str()),
                    "record {owner} is outside private zone {name}"
                );
            }
            ensure!(zones.insert(name.clone()), "zone {name} is defined twice");
        }
        for forward in &self.forwards {
            let name = Domain::parse(&forward.zone).context("[[forward]]")?;
            let servers = &forward.servers;
            ensure!(!servers.is_empty(), "[[forward]] {name} has no servers");
            let tls = servers.iter().filter(|s| s.tls_name.is_some()).count();
            ensure!(
                tls == 0 || tls == servers.len(),
                "[[forward]] {name} mixes TLS and plaintext servers; use one or the other"
            );
            ensure!(
                tls > 0 || forward.allow_plaintext,
                "[[forward]] {name} has servers without tls_name; \
                 set allow_plaintext = true to accept unencrypted queries"
            );
            for tls_name in servers.iter().filter_map(|s| s.tls_name.as_deref()) {
                Domain::parse(tls_name).with_context(|| format!("[[forward]] {name}"))?;
            }
            ensure!(zones.insert(name.clone()), "zone {name} is defined twice");
        }
        if let Some(devices) = &self.device_names {
            let name = Domain::parse(&devices.zone).context("[device_names]")?;
            ensure!(
                devices.file.is_absolute(),
                "[device_names] file must be an absolute path"
            );
            // Clients in a group would not see such a record.
            for record in &self.records {
                let owner = Domain::parse(&record.name)?;
                ensure!(
                    !owner.self_and_ancestors().any(|n| n == name.as_str()),
                    "record {owner} is inside the zone {name} of [device_names]"
                );
            }
            ensure!(zones.insert(name.clone()), "zone {name} is defined twice");
        }
        Ok(())
    }
}

fn validate_record(record: &Record) -> Result<Domain> {
    let name = Domain::parse(&record.name)?;
    record
        .rdata()
        .with_context(|| format!("{name} {}", record.record_type.as_str()))?;
    Ok(name)
}

fn is_private_net(net: &IpNet) -> bool {
    const PRIVATE: [&str; 9] = [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ];
    PRIVATE
        .iter()
        .any(|p| p.parse::<IpNet>().expect("constant network").contains(net))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(body: &str) -> String {
        let text = format!("schema_version = 1\n{body}");
        format!("{:#}", Config::parse(&text).unwrap_err())
    }

    fn accepts(body: &str) {
        Config::parse(&format!("schema_version = 1\n{body}")).unwrap();
    }

    #[test]
    fn minimal_file_gets_private_defaults() {
        let config = Config::parse("schema_version = 1").unwrap();
        assert!(config.resolver.dnssec);
        assert!(!config.logging.queries);
        assert!(!config.policy.filtering);
        assert!(config.listen.dns.iter().all(|a| a.ip().is_loopback()));
    }

    #[test]
    fn rejects_unknown_keys_and_versions() {
        assert!(error("[logging]\nquerys = false").contains("querys"));
        let newer = Config::parse("schema_version = 2\nnew_key = 1").unwrap_err();
        assert!(newer.to_string().contains("not supported"));
        let missing = Config::parse("").unwrap_err();
        assert!(missing.to_string().contains("missing"));
    }

    #[test]
    fn refuses_open_resolver_without_opt_in() {
        let base = "[listen]\ndns = [\"0.0.0.0:53\"]\n";
        assert!(error(base).contains("allow_from"));
        assert!(error(&format!("{base}allow_from = [\"0.0.0.0/0\"]")).contains("open resolver"));
        // 10.0.0.0/7 spills out of the private 10.0.0.0/8 block.
        assert!(error(&format!("{base}allow_from = [\"10.0.0.0/7\"]")).contains("open resolver"));
        accepts(&format!("{base}allow_from = [\"192.168.1.0/24\"]"));
        accepts(&format!(
            "{base}allow_from = [\"0.0.0.0/0\"]\nallow_public_recursion = true"
        ));
    }

    #[test]
    fn encrypted_mode_needs_authenticated_upstreams() {
        let mode = "[resolver]\nmode = \"encrypted-upstream\"\n";
        assert!(error(mode).contains("at least one"));
        let no_name = format!("{mode}[[resolver.upstream]]\naddress = \"192.0.2.1:853\"");
        assert!(error(&no_name).contains("tls_name"));
        accepts(&format!("{no_name}\ntls_name = \"dns.example\""));
    }

    #[test]
    fn recursive_mode_rejects_ignored_upstreams() {
        let body = "[[resolver.upstream]]\naddress = \"192.0.2.1:853\"\ntls_name = \"dns.example\"";
        assert!(error(body).contains("recursive"));
    }

    #[test]
    fn plaintext_forwarding_is_explicit_and_unmixed() {
        let plain =
            "[[forward]]\nzone = \"corp.example\"\nservers = [{ address = \"10.0.0.1:53\" }]\n";
        assert!(error(plain).contains("allow_plaintext"));
        accepts(&format!("{plain}allow_plaintext = true"));
        let mixed = "[[forward]]\nzone = \"corp.example\"\nallow_plaintext = true\nservers = [{ address = \"10.0.0.1:53\" }, { address = \"10.0.0.2:853\", tls_name = \"dns.example\" }]";
        assert!(error(mixed).contains("mixes"));
    }

    #[test]
    fn encrypted_listeners_need_credentials_and_their_own_port() {
        assert!(error("[listen]\ndot = [\"127.0.0.1:853\"]").contains("tls_cert"));
        let shared = "[listen]\ndns = [\"127.0.0.1:53\"]\ndot = [\"127.0.0.2:53\"]\ntls_cert = \"/c\"\ntls_key = \"/k\"";
        assert!(error(shared).contains("another protocol"));
    }

    #[test]
    fn validates_record_data() {
        let rdata = |record_type, value: &str| {
            Record {
                name: "host.example".into(),
                record_type,
                value: value.into(),
                ttl: 60,
            }
            .rdata()
        };
        assert_eq!(rdata(RecordType::A, "192.0.2.1").unwrap(), "192.0.2.1");
        assert_eq!(
            rdata(RecordType::Mx, "10 Mail.example").unwrap(),
            "10 mail.example."
        );
        assert_eq!(
            rdata(RecordType::Srv, "0 5 443 a.example").unwrap(),
            "0 5 443 a.example."
        );
        assert_eq!(rdata(RecordType::Txt, "v=1 ok").unwrap(), "\"v=1 ok\"");
        assert!(rdata(RecordType::A, "::1").is_err());
        assert!(rdata(RecordType::Mx, "mail.example").is_err());
        assert!(rdata(RecordType::Txt, "a\"\nserver:").is_err());
        assert!(rdata(RecordType::Txt, "it's").is_err());
    }

    #[test]
    fn private_zone_records_stay_inside_the_zone() {
        let body = "[[private_zone]]\nname = \"home.arpa\"\n[[private_zone.record]]\nname = \"nas.other.arpa\"\ntype = \"A\"\nvalue = \"10.0.0.2\"";
        assert!(error(body).contains("outside"));
    }

    #[test]
    fn device_names_have_a_zone_of_their_own() {
        let names = "[device_names]\nfile = \"/run/names.json\"\n";
        accepts(names);
        assert!(error("[device_names]\nfile = \"names.json\"").contains("absolute"));
        let zone = format!("{names}[[private_zone]]\nname = \"veil\"");
        assert!(error(&zone).contains("twice"));
        let record =
            format!("{names}[[record]]\nname = \"x.veil\"\ntype = \"A\"\nvalue = \"10.0.0.1\"");
        assert!(error(&record).contains("inside"));
    }

    #[test]
    fn published_schema_is_current() {
        let generated = serde_json::to_string_pretty(&schemars::schema_for!(Config)).unwrap();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/config/umbra.v1.schema.json");
        if std::env::var_os("UPDATE_SCHEMA").is_some() {
            std::fs::write(path, generated + "\n").unwrap();
            return;
        }
        let published = std::fs::read_to_string(path).unwrap();
        assert!(
            published.trim_end() == generated,
            "the published schema is stale; run: UPDATE_SCHEMA=1 cargo test"
        );
    }

    #[test]
    fn shipped_examples_are_valid() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut checked = 0;
        for dir in ["config", "examples"] {
            for entry in std::fs::read_dir(root.join(dir)).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|e| e == "toml") {
                    Config::load(&path).unwrap();
                    checked += 1;
                }
            }
        }
        assert!(checked >= 3);
    }
}
