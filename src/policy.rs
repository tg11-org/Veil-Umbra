//! Policy precedence and its translation to resolver zones.
//!
//! Precedence, highest first:
//!
//! 1. Local records (exact name)
//! 2. Private zones
//! 3. Allow rules
//! 4. Block rules, when filtering is enabled
//! 5. Conditional forwards
//! 6. The default resolver
//!
//! An allow rule beats a block rule even when the block rule is more
//! specific. Unbound itself prefers the most specific zone, so this module
//! removes the block rules that lose, instead of relying on that order.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::config::{Config, ListAction};
use crate::domain::Domain;

/// Rules by name. The value says where the rule came from.
type RuleSet = BTreeMap<Domain, String>;

#[derive(Debug, Default)]
pub struct Rules {
    local: RuleSet,
    private: RuleSet,
    allow: RuleSet,
    block: RuleSet,
    forward: RuleSet,
    filtering: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    LocalRecord,
    PrivateZone,
    Allow,
    Block,
    Forward,
    Default,
}

#[derive(Debug, Serialize)]
pub struct Decision {
    pub name: String,
    pub action: Action,
    /// The rule that matched, if any.
    pub rule: Option<String>,
    pub source: Option<String>,
}

/// How Unbound must treat a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZoneKind {
    /// Answer from local data only, otherwise NXDOMAIN.
    Static,
    /// Resolve normally, overriding an enclosing static or built-in zone.
    Transparent,
}

fn nearest<'a>(rules: &'a RuleSet, name: &Domain) -> Option<(&'a Domain, &'a String)> {
    name.self_and_ancestors()
        .find_map(|n| rules.get_key_value(n))
}

impl Rules {
    pub fn build(config: &Config) -> Result<Self> {
        let mut rules = Self {
            filtering: config.policy.filtering,
            ..Self::default()
        };
        let mut add = |set: fn(&mut Self) -> &mut RuleSet, name: &str, source: &str| {
            Domain::parse(name).map(|name| {
                set(&mut rules).insert(name, source.to_owned());
            })
        };
        let zone_records = config.private_zones.iter().flat_map(|z| &z.records);
        for record in config.records.iter().chain(zone_records) {
            add(|r| &mut r.local, &record.name, "record")?;
        }
        for zone in &config.private_zones {
            add(|r| &mut r.private, &zone.name, "private_zone")?;
        }
        if let Some(devices) = &config.device_names {
            add(|r| &mut r.private, &devices.zone, "device_names")?;
        }
        for forward in &config.forwards {
            add(|r| &mut r.forward, &forward.zone, "forward")?;
        }
        for name in &config.policy.allow {
            add(|r| &mut r.allow, name, "policy.allow")?;
        }
        for name in &config.policy.block {
            add(|r| &mut r.block, name, "policy.block")?;
        }
        for list in &config.policy.list {
            let target = match list.action {
                ListAction::Allow => &mut rules.allow,
                ListAction::Block => &mut rules.block,
            };
            for name in read_list(&list.path)? {
                target
                    .entry(name)
                    .or_insert_with(|| format!("list {}", list.name));
            }
        }
        Ok(rules)
    }

    /// The decision for one name.
    pub fn explain(&self, name: &Domain) -> Decision {
        let block = nearest(&self.block, name).filter(|_| self.filtering);
        let candidates = [
            (Action::LocalRecord, self.local.get_key_value(name)),
            (Action::PrivateZone, nearest(&self.private, name)),
            (Action::Allow, nearest(&self.allow, name)),
            (Action::Block, block),
            (Action::Forward, nearest(&self.forward, name)),
        ];
        let matched = candidates
            .into_iter()
            .find_map(|(action, hit)| hit.map(|(rule, source)| (action, rule, source)));
        Decision {
            name: name.to_string(),
            action: matched.map_or(Action::Default, |(action, _, _)| action),
            rule: matched.map(|(_, rule, _)| rule.to_string()),
            source: matched.map(|(_, _, source)| source.clone()),
        }
    }

    /// The Unbound zones that implement the precedence.
    pub fn zones(&self) -> BTreeMap<&Domain, ZoneKind> {
        let is_private = |name: &Domain| nearest(&self.private, name).is_some();
        let has_block = |name: &Domain| self.filtering && nearest(&self.block, name).is_some();
        let is_blocked = |name: &Domain| {
            has_block(name) && !is_private(name) && nearest(&self.allow, name).is_none()
        };

        let mut zones = BTreeMap::new();
        for name in self.block.keys().filter(|name| is_blocked(name)) {
            zones.insert(name, ZoneKind::Static);
        }
        // Reopen allowed names that sit inside a blocked parent.
        for name in self.allow.keys() {
            if has_block(name) && !is_private(name) {
                zones.insert(name, ZoneKind::Transparent);
            }
        }
        // Unbound answers some zones itself (RFC 6303 reverse zones, home.arpa).
        // A forward for one of those must override the built-in zone.
        for name in self.forward.keys() {
            if !is_private(name) && !is_blocked(name) {
                zones.insert(name, ZoneKind::Transparent);
            }
        }
        for name in self.private.keys() {
            zones.insert(name, ZoneKind::Static);
        }
        zones
    }

    /// Number of block rules in effect.
    pub fn block_rules(&self) -> usize {
        if self.filtering { self.block.len() } else { 0 }
    }
}

fn read_list(path: &Path) -> Result<Vec<Domain>> {
    std::fs::read_to_string(path)
        .map_err(anyhow::Error::from)
        .and_then(|text| parse_list(&text))
        .with_context(|| format!("policy list {}", path.display()))
}

/// Parses a domain list. Accepts one name per line and hosts-file lines.
/// A bad line fails the whole list, so that a damaged file is noticed.
fn parse_list(text: &str) -> Result<Vec<Domain>> {
    // Names that ordinary hosts files define for the local machine.
    const HOSTS_BOILERPLATE: [&str; 9] = [
        "localhost",
        "localhost.localdomain",
        "local",
        "broadcasthost",
        "ip6-localhost",
        "ip6-loopback",
        "ip6-allnodes",
        "ip6-allrouters",
        "0.0.0.0",
    ];
    let mut names = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let content = line.split('#').next().unwrap_or_default();
        let mut fields = content.split_whitespace().peekable();
        let is_hosts = fields
            .next_if(|field| field.parse::<IpAddr>().is_ok())
            .is_some();
        for field in fields {
            if !(is_hosts && HOSTS_BOILERPLATE.contains(&field)) {
                names.push(Domain::parse(field).with_context(|| format!("line {}", index + 1))?);
            }
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(body: &str) -> Rules {
        let config = Config::parse(&format!("schema_version = 1\n{body}")).unwrap();
        Rules::build(&config).unwrap()
    }

    fn action(rules: &Rules, name: &str) -> Action {
        rules.explain(&Domain::parse(name).unwrap()).action
    }

    fn zone(rules: &Rules, name: &str) -> Option<ZoneKind> {
        rules.zones().get(&Domain::parse(name).unwrap()).copied()
    }

    #[test]
    fn allow_beats_block_in_both_directions() {
        let rules = rules(
            "[policy]\nfiltering = true\nallow = [\"good.example\", \"ok.bad.example\"]\nblock = [\"ads.good.example\", \"bad.example\"]",
        );
        assert_eq!(action(&rules, "ads.good.example"), Action::Allow);
        assert_eq!(action(&rules, "x.ok.bad.example"), Action::Allow);
        assert_eq!(action(&rules, "www.bad.example"), Action::Block);
        assert_eq!(action(&rules, "notbad.example"), Action::Default);
        assert_eq!(zone(&rules, "ads.good.example"), None);
        assert_eq!(zone(&rules, "ok.bad.example"), Some(ZoneKind::Transparent));
        assert_eq!(zone(&rules, "bad.example"), Some(ZoneKind::Static));
    }

    #[test]
    fn filtering_off_blocks_nothing() {
        let rules = rules("[policy]\nblock = [\"bad.example\"]");
        assert_eq!(action(&rules, "bad.example"), Action::Default);
        assert!(rules.zones().is_empty());
        assert_eq!(rules.block_rules(), 0);
    }

    #[test]
    fn full_precedence_order() {
        let rules = rules(
            r#"
            [policy]
            filtering = true
            allow = ["allowed.corp.example"]
            block = ["corp.example", "lan.example", "host.example"]
            [[record]]
            name = "host.example"
            type = "A"
            value = "192.0.2.1"
            [[private_zone]]
            name = "lan.example"
            [[forward]]
            zone = "corp.example"
            allow_plaintext = true
            servers = [{ address = "10.0.0.1:53" }]
            "#,
        );
        assert_eq!(action(&rules, "host.example"), Action::LocalRecord);
        // A local record covers its exact name only.
        assert_eq!(action(&rules, "sub.host.example"), Action::Block);
        assert_eq!(action(&rules, "nas.lan.example"), Action::PrivateZone);
        assert_eq!(action(&rules, "allowed.corp.example"), Action::Allow);
        assert_eq!(action(&rules, "corp.example"), Action::Block);
        assert_eq!(zone(&rules, "corp.example"), Some(ZoneKind::Static));
        assert_eq!(zone(&rules, "lan.example"), Some(ZoneKind::Static));
    }

    #[test]
    fn forwards_override_built_in_zones_but_not_private_ones() {
        let forward = "[[forward]]\nzone = \"10.in-addr.arpa\"\nallow_plaintext = true\nservers = [{ address = \"10.0.0.1:53\" }]\n";
        assert_eq!(
            zone(&rules(forward), "10.in-addr.arpa"),
            Some(ZoneKind::Transparent)
        );
        let inside = format!("{forward}[[private_zone]]\nname = \"in-addr.arpa\"");
        assert_eq!(zone(&rules(&inside), "10.in-addr.arpa"), None);
    }

    #[test]
    fn parses_plain_and_hosts_lists() {
        let names = parse_list(
            "# comment\nads.example\n0.0.0.0 t.example u.example # x\n127.0.0.1 localhost\n0.0.0.0 0.0.0.0\n::1 ip6-localhost\n",
        )
        .unwrap();
        let names: Vec<_> = names.iter().map(Domain::as_str).collect();
        assert_eq!(names, ["ads.example", "t.example", "u.example"]);
        let error = parse_list("ok.example\n||adblock.example^\n").unwrap_err();
        assert!(error.to_string().contains("line 2"));
    }
}
