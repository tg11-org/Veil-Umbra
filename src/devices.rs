//! Names for the clients of a gateway, such as `phone.veil`.
//!
//! Relay writes the file, Umbra reads it. Its format is defined in the Veil
//! repository (docs/protocols/component-contract.md). Every group of clients
//! gets an Unbound view of its own, so a client only ever sees the names of its
//! own group.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io;
use std::net::IpAddr;

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::Deserialize;

use crate::config::Config;
use crate::domain::Domain;

const FORMAT_VERSION: u32 = 1;
/// Short, so that a renamed device is found soon.
const TTL: u32 = 60;

/// Unknown fields are ignored, because Relay may be newer than Umbra.
#[derive(Debug, Default, Deserialize)]
pub struct Devices {
    contract_version: u32,
    groups: Vec<Group>,
}

#[derive(Debug, Deserialize)]
struct Group {
    /// The clients that may look up this group's names.
    networks: Vec<IpNet>,
    devices: Vec<Device>,
}

#[derive(Debug, Deserialize)]
struct Device {
    hostname: String,
    addresses: Vec<IpAddr>,
}

impl Devices {
    /// Without the setting, or before the file exists, there are no names.
    pub fn load(config: &Config) -> Result<Self> {
        let Some(settings) = &config.device_names else {
            return Ok(Self::default());
        };
        let path = &settings.file;
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
        .with_context(|| format!("device names {}", path.display()))
    }

    fn parse(text: &str) -> Result<Self> {
        let devices: Self = serde_json::from_str(text)?;
        ensure!(
            devices.contract_version == FORMAT_VERSION,
            "contract_version {} is not supported; this build supports {FORMAT_VERSION}",
            devices.contract_version
        );
        let mut assigned: Vec<IpNet> = Vec::new();
        for group in &devices.groups {
            for net in &group.networks {
                ensure!(
                    !assigned.iter().any(|a| a.contains(net) || net.contains(a)),
                    "{net} is listed twice"
                );
                assigned.push(*net);
            }
            let mut names = BTreeSet::new();
            for device in &group.devices {
                let name = Domain::parse(&device.hostname)?;
                ensure!(!name.as_str().contains('.'), "{name} contains a dot");
                ensure!(names.insert(name.clone()), "{name} is used twice");
                for address in &device.addresses {
                    ensure!(
                        group.networks.iter().any(|net| net.contains(address)),
                        "{name} has the address {address} of another group"
                    );
                }
            }
        }
        Ok(devices)
    }

    pub fn count(&self) -> usize {
        self.groups.iter().map(|group| group.devices.len()).sum()
    }

    /// The lines for the `server:` section, which tie clients to their view.
    pub fn render_access(&self, out: &mut String, config: &Config) -> Result<()> {
        for (index, group) in self.groups.iter().enumerate() {
            for net in &group.networks {
                // A view must never give access to a client that has none.
                let allowed = config.listen.allow_from.iter().any(|a| a.contains(net));
                if allowed || net.addr().is_loopback() {
                    // Unbound refuses clients that have a view and no rule of
                    // exactly the same size.
                    writeln!(out, "  access-control: {net} allow")?;
                    writeln!(out, "  access-control-view: {net} \"devices-{index}\"")?;
                }
            }
        }
        Ok(())
    }

    /// The views. Names outside the zone resolve as they do without a view.
    pub fn render_views(&self, out: &mut String, config: &Config) -> Result<()> {
        let Some(settings) = &config.device_names else {
            return Ok(());
        };
        let zone = Domain::parse(&settings.zone)?;
        for (index, group) in self.groups.iter().enumerate() {
            writeln!(out, "view:\n  name: \"devices-{index}\"\n  view-first: yes")?;
            writeln!(out, "  local-zone: \"{zone}.\" static")?;
            for device in &group.devices {
                let name = format!("{}.{zone}", Domain::parse(&device.hostname)?);
                for address in &device.addresses {
                    let kind = if address.is_ipv4() { "A" } else { "AAAA" };
                    let reverse = reverse_name(*address);
                    writeln!(out, "  local-data: '{name}. {TTL} IN {kind} {address}'")?;
                    // A zone for the exact name only. All other private
                    // addresses keep Unbound's built-in answer.
                    writeln!(out, "  local-zone: \"{reverse}\" static")?;
                    writeln!(out, "  local-data: '{reverse} {TTL} IN PTR {name}.'")?;
                }
            }
        }
        Ok(())
    }
}

fn reverse_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(v6) => {
            let digits = format!("{:032x}", u128::from(v6));
            let reversed: String = digits.chars().rev().flat_map(|c| [c, '.']).collect();
            format!("{reversed}ip6.arpa.")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"{"contract_version": 1, "new_field": true, "groups": [
        {"networks": ["10.77.0.2/32", "fd77::2/128", "10.77.0.5/32"],
         "devices": [{"hostname": "phone", "addresses": ["10.77.0.2", "fd77::2"]}]},
        {"networks": ["10.77.0.3/32", "192.168.9.9/32"],
         "devices": [{"hostname": "phone", "addresses": ["10.77.0.3"]}]}]}"#;

    fn config() -> Config {
        Config::parse(
            "schema_version = 1\n[listen]\nallow_from = [\"10.77.0.0/24\", \"fd77::/64\"]\n\
             [device_names]\nfile = \"/run/veil-names/devices.json\"",
        )
        .unwrap()
    }

    #[test]
    fn each_group_gets_its_own_view() {
        let devices = Devices::parse(FILE).unwrap();
        assert_eq!(devices.count(), 2);
        let mut out = String::new();
        devices.render_views(&mut out, &config()).unwrap();
        let views: Vec<_> = out.split("view:\n").skip(1).collect();
        assert_eq!(views.len(), 2);
        assert!(views[0].contains("'phone.veil. 60 IN A 10.77.0.2'"));
        assert!(views[0].contains("'phone.veil. 60 IN AAAA fd77::2'"));
        assert!(views[0].contains("'2.0.77.10.in-addr.arpa. 60 IN PTR phone.veil.'"));
        assert!(!views[0].contains("10.77.0.3"));
        assert!(views[1].contains("'phone.veil. 60 IN A 10.77.0.3'"));
        assert!(!views[1].contains("10.77.0.2"));
        assert!(views.iter().all(|view| view.contains("view-first: yes")));
    }

    #[test]
    fn a_view_never_gives_or_takes_access() {
        let mut out = String::new();
        let devices = Devices::parse(FILE).unwrap();
        devices.render_access(&mut out, &config()).unwrap();
        for net in [
            "10.77.0.2/32",
            "10.77.0.5/32",
            "10.77.0.3/32",
            "fd77::2/128",
        ] {
            assert!(out.contains(&format!("access-control: {net} allow\n")));
            assert!(out.contains(&format!("access-control-view: {net} \"")));
        }
        assert!(!out.contains("192.168.9.9"), "not in allow_from");
    }

    #[test]
    fn rejects_damaged_files() {
        for (from, to) in [
            ("\"contract_version\": 1", "\"contract_version\": 2"),
            ("\"hostname\": \"phone\"", "\"hostname\": \"a.b\""),
            ("\"hostname\": \"phone\"", "\"hostname\": \"a'\\nserver:\""),
            ("\"10.77.0.3/32\"", "\"10.77.0.0/24\""),
            ("[\"10.77.0.3\"]", "[\"10.77.0.2\"]"),
            ("\"groups\"", "\"group\""),
        ] {
            assert!(FILE.contains(from), "{from}");
            assert!(Devices::parse(&FILE.replace(from, to)).is_err(), "{to}");
        }
    }

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name("fd77::2".parse().unwrap()),
            format!("2.{}7.7.d.f.ip6.arpa.", "0.".repeat(27))
        );
    }
}
