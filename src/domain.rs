//! Domain name normalization and suffix matching.

use std::fmt;

use anyhow::{Result, bail};

/// A validated, lowercase domain name without a trailing dot.
///
/// The accepted alphabet is deliberately narrow (letters, digits, `-`, `_`),
/// because these names are written into the generated resolver configuration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Domain(String);

impl Domain {
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let name = trimmed
            .strip_suffix('.')
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        if name.is_empty() {
            bail!("empty domain name");
        }
        if !name.is_ascii() {
            bail!("{input:?} is not ASCII; write internationalized names in punycode (xn--...)");
        }
        if name.len() > 253 {
            bail!("{input:?} is longer than 253 characters");
        }
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                bail!("{input:?} has an empty or overlong label");
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                bail!("{input:?} contains characters that are not allowed in a domain name");
            }
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// This name followed by each of its parents, most specific first.
    pub fn self_and_ancestors(&self) -> impl Iterator<Item = &str> {
        let mut rest = Some(self.0.as_str());
        std::iter::from_fn(move || {
            let current = rest?;
            rest = current.split_once('.').map(|(_, parent)| parent);
            Some(current)
        })
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lets ordered collections of `Domain` be searched by `&str`.
impl std::borrow::Borrow<str> for Domain {
    fn borrow(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_and_trailing_dot() {
        let name = Domain::parse("WWW.Example.COM.").unwrap();
        assert_eq!(name.as_str(), "www.example.com");
    }

    #[test]
    fn rejects_configuration_injection_and_malformed_names() {
        for bad in [
            "",
            ".",
            "a..b",
            "a..",
            "a b",
            "a\"b",
            "a\nserver:",
            "bücher.example",
            "*.example",
        ] {
            assert!(Domain::parse(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(Domain::parse(&"a".repeat(64)).is_err());
    }

    #[test]
    fn walks_ancestors_on_label_boundaries() {
        let name = Domain::parse("a.b.example").unwrap();
        let chain: Vec<_> = name.self_and_ancestors().collect();
        assert_eq!(chain, ["a.b.example", "b.example", "example"]);
    }
}
