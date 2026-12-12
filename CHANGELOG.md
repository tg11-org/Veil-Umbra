# Changelog

This project follows [Semantic Versioning](https://semver.org).

## 0.1.0 (unreleased)

### Added

- DNS service built on Unbound, with recursive resolution, DNSSEC validation and DNS over TLS upstreams.
- Listeners for UDP, TCP, DNS over TLS and DNS over HTTPS.
- Local records, private zones, allow and block rules, policy lists and conditional forwards, with a fixed precedence.
- Commands to check, reload, query, test and explain, and to inspect and flush the cache.
- Configuration schema, version 1.
- Offline integration tests with packet capture.
- systemd unit and container image.
