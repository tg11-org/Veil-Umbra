# Changelog

This project follows [Semantic Versioning](https://semver.org).

## 0.1.1 (unreleased)

### Added

- Device names: the clients of a Relay find the other devices of their group by name, such as `phone.veil`. The new section `device_names` turns this on.

### Fixed

- Umbra did not start on Ubuntu 22.04, because its Unbound 1.13 does not know extended DNS errors (EDE). Umbra no longer turns them on. The integration tests now also run on Ubuntu 22.04 and 24.04.

### Changed

- Umbra can start before an interface has its address, such as the tunnel interface of Relay.

## 0.1.0 (unreleased)

### Added

- DNS service built on Unbound, with recursive resolution, DNSSEC validation and DNS over TLS upstreams.
- Listeners for UDP, TCP, DNS over TLS and DNS over HTTPS.
- Local records, private zones, allow and block rules, policy lists and conditional forwards, with a fixed precedence.
- Commands to check, reload, query, test and explain, and to inspect and flush the cache.
- Configuration schema, version 1.
- Offline integration tests with packet capture.
- systemd unit and container image.
