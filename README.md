# Umbra

Umbra is a self-hosted DNS service that puts you in control of resolution, encryption and filtering. It is part of [Veil](https://github.com/tg11-org/Veil) and works without it.

> **Status: 0.1.0, early development, Linux only.**

Umbra turns one small, strictly checked configuration file into a hardened [Unbound](https://nlnetlabs.nl/projects/unbound/) setup, and then runs Unbound. It adds policy with a fixed precedence, safe defaults and diagnostics.

- Recursive resolution from the DNS root, with DNSSEC validation
- Or DNS over TLS upstreams, with certificate checks that cannot be turned off
- UDP, TCP, DNS over TLS and DNS over HTTPS listeners
- Local records, private zones and conditional forwarding
- Optional allowlists and blocklists
- A cache with a memory limit

By default Umbra listens on loopback only, blocks nothing and logs no queries. If encrypted upstreams fail, queries fail too. It never falls back to plaintext or to your ISP's resolver.

## What Umbra does not hide

In the default **recursive** mode, Umbra sends plaintext queries to authoritative DNS servers, because they generally do not offer encryption. Your ISP can read them unless Umbra's traffic leaves through a tunnel. Use `encrypted-upstream` mode to hide queries from the ISP. The upstream operator then sees them instead.

DNSSEC proves that answers are authentic. It does not encrypt anything. The [threat model](https://github.com/tg11-org/Veil/blob/main/docs/security/threat-model.md) has the details.

## Try it

This needs Docker and changes nothing on your system:

```
docker build -f packaging/Dockerfile -t veil-umbra .
docker run -d --name umbra veil-umbra
docker exec umbra veil-umbra test
docker exec umbra veil-umbra query example.com AAAA
docker rm -f umbra
```

To install it as a service, see [deployment](docs/deployment.md).

## Commands

| Command | Purpose |
| --- | --- |
| `veil-umbra run` | Run the service |
| `veil-umbra check` | Validate the configuration and explain its privacy effects |
| `veil-umbra status` | Show the state and settings |
| `veil-umbra reload` | Apply a changed configuration |
| `veil-umbra query NAME [TYPE]` | Resolve a name |
| `veil-umbra test` | Check UDP, TCP and DNSSEC behavior |
| `veil-umbra policy explain NAME` | Show which rule applies to a name |
| `veil-umbra cache stats`, `cache flush` | Inspect or clear the cache |
| `veil-umbra render` | Print the generated Unbound configuration |

Add `--json` for machine-readable output.

## Documentation

- [Configuration and policy precedence](docs/configuration.md)
- [Deployment](docs/deployment.md)
- [Design, tests and measurements](docs/design.md)

## License

[Mozilla Public License 2.0](LICENSE)
