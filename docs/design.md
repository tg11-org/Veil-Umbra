# Design

## One process

`veil-umbra run` does this:

1. Reads and validates `umbra.toml` and the policy lists.
2. Combines the policy into a set of Unbound zones that implements the precedence.
3. Writes the Unbound configuration to a private directory and checks it with `unbound-checkconf`.
4. Replaces itself with Unbound.

No Umbra process stays in memory, and a crash cannot leave a half-working service behind. `reload` repeats steps 1 to 3 and then tells Unbound to read the new file.

The other commands talk to Unbound over a Unix socket that only the service user can reach, or send ordinary DNS queries.

## Why Unbound

Recursive resolution and DNSSEC validation are easy to get subtly wrong. Unbound is widely used, audited and packaged by every major distribution. It also provides the listeners, the cache and DNS over TLS.

Hickory DNS is the most likely native Rust alternative. Umbra already uses its protocol library for diagnostics. Replacing Unbound is a question for Phase 5.

Unbound cannot use DNS over HTTPS upstreams, so Umbra offers DNS over TLS upstreams only.

## Decisions

- **Allow beats block.** Unbound prefers the most specific zone. People expect an allow rule to work whatever a blocklist contains, so Umbra removes the block rules that lose.
- **One view per group.** Device names are in an Unbound view for each group, so other clients cannot find out that a device exists. Everything outside the zone falls through to the common rules.
- **Configuration injection.** Names, record data and paths are validated against narrow alphabets before they are written to the Unbound configuration.
- **No query names in logs.** Unbound's higher log levels include names, so the level is fixed.
- **Root is refused.** The service needs one privilege, binding to low ports, which the systemd unit grants.

## Tests

`cargo test` covers validation, policy and rendering.

`scripts/integration-test.sh` runs the real program in a container without any network. It builds a private DNS tree with its own signed root, an authoritative server, a DNS over TLS upstream and a fake ISP resolver. Packet capture on all interfaces checks that:

- encrypted mode sends nothing to port 53, also when the upstream is unreachable or has a wrong or untrusted certificate
- the resolver in `/etc/resolv.conf` is never contacted
- names in private zones never leave Umbra

The suite also covers DNSSEC success and failure, NXDOMAIN and SERVFAIL, cache expiry and flushing, policy precedence, conditional forwarding, access control, DoT, DoH, IPv6 listeners, reloading, logging and concurrent load.

Not covered: outgoing IPv6 queries, changes of the DNSSEC root key, and long-running operation.

## Measurements

One run of the integration suite, in a container on a 16-thread x86-64 desktop with Unbound 1.17.1. These are not guarantees.

| Measurement | Result |
| --- | --- |
| Memory when idle, default configuration | 17 MiB resident |
| Memory when idle, 100,000 block rules | 54 MiB resident |
| Start with 100,000 block rules | 0.5 s |
| 200 clients for 5 s, mostly cached answers | about 165,000 queries per second, 0.1% lost |

The target for idle memory is 64 MiB. Large blocklists can exceed it.
