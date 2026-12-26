# Configuration

Umbra reads `/etc/veil-umbra/umbra.toml`, or the file given with `--config` or `VEIL_UMBRA_CONFIG`. Run `veil-umbra check` after a change. Unknown keys are errors.

[config/umbra.toml](../config/umbra.toml) shows the defaults, [examples/](../examples) has complete files, and [config/umbra.v1.schema.json](../config/umbra.v1.schema.json) is the schema for editors.

`schema_version = 1` is required. Everything else is optional.

## `[listen]`

| Key | Default | Meaning |
| --- | --- | --- |
| `dns` | `["127.0.0.1:53", "[::1]:53"]` | UDP and TCP listeners |
| `dot` | `[]` | DNS over TLS listeners, usually port 853. All use one port |
| `doh` | `[]` | DNS over HTTPS listeners, at `/dns-query`. All use one port |
| `tls_cert`, `tls_key` | none | PEM files, required for `dot` and `doh` |
| `allow_from` | `[]` | Client networks. Loopback is always allowed |
| `allow_public_recursion` | `false` | Permits public networks in `allow_from` |

A listener that is not loopback needs `allow_from`. Clients outside it get REFUSED. Public networks need `allow_public_recursion = true` as well, because open resolvers are used to amplify attacks.

## `[resolver]`

| Key | Default | Meaning |
| --- | --- | --- |
| `mode` | `"recursive"` | `"recursive"` or `"encrypted-upstream"` |
| `dnssec` | `true` | Validate signatures. Invalid answers become SERVFAIL |
| `ipv6` | `true` | Use IPv6 for listeners and outgoing queries |
| `trust_anchor` | `/usr/share/dns/root.key` | Root key, copied to the state directory on first start |
| `root_hints` | built in | Addresses of the root servers |
| `ca_bundle` | `/etc/ssl/certs/ca-certificates.crt` | Authorities trusted for TLS upstreams |
| `rebind_protection` | `false` | Remove private addresses from public answers |

`[[resolver.upstream]]` defines a DNS over TLS server with `address` and `tls_name`. Both are required. The server's certificate must match `tls_name`. DNS over HTTPS upstreams are not supported.

## `[cache]`

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | `true` | When `false`, every query is resolved again |
| `max_memory_mib` | `16` | Limit for cached data |
| `max_ttl` | `86400` | Longest time to keep a record, in seconds |
| `max_negative_ttl` | `3600` | Longest time to keep a negative answer, in seconds |

## `[logging]`

`queries = true` writes every name, type and client address to the log. The default is `false`.

## Policy

Umbra uses the first of these rules that applies to a name:

1. **Local records**, for the exact name
2. **Private zones**
3. **Allow rules**
4. **Block rules**, when `policy.filtering` is `true`
5. **Conditional forwards**
6. **The resolver**, in its configured mode

Rules 2 to 5 cover a name and all its subdomains. An allow rule always beats a block rule, even a more specific one. `veil-umbra policy explain NAME` shows the rule that applies.

```toml
[policy]
filtering = true
allow = ["needed.ads.example"]
block = ["ads.example"]

[[policy.list]]
name = "malware"
path = "/etc/veil-umbra/lists/malware.txt"
action = "block"
```

Blocked names return NXDOMAIN. List files contain one domain per line, or use the hosts-file format. `#` starts a comment. Adblock syntax is not supported, and a line that cannot be read makes the whole configuration invalid. Umbra never downloads lists.

### Local records and private zones

```toml
[[record]]
name = "printer.example.net"
type = "A"
value = "192.168.1.20"

[[private_zone]]
name = "home.arpa"

[[private_zone.record]]
name = "nas.home.arpa"
type = "A"
value = "192.168.1.10"
ttl = 60
```

Types are A, AAAA, TXT, PTR, MX and SRV. The default `ttl` is 300. A name that is missing from a private zone returns NXDOMAIN, and the query never leaves Umbra.

### Conditional forwards

```toml
[[forward]]
zone = "corp.example"
servers = [{ address = "192.168.1.53:53" }]
allow_plaintext = true
dnssec = false
```

Give each server a `tls_name` to use DNS over TLS. Servers without one need `allow_plaintext = true`. Set `dnssec = false` only for internal zones that are not signed, because those answers fail validation otherwise.

### Device names

```toml
[device_names]
zone = "veil"
file = "/run/veil-names/devices.json"
```

The clients of a [Relay](https://github.com/tg11-org/Veil-Relay) on the same server then find each other by name, such as `phone.veil`. Relay writes the file. `zone` is optional, and `veil` is the default.

A client sees only the names of its own group, also in reverse lookups. For all others, names in the zone return NXDOMAIN, and those queries never leave Umbra. Everything else resolves the same for every client. The [deployment guide](deployment.md#device-names) has the setup.

A missing file means that there are no names. A damaged file is an error in `check` and `reload`, but Umbra still starts, without the names.

### Names that Unbound answers itself

Unbound answers special-use names such as `localhost`, `test`, `invalid`, `onion` and the reverse zones of private networks locally, as the DNS standards recommend. A private zone or a forward for such a name overrides this.

## `[service]`

| Key | Default |
| --- | --- |
| `state_dir` | `/var/lib/veil-umbra` |
| `runtime_dir` | `/run/veil-umbra` |
| `unbound_dir` | search `PATH` |

Umbra restricts both directories to its own user. Do not point them at directories that other programs use.
