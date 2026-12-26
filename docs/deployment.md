# Deployment

These steps are for Debian 12 and Ubuntu 22.04 or later. There are no packages yet.

> The systemd unit was tested in Ubuntu 22.04 containers, but not on a production system yet. Try it on a test machine first.

## Install

```
sudo apt install unbound dns-root-data ca-certificates
sudo systemctl disable --now unbound
cargo build --release --locked
sudo install -m 0755 target/release/veil-umbra /usr/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin veil-umbra
sudo install -d /etc/veil-umbra
sudo install -m 0644 config/umbra.toml /etc/veil-umbra/
sudo install -m 0644 packaging/systemd/veil-umbra.service /etc/systemd/system/
```

The second command stops the distribution's own Unbound service, which would use the same port. Skip it if you already run Unbound for something else, and give Umbra different addresses or ports.

On Ubuntu, AppArmor can restrict `/usr/sbin/unbound` to its standard directories. If the log shows "permission denied" for `/run/veil-umbra` or `/var/lib/veil-umbra`, add these lines to `/etc/apparmor.d/local/usr.sbin.unbound` and reload AppArmor:

```
/run/veil-umbra/** rw,
/var/lib/veil-umbra/** rw,
```

## Start and check

```
veil-umbra check
sudo systemctl daemon-reload
sudo systemctl enable --now veil-umbra
sudo veil-umbra status
veil-umbra test
```

`test` sends queries for `example.com` and `dnssec-failed.org`.

## Use it

Umbra does not change the system's DNS settings. First make sure that `veil-umbra test` passes, then point the system or your router at Umbra's address. With systemd-resolved, for example:

```
sudo install -d /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNS=127.0.0.1\nFallbackDNS=\nDomains=~.\n' | sudo tee /etc/systemd/resolved.conf.d/umbra.conf
sudo systemctl restart systemd-resolved
```

Per-interface DNS servers from DHCP can still receive queries in some setups. Check with `resolvectl status`. To undo the change, delete the file and restart systemd-resolved.

Browsers and other applications with their own encrypted DNS do not use Umbra unless you configure them to.

## Change the configuration

```
veil-umbra check
sudo systemctl reload veil-umbra
```

An invalid file is rejected, and the service keeps its old settings. A reload clears the cache. Changes to listeners need a restart.

## Serve other devices

Set `listen.dns` to the server's LAN address and `listen.allow_from` to the LAN's network. [examples/home-network.toml](../examples/home-network.toml) shows this. Do not open port 53 to the internet.

For the clients of a [Relay](https://github.com/tg11-org/Veil-Relay/blob/main/docs/deployment.md) on the same server, use the gateway's addresses and network inside the tunnel.

### Device names

The clients of a Relay can find the devices of their group by name. This passes the names from Relay to Umbra:

```
sudo install -m 0644 packaging/tmpfiles/veil-names.conf /etc/tmpfiles.d/
sudo systemd-tmpfiles --create veil-names.conf
sudo install -m 0644 packaging/systemd/veil-umbra-names.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now veil-umbra-names.path
```

Add this to `umbra.toml`, and reload Umbra. Then set `names.file` in Relay to the same file:

```
[device_names]
file = "/run/veil-names/devices.json"
```

Each change of a name or a group reloads Umbra, which clears the cache.

To undo this, remove the setting from both files, reload both, and run `sudo systemctl disable --now veil-umbra-names.path`. An older version of Umbra or Relay refuses a file with these settings.

For DNS over TLS or HTTPS, the private key must be readable by the `veil-umbra` user and not by everyone.

## Container

[packaging/Dockerfile](../packaging/Dockerfile) builds an image that runs without root. Inside a container, listen on the container's address or `0.0.0.0`, and set `allow_from` to the networks that may query it.
