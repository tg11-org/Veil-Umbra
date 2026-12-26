#!/usr/bin/env python3
"""Offline integration tests for veil-umbra.

Run this only inside the test container, through scripts/integration-test.sh.
The container has no network. This script builds a private DNS tree with its
own signed root, so no query ever reaches a real DNS server:

  10.53.0.1:53    authoritative server for the root and the test zones (NSD)
  10.53.0.3:53    authoritative server for corp.internal (NSD)
  10.53.0.4:853   DNS over TLS upstream, with its own copy of the zones
  10.53.0.9       "ISP resolver" from /etc/resolv.conf; must never be contacted

Umbra listens on port 5300, so any packet on port 53 is one that Umbra sent
(or the answer to it). A default route points at a virtual interface, so that
packets to unexpected addresses are captured and not just rejected.
"""

import glob
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import time
import unittest

WORK = pathlib.Path("/work")
ZONES = WORK / "zones"
USER = "unbound"
PORT = 5300
SERVER = f"127.0.0.1:{PORT}"

ZONE_HEADER = """$ORIGIN {origin}
$TTL 3600
@ IN SOA a.root.veiltest. admin.veiltest. 1 3600 900 604800 60
@ IN NS a.root.veiltest.
"""

BASE = f"""
schema_version = 1
[service]
state_dir = "/work/umbra/state"
runtime_dir = "/work/umbra/run"
[listen]
dns = ["{SERVER}"]
"""

RECURSIVE = """
[resolver]
trust_anchor = "/work/zones/anchor.key"
root_hints = "/work/zones/root.hints"
"""


def encrypted(tls_name="dot.veiltest", ca="/work/tls/ca.pem", port=853):
    return f"""
[resolver]
mode = "encrypted-upstream"
trust_anchor = "/work/zones/anchor.key"
ca_bundle = "{ca}"
[[resolver.upstream]]
address = "10.53.0.4:{port}"
tls_name = "{tls_name}"
"""


def sh(*args, check=True, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, **kwargs)
    if check and result.returncode != 0:
        raise RuntimeError(f"{args} failed:\n{result.stdout}{result.stderr}")
    return result


def wait_for(condition, what, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {what}")


# --- test network -----------------------------------------------------------


def setup_network():
    for address in ("10.53.0.1", "10.53.0.3", "10.53.0.4", "10.53.0.50", "172.30.0.1"):
        sh("ip", "address", "add", f"{address}/32", "dev", "lo")
    sh("ip", "link", "add", "wan0", "type", "veth", "peer", "name", "wan1")
    sh("ip", "link", "set", "wan0", "up")
    sh("ip", "link", "set", "wan1", "up")
    sh("ip", "address", "add", "198.51.100.2/24", "dev", "wan0")
    sh("ip", "route", "add", "default", "dev", "wan0")
    pathlib.Path("/etc/resolv.conf").write_text("nameserver 10.53.0.9\n")


def sign(origin, body):
    """Writes a signed zone and returns its DS record."""
    label = origin.strip(".") or "root"
    source = ZONES / f"{label}.zone"
    source.write_text(ZONE_HEADER.format(origin=origin) + body)
    key = sh("ldns-keygen", "-k", "-a", "ECDSAP256SHA256", origin, cwd=ZONES).stdout.strip()
    sh("ldns-signzone", "-o", origin, "-f", f"{label}.signed", source.name, key, cwd=ZONES)
    ds = (ZONES / f"{key}.ds").read_text()
    if origin == ".":
        shutil.copy(ZONES / f"{key}.key", ZONES / "anchor.key")
    return ds


def setup_zones():
    ZONES.mkdir(parents=True)
    bogus_ds = sign("bogus.veiltest.", "www IN A 192.0.2.66\n")
    # Change an address after signing, so its signature no longer matches.
    bogus = ZONES / "bogus.veiltest.signed"
    original = bogus.read_text()
    tampered = original.replace("192.0.2.66", "192.0.2.67")
    assert tampered != original
    bogus.write_text(tampered)

    (ZONES / "insecure.veiltest.signed").write_text(
        ZONE_HEADER.format(origin="insecure.veiltest.") + "www IN A 192.0.2.30\n"
    )
    (ZONES / "corp.internal.signed").write_text(
        ZONE_HEADER.format(origin="corp.internal.") + "intranet IN A 10.9.9.9\n"
    )
    big = "".join(f'big IN TXT "{i:03d}{"x" * 200}"\n' for i in range(30))
    veiltest_ds = sign(
        "veiltest.",
        "a.root IN A 10.53.0.1\n"
        "www IN A 192.0.2.10\n"
        "www IN AAAA 2001:db8::10\n"
        "short 2 IN A 192.0.2.11\n"
        "ads IN A 192.0.2.12\n"
        "ok.ads IN A 192.0.2.13\n"
        "tracker.www IN A 192.0.2.14\n"
        "perf IN A 192.0.2.15\n"
        "rebind IN A 10.1.2.3\n" + big + "insecure IN NS a.root.veiltest.\n"
        # 10.53.0.3 does not serve this zone.
        "lame IN NS ns.lame\n"
        "ns.lame IN A 10.53.0.3\n"
        "bogus IN NS a.root.veiltest.\n" + bogus_ds,
    )
    sign(".", "veiltest. IN NS a.root.veiltest.\na.root.veiltest. IN A 10.53.0.1\n" + veiltest_ds)
    (ZONES / "root.hints").write_text(
        ". 3600 IN NS a.root.veiltest.\na.root.veiltest. 3600 IN A 10.53.0.1\n"
    )


def setup_certificates():
    tls = WORK / "tls"
    tls.mkdir()
    for ca in ("ca", "otherca"):
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
           "-nodes", "-days", "2", "-subj", f"/CN={ca}", "-keyout", f"{ca}.key",
           "-out", f"{ca}.pem", cwd=tls)
    for name in ("dot.veiltest", "umbra.veiltest"):
        sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
           "-subj", f"/CN={name}", "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=tls)
        (tls / "san.cnf").write_text(f"subjectAltName=DNS:{name}\n")
        sh("openssl", "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
           "-CAcreateserial", "-days", "2", "-extfile", "san.cnf", "-out", f"{name}.pem", cwd=tls)
    sh("chown", "-R", f"{USER}:", str(tls))
    for key in glob.glob(str(tls / "*.key")):
        os.chmod(key, 0o600)


def start_nsd(address, zones):
    folder = WORK / f"nsd-{address}"
    folder.mkdir()
    config = f"""server:
  ip-address: {address}
  username: root
  database: ""
  zonesdir: "{ZONES}"
  pidfile: "{folder}/pid"
  xfrdfile: "{folder}/xfrd"
  zonelistfile: "{folder}/list"
  xfrdir: "{folder}"
remote-control:
  control-enable: no
"""
    for zone in zones:
        file = (zone.strip(".") or "root") + ".signed"
        config += f'zone:\n  name: "{zone}"\n  zonefile: "{file}"\n'
    (folder / "nsd.conf").write_text(config)
    subprocess.Popen(["nsd", "-d", "-c", str(folder / "nsd.conf")],
                     stdout=open(folder / "log", "w"), stderr=subprocess.STDOUT)


def start_dot_upstream():
    folder = WORK / "dot"
    folder.mkdir()
    config = """server:
  interface: 10.53.0.4@853
  tls-port: 853
  tls-service-pem: "/work/tls/dot.veiltest.pem"
  tls-service-key: "/work/tls/dot.veiltest.key"
  access-control: 10.0.0.0/8 allow
  module-config: "iterator"
  username: ""
  chroot: ""
  pidfile: ""
  use-syslog: no
remote-control:
  control-enable: no
"""
    for zone in (".", "veiltest.", "bogus.veiltest.", "insecure.veiltest."):
        file = ZONES / ((zone.strip(".") or "root") + ".signed")
        config += (f'auth-zone:\n  name: "{zone}"\n  zonefile: "{file}"\n'
                   "  for-downstream: no\n  for-upstream: yes\n  fallback-enabled: no\n")
    (folder / "unbound.conf").write_text(config)
    subprocess.Popen(["unbound", "-d", "-p", "-c", str(folder / "unbound.conf")],
                     stdout=open(folder / "log", "w"), stderr=subprocess.STDOUT)


def kdig_status(*args):
    output = sh("kdig", "+timeout=3", "+retry=0", *args, check=False).stdout
    match = re.search(r"->>HEADER<<-.*status: (\w+)", output)
    return match.group(1) if match else None


# --- helpers for the tests --------------------------------------------------


class Umbra:
    """A running veil-umbra service."""

    config = WORK / "umbra.toml"
    log_path = WORK / "umbra.log"

    def __init__(self, body, base=BASE):
        shutil.rmtree(WORK / "umbra", ignore_errors=True)
        (WORK / "umbra").mkdir()
        shutil.chown(WORK / "umbra", USER)
        self.write(body, base)
        self.log = open(self.log_path, "w")
        self.process = subprocess.Popen(
            ["setpriv", f"--reuid={USER}", f"--regid={USER}", "--clear-groups",
             "veil-umbra", "-c", str(self.config), "run"],
            stdout=self.log, stderr=subprocess.STDOUT)

        def ready():
            if self.process.poll() is not None:
                raise RuntimeError(f"veil-umbra exited:\n{self.log_path.read_text()}")
            return cli("status")[0] == 0

        wait_for(ready, "veil-umbra")

    def write(self, body, base=BASE):
        self.config.write_text(base + body)

    def stop(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            self.process.wait(10)
        self.log.close()

    def rss_kib(self):
        status = pathlib.Path(f"/proc/{self.process.pid}/status").read_text()
        return int(re.search(r"VmRSS:\s+(\d+)", status).group(1))


def cli(*args):
    """Runs a veil-umbra command as the service user. Returns (exit code, data)."""
    result = sh("setpriv", f"--reuid={USER}", f"--regid={USER}", "--clear-groups",
                "veil-umbra", "-c", str(Umbra.config), "--json", *args, check=False)
    envelope = json.loads(result.stdout)
    assert envelope["contract_version"] == 1 and envelope["component"] == "umbra"
    assert envelope["ok"] == (result.returncode == 0)
    return result.returncode, envelope["data"]


def query(name, record_type="A", *extra):
    return cli("query", name, record_type, *extra)[1]


class Capture:
    """Records DNS packets on every interface."""

    def __enter__(self):
        self.path = WORK / "capture.txt"
        self.file = open(self.path, "w")
        self.errors = open(WORK / "capture.err", "w")
        self.process = subprocess.Popen(
            ["tcpdump", "-i", "any", "-nn", "-l", "--immediate-mode",
             "port 53 or port 853 or host 10.53.0.9 or net 198.51.100.0/24"],
            stdout=self.file, stderr=self.errors)
        wait_for(lambda: "listening on" in (WORK / "capture.err").read_text(), "tcpdump")
        return self

    def __exit__(self, *_):
        time.sleep(0.3)
        self.process.terminate()
        self.process.wait(5)
        self.file.close()
        self.errors.close()
        self.lines = self.path.read_text().splitlines()

    def matching(self, pattern):
        return [line for line in self.lines if re.search(pattern, line)]

    @property
    def plaintext(self):
        return self.matching(r"\.53( >|:)")

    @property
    def tls(self):
        return self.matching(r"\.853( >|:)")

    @property
    def unexpected(self):
        return self.matching(r"10\.53\.0\.9\.|198\.51\.100\.|\bwan[01]\b")


class UmbraTest(unittest.TestCase):
    body = RECURSIVE
    base = BASE

    @classmethod
    def setUpClass(cls):
        cls.umbra = Umbra(cls.body, cls.base)

    @classmethod
    def tearDownClass(cls):
        cls.umbra.stop()

    def assertAnswer(self, answer, *data):
        self.assertEqual(answer.get("status"), "NOERROR", answer)
        self.assertEqual(sorted(r["data"] for r in answer["records"]), sorted(data))

    def assertStatus(self, name, status):
        answer = query(name)
        self.assertEqual(answer.get("status"), status, answer)
        self.assertEqual(answer["records"], [])


# --- tests ------------------------------------------------------------------


class Recursive(UmbraTest):
    def test_resolves_and_validates_over_udp_and_tcp(self):
        for transport in ("udp", "tcp"):
            answer = query("www.veiltest", "A", "--transport", transport)
            self.assertAnswer(answer, "192.0.2.10")
            self.assertTrue(answer["authenticated"])
            self.assertEqual(answer["transport"], transport)
        self.assertAnswer(query("www.veiltest", "AAAA"), "2001:db8::10")

    def test_large_answer_moves_to_tcp(self):
        answer = query("big.veiltest", "TXT")
        self.assertEqual(len(answer["records"]), 30)
        self.assertEqual(answer["transport"], "tcp")

    def test_invalid_signature_is_servfail(self):
        self.assertStatus("www.bogus.veiltest", "SERVFAIL")

    def test_unsigned_zone_resolves_without_authentication(self):
        answer = query("www.insecure.veiltest")
        self.assertAnswer(answer, "192.0.2.30")
        self.assertFalse(answer["authenticated"])

    def test_nxdomain_and_broken_delegation(self):
        self.assertStatus("missing.veiltest", "NXDOMAIN")
        self.assertStatus("www.lame.veiltest", "SERVFAIL")

    def test_never_contacts_the_system_resolver(self):
        cli("cache", "flush", "--all")
        with Capture() as capture:
            query("www.veiltest")
            query("missing.veiltest")
            query("www.lame.veiltest")
        # The plaintext packets also prove that the capture works.
        self.assertTrue(capture.plaintext)
        self.assertEqual(capture.unexpected, [])

    def test_cache_hit_expiry_and_flush(self):
        def misses():
            return cli("cache", "stats")[1]["misses"]

        cli("cache", "flush", "--all")
        query("short.veiltest")
        start = misses()
        self.assertAnswer(query("short.veiltest"), "192.0.2.11")
        self.assertEqual(misses(), start, "the second query should be a cache hit")
        time.sleep(3)
        self.assertAnswer(query("short.veiltest"), "192.0.2.11")
        self.assertEqual(misses(), start + 1, "the record should have expired")

        query("www.veiltest")
        start = misses()
        self.assertEqual(cli("cache", "flush", "www.veiltest")[0], 0)
        query("www.veiltest")
        self.assertEqual(misses(), start + 1, "flush should remove the record")

    def test_self_test_command(self):
        names = ("--signed-name", "www.veiltest", "--bogus-name", "www.bogus.veiltest")
        code, data = cli("test", *names)
        self.assertEqual(code, 0, data)
        self.assertEqual(len(data["checks"]), 4)
        # The command must be able to fail.
        code, data = cli("test", "--signed-name", "www.insecure.veiltest",
                         "--bogus-name", "www.veiltest")
        self.assertEqual(code, 1)
        self.assertEqual([c["passed"] for c in data["checks"]], [True, True, False, False])

    def test_queries_are_not_logged(self):
        query("www.veiltest")
        query("www.bogus.veiltest")
        query("missing.veiltest")
        self.assertNotIn("veiltest", Umbra.log_path.read_text())

    def test_private_files_are_not_world_accessible(self):
        for path in ("run", "state", "run/unbound.conf"):
            mode = (WORK / "umbra" / path).stat().st_mode & 0o077
            self.assertEqual(mode, 0, f"{path} has mode {mode:o}")


class Policy(UmbraTest):
    body = RECURSIVE + """
[policy]
filtering = true
block = ["ads.veiltest", "tracker.www.veiltest", "host.blocked.veiltest", "corp.internal.blocked"]
allow = ["ok.ads.veiltest", "www.veiltest"]
[[policy.list]]
name = "test list"
path = "/work/list.txt"
action = "block"
[[record]]
name = "host.blocked.veiltest"
type = "A"
value = "10.0.0.5"
[[private_zone]]
name = "home.arpa"
[[private_zone.record]]
name = "nas.home.arpa"
type = "A"
value = "10.0.0.10"
[[private_zone.record]]
name = "nas.home.arpa"
type = "TXT"
value = "rack 2"
[[forward]]
zone = "corp.internal"
servers = [{ address = "10.53.0.3:53" }]
allow_plaintext = true
dnssec = false
"""

    @classmethod
    def setUpClass(cls):
        (WORK / "list.txt").write_text("# hosts format\n0.0.0.0 perf.veiltest\n")
        super().setUpClass()

    def test_block_and_allow_precedence(self):
        self.assertStatus("ads.veiltest", "NXDOMAIN")
        self.assertStatus("sub.ads.veiltest", "NXDOMAIN")
        self.assertStatus("perf.veiltest", "NXDOMAIN")
        # Allowed inside a blocked parent.
        self.assertAnswer(query("ok.ads.veiltest"), "192.0.2.13")
        # Blocked more specifically, but the parent is allowed.
        self.assertAnswer(query("tracker.www.veiltest"), "192.0.2.14")

    def test_local_record_beats_block(self):
        self.assertAnswer(query("host.blocked.veiltest"), "10.0.0.5")

    def test_private_zone_never_leaves(self):
        with Capture() as capture:
            self.assertAnswer(query("nas.home.arpa"), "10.0.0.10")
            self.assertAnswer(query("nas.home.arpa", "TXT"), 'rack 2')
            self.assertStatus("secret.home.arpa", "NXDOMAIN")
        self.assertEqual(capture.plaintext, [])

    def test_conditional_forward(self):
        with Capture() as capture:
            self.assertAnswer(query("intranet.corp.internal"), "10.9.9.9")
        self.assertTrue(capture.matching(r"10\.53\.0\.3\.53: "))
        self.assertEqual(capture.matching(r"10\.53\.0\.1\.53: .*corp"), [])

    def test_explain_matches_behavior(self):
        for name, action in (
            ("sub.ads.veiltest", "block"),
            ("perf.veiltest", "block"),
            ("ok.ads.veiltest", "allow"),
            ("tracker.www.veiltest", "allow"),
            ("host.blocked.veiltest", "local-record"),
            ("secret.home.arpa", "private-zone"),
            ("intranet.corp.internal", "forward"),
            ("missing.veiltest", "default"),
        ):
            self.assertEqual(cli("policy", "explain", name)[1]["action"], action, name)

    def test_reload(self):
        self.addCleanup(lambda: (self.umbra.write(self.body), cli("reload")))
        self.umbra.write(self.body.replace("filtering = true", "filtering = false"))
        self.assertEqual(cli("reload")[0], 0)
        self.assertAnswer(query("ads.veiltest"), "192.0.2.12")
        # A broken file must not disturb the running service.
        self.umbra.write("[policy]\nfilterin = true\n")
        self.assertEqual(cli("reload")[0], 1)
        self.umbra.write(self.body)
        self.assertAnswer(query("ads.veiltest"), "192.0.2.12")


class DeviceNames(UmbraTest):
    """The clients are told apart by address, so each has a loopback address."""

    file = WORK / "devices.json"
    body = RECURSIVE + f"""
[policy]
filtering = true
block = ["ads.veiltest"]
[device_names]
file = "{file}"
"""
    groups = [
        {"networks": ["127.0.0.2/32", "127.0.0.3/32"],
         "devices": [{"hostname": "phone", "addresses": ["127.0.0.2"]},
                     {"hostname": "pc", "addresses": ["127.0.0.3"]}]},
        {"networks": ["127.0.0.4/32"],
         "devices": [{"hostname": "phone", "addresses": ["127.0.0.4"]}]},
    ]

    @classmethod
    def names(cls, groups):
        cls.file.write_text(json.dumps({"contract_version": 1, "groups": groups}))

    @classmethod
    def setUpClass(cls):
        cls.names(cls.groups)
        super().setUpClass()

    def ask(self, client, name, *extra):
        """Returns the status and the data of the answer."""
        output = sh("kdig", "@127.0.0.1", "-p", str(PORT), "-b", client, "+timeout=3",
                    "+retry=0", "+dnssec", *extra, name, check=False).stdout
        status = re.search(r"status: (\w+)", output)
        records = re.findall(r"^[^;\s]\S*\s+\d+\s+IN\s+(?:A|AAAA|PTR)\s+(\S+)", output, re.M)
        return status and status.group(1), records

    def test_each_group_sees_only_its_own_names(self):
        self.assertEqual(self.ask("127.0.0.3", "phone.veil"), ("NOERROR", ["127.0.0.2"]))
        self.assertEqual(self.ask("127.0.0.2", "PC.veil"), ("NOERROR", ["127.0.0.3"]))
        self.assertEqual(self.ask("127.0.0.4", "phone.veil"), ("NOERROR", ["127.0.0.4"]))
        self.assertEqual(self.ask("127.0.0.4", "pc.veil"), ("NXDOMAIN", []))
        self.assertEqual(self.ask("127.0.0.2", "3.0.0.127.in-addr.arpa", "-t", "PTR"),
                         ("NOERROR", ["pc.veil."]))
        self.assertNotIn("pc.veil.", self.ask("127.0.0.4", "3.0.0.127.in-addr.arpa",
                                              "-t", "PTR")[1])

    def test_a_client_without_a_group_sees_no_names(self):
        with Capture() as capture:
            for client in ("127.0.0.1", "127.0.0.9"):
                for name in ("phone.veil", "pc.veil", "veil", "other.veil"):
                    self.assertIn(self.ask(client, name)[0], ("NXDOMAIN", "NOERROR"))
                    self.assertEqual(self.ask(client, name)[1], [])
            self.ask("127.0.0.2", "other.veil")
        self.assertEqual(capture.plaintext, [], "names must not leave this server")

    def test_everything_else_works_the_same_for_all(self):
        for client in ("127.0.0.2", "127.0.0.4", "127.0.0.9"):
            status, records = self.ask(client, "www.veiltest")
            self.assertEqual((status, records), ("NOERROR", ["192.0.2.10"]), client)
            self.assertEqual(self.ask(client, "www.bogus.veiltest")[0], "SERVFAIL")
            self.assertEqual(self.ask(client, "ads.veiltest")[0], "NXDOMAIN", "still blocked")
            self.assertEqual(self.ask(client, "missing.veiltest")[0], "NXDOMAIN")

    def test_reload_follows_the_file(self):
        self.addCleanup(lambda: (self.names(self.groups), cli("reload")))
        self.names(self.groups[1:])
        self.assertEqual(cli("reload")[0], 0)
        self.assertEqual(self.ask("127.0.0.3", "phone.veil"), ("NXDOMAIN", []))
        self.assertEqual(self.ask("127.0.0.3", "www.veiltest")[0], "NOERROR")
        self.file.write_text("{damaged")
        self.assertEqual(cli("reload")[0], 1)
        self.assertEqual(self.ask("127.0.0.4", "phone.veil"), ("NOERROR", ["127.0.0.4"]))

    def test_explain(self):
        self.assertEqual(cli("policy", "explain", "phone.veil")[1]["source"], "device_names")


class DeviceNamesFailure(unittest.TestCase):
    def test_dns_starts_without_usable_names(self):
        for text in (None, "{damaged", '{"contract_version": 9, "groups": []}'):
            DeviceNames.file.unlink(missing_ok=True)
            if text is not None:
                DeviceNames.file.write_text(text)
            umbra = Umbra(DeviceNames.body)
            try:
                self.assertEqual(query("www.veiltest")["status"], "NOERROR", text)
                self.assertEqual(query("phone.veil")["status"], "NXDOMAIN", text)
                self.assertEqual(cli("check")[0], 0 if text is None else 1)
            finally:
                umbra.stop()


class EncryptedUpstream(UmbraTest):
    body = encrypted()

    def test_uses_only_tls(self):
        with Capture() as capture:
            answer = query("www.veiltest")
            self.assertAnswer(answer, "192.0.2.10")
            self.assertTrue(answer["authenticated"])
            self.assertStatus("www.bogus.veiltest", "SERVFAIL")
            self.assertStatus("missing.veiltest", "NXDOMAIN")
        self.assertTrue(capture.tls)
        self.assertEqual(capture.plaintext, [])
        self.assertEqual(capture.unexpected, [])


class EncryptedUpstreamFailure(unittest.TestCase):
    """Every failure must be SERVFAIL, without a plaintext attempt."""

    def check(self, body, expect_contact=True):
        umbra = Umbra(body)
        self.addCleanup(umbra.stop)
        with Capture() as capture:
            answer = query("www.veiltest")
        self.assertEqual(answer.get("status"), "SERVFAIL", answer)
        self.assertEqual(capture.plaintext, [])
        self.assertEqual(capture.unexpected, [])
        if expect_contact:
            self.assertTrue(capture.tls)

    def test_wrong_certificate_name(self):
        self.check(encrypted(tls_name="other.veiltest"))

    def test_untrusted_certificate_authority(self):
        self.check(encrypted(ca="/work/tls/otherca.pem"))

    def test_unreachable_upstream(self):
        self.check(encrypted(port=8853), expect_contact=False)


class NetworkListeners(UmbraTest):
    base = BASE.replace(f'dns = ["{SERVER}"]', f"""
dns = ["{SERVER}", "10.53.0.50:{PORT}", "[::1]:{PORT}"]
dot = ["10.53.0.50:8530"]
doh = ["10.53.0.50:8443"]
tls_cert = "/work/tls/umbra.veiltest.pem"
tls_key = "/work/tls/umbra.veiltest.key"
allow_from = ["10.53.0.0/24"]
""")
    target = ("@10.53.0.50", "www.veiltest")
    verify = ("+tls-ca=/work/tls/ca.pem", "+tls-hostname=umbra.veiltest")

    def test_dot_and_doh(self):
        self.assertEqual(kdig_status(*self.target, "-p", "8530", "+tls", *self.verify), "NOERROR")
        self.assertEqual(
            kdig_status(*self.target, "-p", "8443", "+https=/dns-query", *self.verify), "NOERROR")
        wrong = ("+tls-ca=/work/tls/otherca.pem", "+tls-hostname=umbra.veiltest")
        self.assertIsNone(kdig_status(*self.target, "-p", "8530", "+tls", *wrong))

    def test_ipv6_listener(self):
        for transport in ("udp", "tcp"):
            answer = query("www.veiltest", "A", "--server", f"[::1]:{PORT}",
                           "--transport", transport)
            self.assertAnswer(answer, "192.0.2.10")

    def test_only_allowed_clients_are_served(self):
        port = ("-p", str(PORT))
        self.assertEqual(kdig_status(*self.target, *port, "-b", "10.53.0.50"), "NOERROR")
        self.assertEqual(kdig_status(*self.target, *port, "-b", "172.30.0.1"), "REFUSED")


class OptionalSettings(unittest.TestCase):
    def start(self, body):
        umbra = Umbra(body)
        self.addCleanup(umbra.stop)
        return umbra

    def test_cache_can_be_disabled(self):
        self.start(RECURSIVE + "[cache]\nenabled = false\n")
        query("www.veiltest")
        before = cli("cache", "stats")[1]["misses"]
        self.assertEqual(query("www.veiltest")["status"], "NOERROR")
        self.assertEqual(cli("cache", "stats")[1]["misses"], before + 1)

    def test_dnssec_can_be_disabled(self):
        self.start(RECURSIVE + "dnssec = false\n")
        self.assertEqual(query("www.bogus.veiltest")["records"][0]["data"], "192.0.2.67")

    def test_query_logging_is_opt_in(self):
        self.start(RECURSIVE + "[logging]\nqueries = true\n")
        query("www.veiltest")
        wait_for(lambda: "www.veiltest" in Umbra.log_path.read_text(), "the query log", 3)

    def test_rebind_protection(self):
        umbra = self.start(RECURSIVE)
        self.assertEqual(query("rebind.veiltest")["records"][0]["data"], "10.1.2.3")
        umbra.stop()
        self.start(RECURSIVE + "rebind_protection = true\n")
        self.assertEqual(query("rebind.veiltest")["records"], [])


class Startup(unittest.TestCase):
    def test_refuses_root(self):
        Umbra.config.write_text(BASE + RECURSIVE)
        result = sh("veil-umbra", "-c", str(Umbra.config), "run", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("root", result.stderr)

    def test_status_reports_a_stopped_service(self):
        Umbra.config.write_text(BASE + RECURSIVE)
        shutil.rmtree(WORK / "umbra", ignore_errors=True)
        code, data = cli("status")
        self.assertEqual((code, data["state"]), (1, "unavailable"))
        self.assertIn("error", cli("cache", "stats")[1])


class Resources(unittest.TestCase):
    """Measures, and only fails on clearly broken results."""

    def test_concurrent_queries_and_memory(self):
        umbra = Umbra(RECURSIVE)
        self.addCleanup(umbra.stop)
        query("www.veiltest")
        time.sleep(1)
        report(f"idle memory, default configuration: {umbra.rss_kib() / 1024:.1f} MiB")
        names = WORK / "queries.txt"
        names.write_text("".join(
            f"www.veiltest A\nperf.veiltest A\nn{i}.veiltest A\n" for i in range(2000)))
        output = sh("dnsperf", "-s", "127.0.0.1", "-p", str(PORT), "-d", str(names),
                    "-c", "200", "-q", "1000", "-l", "5").stdout
        sent, lost = (int(re.search(rf"Queries {what}:\s+(\d+)", output).group(1))
                      for what in ("sent", "lost"))
        rate = float(re.search(r"Queries per second:\s+([\d.]+)", output).group(1))
        report(f"200 clients for 5 s: {sent} queries, {lost} lost, {rate:.0f} per second")
        report(f"memory after that load: {umbra.rss_kib() / 1024:.1f} MiB")
        self.assertLess(lost / sent, 0.01)
        self.assertEqual(query("www.veiltest")["status"], "NOERROR")

    def test_large_block_list(self):
        (WORK / "large.txt").write_text("".join(f"d{i}.blocked.example\n" for i in range(100_000)))
        started = time.monotonic()
        umbra = Umbra(RECURSIVE + '[policy]\nfiltering = true\n[[policy.list]]\nname = "large"\n'
                      'path = "/work/large.txt"\naction = "block"\n')
        self.addCleanup(umbra.stop)
        report(f"100,000 block rules: started in {time.monotonic() - started:.1f} s, "
               f"{umbra.rss_kib() / 1024:.1f} MiB idle memory")
        self.assertEqual(query("d99999.blocked.example")["status"], "NXDOMAIN")


REPORT = []


def report(line):
    REPORT.append(line)


def main():
    if os.environ.get("VEIL_TEST_CONTAINER") != "1":
        sys.exit("This script changes network settings. Run scripts/integration-test.sh instead.")
    WORK.mkdir()
    setup_network()
    setup_zones()
    setup_certificates()
    start_nsd("10.53.0.1", [".", "veiltest.", "bogus.veiltest.", "insecure.veiltest."])
    start_nsd("10.53.0.3", ["corp.internal."])
    start_dot_upstream()
    wait_for(lambda: kdig_status("@10.53.0.1", "www.veiltest") == "NOERROR", "NSD")
    wait_for(lambda: kdig_status("@10.53.0.3", "corp.internal", "SOA") == "NOERROR", "NSD 2")
    wait_for(lambda: kdig_status("@10.53.0.4", "www.veiltest", "+tls") == "NOERROR", "upstream")
    program = unittest.main(argv=[sys.argv[0], "-v", *sys.argv[1:]], exit=False)
    if REPORT:
        print("\nMeasurements (this machine, not a guarantee):")
        for line in REPORT:
            print(f"  {line}")
    sys.exit(not program.result.wasSuccessful())


if __name__ == "__main__":
    main()
