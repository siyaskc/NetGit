"""Tests for netdiscover peer discovery, hostname resolution, self-device highlighting, and anonymization."""
import unittest
from unittest import mock

from core import osinfo
from core.runner import CmdResult
from core.snapshot import Snapshot
from core.topology import (
    discover_peers,
    extract_topology,
    format_topology_text,
    parse_netdiscover_output,
    resolve_peer_hostnames,
)
from tests.fakes import FakeLinuxRunner, FakeRunner


NETDISCOVER_SAMPLE = """\
 Currently scanning: 192.168.10.0/24   |   Screen View: Unique Hosts

 2 Captured ARP Req/Rep packets, from 2 hosts.   Total size: 120
 _____________________________________________________________________________
   IP            At MAC Address     Count     Len  MAC Vendor / Hostname
 -----------------------------------------------------------------------------
 192.168.10.1    00:11:22:33:44:55      1      60  Cisco Systems, Inc
 192.168.10.22   aa:bb:cc:dd:ee:02      1      60  Intel Corporate
"""


class TopologyDiscoveryTests(unittest.TestCase):
    def test_parse_netdiscover_output_extracts_hosts_vendors_and_roles(self):
        peers = parse_netdiscover_output(NETDISCOVER_SAMPLE, gateway="192.168.10.1", self_ip="192.168.10.57")
        self.assertEqual(len(peers), 2)
        gw = next(p for p in peers if p["ip"] == "192.168.10.1")
        self.assertEqual(gw["role"], "Default gateway")
        self.assertIn("Cisco", gw["vendor"])
        self.assertEqual(gw["source"], "netdiscover")
        peer = next(p for p in peers if p["ip"] == "192.168.10.22")
        self.assertEqual(peer["role"], "Discovered peer")
        self.assertIn("Intel", peer["vendor"])

    def test_discover_peers_uses_linux_netdiscover_and_resolves_hostnames(self):
        runner = FakeLinuxRunner()
        snap = Snapshot.collect(runner)

        orig_run = runner.run

        def fake_run(argv, **kw):
            if argv and (argv[0] == "netdiscover" or str(argv[0]).endswith("netdiscover")):
                return CmdResult(0, NETDISCOVER_SAMPLE, "")
            return orig_run(argv, **kw)

        names = {
            "192.168.10.1": "core-gw.corp.example.in",
            "192.168.10.22": "lab-printer.corp.example.in",
        }
        runner.run = fake_run
        runner.reverse_name = lambda ip: names.get(ip, "")

        with mock.patch.object(osinfo, "IS_LINUX", True), \
             mock.patch("core.topology.linux_exe", return_value="/usr/sbin/netdiscover"):
            peers, source = discover_peers(runner, snap, use_netdiscover=True, resolve_names=True)

        self.assertIn("netdiscover", source)
        self.assertTrue(any(p.get("is_self") and p.get("ip") == snap.local_ip for p in peers))
        self.assertEqual(
            next(p["hostname"] for p in peers if p["ip"] == "192.168.10.22"),
            "lab-printer.corp.example.in",
        )

    def test_discover_peers_falls_back_cleanly_when_netdiscover_unavailable_or_unprivileged(self):
        runner = FakeLinuxRunner()
        snap = Snapshot.collect(runner)

        # Case 1: binary absent
        with mock.patch.object(osinfo, "IS_LINUX", True), \
             mock.patch("core.topology.linux_exe", return_value=None):
            peers, source = discover_peers(runner, snap, use_netdiscover=True, resolve_names=False)
        self.assertNotEqual(source, "netdiscover")
        self.assertTrue(any(p.get("is_self") for p in peers))

        # Case 2: netdiscover requires root / fails at runtime
        orig_run = runner.run

        def fail_nd(argv, **kw):
            if argv and (argv[0] == "netdiscover" or str(argv[0]).endswith("netdiscover")):
                return CmdResult(1, "", "Operation not permitted")
            return orig_run(argv, **kw)

        runner.run = fail_nd
        with mock.patch.object(osinfo, "IS_LINUX", True), \
             mock.patch("core.topology.linux_exe", return_value="/usr/sbin/netdiscover"):
            peers2, source2 = discover_peers(runner, snap, use_netdiscover=True, resolve_names=False)
        self.assertNotEqual(source2, "netdiscover")
        self.assertTrue(any(p.get("is_self") for p in peers2))

    def test_resolve_peer_hostnames_prefers_namer_and_hosts_map(self):
        resolved = resolve_peer_hostnames(
            ["192.168.10.1", "192.168.10.22"],
            namer=lambda ip: "router.local" if ip == "192.168.10.1" else "",
            hosts_map={"192.168.10.22": "printer.local"},
            timeout=1.0,
        )
        self.assertEqual(resolved["192.168.10.1"], "router.local")
        self.assertEqual(resolved["192.168.10.22"], "printer.local")

    def test_extract_topology_marks_self_device_and_masks_peer_hostnames(self):
        runner = FakeRunner()
        snap = Snapshot.collect(runner)
        self_host = snap.computer["hostname"]
        peers = [
            {
                "ip": snap.local_ip,
                "mac": "11-22-33-44-55-66",
                "hostname": self_host,
                "role": "This Device",
                "vendor": "Workstation",
                "is_self": True,
                "source": "netdiscover",
            },
            {
                "ip": "192.168.10.22",
                "mac": "aa-bb-cc-dd-ee-02",
                "hostname": "secret-nas.corp.example.in",
                "role": "LAN Peer",
                "vendor": "Synology",
                "is_self": False,
                "source": "netdiscover",
            },
        ]
        topo = extract_topology(
            report=None,
            snapshot=snap,
            discovered_peers=peers,
            discovery_source="netdiscover",
        )
        self.assertEqual(topo.discovery_source, "netdiscover")
        self.assertTrue(any(n.is_self and n.ip == snap.local_ip for n in topo.neighbors))
        self.assertTrue(any(n.hostname == "secret-nas.corp.example.in" for n in topo.neighbors))

        masked_topo = extract_topology(
            report=None,
            snapshot=snap,
            anonymize=True,
            discovered_peers=peers,
            discovery_source="netdiscover",
        )
        masked = format_topology_text(masked_topo)
        self.assertNotIn("secret-nas.corp.example.in", masked)
        self.assertNotIn(self_host, masked)
        self.assertNotIn("192.168.10.22", masked)

        plain = format_topology_text(topo)
        self.assertIn("secret-nas.corp.example.in", plain)
        self.assertIn(self_host, plain)
        self.assertIn("[THIS DEVICE]", plain)


if __name__ == "__main__":
    unittest.main()
