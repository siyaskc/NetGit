import tempfile
import threading
import unittest
from datetime import datetime
from unittest import mock
from pathlib import Path

from core.models import Status
from engine import wireshark_tool as ws
from tests import pcap

PC, DNS = "192.168.10.57", "192.168.10.10"
TOOLS = ws.Tools("tshark", "dumpcap")


def packet(**values):
    row = dict.fromkeys(ws.FIELDS, "")
    row.update({k.replace("__", "."): str(v) for k, v in values.items()})
    return row


def by_title(insights):
    return {i.title: i for i in insights}


class Analysis(unittest.TestCase):
    def test_empty_capture_proves_nothing(self):
        for key in ws.FILTERS:
            (only,) = ws.analyze_packets([], key)
            self.assertEqual(only.status, Status.INFO)

    def test_few_tcp_packets_are_not_judged(self):
        rows = [packet(tcp__stream=0, tcp__analysis__retransmission=1)] * 5
        self.assertEqual(ws.tcp_insights(rows)[0].status, Status.INFO)


class Plumbing(unittest.TestCase):
    def test_interfaces(self):
        text = ("1. \\Device\\NPF_{1111-AAAA} (Ethernet)\n2. \\Device\\NPF_Loopback (Adapter for loopback)\n"
                "3. \\\\.\\USBPcap1 (USBPcap1)\n4. etwdump (Event Tracing)\n")
        self.assertEqual([i.name for i in ws.parse_interfaces(text)], ["Ethernet", "Adapter for loopback"])

    def test_capture_command(self):
        job = ws.Capture(TOOLS, "eth0", ws.FILTERS["dns"], 10, Path("x.pcap"))
        for part in ("-p", "duration:10", "-P", "port 53"):
            self.assertIn(part, job.command)
        with self.assertRaises(ValueError):
            ws.Capture(TOOLS, "-w/etc/x", ws.FILTERS["dns"], 10, Path("x.pcap"))

    def test_cancel_and_failure(self):
        class Process:
            def __init__(self, code=None):
                self.returncode, self.killed = code, False

            def poll(self):
                return -9 if self.killed else self.returncode

            def kill(self):
                self.killed = True

        process = Process()
        job = ws.Capture(TOOLS, "eth0", ws.FILTERS["all"], 30, Path("nope.pcap"), popen=lambda *a, **k: process)
        threading.Timer(0.3, job.cancel).start()
        self.assertEqual(job.run(), "")
        self.assertTrue(job.cancelled and process.killed)
        failed = ws.Capture(TOOLS, "eth0", ws.FILTERS["all"], 10, Path("nope.pcap"),
                            popen=lambda *a, **k: Process(1))
        self.assertIn("Capture failed", failed.run())

    def test_rotation_and_missing_tools(self):
        with tempfile.TemporaryDirectory() as folder:
            with mock.patch.object(ws, "datetime") as clock:   # a clock that never advances
                clock.now.return_value = datetime(2026, 1, 1)
                for _ in range(14):
                    ws.new_capture_path("all", Path(folder)).write_bytes(b"x")
            self.assertEqual(len(list(Path(folder).glob("*.pcap"))), ws.KEEP_CAPTURES)
        self.assertIsNone(ws.find_tools([]))


@unittest.skipUnless(ws.find_tools(), "tshark is not installed")
class RealTshark(unittest.TestCase):
    """Synthetic captures decoded by the installed tshark, so field names are verified."""

    def run_capture(self, frames, key):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "t.pcap"
            pcap.write(path, frames)
            packets = ws.decode(ws.find_tools(), path)
        self.assertEqual(len(packets), len(frames))
        return by_title(ws.analyze_packets(packets, key))

    def test_dns(self):
        found = self.run_capture([
            (0.0, pcap.udp(PC, DNS, 5001, 53, pcap.dns(1, "ok.example.com"))),
            (0.1, pcap.udp(DNS, PC, 53, 5001, pcap.dns(1, "ok.example.com", True))),
            (0.2, pcap.udp(PC, DNS, 5002, 53, pcap.dns(2, "bad.example.com"))),
            (0.3, pcap.udp(DNS, PC, 53, 5002, pcap.dns(2, "bad.example.com", True, 2))),
            (0.4, pcap.udp(PC, DNS, 5003, 53, pcap.dns(3, "lost.example.com"))),
            (5.0, pcap.udp(PC, DNS, 5004, 53, pcap.dns(4, "late.example.com")))], "dns")
        self.assertIn("1 of 4", found["Unanswered DNS queries"].summary)
        self.assertEqual(found["DNS: server failure"].status, Status.WARN)

    def test_dns_clean(self):
        found = self.run_capture([
            (0.0, pcap.udp(PC, DNS, 5001, 53, pcap.dns(1, "ok.example.com"))),
            (0.1, pcap.udp(DNS, PC, 53, 5001, pcap.dns(1, "ok.example.com", True)))], "dns")
        self.assertEqual(found["DNS"].status, Status.PASS)

    def test_dhcp(self):
        discover = pcap.udp("0.0.0.0", "255.255.255.255", 68, 67, pcap.dhcp(1), dmac=pcap.BROADCAST)
        found = self.run_capture([(0, discover), (3, discover)], "dhcp")
        self.assertEqual(found["No DHCP offer"].status, Status.FAIL)

        def offer(server):
            return pcap.udp(server, "255.255.255.255", 67, 68, pcap.dhcp(2, server), dmac=pcap.BROADCAST)
        found = self.run_capture([(0, discover), (0.1, offer("192.168.10.1")), (0.2, offer("192.168.10.200"))],
                                 "dhcp")
        self.assertIn("192.168.10.200", found["Multiple DHCP servers"].summary)

    def test_arp_conflict(self):
        found = self.run_capture([
            (0, pcap.arp(2, "aa:bb:cc:00:00:01", "192.168.10.1", PC)),
            (1, pcap.arp(2, "de:ad:be:ef:00:02", "192.168.10.1", PC))], "arp")
        self.assertEqual(found["One IP claimed by several devices"].status, Status.FAIL)

    def test_tcp_retransmissions(self):
        frames = [(n * 0.01, pcap.tcp(1 + n * 100, ident=n + 1)) for n in range(150)]
        frames += [(2 + n * 0.5, pcap.tcp(1 + n * 100, ident=500 + n)) for n in range(20)]
        found = self.run_capture(frames, "tcp")
        self.assertEqual(found["TCP retransmissions"].status, Status.FAIL)

    def test_all_traffic(self):
        found = self.run_capture([(0, pcap.tcp(1)), (0.1, pcap.udp(PC, DNS, 5001, 53, pcap.dns(1, "a.com")))], "all")
        self.assertIn("Traffic overview", found)


if __name__ == "__main__":
    unittest.main()
