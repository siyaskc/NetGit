import json
import tempfile
import unittest
from pathlib import Path

from core.compare import compare_reports, load_report
from core.export import build_payload, render_text, save_report
from core.models import ScanOptions, Status
from core.netutil import is_valid_target, parse_ping, parse_tracert, ps_quote
from core.runner import CmdResult, Runner
from core.scanner import Scanner
from core.watch import WatchMonitor
from engine import analyze
from tests.fakes import FakeRunner


def scan(fake):
    report = Scanner(runner=fake).scan()
    return report, analyze(report.results)


class Scenarios(unittest.TestCase):
    def test_healthy(self):
        report, analysis = scan(FakeRunner())
        problems = [(r.check_id, r.summary) for r in report.results
                    if r.status in (Status.FAIL, Status.WARN, Status.SKIP)]
        self.assertEqual(problems, [])
        self.assertEqual(analysis.verdict, "healthy")

    def test_cable_unplugged_suppresses_downstream_noise(self):
        fake = FakeRunner()
        fake.snapshot["adapters"][0].update(status="Disconnected", media_state="Disconnected")
        fake.snapshot.update(ip_addresses=[], routes=[])
        fake.dead_ping = {"8.8.8.8", "1.1.1.1"}
        fake.tcp, fake.system_dns = "unreachable", False
        _, analysis = scan(fake)
        self.assertEqual(analysis.primary.rule_id, "link_down")
        self.assertEqual(analysis.secondary, [])

    def test_apipa(self):
        fake = FakeRunner()
        fake.snapshot["ip_addresses"][0].update(address="169.254.8.9", prefix=16)
        fake.snapshot["routes"] = []
        fake.dead_ping = {"8.8.8.8", "1.1.1.1"}
        fake.tcp, fake.system_dns = "unreachable", False
        _, analysis = scan(fake)
        self.assertEqual(analysis.primary.rule_id, "dhcp_failure")
        self.assertEqual(analysis.secondary, [])

    def test_dns_misconfigured(self):
        fake = FakeRunner()
        fake.dead_dns = {"192.168.10.10", "192.168.10.11"}
        fake.system_dns = False
        _, analysis = scan(fake)
        self.assertEqual(analysis.primary.rule_id, "dns_failure")
        self.assertIn("reaches the gateway", analysis.summary)
        self.assertIn("misconfigured", analysis.summary)
        self.assertTrue(any("domain DNS" in s for s in analysis.steps))

    def test_primary_dns_only(self):
        fake = FakeRunner()
        fake.dead_dns = {"192.168.10.10"}
        _, analysis = scan(fake)
        self.assertEqual(analysis.verdict, "degraded")
        self.assertIn("primary DNS server", analysis.summary)

    def test_wan_outage(self):
        fake = FakeRunner()
        fake.dead_ping = {"8.8.8.8", "1.1.1.1"}
        fake.tcp, fake.system_dns = "timeout", False
        fake.dead_dns = {"1.1.1.1"}
        _, analysis = scan(fake)
        self.assertEqual(analysis.primary.rule_id, "upstream_down")
        self.assertNotIn("dns_failure", [d.rule_id for d in analysis.secondary])

    def test_icmp_blocked_is_not_an_outage(self):
        fake = FakeRunner()
        fake.dead_ping = {"8.8.8.8", "1.1.1.1", "192.168.10.1"}
        report, analysis = scan(fake)
        self.assertEqual(report.get("gateway").status, Status.INFO)
        self.assertEqual(report.get("internet").status, Status.WARN)
        self.assertNotEqual(analysis.verdict, "critical")

    def test_mtu_proxy_hosts_clock(self):
        fake = FakeRunner()
        fake.max_payload = 1464
        fake.hosts_text = "10.9.9.9 login.microsoft.com\n"
        fake.offset = 420.5
        report, analysis = scan(fake)
        self.assertEqual(report.get("mtu").facts["mtu"], 1492)
        self.assertEqual(report.get("hosts").status, Status.FAIL)
        self.assertEqual(report.get("ntp").status, Status.FAIL)
        found = [analysis.primary.rule_id] + [d.rule_id for d in analysis.secondary]
        for rule in ("hosts_override", "clock", "mtu"):
            self.assertIn(rule, found)

    def test_uptime_and_pending_reboot(self):
        fake = FakeRunner()
        fake.reboot.update(uptime_hours=24 * 40, file_renames=6)
        report, analysis = scan(fake)
        self.assertEqual(report.get("uptime").status, Status.WARN)
        self.assertEqual(analysis.primary.rule_id, "pending_reboot")
        self.assertEqual(analysis.primary.severity.name, "LOW")
        fake.reboot.update(uptime_hours=5, file_renames=9, windows_update=False)
        self.assertEqual(scan(fake)[0].get("uptime").status, Status.PASS)   # renames alone prove little
        fake.reboot.update(network_devices=["Intel I219-LM"], windows_update=True)
        report, analysis = scan(fake)
        self.assertEqual(report.get("uptime").status, Status.FAIL)
        self.assertIn("Intel I219-LM", analysis.summary)
        self.assertEqual(len(report.results), 23)

    def test_no_data_is_never_healthy(self):
        class Dead(Runner):
            platform = "Windows"

            def run(self, args, timeout=20, encoding=None):
                return CmdResult(-1, "", error="not available")

            def ps_json(self, script, timeout=30):
                raise RuntimeError("no PowerShell")

            def tcp_probe(self, *a, **k):
                return "unreachable"

            def read_text(self, path):
                raise OSError("missing")
        _, analysis = scan(Dead())
        self.assertEqual(analysis.verdict, "inconclusive")


class Reports(unittest.TestCase):
    def test_anonymized_export_leaks_nothing(self):
        fake = FakeRunner()
        fake.dead_dns = {"192.168.10.10"}
        fake.proxy = {"enabled": 1, "server": "http://bob:s3cret@proxy.corp.example.in:8080", "pac": ""}
        fake.events = [{"age_hours": 2, "time": "2026-12-03 10:00",
                        "message": "conflict for 192.168.10.57 with 00:11:22:33:44:55"}]
        report, analysis = scan(fake)
        payload = build_payload(report, analysis, anonymize=True)
        for text in (json.dumps(payload), render_text(payload)):
            low = text.lower()
            for secret in ("acc-pc-07", "anita", "example.in", "192.168.10.", "00-11-22", "00:11:22",
                           "aa-bb-cc", "3c-52-82", "s3cret"):
                self.assertNotIn(secret, low)
            self.assertIn("1.1.1.1", text)

    def test_save_and_compare(self):
        good, broken = FakeRunner(), FakeRunner()
        broken.snapshot["dns"][0]["servers"] = ["10.0.0.99"]
        broken.dead_dns, broken.system_dns = {"10.0.0.99"}, False
        with tempfile.TemporaryDirectory() as folder:
            paths = []
            for name, fake in (("a.json", good), ("b.json", broken)):
                report, analysis = scan(fake)
                paths.append(save_report(Path(folder) / name, report, analysis))
            diffs = compare_reports(*map(load_report, paths))
        self.assertTrue(any(d.item == "DNS servers" for d in diffs))


class Helpers(unittest.TestCase):
    def test_localized_ping(self):
        german = "Antwort von 10.0.0.1: Bytes=32 Zeit=14ms TTL=64\nAntwort von 10.0.0.1: Bytes=32 Zeit<1ms TTL=64"
        self.assertEqual(parse_ping(german, "x", 2).times, [14, 1])
        self.assertEqual(parse_ping("Reply from 10.0.0.5: Destination host unreachable.", "x", 1).times, [])

    def test_tracert(self):
        hops = parse_tracert("  1     2 ms     1 ms     1 ms  10.0.0.1\n  2     *        *        *     Timeout.")
        self.assertEqual([h["ip"] for h in hops], ["10.0.0.1", None])

    def test_injection_rejected(self):
        for bad in ("a;calc", "-n", "x y", "$(whoami)", "a'b", ""):
            self.assertFalse(is_valid_target(bad), bad)
        self.assertEqual(ps_quote("a'b"), "'a''b'")
        fake = FakeRunner()
        Scanner(runner=fake).scan(ScanOptions(ntp_server="x & calc", smb_host="a;b"))
        self.assertFalse(any("calc" in " ".join(c) for c in fake.commands))

    def test_watch(self):
        fake = FakeRunner()
        monitor = WatchMonitor(["192.168.10.1", "8.8.8.8"], runner=fake)
        monitor.poll_once()
        fake.dead_ping = {"8.8.8.8"}
        monitor.poll_once()
        monitor.poll_once()
        self.assertEqual(monitor.stats["8.8.8.8"].drops, 1)
        self.assertIn("WAN", monitor.verdict("192.168.10.1"))


if __name__ == "__main__":
    unittest.main()
