"""Stage 4 security hardening: scanners, audits, Nmap/TShark wrappers, config store and exports."""
import json
import os
import stat
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from core import connectors as c
from core.export import build_payload, save_report
from core.models import CheckResult, Layer, Status
from core.redact import ReportAnonymizer
from core.scanner import Scanner
from engine import analyze, builtin_scanner as scanner, http_dns_audit as web, nmap_tool as nmap
from engine import tls_audit, wireshark_tool as wireshark
from tests.fakes import FakeProtector, FakeRunner
from tests.test_nmap import XML

FILTER = next(iter(wireshark.FILTERS.values()))


class SweepTargets(unittest.TestCase):
    def test_only_rfc1918_and_link_local(self):
        for ok in ("192.168.1.0/24", "10.1.2.3", "172.16.0.0/22", "172.31.255.254", "169.254.1.1"):
            self.assertTrue(scanner.parse_sweep_targets(ok), ok)
        for bad in ("0.0.0.0/24", "127.0.0.1", "127.0.0.0/24", "192.0.2.0/24", "198.18.0.0/24", "240.0.0.0/24",
                    "100.64.0.0/24", "8.8.8.8", "172.32.0.0/24", "192.168.0.0/15", "224.0.0.1", "255.255.255.255",
                    "192.168.1.0/24 8.8.8.8"):
            with self.assertRaises(scanner.TargetError, msg=bad):
                scanner.parse_sweep_targets(bad)

    def test_size_limits(self):
        with self.assertRaises(scanner.TargetError):
            scanner.parse_sweep_targets("10.0.0.0/21")
        self.assertEqual(len(scanner.parse_sweep_targets("10.0.0.0/22")), 1022)


class SweepBounds(unittest.TestCase):
    def test_workers_and_ports_are_clamped(self):
        sweep = scanner.Sweep(["10.0.0.1"], workers=10 ** 6, ports=(80, 80, 0, 70000, -1, "x", 443))
        self.assertEqual(sweep.workers, scanner.MAX_WORKERS)
        self.assertEqual(sweep.ports, (80, 443))
        self.assertEqual(scanner.Sweep([], workers=0).workers, 1)

    def test_a_failing_probe_does_not_abort_the_sweep(self):
        def probe(ip, port):
            if ip.endswith(".1"):
                raise RuntimeError("boom")
            return "open"
        outcome = scanner.Sweep(["10.0.0.1", "10.0.0.2"], ports=(80,), probe=probe, namer=lambda ip: "").run()
        self.assertEqual([h.ip for h in outcome.hosts], ["10.0.0.2"])

    def test_name_lookups_use_a_small_pool_and_one_deadline(self):
        active, peak, lock = 0, 0, threading.Lock()

        def namer(ip):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.02)
            with lock:
                active -= 1
            return f"host-{ip}"
        targets = [f"10.0.{i // 250}.{i % 250 + 1}" for i in range(200)]
        sweep = scanner.Sweep(targets, ports=(80,), probe=lambda ip, port: "open", namer=namer, name_timeout=10)
        outcome = sweep.run()
        self.assertEqual(len(outcome.hosts), 200)
        self.assertLessEqual(peak, scanner.NAME_WORKERS)
        self.assertTrue(all(h.name for h in outcome.hosts))

    def test_slow_names_cannot_hold_the_sweep_past_the_deadline(self):
        sweep = scanner.Sweep(["10.0.0.1", "10.0.0.2"], ports=(80,), probe=lambda ip, port: "open",
                              namer=lambda ip: time.sleep(5) or "late", name_timeout=0.3)
        started = time.monotonic()
        sweep.run()
        self.assertLess(time.monotonic() - started, 2)

    def test_a_failing_namer_leaves_the_host_unnamed(self):
        def namer(ip):
            raise OSError("no resolver")
        outcome = scanner.Sweep(["10.0.0.1"], ports=(80,), probe=lambda ip, port: "open", namer=namer).run()
        self.assertEqual(outcome.hosts[0].name, "")


class TlsTargets(unittest.TestCase):
    def test_unicode_digits_are_not_ports(self):
        for bad in ("example.com:\u00b2", "example.com:\u0663\u0664\u0663", "example.com:0", "example.com:65536",
                    "example.com:-1", "-oX:80", "bad_host!"):
            with self.assertRaises(ValueError, msg=bad):
                tls_audit.parse_tls_targets(bad)

    def test_duplicates_collapse(self):
        self.assertEqual(tls_audit.parse_tls_targets("a.example:443 a.example a.example:8443"),
                         [("a.example", 443), ("a.example", 8443)])

    def test_odd_names_are_skipped_not_fatal(self):
        def shaker(host, port):
            raise UnicodeError("label too long")
        results = tls_audit.audit([("a.example", 443)], public=(), shaker=shaker)
        self.assertEqual(results[1].status, Status.SKIP)


class Redirects(unittest.TestCase):
    CURRENT = "https://site.example/"

    def test_only_public_https_redirects_are_followed(self):
        follow = lambda target: web.safe_redirect(self.CURRENT, target)          # noqa: E731
        self.assertEqual(follow("/login"), "https://site.example/login")
        self.assertEqual(follow("https://www.site.example/"), "https://www.site.example/")
        self.assertEqual(follow("https://8.8.8.8/"), "https://8.8.8.8/")
        for bad in ("", "http://site.example/", "file:///etc/passwd", "ftp://x.example/", "javascript:alert(1)",
                    "https://127.0.0.1/", "https://[::1]/", "https://10.0.0.5/admin", "https://192.168.1.1/",
                    "https://169.254.169.254/latest/meta-data", "https://localhost/", "https://printer.local/",
                    "https://u:p@other.example/", "https://other.example:8443/", "https://[bad/"):
            self.assertEqual(follow(bad), "", bad)

    def test_staying_on_an_internal_site_is_allowed(self):
        self.assertEqual(web.safe_redirect("https://intranet.corp.lan/", "https://intranet.corp.lan/home"),
                         "https://intranet.corp.lan/home")

    def test_headers_audit_does_not_follow_a_redirect_into_the_lan(self):
        seen = []

        def get(url, timeout=8):
            seen.append(url)
            return 302, {"location": "https://192.168.1.1/admin"}, b""
        web.security_headers("site.example", get)
        self.assertNotIn("https://192.168.1.1/admin", seen)

    def test_fetch_refuses_other_schemes(self):
        for url in ("file:///etc/passwd", "ftp://example.com/x", "gopher://example.com"):
            with self.assertRaises(OSError):
                web.fetch(url)


class NmapOutput(unittest.TestCase):
    def test_real_nmap_doctype_is_accepted(self):
        self.assertIn("<!DOCTYPE nmaprun>", XML)
        self.assertEqual(len(nmap.parse_xml(XML)), 1)

    def test_entities_and_foreign_doctypes_are_rejected(self):
        bomb = XML.replace("<!DOCTYPE nmaprun>", '<!DOCTYPE nmaprun [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]>')
        evil = XML.replace("<!DOCTYPE nmaprun>", '<!DOCTYPE nmaprun SYSTEM "file:///etc/passwd">')
        for text in (bomb, evil):
            with self.assertRaises(ValueError):
                nmap.parse_xml(text)

    def test_runaway_output_is_refused(self):
        with self.assertRaises(ValueError):
            nmap.parse_xml(XML + " " * nmap.MAX_XML_BYTES)

    def test_options_are_never_targets(self):
        for bad in ("-iL /etc/passwd", "--script=x", "-oN", "10.0.0.1 -sU", "$(id)", "a;b", "10.0.0.0/8"):
            with self.assertRaises(ValueError, msg=bad):
                nmap.parse_targets(bad)

    def test_csv_is_anonymized_by_default(self):
        (host,) = nmap.parse_xml(XML)
        masked, raw = nmap.to_csv([host]), nmap.to_csv([host], anonymize=False)
        for secret in (host.address, host.mac, host.hostname):
            self.assertIn(secret, raw)
            self.assertNotIn(secret, masked)
        self.assertIn("<PRIVATE-IP-1>", masked)
        self.assertIn("'=cmd|calc", masked)            # spreadsheet formula guard still applies


class Captures(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_capture_folder_must_be_private_and_ours(self):
        with tempfile.TemporaryDirectory() as base:
            folder = Path(base) / "captures"
            folder.mkdir(mode=0o755)
            wireshark.new_capture_path("dns", folder)
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)      # an open folder is tightened
            link = Path(base) / "link"
            link.symlink_to(folder)
            with self.assertRaises(OSError):
                wireshark.new_capture_path("dns", link)                       # a symlink is refused
            with mock.patch("os.geteuid", return_value=os.geteuid() + 1):
                with self.assertRaises(OSError):
                    wireshark.new_capture_path("dns", folder)                 # someone else's folder is refused

    def test_tshark_path_is_absolute(self):
        tools = wireshark.Tools("dumpcap", "tshark")
        command = wireshark.decode_command(tools, Path("-rf") if False else Path("relative.pcap"))
        self.assertTrue(os.path.isabs(command[command.index("-r") + 1]))

    def test_failed_and_cancelled_captures_leave_no_file(self):
        class Process:
            returncode = 1
            def poll(self):
                return 1
            def kill(self):
                pass
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "netgit-x.pcap"

            def popen(command, **kwargs):
                path.write_bytes(b"partial")         # dumpcap wrote something, then failed
                return Process()
            job = wireshark.Capture(wireshark.Tools("dumpcap", "tshark"), "eth0", FILTER, 5, path,
                                    popen=popen)
            self.assertIn("failed", job.run())
            self.assertFalse(path.exists())

    def test_failed_start_closes_the_log(self):
        def popen(*args, **kwargs):
            raise OSError("no such program")
        with tempfile.TemporaryDirectory() as folder:
            job = wireshark.Capture(wireshark.Tools("dumpcap", "tshark"), "eth0", FILTER, 5,
                                    Path(folder) / "x.pcap", popen=popen)
            self.assertIn("Could not start", job.run())


class ConfigStore(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "NetGit" / "config.json"
        self.path.parent.mkdir()

    def tearDown(self):
        self.folder.cleanup()

    def write(self, settings, secrets=None):
        self.path.write_text(json.dumps({"version": 1, "secrets": secrets or {}, "settings": settings}))

    def test_hand_edited_strings_never_become_consent_flags(self):
        self.write({"ai_cloud": "false", "ai_notice_ack": "no", "alert_auto": 1, "sync_auto": "0",
                    "sync_anonymize": "False", "update_check": None, "ai_model": 5, "supabase_url": ["x"]})
        store = c.ConfigStore(self.path, FakeProtector())
        self.assertIs(store.setting("ai_cloud"), False)
        self.assertIs(store.setting("ai_notice_ack"), False)
        self.assertIs(store.setting("alert_auto"), False)          # int is not bool
        self.assertIs(store.setting("sync_auto"), False)
        self.assertIs(store.setting("sync_anonymize"), True)       # defaults survive a bad value
        self.assertIs(store.setting("update_check"), True)
        self.assertEqual(store.setting("ai_model"), c.DEFAULTS["ai_model"])
        self.assertEqual(store.setting("supabase_url"), "")

    def test_well_typed_values_load(self):
        self.write({"ai_cloud": True, "sync_anonymize": False, "ai_model": "gemini-x"})
        store = c.ConfigStore(self.path, FakeProtector())
        self.assertEqual((store.setting("ai_cloud"), store.setting("sync_anonymize"), store.setting("ai_model")),
                         (True, False, "gemini-x"))

    def test_non_string_secrets_and_unknown_keys_are_dropped(self):
        self.write({}, {"abuseipdb_key": 123, "evil": "x", "webhook_url": ["x"]})
        store = c.ConfigStore(self.path, FakeProtector())
        self.assertFalse(store.has("abuseipdb_key") or store.has("evil") or store.has("webhook_url"))

    def test_oversized_and_corrupt_files_start_empty(self):
        self.path.write_text(" " * (c.MAX_CONFIG_BYTES + 1))
        store = c.ConfigStore(self.path, FakeProtector())
        self.assertTrue(store.warning)
        self.assertEqual(store.setting("update_check"), True)
        self.path.write_text("[1, 2]")
        self.assertTrue(c.ConfigStore(self.path, FakeProtector()).warning)

    def test_updates_are_type_checked(self):
        store = c.ConfigStore(self.path, FakeProtector())
        for name, value in (("ai_cloud", "yes"), ("ai_cloud", 1), ("update_check", None), ("ai_model", True)):
            with self.assertRaises(c.ConnectorError, msg=(name, value)):
                store.update(settings={name: value})
        store.update(settings={"ai_cloud": True})
        self.assertIs(store.setting("ai_cloud"), True)

    def test_a_failed_save_leaves_no_temp_file_and_no_change(self):
        store = c.ConfigStore(self.path, FakeProtector())
        store.update(settings={"alert_auto": True})
        before = self.path.read_text()
        with mock.patch("os.replace", side_effect=OSError(13, "denied")):
            with self.assertRaises(c.ConnectorError):
                store.update({"abuseipdb_key": "a1" * 16}, {"alert_auto": False})
        self.assertEqual(list(self.path.parent.glob("*.tmp")), [])
        self.assertEqual(self.path.read_text(), before)
        self.assertIs(store.setting("alert_auto"), True)
        self.assertFalse(store.has("abuseipdb_key"))

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_file_is_private(self):
        store = c.ConfigStore(self.path, FakeProtector())
        store.update({"abuseipdb_key": "a1" * 16})
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)


class Exports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fake = FakeRunner()
        cls.report = Scanner(fake).scan()
        cls.analysis = analyze(cls.report.results)
        cls.report.results.append(CheckResult(
            Status.INFO, "Leak test", check_id="leaky", title="Leak", layer=Layer.SEC.value,
            details=["token sk-abcdefghijklmnopqrstuvwxyz123456 and AIzaSyA1234567890abcdefghijklmno",
                     "Authorization: Bearer abcdef1234567890", "mail admin@corp.example", "C:\\Users\\jdoe\\AppData",
                     "/home/jdoe/.config/NetGit", "https://hooks.slack.com/services/T000/B000/XXXXXXXX",
                     "password=hunter2hunter2", "resolver 8.8.8.8 and server 10.20.30.40"]))

    def test_exports_are_anonymized_unless_asked_otherwise(self):
        self.assertTrue(build_payload(self.report, self.analysis)["anonymized"])
        self.assertFalse(build_payload(self.report, self.analysis, anonymize=False)["anonymized"])
        with tempfile.TemporaryDirectory() as folder:
            path = save_report(Path(folder) / "r.json", self.report, self.analysis)
            self.assertTrue(json.loads(path.read_text())["anonymized"])

    def test_secrets_tokens_mail_and_paths_are_masked_in_every_text_format(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in ("r.json", "r.txt", "r.html"):
                text = save_report(Path(folder) / name, self.report, self.analysis).read_text(encoding="utf-8")
                for secret in ("sk-abcdefghijklmnopqrstuvwxyz123456", "AIzaSyA1234567890abcdefghijklmno",
                               "abcdef1234567890", "admin@corp.example", "jdoe", "XXXXXXXX", "hunter2hunter2",
                               "10.20.30.40"):
                    self.assertNotIn(secret, text, (name, secret))
                self.assertIn("8.8.8.8", text, name)          # well-known public DNS stays readable
                self.assertIn("PRIVATE-IP-", text, name)

    def test_the_report_anonymizer_keeps_public_dns_and_masks_secrets(self):
        mask = ReportAnonymizer().text
        self.assertEqual(mask("dns 1.1.1.1 / 8.8.8.8 / 127.0.0.1"), "dns 1.1.1.1 / 8.8.8.8 / 127.0.0.1")
        self.assertNotIn("203.0.113.9", mask("peer 203.0.113.9"))
        self.assertNotIn("alice", mask("/home/alice/x and C:\\Users\\alice\\x"))

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_raw_reports_are_owner_only(self):
        with tempfile.TemporaryDirectory() as folder:
            raw = save_report(Path(folder) / "raw.json", self.report, self.analysis, anonymize=False)
            self.assertEqual(stat.S_IMODE(raw.stat().st_mode), 0o600)
            existing = Path(folder) / "old.txt"
            existing.write_text("old")
            existing.chmod(0o644)
            save_report(existing, self.report, self.analysis, anonymize=False)
            self.assertEqual(stat.S_IMODE(existing.stat().st_mode), 0o600)
            shared = save_report(Path(folder) / "anon.json", self.report, self.analysis, anonymize=True)
            self.assertTrue(stat.S_IMODE(shared.stat().st_mode) & 0o044)       # anonymized: normal permissions


if __name__ == "__main__":
    unittest.main()
