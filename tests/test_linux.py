import json
import sys
import unittest

from core import linux_net, netutil, osinfo
from core.checks import ALL_CHECKS
from core.checks import linux as lx
from core.models import Status
from core.runner import Runner, linux_exe, trusted_dir
from core.scanner import Scanner
from core.snapshot import Snapshot
from engine import analyze
from tests.fakes import FakeLinuxRunner


def scan(fake):
    report = Scanner(runner=fake).scan()
    return report, analyze(report.results)


class OsInfo(unittest.TestCase):
    def test_config_dirs(self):
        self.assertEqual(str(osinfo.config_dir("Windows", {"APPDATA": r"C:\Users\a\AppData\Roaming"}, "/h")).replace("\\", "/"),
                         "C:/Users/a/AppData/Roaming/NetGit")
        self.assertEqual(osinfo.config_dir("Linux", {}, "/home/a").as_posix(), "/home/a/.config/NetGit")
        # a relative XDG path is ignored: it could point anywhere
        self.assertEqual(osinfo.config_dir("Linux", {"XDG_CONFIG_HOME": "rel"}, "/home/a").as_posix(),
                         "/home/a/.config/NetGit")
        if osinfo.IS_LINUX:
            self.assertEqual(osinfo.config_dir("Linux", {"XDG_CONFIG_HOME": "/x/cfg"}, "/home/a").as_posix(),
                             "/x/cfg/NetGit")

    def test_badges_and_release_parse(self):
        self.assertEqual(osinfo.elevation_words("Linux"), ("ROOT", "NOT ROOT"))
        self.assertEqual(osinfo.elevation_words("Windows"), ("ADMIN", "NOT ADMIN"))
        self.assertEqual(osinfo.parse_os_release('NAME="Kali"\nPRETTY_NAME="Kali GNU/Linux Rolling"'),
                         "Kali GNU/Linux Rolling")
        self.assertIn("not supported", osinfo.unsupported_message("Darwin"))


class Parsers(unittest.TestCase):
    def test_linux_ping(self):
        out = "64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=14.2 ms\n64 bytes from 8.8.8.8: icmp_seq=2 ttl=117 time=0.5 ms\n"
        stats = netutil.parse_ping_linux(out, "8.8.8.8", 4)
        self.assertEqual(stats.times, [14.2, 0.5])
        self.assertEqual(stats.loss_pct, 50)

    def test_linux_ping_args_are_argv(self):
        args = netutil.linux_ping_args("8.8.8.8", 4, 1000, 1472, True)
        self.assertEqual(args[:2], ["ping", "-4"])
        self.assertIn("-M", args)
        self.assertEqual(args[-1], "8.8.8.8")

    def test_traceroute_and_tracepath(self):
        hops = netutil.parse_traceroute("traceroute to x\n 1  192.168.1.1  0.512 ms\n 2  * \n 3  10.0.0.1  9.0 ms\n")
        self.assertEqual([(h["hop"], h["ip"]) for h in hops], [(1, "192.168.1.1"), (2, None), (3, "10.0.0.1")])
        hops = netutil.parse_traceroute(" 1?: [LOCALHOST]   pmtu 1500\n 1:  192.168.1.1  0.5ms\n 2:  no reply\n"
                                        "     Resume: pmtu 1500\n")
        self.assertEqual([(h["hop"], h["ip"]) for h in hops], [(1, "192.168.1.1"), (2, None)])

    def test_resolv_and_wireless(self):
        self.assertEqual(linux_net.parse_resolv_conf("# c\nnameserver 1.1.1.1\nnameserver 1.1.1.1\nsearch x\n"),
                         ["1.1.1.1"])
        self.assertEqual(linux_net.parse_wireless_names("h\nh\n wlan0: 0000 70. -40. -256 0\n"), {"wlan0"})

    def test_wifi_parsers(self):
        info = lx.parse_nmcli_wifi("no:other:1:20:2412 MHz\n*:Office\\:5G:36:72:5180 MHz\n")
        self.assertEqual((info["ssid"], info["signal"], info["band"]), ("Office:5G", 72, "5 GHz"))
        info = lx.parse_iw_link("SSID: Home\n\tfreq: 2437\n\tsignal: -60 dBm\n")
        self.assertEqual((info["signal"], info["band"]), (80, "2.4 GHz"))

    def test_proxy_env(self):
        self.assertEqual(lx.proxy_from_env({"https_proxy": "http://p:3128"}), ("http://p:3128", "https_proxy"))
        self.assertEqual(lx.proxy_from_env({}), ("", ""))


class Snapshots(unittest.TestCase):
    def test_collection_shape(self):
        snap = Snapshot.collect(FakeLinuxRunner())
        self.assertEqual(snap.errors, [])
        adapter = snap.active_adapter
        self.assertEqual(adapter["name"], "eth0")
        self.assertEqual(snap.local_ip, "192.168.10.57")
        self.assertEqual(snap.gateway, "192.168.10.1")
        self.assertEqual(snap.local_subnet, "192.168.10.0/24")
        self.assertEqual(snap.dns_servers, ["192.168.10.10", "192.168.10.11"])
        self.assertEqual(snap.interface(adapter["index"])["dhcp"], "Enabled")
        self.assertTrue(adapter["physical"])
        self.assertEqual(snap.computer["os"], "Kali GNU/Linux Rolling")

    def test_virtual_and_systemd_stub(self):
        fake = FakeLinuxRunner()
        fake.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\n"
        fake.files["/run/systemd/resolve/resolv.conf"] = "nameserver 9.9.9.9\n"
        snap = Snapshot.collect(fake)
        self.assertEqual(snap.dns_servers, ["9.9.9.9"])
        docker = next(a for a in snap.adapters if a["name"] == "docker0")
        self.assertTrue(docker["virtual"])

    def test_ip_missing_is_reported_not_raised(self):
        class NoIp(FakeLinuxRunner):
            def run(self, args, timeout=20, encoding=None):
                from core.runner import CmdResult
                return CmdResult(-1, "", error="ip is not installed")
        snap = Snapshot.collect(NoIp())
        self.assertFalse(snap.available)
        self.assertIn("ip is not installed", snap.errors[0])


class FullScan(unittest.TestCase):
    def test_healthy_linux_machine(self):
        report, analysis = scan(FakeLinuxRunner())
        self.assertEqual(len(report.results), 23)
        problems = [(r.check_id, r.status.value, r.summary) for r in report.results
                    if r.status in (Status.FAIL, Status.WARN, Status.SKIP)]
        self.assertEqual(problems, [])
        self.assertEqual(analysis.verdict, "healthy")

    def test_no_windows_commands_on_linux(self):
        fake = FakeLinuxRunner()
        scan(fake)
        used = {c[0] for c in fake.commands}
        self.assertFalse({"ping.exe", "tracert.exe", "powershell.exe", "netsh.exe", "w32tm.exe"} & used)

    def test_linux_titles_and_commands(self):
        report, _ = scan(FakeLinuxRunner())
        titles = {r.check_id: r.title for r in report.results}
        self.assertEqual(titles["firewall"], "Host Firewall")
        self.assertEqual(titles["hosts"], "hosts File")
        for r in report.results:
            for word in ("Get-", "ipconfig", "netsh", "tracert", "ms-settings", ".msc"):
                self.assertNotIn(word, r.fix_command, r.check_id)

    def test_apipa_on_linux(self):
        fake = FakeLinuxRunner()
        fake.addr[1]["addr_info"][0].update(local="169.254.3.4", prefixlen=16)
        fake.routes = []
        report, analysis = scan(fake)
        apipa = next(r for r in report.results if r.check_id == "apipa")
        self.assertEqual(apipa.status, Status.FAIL)
        self.assertIn("dhclient", apipa.fix_command + "nmcli")
        self.assertNotIn("ipconfig", apipa.fix_command)

    def test_cable_unplugged(self):
        fake = FakeLinuxRunner()
        fake.addr[1]["flags"] = ["BROADCAST", "MULTICAST", "UP"]
        fake.addr[1]["operstate"] = "DOWN"
        fake.files["/sys/class/net/eth0/carrier"] = "0\n"
        report, _ = scan(fake)
        adapter = next(r for r in report.results if r.check_id == "adapter")
        self.assertEqual(adapter.status, Status.FAIL)

    def test_dns_split(self):
        fake = FakeLinuxRunner()
        fake.dead_dns = {"192.168.10.10", "192.168.10.11"}
        report, _ = scan(fake)
        dns = next(r for r in report.results if r.check_id == "dns")
        self.assertEqual(dns.status, Status.WARN)

    def test_hosts_override_and_boilerplate(self):
        fake = FakeLinuxRunner()
        report, _ = scan(fake)
        self.assertEqual(next(r for r in report.results if r.check_id == "hosts").status, Status.PASS)
        fake.files["/etc/hosts"] += "10.0.0.5 www.google.com\n"
        report, _ = scan(fake)
        self.assertEqual(next(r for r in report.results if r.check_id == "hosts").status, Status.FAIL)

    def test_reboot_required_and_firewall_off(self):
        fake = FakeLinuxRunner()
        fake.files["/var/run/reboot-required"] = ""
        fake.active_units = {"NetworkManager"}
        report, _ = scan(fake)
        self.assertEqual(next(r for r in report.results if r.check_id == "uptime").status, Status.WARN)
        self.assertEqual(next(r for r in report.results if r.check_id == "firewall").status, Status.INFO)

    def test_unreadable_journal_is_not_reported_as_clean(self):
        from core.runner import CmdResult

        class NoJournal(FakeLinuxRunner):
            def run(self, args, timeout=20, encoding=None):
                if args[0] == "journalctl":
                    return CmdResult(1, "", "No journal files were opened due to insufficient permissions.")
                return super().run(args, timeout, encoding)
        report, _ = scan(NoJournal())
        self.assertEqual(next(r for r in report.results if r.check_id == "ip_conflict").status, Status.INFO)

    def test_proxy_from_environment(self):
        fake = FakeLinuxRunner()
        fake.env["https_proxy"] = "http://proxy.corp:3128"
        fake.tcp = "open"
        report, _ = scan(fake)
        self.assertEqual(next(r for r in report.results if r.check_id == "proxy").status, Status.WARN)

    def test_ping_denied_is_a_skip_not_an_outage(self):
        class Denied(FakeLinuxRunner):
            def run(self, args, timeout=20, encoding=None):
                from core.runner import CmdResult
                if args[0] == "ping":
                    return CmdResult(2, "", "ping: socket: Operation not permitted\n")
                return super().run(args, timeout, encoding)
        report, _ = scan(Denied())
        gateway = next(r for r in report.results if r.check_id == "gateway")
        self.assertEqual(gateway.status, Status.SKIP)
        self.assertIn("not allowed", gateway.summary)


class RunnerSafety(unittest.TestCase):
    @unittest.skipIf(sys.platform != "linux", "Linux only")
    def test_exe_lookup_never_uses_path(self):
        self.assertIsNone(linux_exe("definitely-not-a-real-tool"))
        self.assertEqual(linux_exe("/bin/ls"), "/bin/ls")

    def test_trusted_dir(self):
        self.assertFalse(trusted_dir("/definitely/not/here"))

    def test_real_linux_run_is_silent_and_bounded(self):
        if osinfo.SYSTEM != "Linux":
            self.skipTest("Linux only")
        runner = Runner()
        res = runner.run(["uname", "-s"], timeout=5)
        self.assertEqual(res.stdout.strip(), "Linux")
        self.assertIn("not installed", runner.run(["no-such-tool-xyz"]).error)
        self.assertEqual(runner.hosts_path(), "/etc/hosts")

    def test_checks_registered_once(self):
        self.assertEqual(len({s.check_id for s in ALL_CHECKS}), 23)


class Sntp(unittest.TestCase):
    def test_offset_math(self):
        import struct
        from core import sntp
        now = 1_800_000_000.0
        ntp = now + sntp.NTP_EPOCH
        frac = lambda t: int((t % 1) * 2 ** 32)
        reply = bytearray(48)
        reply[0], reply[1] = 0x24, 2
        reply[32:48] = struct.pack("!IIII", int(ntp) + 2, frac(ntp), int(ntp) + 2, frac(ntp))
        self.assertAlmostEqual(sntp.offset_from_reply(bytes(reply), now, now), 2.0, places=2)
        with self.assertRaises(ValueError):
            sntp.offset_from_reply(b"short", now, now)


if __name__ == "__main__":
    unittest.main()


class LinuxStore(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "NetGit"
        self.addCleanup(self.tmp.cleanup)

    def protector(self):
        from core.connectors import LinuxProtector
        return LinuxProtector(self.dir / "master.key", use_keyring=False)

    def test_roundtrip_and_tamper(self):
        from core.connectors import ConnectorError, seal, unseal
        key = b"k" * 32
        blob = seal(key, b"secret-value")
        self.assertNotIn(b"secret-value", blob)
        self.assertEqual(unseal(key, blob), b"secret-value")
        self.assertNotEqual(seal(key, b"x"), seal(key, b"x"))           # fresh nonce every time
        with self.assertRaises(ConnectorError):
            unseal(key, blob[:-1] + bytes([blob[-1] ^ 1]))
        with self.assertRaises(ConnectorError):
            unseal(b"j" * 32, blob)

    @unittest.skipIf(osinfo.IS_WINDOWS, "POSIX permissions")
    def test_private_permissions(self):
        import os
        from core.connectors import ConfigStore
        store = ConfigStore(self.dir / "config.json", self.protector())
        store.update(secrets={"abuseipdb_key": "KEY-123"})
        self.assertEqual(os.stat(self.dir).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(self.dir / "config.json").st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.dir / "master.key").st_mode & 0o777, 0o600)
        self.assertNotIn("KEY-123", (self.dir / "config.json").read_text())
        again = ConfigStore(self.dir / "config.json", self.protector())
        self.assertEqual(again.secret("abuseipdb_key"), "KEY-123")

    @unittest.skipIf(osinfo.IS_WINDOWS, "POSIX permissions")
    def test_loose_permissions_are_tightened(self):
        import os
        from core.connectors import ConfigStore
        self.dir.mkdir(mode=0o755)
        (self.dir / "config.json").write_text("{}")
        os.chmod(self.dir / "config.json", 0o644)
        ConfigStore(self.dir / "config.json", self.protector())
        self.assertEqual(os.stat(self.dir / "config.json").st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.dir).st_mode & 0o777, 0o700)

    def test_keyring_is_preferred_and_failure_falls_back(self):
        from core.connectors import LinuxProtector

        class Ring:
            def __init__(self):
                self.store = {}

            def get_password(self, service, user):
                return self.store.get((service, user))

            def set_password(self, service, user, value):
                self.store[(service, user)] = value

        ring = Ring()
        p = LinuxProtector(self.dir / "master.key", keyring_module=ring)
        self.assertEqual(p.unprotect(p.protect(b"abc")), b"abc")
        self.assertEqual(p.backend, "the desktop keyring")
        self.assertFalse((self.dir / "master.key").exists())

        class Broken(Ring):
            def get_password(self, *a):
                raise RuntimeError("locked")
        q = LinuxProtector(self.dir / "master.key", keyring_module=Broken())
        self.assertEqual(q.unprotect(q.protect(b"abc")), b"abc")
        self.assertIn("key file", q.backend)

    def test_peers_from_ss(self):
        from core.connectors import parse_ss
        rows = parse_ss('0 0 192.168.1.5:44312 93.184.216.34:443 users:(("firefox",pid=10,fd=3))\n'
                        '0 0 [2001:db8::1]:5000 [2001:db8::2]:22\n')
        self.assertEqual(rows[0], {"remote": "93.184.216.34", "port": 443, "process": "firefox"})
        self.assertEqual(rows[1]["remote"], "2001:db8::2")


class ToolDiscovery(unittest.TestCase):
    @unittest.skipIf(osinfo.IS_WINDOWS, "POSIX ownership")
    def test_untrusted_files_are_rejected(self):
        import os
        import stat
        import tempfile
        from pathlib import Path
        from engine.external import trusted_file
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "nmap"
            tool.write_text("#!/bin/sh\n")
            os.chmod(tool, 0o757)
            self.assertFalse(trusted_file(tool))                      # world-writable
            os.chmod(tool, 0o755)
            self.assertEqual(trusted_file(tool), os.geteuid() == 0 and not os.stat(tmp).st_mode & 0o022)
        self.assertFalse(trusted_file("/definitely/not/here"))
        self.assertTrue(trusted_file("/bin/sh") or os.stat("/bin/sh").st_uid != 0)

    def test_install_hints_are_per_platform(self):
        from engine import nmap_tool, wireshark_tool
        if osinfo.IS_LINUX:
            self.assertIn("apt", nmap_tool.INSTALL_COMMAND)
            self.assertIn("apt", wireshark_tool.INSTALL_COMMAND)
        else:
            self.assertIn("winget", nmap_tool.INSTALL_COMMAND)
