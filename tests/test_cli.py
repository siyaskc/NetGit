"""Tests for the Linux-ready, strictly read-only NetGit CLI experience."""
from __future__ import annotations

import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import app
import cli
from core import cli_ui
from core.cli_app import CliSession
from core.endpoint_check import EndpointOutcome
from core.models import CheckResult, Layer, Status
from engine import nmap_tool as nmap
from engine import wireshark_tool as ws
from tests.fakes import FakeHttp, FakeLinuxRunner, FakeRunner, fake_engines

FORBIDDEN_COMMAND_SNIPPETS = (
    "fix_command",
    "Recommended Solutions",
    "RECOMMENDED SOLUTIONS",
    "Command (review before running)",
    "Command to run yourself",
    "Steps, in order",
    "ipconfig /release",
    "ipconfig /renew",
    "ipconfig /flushdns",
    "sudo nmcli",
    "dhclient",
    "sudo ip link set",
    "sudo reboot",
    "shutdown /r",
    "systemctl start",
    "systemctl status",
    "sudo nft",
    "sudo timedatectl",
    "chronyc makestep",
    "w32tm /resync",
    "Set-NetFirewallProfile",
    "Set-NetConnectionProfile",
    "Set-Service",
    "Start-Service",
    "Enable-NetAdapter",
    "Test-NetConnection",
    "Resolve-DnsName",
    "Get-WinEvent",
    "sudo apt install",
    "winget install",
    "usermod -L",
    "freshclam",
    "modprobe",
)


def _assert_no_fixing_commands(testcase: unittest.TestCase, text: str, context: str = "") -> None:
    low = text.lower()
    for token in FORBIDDEN_COMMAND_SNIPPETS:
        testcase.assertNotIn(token.lower(), low, f"Unexpected fixing command/instruction {token!r} in {context}")


class BannerAndTheme(unittest.TestCase):
    def test_startup_banner_has_binary_digits_block_logo_and_fits_80_cols(self):
        fake = FakeLinuxRunner()
        out, err = io.StringIO(), io.StringIO()
        cli.main(["--width", "80", "modules"], runner=fake, stdout=out, stderr=err)
        rendered = out.getvalue()

        # 0/1 digits (binary ASCII tag & bit margins) + block letters + version/mode info
        self.assertIn("01001110 01100101 01110100", rendered)
        self.assertIn("01", rendered)
        self.assertIn("10", rendered)
        self.assertIn("██", rendered)
        self.assertIn("Read-Only Network Diagnostics", rendered)
        self.assertIn("Platform: Linux", rendered)
        self.assertIn("Mode: ANONYMIZED", rendered)

        banner_lines = rendered.splitlines()[:12]
        for line in banner_lines:
            self.assertLessEqual(cli_ui.visible_len(line), 80, line)

    def test_ascii_fallback_and_ansi_color_controls(self):
        class AsciiStream(io.StringIO):
            encoding = "ascii"

            def isatty(self):
                return False

        stream = AsciiStream()
        banner = cli_ui.render_banner(
            version="5.2.5",
            platform_name="Linux",
            privilege="NOT ROOT",
            anonymized=True,
            hostname="kali-lab",
            os_label="Kali GNU/Linux Rolling",
            adapter="eth0",
            local_ip="192.168.10.57",
            width=76,
            unicode=cli_ui.supports_unicode(stream),
            theme=cli_ui.Theme(False),
        )
        banner.encode("ascii")
        self.assertIn("01", banner)
        self.assertIn("10", banner)
        self.assertIn("###", banner)
        self.assertNotIn("\x1b[", banner)

        # Forced color emits ANSI codes; --no-color suppresses them
        out_color, err = io.StringIO(), io.StringIO()
        cli.main(["--color", "modules"], runner=FakeLinuxRunner(), stdout=out_color, stderr=err)
        self.assertIn("\x1b[", out_color.getvalue())

        out_plain, err2 = io.StringIO(), io.StringIO()
        cli.main(["--no-color", "modules"], runner=FakeLinuxRunner(), stdout=out_plain, stderr=err2)
        self.assertNotIn("\x1b[", out_plain.getvalue())


class InteractiveMenus(unittest.TestCase):
    def test_main_menu_displays_numbered_and_lettered_options_and_handles_actions(self):
        fake = FakeLinuxRunner()
        answers = iter(["T", "A", "R", "H", "Q"])
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(
            ["--width", "80"],
            runner=fake,
            engines=fake_engines(),
            stdout=out,
            stderr=err,
            input_fn=lambda _p: next(answers),
        )
        self.assertEqual(rc, 0)
        text = out.getvalue()
        for num in range(1, 10):
            self.assertIn(f"[{num}]", text)
        for letter in ("A", "B", "C", "D", "E", "R", "T", "H", "Q"):
            self.assertIn(f"[{letter}]", text)
        self.assertIn("Report anonymization is now OFF (raw)", text)
        self.assertIn("SCAN OVERVIEW (READ-ONLY)", text)
        self.assertIn("192.168.10.57", text)  # raw after T toggle
        self.assertIn("NETGIT CLI COMMAND & OPTION REFERENCE", text)
        _assert_no_fixing_commands(self, text + err.getvalue(), "interactive A/T/R/H")

    def test_module_selector_and_layer_selection_and_sweep_consent(self):
        fake = FakeLinuxRunner()
        # Main menu [2] -> toggle modules 1,3 -> run [R] -> Main menu [E] (decline sweep 'n') -> [Q]
        answers = iter(["2", "1,3", "R", "E", "n", "Q"])
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(
            ["--width", "84"],
            runner=fake,
            engines=fake_engines(),
            stdout=out,
            stderr=err,
            input_fn=lambda _p: next(answers),
        )
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("MODULE & LAYER SELECTOR", text)
        self.assertIn("LAN Sweep declined", err.getvalue())
        self.assertIn("SSL/TLS Interception (DPI)", text)
        _assert_no_fixing_commands(self, text + err.getvalue(), "module selector + preset E")

    def test_eof_exits_cleanly(self):
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main([], runner=FakeLinuxRunner(), stdin=io.StringIO(""), stdout=out, stderr=err)
        self.assertEqual(rc, 0)
        self.assertIn("MAIN MENU", out.getvalue())

    def test_interactive_numbered_options_3_4_5_6_7_8_9(self):
        fake = FakeLinuxRunner()
        fake.files["/proc/sys/kernel/randomize_va_space"] = "0\n"
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            left_json = tdir / "left.json"
            right_json = tdir / "right.json"
            cli.main(["scan", "--preset", "it", "--no-anonymize", "--save", str(left_json)],
                     runner=FakeLinuxRunner(), stdout=io.StringIO(), stderr=io.StringIO())
            bad_fake = FakeLinuxRunner()
            bad_fake.dead_dns = {"192.168.10.10", "192.168.10.11"}
            bad_fake.system_dns = False
            cli.main(["scan", "--preset", "it", "--no-anonymize", "--save", str(right_json)],
                     runner=bad_fake, stdout=io.StringIO(), stderr=io.StringIO())

            sample_bin = tdir / "netgit-linux-x86_64"
            sample_bin.write_bytes(b"bin-check")
            digest = hashlib.sha256(b"bin-check").hexdigest()
            rep_txt = tdir / "interactive-report.txt"

            # Exercise [3] Topology, [4] Watch, [5]->[2] Endpoint posture, [6]->[2] Export TXT,
            # [7] Compare, [8] Verify, [9]->[4] Release check, then [Q] Quit
            answers = iter([
                "3",
                "4", "192.168.10.1", "2", "0.05",
                "5", "2",
                "6", "2", str(rep_txt),
                "7", str(left_json), str(right_json),
                "8", str(sample_bin), digest,
                "9", "4",
                "Q",
            ])
            http = FakeHttp()
            http.release = {"tag_name": "v5.3.0", "assets": []}
            out, err = io.StringIO(), io.StringIO()
            with mock.patch("core.watch._read_interface_bytes", side_effect=[(1000, 500), (2000, 900)]):
                rc = cli.main(
                    ["--width", "92"],
                    runner=fake,
                    http=http,
                    engines=fake_engines(),
                    stdout=out,
                    stderr=err,
                    input_fn=lambda _p: next(answers),
                )
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("TOPOLOGY & HOST / DEVICE INFO", text)
            self.assertIn("WATCH TELEMETRY", text)
            self.assertIn("ENDPOINT SECURITY POSTURE", text)
            self.assertIn("REPORT COMPARISON", text)
            self.assertIn("SHA-256 FILE VERIFICATION", text)
            self.assertIn("NETGIT RELEASE CHECK", text)
            self.assertTrue(rep_txt.is_file())
            _assert_no_fixing_commands(self, text + err.getvalue() + rep_txt.read_text(encoding="utf-8"),
                                       "interactive options 3-9")

    def test_legacy_flags_and_choice_and_pdf_missing_dependency_handled_cleanly(self):
        fake = FakeLinuxRunner()
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "legacy.json"
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(["--save", str(out_json), "--no-anonymize"], runner=fake, stdout=out, stderr=err)
            self.assertEqual(rc, 0)
            self.assertTrue(out_json.is_file())
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertFalse(payload["anonymized"])
            self.assertIn("192.168.10.57", json.dumps(payload))
            for item in payload["results"]:
                self.assertNotIn("fix_command", item)
                self.assertNotIn("recommendation", item)

            # --choice executes one menu item cleanly
            ch_out = io.StringIO()
            self.assertEqual(cli.main(["--choice", "H"], runner=fake, stdout=ch_out, stderr=io.StringIO()), 0)
            self.assertIn("NETGIT CLI COMMAND & OPTION REFERENCE", ch_out.getvalue())

            # Missing reportlab when saving .pdf returns clean error code 1 without traceback
            out_pdf = Path(tmp) / "out.pdf"
            err_pdf = io.StringIO()
            with mock.patch("core.report_exporter.render_pdf", side_effect=ImportError("No module named 'reportlab'")):
                rc_pdf = cli.main(["report", "--preset", "it", "--save", str(out_pdf)],
                                  runner=fake, stdout=io.StringIO(), stderr=err_pdf)
            self.assertEqual(rc_pdf, 1)
            self.assertIn("optional dependency missing", err_pdf.getvalue())

    def test_include_remediation_toggle_on_export_and_html(self):
        from core.export import build_payload, render_text
        from core.report_exporter import render_html
        from core.scanner import Scanner
        from engine import analyze

        fake = FakeLinuxRunner()
        fake.dead_dns = {"192.168.10.10", "192.168.10.11"}
        fake.system_dns = False
        report = Scanner(fake).scan()
        analysis = analyze(report.results)

        raw_payload = build_payload(report, analysis, anonymize=True, include_remediation=True)
        ro_payload = build_payload(report, analysis, anonymize=True, include_remediation=False)

        self.assertTrue(raw_payload["analysis"]["steps"])
        self.assertNotIn("steps", ro_payload["analysis"])
        self.assertIn("RECOMMENDED SOLUTIONS", render_text(raw_payload, include_remediation=True))
        _assert_no_fixing_commands(self, render_text(ro_payload, include_remediation=False), "render_text read-only")
        self.assertIn("Recommended solutions", render_html(raw_payload, include_remediation=True))
        _assert_no_fixing_commands(self, render_html(ro_payload, include_remediation=False), "render_html read-only")


class CliCapabilities(unittest.TestCase):
    def test_scan_presets_layers_and_sweep_authorization(self):
        fake = FakeLinuxRunner()
        # Sweep without --authorize-sweep must refuse
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(["scan", "--modules", "sweep"], runner=fake, engines=fake_engines(), stdout=out, stderr=err)
        self.assertEqual(rc, 1)
        self.assertIn("authorization", err.getvalue().lower())

        # Preset all with --authorize-sweep runs everything and highlights critical telnet exposure
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(
            ["scan", "--preset", "all", "--authorize-sweep", "--site", "intranet.corp.example.in"],
            runner=fake,
            engines=fake_engines(),
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("HIGH-PRIORITY & CRITICAL FINDINGS SPOTLIGHT", text)
        self.assertIn(">>> CRIT", text)
        self.assertIn("Telnet", text)
        self.assertIn("System Services & Time Sync", text)
        self.assertNotIn("Windows Services & Time Sync", text)
        _assert_no_fixing_commands(self, text + err.getvalue(), "scan --preset all")

        # Layer-filtered scan
        out2, err2 = io.StringIO(), io.StringIO()
        rc2 = cli.main(["scan", "--layers", "L3,L7"], runner=fake, engines=fake_engines(), stdout=out2, stderr=err2)
        self.assertEqual(rc2, 0)
        self.assertIn("SCOPED", out2.getvalue())

    def test_topology_and_device_classification(self):
        fake = FakeLinuxRunner()
        fake.files["/proc/sys/kernel/hostname"] = "edge-gw-router\n"
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            topo_json = Path(tmp) / "topo.json"
            rc = cli.main(
                ["topology", "--refresh", "--save", str(topo_json)],
                runner=fake,
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0)
            text = out.getvalue()
            self.assertIn("TOPOLOGY & HOST / DEVICE INFO", text)
            self.assertIn("Router / Gateway", text)
            self.assertIn("ARP & NEIGHBOR TABLE", text)
            self.assertIn("ROUTES & 5-HOP PATH SUMMARY", text)
            self.assertNotIn("edge-gw-router", text)
            self.assertNotIn("192.168.10.57", text)
            saved = json.loads(topo_json.read_text(encoding="utf-8"))
            self.assertTrue(saved["anonymized"])
            self.assertNotIn("edge-gw-router", json.dumps(saved))
            _assert_no_fixing_commands(self, text, "topology")

        # --no-anonymize keeps real values
        out_raw, err_raw = io.StringIO(), io.StringIO()
        rc_raw = cli.main(["topology", "--no-anonymize"], runner=fake, stdout=out_raw, stderr=err_raw)
        self.assertEqual(rc_raw, 0)
        self.assertIn("192.168.10.57", out_raw.getvalue())
        self.assertIn("AA-BB-CC-00-00-01", out_raw.getvalue())

    def test_watch_telemetry_latency_jitter_and_throughput(self):
        fake = FakeLinuxRunner()
        fake.dead_ping = {"8.8.8.8"}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("core.watch._read_interface_bytes", side_effect=[
            (1_000_000, 200_000),
            (2_500_000, 450_000),
            (4_000_000, 700_000),
        ]):
            rc = cli.main(
                ["watch", "--targets", "192.168.10.1,8.8.8.8", "--samples", "3", "--interval", "0.05"],
                runner=fake,
                stdout=out,
                stderr=err,
            )
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("WATCH TELEMETRY", text)
        self.assertIn("THROUGHPUT & WATCH VERDICT", text)
        self.assertIn(">>> CRIT", text)  # 8.8.8.8 100% loss highlighted
        self.assertIn("Mbps", text)
        self.assertIn("1 Gbps", text)
        _assert_no_fixing_commands(self, text + err.getvalue(), "watch")

    def test_endpoint_security_posture_html_and_suite(self):
        fake = FakeLinuxRunner()
        fake.files["/proc/sys/kernel/randomize_va_space"] = "0\n"
        fake.files["/proc/sys/kernel/yama/ptrace_scope"] = "0\n"
        fake.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nrogue:x:0:0::/:/bin/sh\n"
        fake.files["/etc/hosts"] += "10.0.0.9 login.microsoft.com\n"

        # 1. Local read-only posture assessment (unprivileged Linux)
        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(["endpoint", "--posture"], runner=fake, stdout=out, stderr=err)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("ENDPOINT SECURITY POSTURE", text)
        self.assertIn("Privileged UID 0", text)
        self.assertIn("EP-LX-03", text)
        self.assertIn("Kernel ASLR", text)
        self.assertIn(">>> CRIT", text)
        self.assertIn(">>  HIGH", text)
        _assert_no_fixing_commands(self, text + err.getvalue(), "endpoint --posture")

        # 2. Parsed EndpointCheck HTML report (with Fix column stripped!)
        sample_html = (
            '<h1>Endpoint: LINUX-SRV01</h1>'
            '<table class="info"><tr><td class="l">IP Address</td><td>10.0.0.5</td>'
            '<td class="l">Operating System</td><td>Debian 12</td></tr></table>'
            '<div class="stats"><div class="stat"><b>2</b><span>TOTAL ISSUES</span></div>'
            '<div class="stat c"><b>1</b><span>CRITICAL</span></div>'
            '<div class="stat h"><b>1</b><span>HIGH</span></div></div>'
            '<table class="t fd">'
            '<tr class="sCRITICAL"><td class="id">LX-01</td><td class="nm">Empty password</td>'
            '<td><span class="pill CRITICAL">CRITICAL</span></td>'
            '<td>Account has empty password <span class="ref">[PoC-1]</span></td>'
            '<td>Run usermod -L guest and set passwd</td></tr>'
            '<tr class="sHIGH"><td class="id">LX-02</td><td class="nm">Firewall inactive</td>'
            '<td><span class="pill HIGH">HIGH</span></td>'
            '<td>No host firewall active <span class="ref">[PoC-2]</span></td>'
            '<td>Run sudo ufw enable</td></tr>'
            '</table>'
            '<div class="poc"><div class="ph">PoC-1 | LX-01 | Empty password</div><pre>guest::19000</pre></div>'
        )
        with tempfile.TemporaryDirectory() as tmp:
            html_file = Path(tmp) / "EndpointReport_TEST.html"
            html_file.write_text(sample_html, encoding="utf-8")
            out2, err2 = io.StringIO(), io.StringIO()
            rc2 = cli.main(["endpoint", "--report-html", str(html_file)], runner=fake, stdout=out2, stderr=err2)
            self.assertEqual(rc2, 0)
            html_out = out2.getvalue()
            self.assertIn("LX-01", html_out)
            self.assertIn(">>> CRIT", html_out)
            self.assertNotIn("usermod -L", html_out)
            self.assertNotIn("sudo ufw enable", html_out)
            _assert_no_fixing_commands(self, html_out, "endpoint --report-html")

        # 3. Mocked full EndpointJob execution
        class FakeEpJob:
            def __init__(self, **_kwargs):
                pass

            def run(self):
                return EndpointOutcome(
                    ok=True,
                    checks_total=66,
                    checks_done=66,
                    good=65,
                    bad=1,
                    not_checked=0,
                    severity_counts={"total_issues": 1, "critical": 1, "high": 0, "medium": 0, "low": 0},
                    device={"hostname": "KALI-SRV", "ip_address": "192.168.10.57", "os": "Kali Linux"},
                    findings=[{
                        "id": "EP-99",
                        "title": "SSH root login permitted",
                        "severity": "CRITICAL",
                        "status": "BAD",
                        "description": "PermitRootLogin yes in sshd_config",
                        "recommendation": "Set PermitRootLogin no and systemctl restart ssh",
                        "poc_id": "PoC-1",
                        "poc_text": "PermitRootLogin yes",
                    }],
                )

        out3, err3 = io.StringIO(), io.StringIO()
        rc3 = cli.main(["endpoint", "--suite"], runner=fake, endpoint_job_cls=FakeEpJob, stdout=out3, stderr=err3)
        self.assertEqual(rc3, 0)
        ep_out = out3.getvalue()
        self.assertIn("Full EndpointCheck Suite (66 checks)", ep_out)
        self.assertIn("SSH root login", ep_out)
        self.assertIn("EP-99", ep_out)
        self.assertNotIn("systemctl restart", ep_out)
        self.assertNotIn("PermitRootLogin no", ep_out)

    def test_report_generation_anonymization_and_compare_and_verify(self):
        fake = FakeLinuxRunner()
        fake.dead_dns = {"192.168.10.10", "192.168.10.11"}
        fake.system_dns = False
        fake.files["/var/run/reboot-required"] = ""

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            # Anonymized exports in txt, json, html
            for ext in ("txt", "json", "html"):
                out_path = tdir / f"report.{ext}"
                out, err = io.StringIO(), io.StringIO()
                rc = cli.main(
                    ["report", "--preset", "it", "--save", str(out_path)],
                    runner=fake,
                    stdout=out,
                    stderr=err,
                )
                self.assertEqual(rc, 0)
                content = out_path.read_text(encoding="utf-8")
                self.assertNotIn("kali-lab", content)
                self.assertNotIn("192.168.10.57", content)
                _assert_no_fixing_commands(self, content, f"report.{ext}")
                _assert_no_fixing_commands(self, out.getvalue(), f"stdout report.{ext}")

            # Verify JSON payload actually stripped remediation fields completely
            payload = json.loads((tdir / "report.json").read_text(encoding="utf-8"))
            self.assertNotIn("steps", payload["analysis"])
            for item in payload["results"]:
                self.assertNotIn("fix_command", item)
                self.assertNotIn("recommendation", item)

            # Raw JSON reports for compare
            left_raw = tdir / "left.json"
            right_raw = tdir / "right.json"
            cli.main(["scan", "--preset", "it", "--no-anonymize", "--save", str(left_raw)],
                     runner=FakeLinuxRunner(), stdout=io.StringIO(), stderr=io.StringIO())
            cli.main(["scan", "--preset", "it", "--no-anonymize", "--save", str(right_raw)],
                     runner=fake, stdout=io.StringIO(), stderr=io.StringIO())
            cmp_out, cmp_err = io.StringIO(), io.StringIO()
            rc_cmp = cli.main(["compare", str(left_raw), str(right_raw)], runner=fake, stdout=cmp_out, stderr=cmp_err)
            self.assertEqual(rc_cmp, 0)
            self.assertIn("REPORT COMPARISON", cmp_out.getvalue())
            self.assertIn(">>  HIGH", cmp_out.getvalue())

            # File SHA-256 verification via FakeHttp
            sample_bin = tdir / "netgit-linux-x86_64"
            sample_bin.write_bytes(b"netgit-cli-payload")
            digest = hashlib.sha256(b"netgit-cli-payload").hexdigest()
            http = FakeHttp()
            http.release = {"tag_name": "v5.2.5", "body": f"{digest}  netgit-linux-x86_64\n"}

            ver_out, ver_err = io.StringIO(), io.StringIO()
            rc_ok = cli.main(["verify", str(sample_bin)], http=http, runner=fake, stdout=ver_out, stderr=ver_err)
            self.assertEqual(rc_ok, 0)
            self.assertIn("MATCH", ver_out.getvalue())
            self.assertIn("Verified", ver_out.getvalue())

            ver_bad_out = io.StringIO()
            rc_bad = cli.main(["verify", str(sample_bin), "--sha256", "0" * 64], runner=fake, stdout=ver_bad_out, stderr=io.StringIO())
            self.assertEqual(rc_bad, 1)
            self.assertIn(">>> CRIT", ver_bad_out.getvalue())
            self.assertIn("MISMATCH", ver_bad_out.getvalue())

    def test_extended_tools_peers_nmap_wireshark_update_and_app_cli_flag(self):
        fake = FakeLinuxRunner()
        # Peers
        with mock.patch("core.cli_app.collect_peers", return_value=[]):
            p_out = io.StringIO()
            self.assertEqual(cli.main(["peers"], runner=fake, stdout=p_out, stderr=io.StringIO()), 0)
            self.assertIn("ACTIVE EXTERNAL PEERS", p_out.getvalue())

        # Nmap detect (missing) -> must not print install command
        with mock.patch.object(nmap, "find_nmap", return_value=None):
            n_out = io.StringIO()
            self.assertEqual(cli.main(["nmap"], runner=fake, stdout=n_out, stderr=io.StringIO()), 0)
            _assert_no_fixing_commands(self, n_out.getvalue(), "nmap detect")

        # Wireshark detect (missing) & pcap analyze
        with mock.patch.object(ws, "find_tools", return_value=None):
            w_out = io.StringIO()
            self.assertEqual(cli.main(["wireshark"], runner=fake, stdout=w_out, stderr=io.StringIO()), 0)
            _assert_no_fixing_commands(self, w_out.getvalue(), "wireshark detect")

        with tempfile.TemporaryDirectory() as tmp:
            pcap = Path(tmp) / "sample.pcap"
            pcap.write_bytes(b"pcap")
            with mock.patch.object(ws, "find_tools", return_value=ws.Tools("tshark", "dumpcap")), \
                 mock.patch.object(ws, "decode", return_value=[]), \
                 mock.patch.object(ws, "analyze_packets", return_value=[
                     CheckResult(Status.WARN, "High TCP retransmissions", check_id="capture",
                                 title="TCP retransmissions", recommendation="Check cabling", fix_command="tcp.analysis.retransmission")
                 ]):
                w_out2 = io.StringIO()
                self.assertEqual(cli.main(["wireshark", "--pcap", str(pcap)], runner=fake, stdout=w_out2, stderr=io.StringIO()), 0)
                self.assertIn("TCP retransmissions", w_out2.getvalue())
                self.assertNotIn("tcp.analysis.retransmission", w_out2.getvalue())

        # Release update check
        http = FakeHttp()
        http.release = {"tag_name": "v9.0.0", "assets": []}
        u_out = io.StringIO()
        self.assertEqual(cli.main(["update"], http=http, runner=fake, stdout=u_out, stderr=io.StringIO()), 0)
        self.assertIn("v9.0.0", u_out.getvalue())

        # app.py --cli entrypoint forwards cleanly
        with mock.patch("sys.argv", ["app.py", "--cli", "--help"]):
            with mock.patch("core.cli_app.main", return_value=0) as m_cli:
                self.assertEqual(app.main(), 0)
                m_cli.assert_called_once_with(["--help"])


class HighlightingAndReadOnlyPolicy(unittest.TestCase):
    def test_critical_and_high_rows_highlighted_and_zero_fix_commands_across_all_scenarios(self):
        # Simulate multiple simultaneous failures on Linux
        fake = FakeLinuxRunner()
        fake.dead_ping = {"192.168.10.1", "8.8.8.8", "1.1.1.1"}
        fake.dead_dns = {"192.168.10.10", "192.168.10.11"}
        fake.system_dns = False
        fake.tcp = "refused"
        fake.active_units = set()
        fake.files["/var/run/reboot-required"] = ""
        fake.files["/etc/hosts"] += "10.0.0.8 www.google.com\n"
        fake.env["https_proxy"] = "http://proxy.corp.local:3128"

        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(["--color", "--width", "92", "scan", "--preset", "it"], runner=fake, stdout=out, stderr=err)
        self.assertEqual(rc, 0)
        text = out.getvalue()

        self.assertIn("HIGH-PRIORITY & CRITICAL FINDINGS SPOTLIGHT", text)
        self.assertIn(">>> CRIT", text)
        self.assertIn("\x1b[1;91m", text)  # critical red ANSI highlight
        self.assertIn("OBSERVED ROOT-CAUSE SUMMARY (READ-ONLY)", text)
        _assert_no_fixing_commands(self, text + err.getvalue(), "multi-failure scan")

        # Also test Windows FakeRunner failure output has zero fixing commands
        win = FakeRunner()
        win.snapshot["ip_addresses"][0].update(address="169.254.8.9", prefix=16)
        win.snapshot["routes"] = []
        win.dead_ping = {"8.8.8.8", "1.1.1.1"}
        win.tcp = "unreachable"
        win.system_dns = False
        win_out, win_err = io.StringIO(), io.StringIO()
        self.assertEqual(cli.main(["scan", "--preset", "it"], runner=win, stdout=win_out, stderr=win_err), 0)
        self.assertIn(">>> CRIT", win_out.getvalue())
        _assert_no_fixing_commands(self, win_out.getvalue() + win_err.getvalue(), "windows apipa scan")


if __name__ == "__main__":
    unittest.main()
