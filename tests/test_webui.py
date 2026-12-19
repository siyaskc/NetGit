"""Pywebview UI assets, reduced-motion, interactive bot & NetGitBridge end-to-end backend tests."""
import json
import os
import re
import tempfile
import threading
import time
import unittest
from pathlib import Path

from core import connectors as c
from core.profiles import BY_KEY, GROUPS, PRESETS
from tests.fakes import FakeProtector, FakeRunner, fake_engines
from webui.bridge import NetGitBridge
from webui.paths import reduced_motion_enabled, web_assets_dir

ASSETS = web_assets_dir()


def _wait_event(events: list, name: str, timeout: float = 15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for ev_name, data in list(events):
            if ev_name == name:
                return data
        time.sleep(0.01)
    raise AssertionError(f"Timed out waiting for event {name!r}")


class OfflineWebAssets(unittest.TestCase):
    def test_zero_external_cdn_links_in_bundled_assets(self):
        for fname in ("index.html", "endpoint.html", "styles.css", "app.js"):
            text = (ASSETS / fname).read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"https?://", text, re.IGNORECASE), f"external URL in {fname}")

    def test_v522_branding_resizing_bot_topology_watch_and_endpoint_ui(self):
        html = (ASSETS / "index.html").read_text(encoding="utf-8")
        ep_html = (ASSETS / "endpoint.html").read_text(encoding="utf-8")
        css = (ASSETS / "styles.css").read_text(encoding="utf-8")
        js = (ASSETS / "app.js").read_text(encoding="utf-8")

        # 3-dot electric violet logo (no old sunburst lines) + unified topbar background
        self.assertIn("ng-beam", html)
        self.assertNotIn("M12 3v3m0 12v3", html)
        self.assertIn("--bg-shell: #141519", css)

        # Bottom-navigation live assistant bot + exact single greeting text
        self.assertIn('id="sidebar-bot-widget"', html)
        self.assertIn("Hi, I am your AI assistant.", html)
        self.assertNotIn("Hi, I am your assistant. I am your AI assistant.", html)
        self.assertIn("botWaveHello", css)
        self.assertIn("sidebar-bot-widget", js)

        # Resizable sidebar + nav size controls + structural topology + watch speed + endpoint window
        for el_id in (
            "nav-size-dec", "nav-size-inc", "nav-size-label", "sidebar-resizer",
            "topo-device-class", "topo-view-diagram", "topo-diagram-svg",
            "watch-sum-speed", "watch-sum-jitter", "watch-sum-lat",
            "view-endpoint", "ep-open-win-btn",
        ):
            self.assertIn(f'id="{el_id}"', html)
        for ep_id in ("ep-start-btn", "ep-cancel-btn", "ep-findings", "ep-log-box"):
            self.assertIn(f'id="{ep_id}"', ep_html)

    def test_title_branding_and_ten_views_present(self):
        html = (ASSETS / "index.html").read_text(encoding="utf-8")
        js = (ASSETS / "app.js").read_text(encoding="utf-8")
        self.assertIn("<title>NetGit</title>", html)
        self.assertNotIn("Troubleshooting Advisor", html)
        for view in ("dashboard", "scan", "topology", "watch", "compare",
                     "assistant", "nmap", "wireshark", "connectors", "export"):
            self.assertIn(f'id="view-{view}"', html)
            self.assertIn(f"'{view}'", js)

    def test_sidebar_footer_wide_view_and_checkbox_styles(self):
        html = (ASSETS / "index.html").read_text(encoding="utf-8")
        css = (ASSETS / "styles.css").read_text(encoding="utf-8")
        for control_id in ("sidebar-toggle", "wide-toggle-btn", "footer-update-btn",
                           "footer-verify-btn", "startup-update-cb", "export-anon-cb"):
            self.assertIn(f'id="{control_id}"', html)
        self.assertIn('id="export-anon-cb" type="checkbox" checked', html)
        self.assertIn(".netgit-cb:checked", css)
        self.assertIn("prefers-reduced-motion: reduce", css)
        self.assertIn("body.reduced-motion", css)

    def test_v526_modals_responsive_layout_and_endpoint_xml_controls(self):
        html = (ASSETS / "index.html").read_text(encoding="utf-8")
        ep_html = (ASSETS / "endpoint.html").read_text(encoding="utf-8")
        css = (ASSETS / "styles.css").read_text(encoding="utf-8")
        js = (ASSETS / "app.js").read_text(encoding="utf-8")

        for el_id in (
            "refresh-confirm-modal", "refresh-confirm-yes", "refresh-confirm-cancel",
            "scan-config-modal", "scan-modal-presets", "scan-modal-cats", "scan-modal-auth-cb",
            "scan-modal-topo-cb", "scan-modal-remediation-cb", "scan-modal-start-btn",
            "scan-opt-auto-topo", "scan-opt-remediation", "export-remediation-cb",
            "ai-ctx-bar", "ep-main-findings", "ep-main-not-checked-box",
            "ep-main-open-xml-btn", "ep-main-view-xml-btn", "ep-main-open-xml-file-btn",
            "ep-main-xml-panel", "ep-main-xml-pre",
        ):
            self.assertIn(f'id="{el_id}"', html)
        for ep_id in (
            "ep-open-xml-btn", "ep-view-xml-btn", "ep-open-xml-file-btn",
            "ep-not-checked-box", "ep-xml-panel", "ep-xml-pre",
            "ep-admin-banner", "ep-relaunch-btn",
        ):
            self.assertIn(f'id="{ep_id}"', ep_html)
        for priv_id in ("ep-main-admin-banner", "ep-main-relaunch-btn", "nmap-priv-banner", "nmap-relaunch-btn", "ws-priv-banner", "ws-relaunch-btn"):
            self.assertIn(f'id="{priv_id}"', html)
        self.assertIn("relaunch_as_admin", js)
        self.assertIn("initial_view", js)
        self.assertIn('data-export="xml"', html)
        self.assertIn(".netgit-cb:indeterminate", css)
        self.assertIn("@media (max-width: 920px)", css)
        self.assertNotIn("@media (max-width: 1180px) {\n  .ctx-strip { display: none; }", css)
        self.assertIn("refresh_from_start", js)
        self.assertIn("open_xml_file", js)
        self.assertIn("cat-master-cb", js)

    def test_interactive_cursor_tracking_and_blinking_bot_present(self):
        html = (ASSETS / "index.html").read_text(encoding="utf-8")
        js = (ASSETS / "app.js").read_text(encoding="utf-8")
        for el_id in ("bot-stage", "bot-pupil-l", "bot-pupil-r", "bot-lid-l", "bot-lid-r"):
            self.assertIn(f'id="{el_id}"', html)
        self.assertIn("mousemove", js)
        self.assertIn("blinkBot", js)
        self.assertIn("isReducedMotion", js)

    def test_v521_parity_controls_present(self):
        html = (ASSETS / "index.html").read_text(encoding="utf-8")
        js = (ASSETS / "app.js").read_text(encoding="utf-8")
        for el_id in (
            "dash-run-scan-btn", "cnt-skip", "scan-topo-summary",
            "scan-collapse-groups-btn", "scan-quick-export",
            "topo-run-scan-btn", "topo-meta-box", "watch-copy-log-btn",
            "cmp-run-btn", "cmp-anon-warn", "ai-restore-cb",
            "nmap-copy-csv-btn", "conn-copy-sql-btn", "verify-howto-cmd",
        ):
            self.assertIn(f'id="{el_id}"', html)
        for token in (
            "ws_analysing", "nmap_copy_csv", "ai_check_cloud",
            "connector_preview_peers", "watch_stopped", "ws-copy-filter-btn",
        ):
            self.assertIn(token, js)

    def test_reduced_motion_env_flags(self):
        old_rm = os.environ.pop("NETGIT_REDUCED_MOTION", None)
        old_ne = os.environ.pop("NETGIT_NO_EFFECTS", None)
        try:
            self.assertFalse(reduced_motion_enabled())
            os.environ["NETGIT_REDUCED_MOTION"] = "1"
            self.assertTrue(reduced_motion_enabled())
            os.environ.pop("NETGIT_REDUCED_MOTION")
            os.environ["NETGIT_NO_EFFECTS"] = "1"
            self.assertTrue(reduced_motion_enabled())
        finally:
            if old_rm is not None:
                os.environ["NETGIT_REDUCED_MOTION"] = old_rm
            else:
                os.environ.pop("NETGIT_REDUCED_MOTION", None)
            if old_ne is not None:
                os.environ["NETGIT_NO_EFFECTS"] = old_ne
            else:
                os.environ.pop("NETGIT_NO_EFFECTS", None)


class BridgeEndToEnd(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.events = []
        self.lock = threading.Lock()
        self.runner = FakeRunner()
        self.runner.dead_dns = {"192.168.10.10", "192.168.10.11"}
        self.runner.system_dns = False

        def on_event(name, data):
            with self.lock:
                self.events.append((name, data))

        self.bridge = NetGitBridge(
            runner=self.runner,
            store=c.ConfigStore(Path(self.folder.name) / "config.json", FakeProtector()),
            automation=False,
            engines=fake_engines(),
            on_event=on_event,
        )

    def tearDown(self):
        self.bridge.shutdown()
        self.folder.cleanup()

    def _run_scan(self, modules=None, sweep_authorized=False):
        mods = modules if modules is not None else [k for k in BY_KEY if k != "sweep"]
        res = self.bridge.start_scan({"modules": mods, "sweep_authorized": sweep_authorized})
        self.assertTrue(res["ok"], res)
        return _wait_event(self.events, "scan_done")

    def test_scan_groups_presets_consent_and_metrics(self):
        init = self.bridge.get_initial_state()
        self.assertEqual(tuple(init["groups"]), GROUPS)
        self.assertEqual({p["key"] for p in init["presets"]}, set(PRESETS))

        rejected = self.bridge.start_scan({"modules": ["sweep"], "sweep_authorized": False})
        self.assertFalse(rejected["ok"])
        self.assertTrue(rejected["needs_consent"])

        done = self._run_scan()
        bundle = done["report"]
        self.assertIn("results", bundle)
        self.assertGreater(len(bundle["results"]), 10)
        self.assertIn("topology", bundle)
        self.assertEqual(set(bundle["domains"]), set(GROUPS))
        self.assertTrue(any(r["status"] == "FAIL" for r in bundle["results"]))

    def test_topology_anonymization_and_export_defaults(self):
        self._run_scan()
        raw_topo = self.bridge.get_topology(anonymize=False)["topology"]
        anon_topo = self.bridge.get_topology(anonymize=True)["topology"]
        self.assertIn("192.168.10.1", raw_topo["gateway"])
        self.assertNotIn("ACC-PC-07", anon_topo["text"])

        preview = self.bridge.preview_export(anonymize=True)
        self.assertTrue(preview["anonymized"])
        self.assertNotIn("ACC-PC-07", preview["text"])

        for ext in ("txt", "html", "json", "pdf"):
            out = str(Path(self.folder.name) / f"out.{ext}")
            saved = self.bridge.save_export(ext, anonymize=True, path=out)
            self.assertTrue(saved["ok"], saved)
            if ext != "pdf":
                self.assertNotIn("ACC-PC-07", Path(out).read_text(encoding="utf-8"))
            else:
                self.assertTrue(Path(out).read_bytes().startswith(b"%PDF"))

    def test_compare_watch_and_ai_assistant(self):
        self._run_scan()
        left = self.bridge.compare_use_current("left")
        self.assertTrue(left["ok"])
        right = self.bridge.compare_use_current("right")
        self.assertTrue(right["ok"])
        self.assertEqual(right["differences"], [])

        offline = self.bridge.ai_ask("why is dns failing?", mode="offline")
        self.assertTrue(offline["ok"])
        self.assertEqual(offline["speaker"], "NetGit (offline)")

        cloud_blocked = self.bridge.ai_ask("help", mode="cloud")
        self.assertFalse(cloud_blocked["ok"])
        self.assertTrue(cloud_blocked["needs_setup"])

        started = self.bridge.start_watch({"targets": "192.168.10.1, 1.1.1.1", "interval": 0.5})
        self.assertTrue(started["ok"])
        sample = _wait_event(self.events, "watch_sample", timeout=5.0)
        self.assertIn("stats", sample)
        self.assertGreaterEqual(len(sample["stats"]), 1)
        self.bridge.stop_watch()

    def test_connectors_save_clear_and_sha256_verify(self):
        saved = self.bridge.connector_save("threats", {"abuseipdb_key": "AbuseKey1234567890"})
        self.assertTrue(saved["ok"], saved)
        self.assertTrue(saved["connectors"]["has_abuseipdb"])
        cleared = self.bridge.connector_clear("threats")
        self.assertFalse(cleared["connectors"]["has_abuseipdb"])

        sample_file = Path(self.folder.name) / "sample.bin"
        sample_file.write_bytes(b"netgit-v5.2.0-test")
        import hashlib
        digest = hashlib.sha256(b"netgit-v5.2.0-test").hexdigest()
        res = self.bridge.verify_download(str(sample_file), digest)
        self.assertTrue(res["ok"])
        done = _wait_event(self.events, "verify_done")
        self.assertTrue(done["verified"], done)
        self.assertEqual(done["status"], "match")

    def test_nmap_and_wireshark_detection_and_missing_guides(self):
        missing_bridge = NetGitBridge(
            runner=self.runner,
            store=c.ConfigStore(Path(self.folder.name) / "config2.json", FakeProtector()),
            automation=False,
            nmap_finder=lambda: None,
            ws_finder=lambda: None,
        )
        self.addCleanup(missing_bridge.shutdown)
        nm = missing_bridge.nmap_detect()
        self.assertTrue(nm["ok"])
        self.assertFalse(nm["installed"])
        self.assertGreaterEqual(len(nm["profiles"]), 3)
        ws = missing_bridge.ws_detect()
        self.assertTrue(ws["ok"])
        self.assertFalse(ws["installed"])
        self.assertGreaterEqual(len(ws["filters"]), 4)

    def test_v521_scan_target_validation_watch_and_compare_parity(self):
        bad_smb = self.bridge.start_scan({"modules": ["ip"], "targets": {"smb_host": "bad;host"}})
        self.assertFalse(bad_smb["ok"])
        self.assertTrue(bad_smb.get("open_targets"))
        self.assertFalse(self.bridge._scanning)

        bad_rdp = self.bridge.start_scan({"modules": ["ip"], "targets": {"rdp_host": "not a valid host"}})
        self.assertFalse(bad_rdp["ok"])
        self.assertTrue(bad_rdp.get("open_targets"))

        bad_cidr = self.bridge.start_scan({"modules": ["sweep"], "sweep_authorized": True, "targets": {"sweep": "invalid-subnet"}})
        self.assertFalse(bad_cidr["ok"])
        self.assertTrue(bad_cidr.get("open_targets"))

        too_many = self.bridge.start_watch({"targets": "1.1.1.1 8.8.8.8 9.9.9.9 4.2.2.1 4.2.2.2 4.2.2.3 4.2.2.4"})
        self.assertFalse(too_many["ok"])
        stopped = self.bridge.stop_watch()
        self.assertTrue(stopped["ok"])
        _wait_event(self.events, "watch_stopped", timeout=2.0)

        self._run_scan()
        anon_json = Path(self.folder.name) / "anon.json"
        self.bridge.save_export("json", anonymize=True, path=str(anon_json))
        self.bridge.compare_load_file("left", str(anon_json))
        curr = self.bridge.compare_use_current("right")
        self.assertTrue(curr["ok"])
        self.assertEqual(curr["right"]["hostname"], "ACC-PC-07")
        self.assertTrue(curr["anonymized_warning"])
        self.assertIn("anonymized", curr["note"].lower())

    def test_v521_ai_nmap_wireshark_and_connectors_parity(self):
        from unittest import mock
        from core.models import CheckResult, Status
        from engine import nmap_tool as nmap
        from engine import wireshark_tool as ws

        init = self.bridge.get_initial_state()
        self.assertTrue(init["ai"]["suggestions"])
        self.assertIn("verify_how_to", init)

        saved_ai = self.bridge.ai_save_settings({
            "ai_provider": "gemini",
            "ai_model": "gemini-2.5-flash",
            "ai_key": "TestGeminiKey_123456",
            "ai_notice_ack": True,
            "ai_restore": False,
            "ai_cloud": True,
        })
        self.assertTrue(saved_ai["ok"], saved_ai)
        self.assertFalse(saved_ai["ai"]["settings"]["ai_restore"])
        self.assertTrue(self.bridge.ai_check_cloud()["ok"])

        switched = self.bridge.ai_save_settings({
            "ai_provider": "openai",
            "ai_model": "gpt-4o-mini",
            "ai_endpoint": "https://api.openai.com/v1/chat/completions",
            "ai_key": "",
            "ai_notice_ack": True,
            "ai_cloud": True,
        })
        self.assertFalse(switched["ok"])
        self.assertIn("endpoint", switched["error"].lower())

        nm_bridge = NetGitBridge(
            runner=self.runner,
            store=c.ConfigStore(Path(self.folder.name) / "nm.json", FakeProtector()),
            automation=False,
            on_event=lambda n, d: self.events.append((n, d)),
            nmap_finder=lambda: "nmap",
            ws_finder=lambda: ws.Tools("tshark", "dumpcap", ""),
            ws_lister=lambda _t: [
                ws.Interface(r"\Device\NPF_ETH", "Ethernet"),
                ws.Interface(r"\Device\NPF_ETH", "Ethernet"),
                ws.Interface("lo", "Loopback"),
            ],
        )
        self.addCleanup(nm_bridge.shutdown)
        nm_bridge._snapshot = None
        nm_bridge.collect_context_sync()

        need_pub = nm_bridge.nmap_start({"target": "1.1.1.1", "profile": "quick", "authorized": True})
        self.assertFalse(need_pub["ok"])
        self.assertTrue(need_pub["needs_confirm"])
        need_vuln = nm_bridge.nmap_start({"target": "192.168.10.1", "profile": "vuln", "authorized": True})
        self.assertFalse(need_vuln["ok"])
        self.assertTrue(need_vuln["needs_confirm"])

        nm_bridge._nmap_hosts = [
            nmap.Host("192.168.10.50", "up", hostname="nas.local", ports=[
                nmap.Port(445, "tcp", "open", "smb", "Samba", scripts=[("smb-os-discovery", "Unix")])
            ])
        ]
        csv_res = nm_bridge.nmap_copy_csv(anonymize=True)
        self.assertTrue(csv_res["ok"])
        self.assertNotIn("192.168.10.50", csv_res["csv"])

        ifaces = nm_bridge.ws_interfaces()
        self.assertTrue(ifaces["ok"])
        self.assertEqual(len(ifaces["interfaces"]), 2)
        self.assertEqual(ifaces["recommended_device"], r"\Device\NPF_ETH")

        with mock.patch.object(ws, "Capture") as cap_cls, \
             mock.patch.object(ws, "decode", return_value=[]), \
             mock.patch.object(ws, "analyze_packets", return_value=[
                 CheckResult(Status.WARN, "Slow DNS", check_id="ws_dns", title="DNS", layer="Layer 5", fix_command="dns.time > 0.25")
             ]), \
             mock.patch.object(ws, "headline", return_value="1 packet insight"):
            fake_pcap = Path(self.folder.name) / "cap.pcap"
            fake_pcap.write_bytes(b"pcap")
            cap_cls.return_value.cancelled = False
            cap_cls.return_value.run.return_value = ""
            with mock.patch.object(ws, "new_capture_path", return_value=fake_pcap):
                started_ws = nm_bridge.ws_start({"device": r"\Device\NPF_ETH", "filter_key": "all", "duration": 10, "authorized": True})
                self.assertTrue(started_ws["ok"])
                _wait_event(self.events, "ws_analysing", timeout=5.0)
                ws_done = _wait_event(self.events, "ws_done", timeout=5.0)
                self.assertEqual(ws_done["insights"][0]["fix_command"], "dns.time > 0.25")

        self.assertFalse(self.bridge.connector_save("threats", {})["ok"])
        self.assertFalse(self.bridge.connector_save("alerts", {})["ok"])
        sync_ok = self.bridge.connector_save("sync", {
            "supabase_url": "https://proj1.supabase.co",
            "supabase_key": "sb_publishable_12345678901234567890",
        })
        self.assertTrue(sync_ok["ok"], sync_ok)
        sync_url_change = self.bridge.connector_save("sync", {
            "supabase_url": "https://proj2.supabase.co",
            "supabase_key": "",
        })
        self.assertFalse(sync_url_change["ok"])
        self.assertIn("url changed", sync_url_change["error"].lower())

        self.bridge.connector_save("threats", {"abuseipdb_key": "AbuseKey1234567890"})
        prev = self.bridge.connector_preview_peers()
        self.assertTrue(prev["ok"])
        self.assertEqual(prev["count"], 2)
        self.assertEqual(prev["services"], ["AbuseIPDB"])

    def test_v522_fast_seed_classification_throughput_pdf_and_endpoint_runner(self):
        from unittest import mock
        import core.logo as logo_mod
        from core.endpoint_check import EndpointJob, locate_tools, parse_endpoint_html
        from core.export import build_payload
        from core.report_exporter import render_pdf
        from core.snapshot import Snapshot
        from core.topology import classify_device
        from core.watch import WatchMonitor

        # 1. Electric violet brand icon color
        self.assertEqual(logo_mod.BRAND, (147, 51, 234))

        # 2. Fast header info seed (non-blocking, preserves lazy _snapshot=None)
        init = self.bridge.get_initial_state()
        self.assertEqual(init["version"], "5.2.7")
        self.assertTrue(init["snapshot"]["hostname"])
        self.assertTrue(init["endpoint_info"]["available"])
        self.assertIsNone(self.bridge._snapshot)
        fast = Snapshot.fast_header_info()
        self.assertTrue(fast["hostname"])

        # 3. Topology device classification
        self.assertEqual(classify_device(hostname="GW-ROUTER-01")["kind"], "router")
        self.assertEqual(classify_device(hostname="DC-SRV01", os_name="Windows Server")["kind"], "server")
        self.assertEqual(classify_device(hostname="CORP-LAPTOP", adapter="Wi-Fi")["kind"], "laptop")
        self._run_scan()
        topo = self.bridge.get_topology(anonymize=False)["topology"]
        self.assertTrue(topo["device_info"]["label"])

        # 4. Watch throughput calculation across two sample polls
        mon = WatchMonitor(["1.1.1.1"], self.runner, interval=0.5, track_throughput=True)
        with mock.patch("core.watch._read_interface_bytes", side_effect=[(1_000_000, 200_000), (2_250_000, 450_000)]):
            mon.poll_once()
            time.sleep(0.05)
            mon.poll_once()
        self.assertIsNotNone(mon.down_mbps)
        self.assertGreater(mon.down_mbps, 0.0)

        # 5. Interactive UI-styled PDF generation + link index
        pdf_bytes = render_pdf(build_payload(self.bridge._report, self.bridge._analysis, anonymize=True))
        self.assertTrue(pdf_bytes.startswith(b"%PDF"))

        # 6. EndpointCheck tools located, HTML parser extracts findings & PoCs, and background runner runs cleanly
        tools = locate_tools()
        self.assertTrue(tools.available)
        sample_html = (
            '<h1>Endpoint: TEST-PC</h1>'
            '<table class="info"><tr><td class="l">IP Address</td><td>10.0.0.5</td>'
            '<td class="l">Operating System</td><td>Windows 11</td></tr></table>'
            '<div class="stats"><div class="stat"><b>1</b><span>TOTAL ISSUES</span></div>'
            '<div class="stat h"><b>1</b><span>HIGH</span></div></div>'
            '<table class="t fd"><tr class="sHIGH"><td class="id">PC-01</td>'
            '<td class="nm">SMB signing</td><td><span class="pill HIGH">HIGH</span></td>'
            '<td>Disabled <span class="ref">[PoC-1]</span></td><td>Enable SMB signing</td></tr></table>'
            '<div class="poc"><div class="ph">PoC-1 | PC-01 | SMB signing</div>'
            '<pre>RequireSecuritySignature = False</pre></div>'
        )
        parsed = parse_endpoint_html(sample_html)
        self.assertEqual(parsed["device"]["hostname"], "TEST-PC")
        self.assertEqual(parsed["severity_counts"]["high"], 1)
        self.assertEqual(parsed["findings"][0]["poc_text"], "RequireSecuritySignature = False")

        fake_rep = Path(self.folder.name) / "ep_run"
        fake_rep.mkdir()

        class _FakeProc:
            def __init__(self, *a, **kw):
                out_dir = Path(kw["cwd"])
                (out_dir / "EndpointReport_TEST.html").write_text(sample_html, encoding="utf-8")
                self.stdout = iter([
                    "[1/65] BitLocker encryption",
                    "[65/65] Summary complete",
                    "RESULT: GOOD 64 | BAD 1 | NOT CHECKED 0",
                ])

            def wait(self):
                return 0

            def poll(self):
                return 0

        with mock.patch("core.osinfo.is_admin", return_value=True), \
             mock.patch.object(EndpointJob, "run", EndpointJob.run):
            ep_job = EndpointJob(tools=tools, label="Reception", report_root=fake_rep, popen=_FakeProc)
            res = ep_job.run()
            self.assertTrue(res.ok, res.error)
            self.assertEqual(res.good, 64)
            self.assertEqual(res.bad, 1)
            self.assertEqual(res.findings[0]["id"], "PC-01")


class LinuxWebViewEnvironment(unittest.TestCase):
    def test_configure_linux_env_sets_webkit_safety_flags_and_cleans_frozen_pixbuf(self):
        from unittest import mock
        import sys
        import webui.app as wapp

        with tempfile.TemporaryDirectory() as tmp:
            fake_meipass = str(Path(tmp) / "meipass")
            fake_pixbuf = str(Path(tmp) / "missing" / "loaders.cache")
            fake_gio = str(Path(tmp) / "missing_gio")
            orig_env = {
                "DISPLAY": ":99",
                "NETGIT_SELF_TEST": "1",
                "GDK_PIXBUF_MODULE_FILE": fake_pixbuf,
                "GIO_MODULE_DIR": fake_gio,
                "LD_LIBRARY_PATH": fake_meipass,
            }
            with mock.patch.dict(os.environ, orig_env, clear=True), \
                 mock.patch.object(wapp.osinfo, "IS_LINUX", True), \
                 mock.patch.object(wapp.osinfo, "frozen", return_value=True), \
                 mock.patch("os.path.exists", return_value=False), \
                 mock.patch.object(sys, "_MEIPASS", fake_meipass, create=True):
                wapp._configure_linux_env()
                self.assertEqual(os.environ.get("NO_AT_BRIDGE"), "1")
                self.assertEqual(os.environ.get("GDK_BACKEND"), "x11")
                self.assertEqual(os.environ.get("WEBKIT_DISABLE_COMPOSITING_MODE"), "1")
                self.assertEqual(os.environ.get("WEBKIT_DISABLE_DMABUF_RENDERER"), "1")
                self.assertEqual(os.environ.get("LIBGL_ALWAYS_SOFTWARE"), "1")
                self.assertEqual(os.environ.get("WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS"), "1")
                self.assertNotIn("GDK_PIXBUF_MODULE_FILE", os.environ)
                self.assertNotIn("GIO_MODULE_DIR", os.environ)
                self.assertIsNone(wapp._select_icon())

    def test_linux_webview_exception_triggers_browser_fallback_cleanly(self):
        from unittest import mock
        import webview
        from webview.errors import WebViewException
        import webui.app as wapp

        fake_win = mock.MagicMock()
        fake_bridge = mock.MagicMock()
        called: list[str] = []

        def fake_fallback(bridge=None, *, reason="", open_browser=True, stop_event=None):
            called.append(reason)
            return 0

        with mock.patch.object(wapp.osinfo, "IS_LINUX", True), \
             mock.patch.object(wapp, "_configure_linux_env"), \
             mock.patch.object(wapp, "_linux_gui_available", return_value=True), \
             mock.patch.object(wapp, "create_shell", return_value=(fake_win, fake_bridge)), \
             mock.patch.object(webview, "start", side_effect=WebViewException("Namespace WebKit2 not available")), \
             mock.patch.object(wapp, "run_browser_fallback", side_effect=fake_fallback), \
             mock.patch("core.instance.announce"):
            rc = wapp.main([])
            self.assertEqual(rc, 0)
            self.assertEqual(len(called), 1)
            self.assertIn("WebKit2", called[0])
            fake_bridge.shutdown.assert_called()

    def test_linux_missing_bindings_and_browser_flag_enter_fallback_directly(self):
        from unittest import mock
        import webui.app as wapp

        reasons: list[str] = []
        with mock.patch.object(wapp.osinfo, "IS_LINUX", True), \
             mock.patch.object(wapp, "_configure_linux_env"), \
             mock.patch.object(wapp, "_linux_gui_available", return_value=False), \
             mock.patch.object(wapp, "run_browser_fallback", side_effect=lambda **kw: reasons.append(kw.get("reason", "")) or 0), \
             mock.patch("core.instance.announce"):
            self.assertEqual(wapp.main([]), 0)
            self.assertEqual(wapp.main(["--browser"]), 0)
            self.assertEqual(len(reasons), 2)

    def test_linux_glib_gerror_oserror_and_runtime_error_fallback_cleanly(self):
        import sys
        import types
        from unittest import mock
        import webview
        import webui.app as wapp

        class FakeGError(Exception):
            pass

        fake_glib = types.SimpleNamespace(GError=FakeGError)
        fake_repo = types.SimpleNamespace(GLib=fake_glib)
        fake_gi = types.SimpleNamespace(repository=fake_repo)

        failures = [
            FakeGError("g-invoke-error-quark: Could not locate webkit_get_major_version: CXXABI_1.3.15 not found"),
            OSError("libwebkit2gtk-4.1.so.0: cannot open shared object file"),
            RuntimeError("WebView failed to load UI"),
        ]

        for err in failures:
            fake_win = mock.MagicMock()
            fake_bridge = mock.MagicMock()
            called: list[str] = []
            with self.subTest(exc=type(err).__name__):
                with mock.patch.dict(sys.modules, {"gi": fake_gi, "gi.repository": fake_repo, "gi.repository.GLib": fake_glib}), \
                     mock.patch.object(wapp.osinfo, "IS_LINUX", True), \
                     mock.patch.object(wapp, "ensure_linux_libstdcpp", return_value=False), \
                     mock.patch.object(wapp, "_configure_linux_env"), \
                     mock.patch.object(wapp, "_linux_gui_available", return_value=True), \
                     mock.patch.object(wapp, "create_shell", return_value=(fake_win, fake_bridge)), \
                     mock.patch.object(webview, "start", side_effect=err), \
                     mock.patch.object(wapp, "run_browser_fallback", side_effect=lambda **kw: called.append(kw.get("reason", "")) or 0), \
                     mock.patch("core.instance.announce"):
                    rc = wapp.main([])
                    self.assertEqual(rc, 0)
                    self.assertEqual(len(called), 1)
                    self.assertIn(str(err), called[0])
                    fake_bridge.shutdown.assert_called()

    def test_ensure_linux_libstdcpp_preloads_once_with_guard(self):
        from unittest import mock
        import webui.app as wapp

        host_lib = "/usr/lib/x86_64-linux-gnu/libstdc++.so.6"
        exec_calls: list[tuple[str, list[str]]] = []

        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(wapp.osinfo, "IS_LINUX", True), \
             mock.patch.object(wapp.osinfo, "frozen", return_value=True), \
             mock.patch("os.path.isfile", side_effect=lambda p: p == host_lib):
            reexeced = wapp.ensure_linux_libstdcpp(execv_fn=lambda exe, argv: exec_calls.append((exe, list(argv))))
            self.assertTrue(reexeced)
            self.assertEqual(len(exec_calls), 1)
            self.assertEqual(os.environ.get("_NETGIT_LIBSTDCPP_PRELOADED"), "1")
            self.assertEqual(os.environ.get("LD_PRELOAD"), host_lib)

            # Second pass must be a no-op because of _NETGIT_LIBSTDCPP_PRELOADED=1 guard.
            second = wapp.ensure_linux_libstdcpp(execv_fn=lambda exe, argv: exec_calls.append((exe, list(argv))))
            self.assertFalse(second)
            self.assertEqual(len(exec_calls), 1)

            # Also skip re-exec if LD_PRELOAD already includes libstdc++.so.6.
            os.environ.pop("_NETGIT_LIBSTDCPP_PRELOADED", None)
            third = wapp.ensure_linux_libstdcpp(execv_fn=lambda exe, argv: exec_calls.append((exe, list(argv))))
            self.assertFalse(third)
            self.assertEqual(len(exec_calls), 1)

    def test_local_browser_server_auth_rpc_and_headless_guidance(self):
        import io
        import json
        import urllib.error
        import urllib.request
        from unittest import mock
        import webui.app as wapp
        from webui.browser_server import LocalBrowserServer

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        bridge = NetGitBridge(
            runner=FakeRunner(),
            store=c.ConfigStore(Path(folder.name) / "cfg.json", FakeProtector()),
            automation=False,
        )
        server = LocalBrowserServer(bridge)
        url = server.start()
        self.addCleanup(server.stop)
        self.assertIn("127.0.0.1:", url)

        # Unauthenticated request rejected cleanly (403)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"{server.base_url}/index.html")
        self.assertEqual(ctx.exception.code, 403)

        # Valid token loads UI HTML with injected bridge shim and executes real RPC
        with urllib.request.urlopen(url) as resp:
            html_body = resp.read().decode("utf-8")
            self.assertIn("/_netgit/bridge.js", html_body)

        req = urllib.request.Request(
            f"{server.base_url}/_netgit/api/get_initial_state",
            data=json.dumps({"args": []}).encode("utf-8"),
            headers={"X-NetGit-Token": server.token, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            rpc_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(rpc_data["version"], "5.2.7")

        # Disallowed/private RPC rejected cleanly (404)
        bad_req = urllib.request.Request(
            f"{server.base_url}/_netgit/api/_emit",
            data=b"{}",
            headers={"X-NetGit-Token": server.token, "Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(bad_req)
        self.assertEqual(ctx2.exception.code, 404)

        # True headless SSH session prints helpful CLI hint instead of raising
        buf = io.StringIO()
        with mock.patch("webui.browser_server.has_graphical_session", return_value=False), \
             mock.patch("sys.stderr", buf):
            rc = wapp.run_browser_fallback(bridge=NetGitBridge(runner=FakeRunner(), automation=False, store=c.ConfigStore(Path(folder.name) / "cfg2.json", FakeProtector())), open_browser=False)
            self.assertEqual(rc, 1)
            self.assertIn("python cli.py", buf.getvalue())

    def test_browser_server_serves_styled_assets_cookies_and_bridge_shim(self):
        import http.cookiejar
        import json
        import shutil
        import sys
        import urllib.error
        import urllib.request
        from unittest import mock
        from webui.browser_server import LocalBrowserServer, SESSION_COOKIE_NAME

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        bridge = NetGitBridge(
            runner=FakeRunner(),
            store=c.ConfigStore(Path(folder.name) / "cfg.json", FakeProtector()),
            automation=False,
        )
        server = LocalBrowserServer(bridge, assets_dir=ASSETS)
        entry_url = server.start()
        self.addCleanup(server.stop)

        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

        # Initial /index.html?token=... sets HttpOnly SameSite=Strict session cookie and rewrites asset URLs
        with opener.open(entry_url) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("text/html", resp.headers.get("Content-Type", ""))
            set_cookie = resp.headers.get("Set-Cookie", "")
            self.assertIn(f"{SESSION_COOKIE_NAME}={server.token}", set_cookie)
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("SameSite=Strict", set_cookie)
            html_body = resp.read().decode("utf-8")
            self.assertIn(f"styles.css?token={server.token}", html_body)
            self.assertIn(f"app.js?token={server.token}", html_body)
            self.assertIn(f"/_netgit/bridge.js?token={server.token}", html_body)

        # Cookie-authenticated requests WITHOUT ?token= must return 200 with valid Content-Type
        with opener.open(f"{server.base_url}/styles.css") as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("text/css", resp.headers.get("Content-Type", ""))
            css_text = resp.read().decode("utf-8")
            self.assertIn("--bg-canvas", css_text)
            self.assertTrue(len(css_text) > 1000)

        with opener.open(f"{server.base_url}/app.js") as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("application/javascript", resp.headers.get("Content-Type", ""))
            js_text = resp.read().decode("utf-8")
            self.assertIn("hydrateFromBackend", js_text)
            self.assertTrue(len(js_text) > 1000)

        with opener.open(f"{server.base_url}/_netgit/bridge.js") as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("application/javascript", resp.headers.get("Content-Type", ""))
            bridge_text = resp.read().decode("utf-8")
            self.assertIn("window.pywebview", bridge_text)
            self.assertIn(server.token, bridge_text)

        # Secondary endpoint.html page also injects bridge shim and tokenized styles.css
        with opener.open(f"{server.base_url}/endpoint.html?token={server.token}") as resp:
            self.assertEqual(resp.status, 200)
            ep_html = resp.read().decode("utf-8")
            self.assertIn(f"styles.css?token={server.token}", ep_html)
            self.assertIn(f"/_netgit/bridge.js?token={server.token}", ep_html)

        # Tokenized URLs extracted from HTML also work cleanly without cookies
        for rel in (f"/styles.css?token={server.token}", f"/app.js?token={server.token}", f"/_netgit/bridge.js?token={server.token}"):
            with urllib.request.urlopen(f"{server.base_url}{rel}") as resp:
                self.assertEqual(resp.status, 200)
                expected_ct = "text/css" if rel.startswith("/styles.css") else "application/javascript"
                self.assertIn(expected_ct, resp.headers.get("Content-Type", ""))
                self.assertTrue(len(resp.read()) > 100)

        # Unauthenticated static asset requests AND non-loopback Host headers remain forbidden (403)
        for bad_url in (
            f"{server.base_url}/styles.css",
            f"{server.base_url}/app.js",
            f"{server.base_url}/_netgit/bridge.js",
            f"{server.base_url}/_netgit/events",
        ):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad_url)
            self.assertEqual(ctx.exception.code, 403)

        bad_host_req = urllib.request.Request(
            f"{server.base_url}/styles.css?token={server.token}",
            headers={"Host": "evil.example"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_host:
            urllib.request.urlopen(bad_host_req)
        self.assertEqual(ctx_host.exception.code, 403)

        # Cookie-authenticated POST RPC works when valid session cookie is present
        cookie_rpc = urllib.request.Request(
            f"{server.base_url}/_netgit/api/get_initial_state",
            data=json.dumps({"args": []}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(cookie_rpc) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read().decode("utf-8"))["version"], "5.2.7")

        # Linux localhost Host-header & core v5.2.7 RPC parity over loopback HTTP
        import http.client
        from urllib.parse import urlparse
        parsed = urlparse(server.base_url)
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
        try:
            conn.request(
                "POST",
                "/_netgit/api/get_initial_state",
                body=json.dumps({"args": []}).encode("utf-8"),
                headers={
                    "Host": f"localhost:{parsed.port}",
                    "X-NetGit-Token": server.token,
                    "Content-Type": "application/json",
                },
            )
            loc_resp = conn.getresponse()
            self.assertEqual(loc_resp.status, 200)
            self.assertEqual(json.loads(loc_resp.read().decode("utf-8"))["version"], "5.2.7")
        finally:
            conn.close()

        for fn, args, check in (
            ("get_topology", [False, False, True], lambda d: self.assertTrue(d.get("ok") and d["topology"].get("neighbors"))),
            ("set_language", ["ml"], lambda d: self.assertEqual(d.get("language"), "ml")),
            ("prepare_it_ticket", ["en"], lambda d: self.assertTrue(d.get("ok") and d.get("text"))),
            ("ai_ask", ["Summarize topology peers", "offline", "ml"], lambda d: self.assertTrue(d.get("ok") and d.get("text"))),
        ):
            rpc = urllib.request.Request(
                f"{server.base_url}/_netgit/api/{fn}",
                data=json.dumps({"args": args}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(rpc) as resp:
                self.assertEqual(resp.status, 200)
                check(json.loads(resp.read().decode("utf-8")))

        # Frozen _MEIPASS bundle resolves webui/assets cleanly without 404
        meipass_dir = Path(folder.name) / "meipass_bundle"
        bundled_assets = meipass_dir / "webui" / "assets"
        bundled_assets.mkdir(parents=True)
        for fname in ("index.html", "styles.css", "app.js", "endpoint.html"):
            shutil.copy2(ASSETS / fname, bundled_assets / fname)
        with mock.patch.object(sys, "_MEIPASS", str(meipass_dir), create=True):
            self.assertEqual(web_assets_dir(), bundled_assets.resolve())

    def test_v526_fast_discovery_refresh_ai_context_and_xml_reports(self):
        import xml.etree.ElementTree as ET
        from core.endpoint_check import parse_xml_preview, render_endpoint_xml, write_endpoint_xml
        from core.export import save_report

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        events = []
        bridge = NetGitBridge(
            runner=FakeRunner(),
            store=c.ConfigStore(Path(folder.name) / "cfg.json", FakeProtector()),
            automation=False,
            engines=fake_engines(),
            on_event=lambda ev, data: events.append((ev, data)),
        )
        self.addCleanup(bridge.shutdown)

        # 1. AI offline answer uses immediate fast host context before a scan finishes
        init = bridge.get_initial_state()
        self.assertEqual(init["version"], "5.2.7")
        self.assertIsNone(bridge._snapshot)
        ans = bridge.ai_ask("What is my IP address and hostname?", mode="offline")
        self.assertTrue(ans["ok"])
        self.assertIn(init["snapshot"]["hostname"], ans["text"])

        # 2. Refresh from start clears snapshot, emits immediate reset seed and background update
        bridge._snapshot = object()
        res_ref = bridge.refresh_from_start()
        self.assertTrue(res_ref["ok"])
        self.assertTrue(res_ref["reset"])
        first_ctx = _wait_event(events, "context_updated", timeout=5.0)
        self.assertIn("snapshot", first_ctx)
        self.assertTrue(first_ctx["snapshot"]["hostname"])
        # Wait briefly for background full collect to finish emitting second update
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and sum(1 for n, _ in events if n == "context_updated") < 2:
            time.sleep(0.02)
        self.assertGreaterEqual(sum(1 for n, _ in events if n == "context_updated"), 2)
        self.assertIsNotNone(bridge._snapshot)

        # 3. Endpoint XML report generation, viewing, opening, and XXE safety rejection
        bridge._ep_last_outcome = {
            "ok": True,
            "platform": "Windows",
            "duration_s": 1.2,
            "good": 60,
            "bad": 2,
            "not_checked": 3,
            "checks_done": 65,
            "checks_total": 65,
            "report_dir": folder.name,
            "severity_counts": {"critical": 1, "high": 1, "medium": 0, "low": 0},
            "device": {"hostname": "SEC-HOST-01", "ip_address": "10.20.30.40", "os": "Windows 11"},
            "findings": [
                {
                    "id": "F-1",
                    "severity": "CRITICAL",
                    "title": "SMBv1 Enabled",
                    "description": "Legacy SMBv1 protocol active.",
                    "recommendation": "Disable SMBv1.",
                    "poc_id": "PoC-1",
                    "poc_text": "Get-SmbServerConfiguration -> EnableSMB1Protocol = True",
                }
            ],
            "not_checked_items": [
                {"id": "NC-1", "title": "BitLocker Status", "reason": "Requires Administrator privileges"}
            ],
        }
        xml_res = bridge.ep_get_xml()
        self.assertTrue(xml_res["ok"], xml_res)
        self.assertTrue(Path(xml_res["path"]).is_file())
        ET.fromstring(xml_res["xml"])
        self.assertIn("SMBv1 Enabled", xml_res["xml"])
        self.assertIn("BitLocker Status", xml_res["xml"])

        opened = bridge.open_xml_file(xml_res["path"])
        self.assertTrue(opened["ok"], opened)
        self.assertEqual(opened["summary"]["root_tag"], "netgitEndpointReport")
        self.assertEqual(opened["summary"]["findings"][0]["severity"], "CRITICAL")
        self.assertEqual(opened["summary"]["not_checked_items"][0]["title"], "BitLocker Status")

        # Browser fallback ep_open_report("xml") returns a tokenized download URL
        bridge._browser_url = "http://127.0.0.1:59999"
        bridge._browser_token = "tok123"
        ep_dl = bridge.ep_open_report("xml")
        self.assertTrue(ep_dl["ok"])
        self.assertIn("/_netgit/download?", ep_dl["download_url"])

        # Reject XML with DOCTYPE / ENTITY (XXE defense)
        evil_xml = Path(folder.name) / "evil.xml"
        evil_xml.write_text('<!DOCTYPE foo [<!ENTITY xxe "bad">]><root>&xxe;</root>', encoding="utf-8")
        rejected = bridge.open_xml_file(str(evil_xml))
        self.assertFalse(rejected["ok"])
        self.assertIn("DTD", rejected["error"])
        with self.assertRaises(ValueError):
            parse_xml_preview(evil_xml.read_text(encoding="utf-8"))

        # 4. Full 360 scan report XML export honors default anonymization
        bridge._report = None
        scan_ev = []
        bridge._external_event_cb = lambda ev, data: scan_ev.append((ev, data))
        scan_mods = [k for k in BY_KEY if k != "sweep"][:2]
        res_scan = bridge.start_scan({"modules": scan_mods, "targets": {}, "sweep_authorized": False})
        self.assertTrue(res_scan["ok"], res_scan)
        _wait_event(scan_ev, "scan_done", timeout=15.0)
        xml_out = Path(folder.name) / "diag.xml"
        ex_res = bridge.save_export("xml", anonymize=True, path=str(xml_out))
        self.assertTrue(ex_res["ok"])
        xml_body = xml_out.read_text(encoding="utf-8")
        self.assertIn("<netgitReport", xml_body)
        ET.fromstring(xml_body)

    def test_as_invoker_posture_relaunch_and_tool_privilege_hints(self):
        from unittest import mock
        from core import osinfo
        import webui.app as wapp

        # 1. Argument parsing for initial view after on-demand UAC relaunch
        self.assertEqual(wapp._initial_view_from_args([]), "dashboard")
        self.assertEqual(wapp._initial_view_from_args(["--open-endpoint"]), "endpoint")
        self.assertEqual(wapp._initial_view_from_args(["--view", "nmap"]), "nmap")

        # 2. On-demand Windows relaunch_as_admin helper (ShellExecuteW 'runas')
        calls = []

        def fake_shell_ok(hwnd, verb, exe, params, cwd, show):
            calls.append((verb, exe, params, cwd, show))
            return 42

        with mock.patch.object(osinfo, "IS_WINDOWS", True), \
             mock.patch.object(osinfo, "is_admin", return_value=False), \
             mock.patch.object(osinfo, "frozen", return_value=True):
            ok_res = osinfo.relaunch_as_admin("endpoint", shell_execute=fake_shell_ok)
            self.assertTrue(ok_res["ok"])
            self.assertTrue(ok_res["launched"])
            self.assertEqual(calls[-1][0], "runas")
            self.assertIn("--open-endpoint", calls[-1][2])

            cancel_res = osinfo.relaunch_as_admin("nmap", shell_execute=lambda *a: 5)
            self.assertFalse(cancel_res["ok"])
            self.assertTrue(cancel_res["cancelled"])

            already_res = None
            with mock.patch.object(osinfo, "is_admin", return_value=True):
                already_res = osinfo.relaunch_as_admin("endpoint", shell_execute=fake_shell_ok)
            self.assertTrue(already_res["already_admin"])

        with mock.patch.object(osinfo, "IS_WINDOWS", False):
            lin_res = osinfo.relaunch_as_admin("endpoint")
            self.assertFalse(lin_res["ok"])
            self.assertIn("sudo", lin_res["error"].lower())

        # 3. Standard-user Endpoint Security runs unprivileged read-only posture checks cleanly
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        events = []
        bridge = NetGitBridge(
            runner=FakeRunner(),
            store=c.ConfigStore(Path(folder.name) / "cfg.json", FakeProtector()),
            automation=False,
            initial_view="endpoint",
            on_event=lambda ev, data: events.append((ev, data)),
        )
        self.addCleanup(bridge.shutdown)
        self.assertEqual(bridge.get_initial_state()["initial_view"], "endpoint")

        with mock.patch("core.osinfo.is_admin", return_value=False):
            ep_res = bridge.ep_start({"label": "StdUserTest"})
            self.assertTrue(ep_res["ok"], ep_res)
            self.assertEqual(ep_res.get("mode"), "posture")
            done = _wait_event(events, "ep_done", timeout=10.0)
            self.assertTrue(done["ok"], done)
            self.assertTrue(done["posture_only"])
            self.assertTrue(done["needs_admin"])
            self.assertGreater(len(done["findings"]), 0)
            self.assertTrue(any("EP-ADMIN" == item.get("id") or "root" in item.get("id", "").lower() for item in done["not_checked_items"]))
            self.assertTrue(done.get("xml_path") and Path(done["xml_path"]).is_file())
            self.assertTrue(done.get("html_path") and Path(done["html_path"]).is_file())

            # Tool privilege hints when Nmap / Wireshark hit permission errors as standard user
            need_n, hint_n = bridge._privilege_hint("TCP/IP fingerprinting (requires root privileges).", "nmap")
            self.assertTrue(need_n)
            self.assertIn("Administrator", hint_n)

            need_w, hint_w = bridge._privilege_hint("The capture session could not be initiated (Access is denied; Npcap).", "wireshark")
            self.assertTrue(need_w)
            self.assertIn("Npcap", hint_w)

        with mock.patch("core.osinfo.is_admin", return_value=True):
            self.assertEqual(bridge._privilege_hint("requires root privileges", "nmap"), (False, ""))

    def test_v527_topology_netdiscover_startup_modules_and_bilingual_ai(self):
        html = (ASSETS / "index.html").read_text(encoding="utf-8")
        css = (ASSETS / "styles.css").read_text(encoding="utf-8")
        js = (ASSETS / "app.js").read_text(encoding="utf-8")

        # 1. Bundled UI contains v5.2.7 immediate Dashboard modules, IT Support ticket triggers,
        #    self-device topology highlight, and EN/Malayalam language switcher without external URLs.
        for el_id in (
            "dash-modules-panel", "dash-modules-grid", "dash-mod-counter",
            "dash-run-selected-btn", "dash-ticket-btn", "scan-ticket-btn",
            "lang-switcher", "ai-lang-switcher", "topo-discovery-source",
        ):
            self.assertIn(f'id="{el_id}"', html)
        self.assertIn("v5.2.7", html)
        for token in ("topo-node-self", "topo-self-row", "badge-self", "mod-card-it", "ai-typing-dots"):
            self.assertIn(token, css)
        for token in ("renderModuleCardsInto", "applyLanguage", "prepareItTicket", "formatAiBodyHtml", "THIS DEVICE", "5.2.7"):
            self.assertIn(token, js)

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        bridge = NetGitBridge(
            runner=FakeRunner(),
            store=c.ConfigStore(Path(folder.name) / "cfg.json", FakeProtector()),
            automation=False,
            engines=fake_engines(),
        )
        self.addCleanup(bridge.shutdown)

        # 2. Startup exposes all 4 module categories (11 checks/modules) & quick actions immediately
        init = bridge.get_initial_state()
        self.assertEqual(init["version"], "5.2.7")
        self.assertEqual(init["language"], "en")
        self.assertEqual(init["groups"], list(GROUPS))
        self.assertEqual(len(init["modules"]), len(BY_KEY))
        self.assertGreaterEqual(len(init["ai"]["quick_actions"]["en"]), 4)
        self.assertGreaterEqual(len(init["ai"]["quick_actions"]["ml"]), 4)

        # 3. Topology discovers peers, marks "This Device" prominently, resolves hostnames, and masks on anonymize=True
        topo_open = bridge.get_topology(anonymize=False, discover=True)
        self.assertTrue(topo_open["ok"], topo_open)
        neighbors = topo_open["topology"]["neighbors"]
        self.assertTrue(any(n.get("is_self") for n in neighbors))
        self.assertTrue(any(n.get("hostname") for n in neighbors))
        self.assertTrue(topo_open["topology"].get("discovery_source"))

        topo_masked = bridge.get_topology(anonymize=True, discover=False)
        self.assertTrue(topo_masked["ok"])
        masked_text = json.dumps(topo_masked["topology"])
        self.assertNotIn("gw-office.corp.example.in", masked_text)

        # 4. Bilingual AI switcher (English / Malayalam with safe fallback) & IT Support Ticket summary
        ml_set = bridge.set_language("ml")
        self.assertTrue(ml_set["ok"])
        self.assertEqual(ml_set["language"], "ml")
        ans_ml = bridge.ai_ask("Summarize topology devices", mode="offline", lang="ml")
        self.assertTrue(ans_ml["ok"])
        self.assertEqual(ans_ml["language"], "ml")
        self.assertTrue(any("\u0d00" <= ch <= "\u0d7f" for ch in ans_ml["text"]))

        fallback_set = bridge.set_language("xx-invalid")
        self.assertEqual(fallback_set["language"], "en")

        ticket = bridge.prepare_it_ticket("en")
        self.assertTrue(ticket["ok"])
        self.assertTrue(ticket["text"])


if __name__ == "__main__":
    unittest.main()
