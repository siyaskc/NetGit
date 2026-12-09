"""Pywebview UI assets, reduced-motion, interactive bot & NetGitBridge end-to-end backend tests."""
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
        for fname in ("index.html", "styles.css", "app.js"):
            text = (ASSETS / fname).read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"https?://", text, re.IGNORECASE), f"external URL in {fname}")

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

    def test_interactive_cursor_tracking_and_blinking_bot_present(self):
        html = (ASSETS / "index.html").read_text(encoding="utf-8")
        js = (ASSETS / "app.js").read_text(encoding="utf-8")
        for el_id in ("bot-stage", "bot-pupil-l", "bot-pupil-r", "bot-lid-l", "bot-lid-r"):
            self.assertIn(f'id="{el_id}"', html)
        self.assertIn("mousemove", js)
        self.assertIn("blinkBot", js)
        self.assertIn("isReducedMotion", js)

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


if __name__ == "__main__":
    unittest.main()
