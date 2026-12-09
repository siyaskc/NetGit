"""Every Qt page builds and does its basic job (offscreen)."""
import os
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    import PySide6  # noqa: F401
    HAVE_QT = True
except ImportError:      # pragma: no cover
    HAVE_QT = False

from tests.fakes import FakeProtector, FakeRunner, fake_engines


@unittest.skipUnless(HAVE_QT, "PySide6 not installed")
class Pages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from qtui.app import create_application
        cls.app = create_application()

    def setUp(self):
        from core.connectors import ConfigStore
        from qtui.main_window import NetGitWindow
        self.folder = tempfile.TemporaryDirectory()
        self.window = NetGitWindow(runner=FakeRunner(), automation=False, engines=fake_engines(),
                                   store=ConfigStore(Path(self.folder.name) / "config.json", FakeProtector()))
        self.window.show()

    def tearDown(self):
        self.window.close()
        self.folder.cleanup()

    def pump(self, until=lambda: False, seconds=20.0):
        end = time.time() + seconds
        while time.time() < end and not until():
            self.app.processEvents()
            time.sleep(0.005)
        self.app.processEvents()

    def scan(self):
        self.window.run_from_header()
        self.pump(lambda: self.window.report is not None)

    def test_every_page_builds(self):
        from qtui.pages import PAGE_SPECS
        for key in PAGE_SPECS:
            self.window.show_page(key)
            self.pump(seconds=0.05)
            self.assertEqual(self.window.stack.currentWidget(), self.window.pages[key])
            self.assertNotEqual(type(self.window.pages[key]).__name__, "PlaceholderPage", key)

    def test_export_writes_anonymized_files(self):
        self.scan()
        page = self.window.pages["export"]
        self.assertIn("ACC-PC-07", self.window.report.system["hostname"])
        for ext in ("txt", "html", "json"):
            path = str(Path(self.folder.name) / f"r.{ext}")
            self.assertTrue(page.save(ext, path))
            self.assertNotIn("ACC-PC-07", Path(path).read_text(encoding="utf-8"))
        page.anonymize.setChecked(False)
        raw = str(Path(self.folder.name) / "raw.txt")
        self.assertTrue(page.save("txt", raw))
        self.assertIn("ACC-PC-07", Path(raw).read_text(encoding="utf-8"))

    def test_compare_current_scan_with_itself_has_no_differences(self):
        self.scan()
        page = self.window.pages["compare"]
        page.use_current("a")
        page.use_current("b")
        page.compare()
        self.pump(seconds=0.1)
        self.assertIn("0 difference", page.message.text())

    def test_assistant_offline_answer_and_clear(self):
        self.scan()
        page = self.window.pages["assistant"]
        page.ask("why is my dns failing?")
        self.assertIn("NetGit (offline)", page.transcript.toPlainText())
        page.clear()
        self.assertNotIn("dns failing", page.transcript.toPlainText())

    def test_assistant_cloud_needs_setup_first(self):
        page = self.window.pages["assistant"]
        page.set_mode("Cloud AI")
        self.assertEqual(page.mode_name, "Offline agent")
        self.assertEqual(page.stack.currentIndex(), 1)

    def test_bot_is_transparent_and_respects_no_effects(self):
        from qtui.bot import BotWidget, DEFAULT_GAZE
        os.environ["NETGIT_NO_EFFECTS"] = "1"
        try:
            still = BotWidget(120)
            still.show()
            self.assertFalse(still.animating)
            still.look_at_local(still.rect().center())
            self.assertEqual(still.gaze, DEFAULT_GAZE)
        finally:
            del os.environ["NETGIT_NO_EFFECTS"]
        moving = BotWidget(120)
        moving.show()
        self.assertTrue(moving.animating)
        self.pump(seconds=0.2)
        self.assertGreater(moving.frames, 0)
        image = moving.grab().toImage()
        self.assertEqual(image.pixelColor(2, 2).alpha(), 0)        # no square backdrop
        moving.hide()
        self.assertFalse(moving.animating)

    def test_bot_tracks_cursor_and_blinks(self):
        from PySide6.QtCore import QPointF
        from qtui.bot import BotWidget
        bot = BotWidget(140)
        bot.show()
        self.pump(seconds=0.08)
        bot.look_at_local(QPointF(6.0, 50.0))
        self.pump(seconds=0.25)
        left_x = bot.gaze[0]
        self.assertLess(left_x, -0.25)

        bot.look_at_local(QPointF(134.0, 110.0))
        self.pump(seconds=0.25)
        right_x, down_y = bot.gaze
        self.assertGreater(right_x, 0.25)
        self.assertGreater(down_y, 0.0)

        bot.trigger_blink()
        peaks = []
        for _ in range(10):
            self.pump(seconds=0.035)
            peaks.append(bot.blink)
        self.assertGreater(max(peaks), 0.5)
        self.pump(seconds=0.25)
        self.assertLess(bot.blink, 0.2)
        bot.hide()

    def test_topology_page_and_anonymized_copy(self):
        from core import profiles
        from core.topology import extract_topology, format_topology_text
        scan = self.window.pages["scan"]
        scan.card.select(profiles.PRESETS["topology"][1])
        self.scan()
        self.window.show_page("topology")
        page = self.window.pages["topology"]
        self.pump(seconds=0.1)
        self.assertGreater(page.hops_tree.topLevelItemCount(), 0)
        self.assertGreater(page.neighbors_tree.topLevelItemCount(), 0)
        anon_text = format_topology_text(extract_topology(self.window.report, anonymize=True))
        raw_text = format_topology_text(extract_topology(self.window.report, anonymize=False))
        self.assertIn("192.168.10.1", raw_text)
        self.assertNotIn("192.168.10.", anon_text)
        self.assertNotIn("AA-BB-CC", anon_text)
        self.assertNotIn("ACC-PC-07", anon_text)

    def test_watch_page_runs_and_stops(self):
        page = self.window.pages["watch"]
        page.targets.setText("8.8.8.8")
        page.start()
        self.assertIsNotNone(page.monitor)
        self.pump(lambda: "8.8.8.8" in page.panels and page.panels["8.8.8.8"].values["sent"].text() != "–", 10)
        page.stop()
        self.assertIsNone(page.monitor)

    def test_nmap_and_wireshark_missing_tools_show_guides(self):
        from qtui.nmap_page import NmapPage
        from qtui.wireshark_page import WiresharkPage
        n = NmapPage(self.window, "nmap", finder=lambda: None)
        w = WiresharkPage(self.window, "wireshark", finder=lambda: None)
        n.show()
        w.show()
        self.assertTrue(n.guide.isVisible() and not n.start_button.isEnabled() and not n.results.isVisible())
        self.assertTrue(w.guide.isVisible() and not w.start_button.isEnabled())

    def test_nmap_requires_authorization(self):
        from qtui.nmap_page import NmapPage
        n = NmapPage(self.window, "nmap", finder=lambda: "/usr/bin/nmap")
        n.target.setText("192.168.1.0/24")
        n.start()
        self.assertIn("authorized", n.status.text())
        self.assertIsNone(n.job)

    def test_connectors_save_validates_and_never_stores_blank(self):
        page = self.window.pages["connectors"]
        page.save_threats()
        self.assertIn("Type a key first", page.status["threats"].text())
        page.entries["webhook_url"].setText("http://insecure.example/hook")
        page.save_webhook()
        self.assertFalse(self.window.store.has("webhook_url"))

    def test_verify_dialog_matches_pasted_hash(self):
        import hashlib
        from qtui.verify_dialog import VerifyDialog
        file = Path(self.folder.name) / "netgit.bin"
        file.write_bytes(b"hello")
        digest = hashlib.sha256(b"hello").hexdigest()
        dialog = self.window.open_verify()
        dialog._picker = lambda: str(file)
        dialog.choose()
        dialog.expected.setText(digest)
        dialog.start()
        self.pump(lambda: dialog.result is not None, 10)
        self.assertEqual(dialog.result.status, "match")
        dialog.close()

    def test_close_stops_background_work(self):
        self.window.pages["watch"]
        self.window.close()
        self.assertTrue(self.window._closing)


if __name__ == "__main__":
    unittest.main()
