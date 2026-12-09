"""Qt Scan page, ring, dashboard rail and header actions (offscreen)."""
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
class ScanFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from qtui.app import create_application
        cls.app = create_application()

    def setUp(self):
        from core.connectors import ConfigStore
        from qtui.main_window import NetGitWindow
        self.folder = tempfile.TemporaryDirectory()
        runner = FakeRunner()
        runner.dead_dns, runner.system_dns = {"192.168.10.10", "192.168.10.11"}, False
        self.window = NetGitWindow(runner=runner, automation=False, engines=fake_engines(),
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

    def run_scan(self):
        self.window.run_from_header()
        self.pump(lambda: self.window.report is not None)
        scan = self.window.pages["scan"]
        self.pump(lambda: not scan.ring.animating)
        return scan

    def test_ring_counters_and_cards_after_scan(self):
        scan = self.run_scan()
        counts = self.window.report.counts()
        self.assertEqual(scan.ring.percent(), 100)
        self.assertEqual(scan.phase.text(), "Scan complete")
        self.assertEqual(scan.badges["PASS"].text(), f"{counts['PASS']} pass")
        self.assertEqual(scan.badges["FAIL"].text(), f"{counts['FAIL']} fail")
        done, total = scan.count.text().split(" checks")[0].split(" / ")
        self.assertEqual(done, total)
        self.assertTrue(scan.run_button.isEnabled() and not scan.cancel_button.isEnabled())
        self.assertTrue(self.window.header.run_button.isEnabled())
        self.assertGreater(len(scan.cards), 0)
        self.assertIsNotNone(scan.topology_summary)
        self.assertIn("192.168.10.1", scan.topology_summary.gateway_badge.text())
        # failing checks open by default
        self.assertTrue(all(c.expanded for c in scan.cards if c.result.status.value == "FAIL"))

    def test_split_profile_sections_exist(self):
        scan = self.window.pages["scan"]
        self.assertEqual(set(scan.card.sections), {"IT Support", "Networking", "Topology", "Security"})
        self.assertIn("topology", scan.card.boxes)
        self.assertIn("path", scan.card.boxes)

    def test_header_search_filters_and_clears(self):
        scan = self.run_scan()
        total = len(scan.cards)
        self.window.search_checks("dns")
        shown = len(scan.cards)
        self.assertTrue(0 < shown < total)
        self.window.search_checks("")
        self.assertEqual(len(scan.cards), total)
        scan.set_filter("Issues")
        self.assertTrue(all(c.result.status.value in ("FAIL", "WARN") for c in scan.cards))

    def test_dashboard_rail_mirrors_counts_and_collapses_when_narrow(self):
        self.run_scan()
        dashboard = self.window.pages["dashboard"]
        counts = self.window.report.counts()
        self.assertEqual(dashboard.rail.counts["PASS"].text(), str(counts["PASS"]))
        self.window.show_page("dashboard")
        self.window.resize(1500, 820)
        self.pump(seconds=0.3)
        self.assertTrue(dashboard.rail.isVisible())
        self.window.resize(980, 820)
        self.pump(seconds=0.3)
        self.assertFalse(dashboard.rail.isVisible())

    def test_scan_refuses_unauthorized_sweep(self):
        scan = self.window.pages["scan"]
        scan.card.apply_preset("all")
        scan.card.consent.setChecked(False)
        self.assertIsNone(scan.plan())
        self.assertIn("authorization", scan.status.text())

    def test_progress_ring_unit(self):
        from qtui.widgets import ProgressRing
        ring = ProgressRing(100, 8)
        ring.set_fraction(0.52, "in progress", animate=False)
        self.assertEqual(ring.percent(), 52)
        ring.set_fraction(5, animate=False)
        self.assertEqual(ring.percent(), 100)
        ring.reset()
        self.assertEqual((ring.percent(), ring.caption), (0, "ready"))
        image = ring.grab().toImage()
        self.assertEqual(image.width(), 100)

    def test_ring_jumps_when_effects_are_off(self):
        from qtui.widgets import ProgressRing
        os.environ["NETGIT_NO_EFFECTS"] = "1"
        try:
            ring = ProgressRing(100, 8)
            ring.show()
            ring.set_fraction(0.8)
            self.assertFalse(ring.animating)
            self.assertEqual(ring.percent(), 80)
        finally:
            del os.environ["NETGIT_NO_EFFECTS"]


if __name__ == "__main__":
    unittest.main()
