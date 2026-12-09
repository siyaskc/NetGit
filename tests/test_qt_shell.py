"""Qt shell: lazy pages, glass painting, restore safety, NETGIT_NO_EFFECTS. Runs headless (offscreen)."""
import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QColor
    HAVE_QT = True
except ImportError:          # pragma: no cover
    HAVE_QT = False

from tests.fakes import FakeRunner


@unittest.skipUnless(HAVE_QT, "PySide6 not installed")
class Shell(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from qtui.app import create_application
        cls.app = create_application()

    def make(self):
        from core.connectors import ConfigStore
        import tempfile
        from pathlib import Path
        from tests.fakes import FakeProtector
        from qtui.main_window import NetGitWindow
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        window = NetGitWindow(runner=FakeRunner(), automation=False,
                              store=ConfigStore(Path(folder.name) / "config.json", FakeProtector()))
        self.addCleanup(window.close)
        window.show()
        return window

    def pump(self, ms=200):
        import time
        end = time.time() + ms / 1000
        while time.time() < end:
            self.app.processEvents()
            time.sleep(0.005)

    def test_title_nav_and_lazy_pages(self):
        from PySide6.QtWidgets import QLabel
        w = self.make()
        self.assertEqual(w.windowTitle(), "NetGit")
        brand_texts = [lbl.text() for lbl in w.sidebar.findChildren(QLabel)]
        self.assertIn("NetGit", brand_texts)
        self.assertFalse(any("Advisor" in txt or "Troubleshooting" in txt for txt in brand_texts))
        self.assertEqual(list(w.pages), ["dashboard"])
        w.show_page("topology")
        self.assertIn("topology", w.pages)
        self.assertTrue(w.sidebar.buttons["topology"].isChecked())
        w.show_page("export")
        self.assertIn("export", w.pages)
        self.assertTrue(w.sidebar.buttons["export"].isChecked())
        self.assertFalse(w.sidebar.buttons["dashboard"].isChecked())

    def test_checkbox_checked_and_unchecked_visual_clarity(self):
        from PySide6.QtWidgets import QCheckBox
        w = self.make()
        w.show_page("scan")
        scan = w.pages["scan"]
        boxes = [
            w.sidebar.auto_updates,
            scan.card.boxes["physical"],
            scan.card.boxes["path"],
            scan.card.boxes["topology"],
            scan.card.boxes["sweep"],
            scan.card.consent,
        ]
        for box in boxes:
            self.assertIsInstance(box, QCheckBox)

        def indicator_colors(box: QCheckBox):
            box.ensurePolished()
            self.pump(30)
            img = box.grab().toImage()
            # Sample inside the 18x18 indicator on the left edge
            blue_hits = 0
            white_hits = 0
            light_bg_hits = 0
            dark_hits = 0
            for y in range(2, min(img.height() - 2, 22)):
                for x in range(2, 20):
                    c = QColor(img.pixel(x, y))
                    if c.blue() > 200 and c.red() < 80:
                        blue_hits += 1
                    if c.red() > 235 and c.green() > 235 and c.blue() > 235:
                        white_hits += 1
                    if c.red() > 215 and c.green() > 220 and c.blue() > 225:
                        light_bg_hits += 1
                    if c.red() < 60 and c.green() < 60 and c.blue() < 60:
                        dark_hits += 1
            return blue_hits, white_hits, light_bg_hits, dark_hits

        target_box = scan.card.boxes["topology"]
        target_box.setChecked(True)
        blue, white, _, dark = indicator_colors(target_box)
        self.assertGreater(blue, 40, "Checked box must render vivid #2563EB blue fill")
        self.assertGreater(white, 8, "Checked box must render a crisp white checkmark")
        self.assertEqual(dark, 0, "Checked box must never contain dark/black indicator fill")

        target_box.setChecked(False)
        blue_u, _, light_u, dark_u = indicator_colors(target_box)
        self.assertEqual(blue_u, 0, "Unchecked box must not stay blue-filled")
        self.assertGreater(light_u, 60, "Unchecked box must have a clear light neumorphic surface")
        self.assertEqual(dark_u, 0, "Unchecked box must never look like a dark square")

        # Also verify sidebar "Check at startup" toggle explicitly
        w.sidebar.auto_updates.setChecked(False)
        b0, _, l0, d0 = indicator_colors(w.sidebar.auto_updates)
        self.assertGreater(l0, 50)
        self.assertEqual(d0, 0)
        self.assertEqual(b0, 0)
        w.sidebar.auto_updates.setChecked(True)
        b1, w1, _, d1 = indicator_colors(w.sidebar.auto_updates)
        self.assertGreater(b1, 40)
        self.assertGreater(w1, 8)
        self.assertEqual(d1, 0)

    def test_light_palette_for_controls(self):
        from PySide6.QtGui import QPalette
        from PySide6.QtWidgets import QComboBox
        from qtui import theme as t
        pal = self.app.palette()
        self.assertEqual(pal.color(QPalette.ColorRole.Window).name().upper(), t.BG)
        self.assertEqual(pal.color(QPalette.ColorRole.Base).name().upper(), t.SURFACE)
        combo = QComboBox()
        combo.addItems(["Wi-Fi", "Ethernet"])
        combo.resize(180, 32)
        combo.show()
        self.pump(30)
        img = combo.grab().toImage()
        center = QColor(img.pixel(img.width() // 2, img.height() // 2))
        self.assertGreater(center.red() + center.green() + center.blue(), 650)

    def test_header_info_arrives_after_show(self):
        w = self.make()
        self.assertFalse(w.info_ready)
        self.pump(600)
        self.assertTrue(w.info_ready)
        self.assertEqual(w.header.pills["hostname"].value.text(), "ACC-PC-07")

    def test_window_is_never_translucent_and_paints_opaque(self):
        w = self.make()
        self.assertFalse(w.testAttribute(Qt.WidgetAttribute.WA_TranslucentBackground))
        self.pump(100)
        image = w.grab().toImage()
        for x, y in ((3, 3), (image.width() - 4, 3), (3, image.height() - 4), (image.width() - 4, image.height() - 4),
                     (image.width() // 2, image.height() - 20)):
            c = QColor(image.pixel(x, y))
            self.assertGreater(c.red() + c.green() + c.blue(), 600, (x, y, c.name()))     # light, never black

    def test_minimize_restore_repaints_once_and_updates_come_back(self):
        w = self.make()
        self.pump(100)
        before = w.guard.passes
        w.showMinimized()
        self.pump(100)
        w.showNormal()
        self.pump(300)
        self.assertTrue(w.updatesEnabled())
        self.assertFalse(w.guard.minimized)
        self.assertLessEqual(w.guard.passes - before, 2)

    def test_no_effects_flag(self):
        from qtui import theme as t
        os.environ["NETGIT_NO_EFFECTS"] = "1"
        try:
            self.assertFalse(t.effects_enabled())
        finally:
            del os.environ["NETGIT_NO_EFFECTS"]
        self.assertTrue(t.effects_enabled())


if __name__ == "__main__":
    unittest.main()
