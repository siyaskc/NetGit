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
        w = self.make()
        self.assertEqual(w.windowTitle(), "NetGit — Network Diagnostic & AI Troubleshooting Advisor")
        self.assertEqual(list(w.pages), ["dashboard"])
        w.show_page("export")
        self.assertIn("export", w.pages)
        self.assertTrue(w.sidebar.buttons["export"].isChecked())
        self.assertFalse(w.sidebar.buttons["dashboard"].isChecked())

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
