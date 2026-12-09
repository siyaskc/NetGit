"""Dashboard metrics and the theme tokens used by the glass redesign."""
import unittest

from core.models import CheckResult, Status
from core.summary import metrics
from qtui import theme as t


def luminance(color):
    channels = []
    for i in (1, 3, 5):
        value = int(color[i:i + 2], 16) / 255
        channels.append(value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast(a, b):
    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


class Report:
    def __init__(self, results):
        self.results = results


class Metrics(unittest.TestCase):
    def test_empty_report_shows_dashes(self):
        self.assertEqual(set(metrics(None).values()), {"-"})

    def test_values_come_from_results(self):
        results = [CheckResult(Status.PASS, "ok", check_id="dns"),
                   CheckResult(Status.WARN, "w", check_id="tls_example.com"),
                   CheckResult(Status.PASS, "ok", check_id="ports", facts={"open": [22, 80]})]
        got = metrics(Report(results))
        self.assertEqual((got["DNS health"], got["TLS status"], got["Open ports"]), ("OK", "Warn", "2"))


class Tokens(unittest.TestCase):
    def test_radii_accent_and_mist(self):
        self.assertEqual(t.MIST.upper(), "#EEF2FF")
        self.assertTrue(16 <= t.RADIUS <= t.RADIUS_HERO <= 20)
        self.assertEqual(t.ACCENT.upper(), "#2563EB")
        self.assertEqual(t.ACCENT_HOVER.upper(), "#1D4ED8")
        self.assertEqual(t.BG.upper(), "#F4F7FB")
        self.assertEqual(t.SURFACE.upper(), "#FFFFFF")
        self.assertEqual(t.SUBTLE.upper(), "#E9EFF7")
        self.assertEqual(t.NEU_RECESS.upper(), "#E9EFF7")
        self.assertEqual(t.EDGE_LIGHT.upper(), "#FFFFFF")
        self.assertEqual(t.qt_text("Port & LAN Sweep"), "Port && LAN Sweep")

    def test_every_colour_token_is_hex(self):
        for name in ("BG SURFACE SUBTLE HOVER BORDER BORDER_STRONG TEXT TEXT_2 MUTED ACCENT ACCENT_HOVER "
                     "ACCENT_SOFT ACCENT_BORDER PANEL INDIGO EDGE_DARK NEU_SHADOW NEU_RECESS EDGE_LIGHT").split():
            self.assertRegex(getattr(t, name), r"^#[0-9A-Fa-f]{6}$", name)

    def test_text_is_readable_on_every_surface(self):
        for surface in (t.BG, t.SURFACE, t.PANEL, t.SUBTLE, t.ACCENT_SOFT):
            self.assertGreaterEqual(contrast(t.TEXT, surface), 7, surface)
            self.assertGreaterEqual(contrast(t.TEXT_2, surface), 4.5, surface)
            self.assertGreaterEqual(contrast(t.MUTED, surface), 4.5, surface)
        for background, foreground in (*t.STATUS.values(), t.WARN, t.FAIL):
            self.assertGreaterEqual(contrast(foreground, background), 4.5, (background, foreground))
        self.assertGreaterEqual(contrast("#FFFFFF", t.ACCENT), 4.5)          # button label on Royal Blue


if __name__ == "__main__":
    unittest.main()
