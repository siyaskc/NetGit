"""The progress ring's images, the dashboard metrics and the theme tokens used by the glass redesign."""
import unittest

from core.models import CheckResult, Status
from ui import theme as t
from ui.views.dashboard import metrics
from ui.widgets.circular_progress import arc_image, track_image


class Report:
    def __init__(self, results):
        self.results = results


class RingImages(unittest.TestCase):
    def test_arc_grows_with_progress_and_keeps_size(self):
        base = track_image(96, 10, t.GLASS_ACCENT, t.GLASS)
        empty, half, full = (arc_image(96, 10, f, base, t.ACCENT) for f in (0.0, 0.5, 1.0))
        self.assertEqual(half.size, (96, 96))
        count = lambda image: sum(1 for p in image.convert("RGB").getdata() if p == (0x25, 0x63, 0xEB))
        self.assertEqual(count(empty), 0)
        self.assertLess(count(half), count(full))
        self.assertGreater(count(half), 0)

    def test_images_are_cached_by_size_and_colours(self):
        self.assertIs(track_image(96, 10, t.GLASS_ACCENT, t.GLASS), track_image(96, 10, t.GLASS_ACCENT, t.GLASS))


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
    def test_radii_and_mist(self):
        self.assertEqual(t.MIST.upper(), "#EEF2FF")
        self.assertTrue(16 <= t.RADIUS <= t.RADIUS_HERO <= 20)
        self.assertEqual(t.ACCENT.upper(), "#2563EB")


if __name__ == "__main__":
    unittest.main()
