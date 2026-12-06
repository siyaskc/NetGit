import ctypes
import os
import re
import types
import unittest
from unittest import mock

from ui import glass, theme as t


def luminance(color):
    channels = []
    for i in (1, 3, 5):
        value = int(color[i:i + 2], 16) / 255
        channels.append(value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast(a, b):
    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


class Palette(unittest.TestCase):
    def test_every_token_is_a_hex_colour(self):
        names = ("BG SURFACE SUBTLE HOVER SHADOW SHADOW_FAR BORDER BORDER_STRONG GLASS GLASS_HI GLASS_EDGE_LIGHT "
                 "GLASS_EDGE_DARK GLASS_HOVER GLASS_PANEL GLASS_ACCENT GLASS_INDIGO TEXT TEXT_2 MUTED ACCENT "
                 "ACCENT_HOVER ACCENT_SOFT ACCENT_BORDER").split()
        for name in names:
            self.assertRegex(getattr(t, name), r"^#[0-9A-Fa-f]{6}$", name)
        for color in t.AURORA:
            self.assertRegex(color, r"^#[0-9A-Fa-f]{6}$")

    def test_brand_and_base_are_unchanged(self):
        self.assertEqual(t.ACCENT, "#2563EB")
        self.assertEqual(t.BG, "#F8FAFC")
        self.assertEqual(t.GLASS_ACCENT, "#DBEAFE")
        self.assertEqual(t.GLASS_INDIGO, "#E0E7FF")

    def test_text_stays_readable_on_every_glass_surface(self):
        surfaces = (t.BG, t.SURFACE, t.GLASS, t.GLASS_HOVER, t.GLASS_PANEL, t.SUBTLE, t.GLASS_ACCENT, t.ACCENT_SOFT)
        for surface in surfaces:
            self.assertGreaterEqual(contrast(t.TEXT, surface), 7, surface)
            self.assertGreaterEqual(contrast(t.TEXT_2, surface), 4.5, surface)
        for surface in (t.BG, t.SURFACE, t.GLASS, t.GLASS_PANEL):
            self.assertGreaterEqual(contrast(t.MUTED, surface), 4.5, surface)
        self.assertGreaterEqual(contrast(t.SURFACE, t.ACCENT), 4.5)          # white on the primary button
        for background, text in t.STATUS.values():
            self.assertGreaterEqual(contrast(text, background), 4.5, background)

    def test_glass_edges_run_from_light_to_dark(self):
        self.assertGreater(luminance(t.GLASS_EDGE_LIGHT), luminance(t.GLASS_EDGE_DARK))
        self.assertGreater(luminance(t.GLASS_HI), luminance(t.GLASS))
        self.assertGreater(luminance(t.SHADOW_FAR), luminance(t.SHADOW))

    def test_still_a_light_theme(self):
        for color in (t.BG, t.SURFACE, t.GLASS, t.GLASS_PANEL, t.SUBTLE):
            self.assertGreater(luminance(color), 0.85)


class Imagery(unittest.TestCase):
    def test_glow_is_opaque_faint_and_seamless(self):
        image = glass.glow(900, 300)
        self.assertEqual((image.size, image.mode), ((900, 300), "RGB"))
        page = tuple(int(t.BG[i:i + 2], 16) for i in (1, 3, 5))
        edges = [image.getpixel(p) for p in ((0, 0), (450, 0), (899, 0), (0, 150), (899, 150), (450, 299))]
        for pixel in edges:      # fades into the flat page colour on every side (grain allows a few levels)
            self.assertLessEqual(max(abs(a - b) for a, b in zip(pixel, page)), 6, pixel)
        strongest = max(max(abs(a - b) for a, b in zip(image.getpixel((x, y)), page))
                        for x in range(0, 900, 60) for y in range(0, 300, 30))
        self.assertGreater(strongest, 4)                    # visible at all
        self.assertLess(strongest, 20)                      # but faint enough not to fight card corners

    def test_glow_is_cached_and_bounded(self):
        self.assertIs(glass.glow(500, 200), glass.glow(500, 200))
        self.assertLessEqual(glass.glow(10 ** 6, 50).size[0], glass.MAX_WIDTH)

    def test_accent_line_goes_from_royal_blue_across_the_window(self):
        line = glass.accent_line(600, 3)
        self.assertEqual(line.size, (600, 3))
        self.assertEqual(line.getpixel((0, 0)), (0x25, 0x63, 0xEB))
        self.assertNotEqual(line.getpixel((0, 0)), line.getpixel((599, 0)))

    def test_blend_helper(self):
        self.assertEqual(glass.blend("#000000", "#FFFFFF", 0.5), "#808080")
        self.assertEqual(glass.blend("#102030", "#FFFFFF", 0), "#102030")

    def test_effects_can_be_switched_off(self):
        with mock.patch.dict(os.environ, {"NETGIT_NO_EFFECTS": "1"}):
            self.assertFalse(glass.effects_enabled())
        with mock.patch.dict(os.environ, {"NETGIT_NO_EFFECTS": ""}):
            self.assertTrue(glass.effects_enabled())


class FakeWindow:
    def update_idletasks(self):
        pass

    def winfo_id(self):
        return 4242


class WindowHints(unittest.TestCase):
    def test_linux_and_unknown_platforms_are_a_deliberate_no_op(self):
        for platform in ("linux", "darwin", "freebsd"):
            self.assertEqual(glass.apply_window_hints(object(), platform=platform), "not-windows")

    def test_disabled_by_environment(self):
        with mock.patch.dict(os.environ, {"NETGIT_NO_EFFECTS": "1"}):
            self.assertEqual(glass.apply_window_hints(object(), platform="win32", build=26100), "disabled")

    def test_old_windows_is_skipped(self):
        self.assertEqual(glass.apply_window_hints(object(), platform="win32", build=19045), "old-windows")

    def test_failures_never_propagate(self):
        class Boom:
            def update_idletasks(self):
                raise RuntimeError("no window")
        self.assertEqual(glass.apply_window_hints(Boom(), platform="win32", build=26100), "failed")
        self.assertEqual(glass.apply_window_hints(object(), platform="win32", build=26100), "failed")

    def test_windows_11_gets_the_title_bar_tint(self):
        calls = []

        class Dwm:
            def DwmSetWindowAttribute(self, handle, code, value, size):
                calls.append((handle, code, value._obj.value))
                return 0
        user32 = types.SimpleNamespace(GetParent=lambda handle: 0)
        fake = types.SimpleNamespace(user32=user32, dwmapi=Dwm())
        had = hasattr(ctypes, "windll")
        old = getattr(ctypes, "windll", None)
        ctypes.windll = fake
        try:
            result = glass.apply_window_hints(FakeWindow(), platform="win32", build=26100)
        finally:
            if had:
                ctypes.windll = old
            else:
                del ctypes.windll
        self.assertEqual(result, "dwm")
        codes = {code for _, code, _ in calls}
        self.assertEqual(codes, {glass.DWMWA_WINDOW_CORNER_PREFERENCE, glass.DWMWA_CAPTION_COLOR,
                                 glass.DWMWA_TEXT_COLOR, glass.DWMWA_BORDER_COLOR})
        self.assertTrue(all(handle == 4242 for handle, _, _ in calls))
        border = next(v for _, c, v in calls if c == glass.DWMWA_BORDER_COLOR)
        self.assertEqual(border, 0x25 | (0x63 << 8) | (0xEB << 16))        # royal blue as a COLORREF


if __name__ == "__main__":
    unittest.main()
