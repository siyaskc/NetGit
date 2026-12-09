"""Dashboard metrics and the v5.2.0 Matte Charcoal & Electric Violet CSS tokens."""
import re
import unittest
from pathlib import Path

from core.models import CheckResult, Status
from core.summary import metrics

STYLES_CSS = Path(__file__).resolve().parent.parent / "webui" / "assets" / "styles.css"


def luminance(color):
    channels = []
    for i in (1, 3, 5):
        value = int(color[i:i + 2], 16) / 255
        channels.append(value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast(a, b):
    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def parse_css_vars(css_text: str) -> dict[str, str]:
    return {
        m.group(1): m.group(2).strip()
        for m in re.finditer(r"(--[a-z0-9-]+)\s*:\s*(#[0-9A-Fa-f]{6})\b", css_text)
    }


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
    def test_charcoal_and_violet_tokens_match_v5_2_spec(self):
        vars_map = parse_css_vars(STYLES_CSS.read_text(encoding="utf-8"))
        expected = {
            "--bg-canvas": "#141519",
            "--surface-card": "#1E2026",
            "--surface-elevated": "#242730",
            "--surface-recessed": "#121318",
            "--violet-primary": "#9333EA",
            "--violet-mid": "#8B5CF6",
            "--violet-glow": "#A855F7",
            "--violet-soft": "#C084FC",
            "--text-primary": "#F8FAFC",
            "--text-secondary": "#9CA3AF",
            "--text-muted": "#6B7280",
            "--pass-color": "#22C55E",
            "--warn-color": "#F59E0B",
            "--fail-color": "#EF4444",
        }
        for token, hex_val in expected.items():
            self.assertEqual(vars_map.get(token, "").upper(), hex_val, token)

    def test_text_contrast_on_dark_charcoal_surfaces_and_violet_cta(self):
        vars_map = parse_css_vars(STYLES_CSS.read_text(encoding="utf-8"))
        for surface in ("--bg-canvas", "--surface-card", "--surface-elevated", "--surface-recessed"):
            bg = vars_map[surface]
            self.assertGreaterEqual(contrast(vars_map["--text-primary"], bg), 10.0, surface)
            self.assertGreaterEqual(contrast(vars_map["--text-secondary"], bg), 4.5, surface)
        self.assertGreaterEqual(contrast("#FFFFFF", vars_map["--violet-primary"]), 4.5)


if __name__ == "__main__":
    unittest.main()
