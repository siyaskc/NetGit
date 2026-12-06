import io
import tempfile
import unittest
from pathlib import Path

from core.export import build_payload, save_report
from core.models import CheckResult, Layer, Status
from core.report_exporter import render_html, render_pdf
from core.scanner import Scanner
from engine import analyze
from tests.fakes import FakeRunner

try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None

HOSTILE = '<script>alert(1)</script> <font size=99> & "quoted" \u0d38\u0d3f'


def scan():
    fake = FakeRunner()
    fake.dead_dns, fake.system_dns = {"192.168.10.10", "192.168.10.11"}, False
    report = Scanner(fake).scan()
    return report, analyze(report.results)


class Reports(unittest.TestCase):
    def test_formats_are_anonymized_alike(self):
        report, analysis = scan()
        with tempfile.TemporaryDirectory() as folder:
            for name in ("r.html", "r.txt", "r.json", "r.pdf"):
                path = save_report(Path(folder) / name, report, analysis, anonymize=True)
                if name.endswith(".pdf"):
                    self.assertTrue(path.read_bytes().startswith(b"%PDF"))
                    if not PdfReader:
                        continue
                    text = "".join(page.extract_text() for page in PdfReader(path).pages)
                    self.assertIn("Executive Network Report", text)
                    self.assertIn("Recommended Solutions", text)
                else:
                    text = path.read_text(encoding="utf-8")
                for secret in ("ACC-PC-07", "anita", "192.168.10.", "3C-52-82", "example.in"):
                    self.assertNotIn(secret, text, f"{secret} in {name}")

    def test_mac_followed_by_punctuation_is_redacted(self):
        from core.anonymize import Anonymizer
        text = Anonymizer().text("AA-BB-CC-00-00-01: 23/Telnet; aa:bb:cc:00:00:02: open (AA-BB-CC-00-00-01)")
        self.assertEqual(text, "<MAC-1>: 23/Telnet; <MAC-2>: open (<MAC-1>)")
        self.assertEqual(Anonymizer().text("fe80::1%5"), "<IPV6-1>")

    def test_hostile_text_stays_text(self):
        report, analysis = scan()
        report.results.append(CheckResult(Status.FAIL, HOSTILE, details=[HOSTILE, "x" * 3000] * 200,
                                          recommendation=HOSTILE, fix_command=HOSTILE * 20,
                                          check_id="x", title=HOSTILE, layer=Layer.SEC.value))
        payload = build_payload(report, analysis)
        html = render_html(payload)
        self.assertNotIn("<script>alert", html)
        self.assertEqual(html.count("<script>"), 1)
        self.assertIn("default-src 'none'", html)
        self.assertNotRegex(html, r'(src|href)="https?:')
        data = render_pdf(payload)          # long lists and unbreakable text must paginate
        self.assertTrue(data.startswith(b"%PDF"))

    def test_empty_analysis_and_cancelled(self):
        report, _ = scan()
        report.cancelled, report.results = True, []
        payload = build_payload(report, None)
        self.assertIn("partial", render_html(payload))
        self.assertTrue(render_pdf(payload))


if __name__ == "__main__":
    unittest.main()
