"""Scan profiles: module coverage, presets, planning, engine stages and honest verdicts."""
import unittest

from core import latency, profiles
from core.checks import ALL_CHECKS
from core.export import build_payload, render_text
from core.models import Layer, Status
from core.scanner import Scanner, Stage
from engine import analyze
from engine.scan_plan import Targets, build_plan
from tests.fakes import FakeRunner, fake_engines


def run(modules, fake=None, targets=None, engines=None, scanner=None):
    scanner = scanner or Scanner(fake or FakeRunner())
    plan = build_plan(modules, targets, engines=engines or fake_engines())
    report = scanner.scan(plan.options, checks=plan.checks, stages=plan.stages, profile=plan.profile)
    return report, analyze(report.results, report.unselected)


class Profiles(unittest.TestCase):
    def test_modules_cover_every_check(self):
        self.assertEqual(profiles.check_ids(profiles.BY_KEY), {c.check_id for c in ALL_CHECKS})

    def test_presets(self):
        self.assertEqual(profiles.GROUPS, ("IT Support", "Networking", "Topology", "Security"))
        self.assertEqual(profiles.preset_for(profiles.IT_DEFAULT), "it")
        for key, (_, modules) in profiles.PRESETS.items():
            self.assertEqual(profiles.preset_for(modules), key)
        self.assertEqual(profiles.preset_for(["dns"]), "")

    def test_bad_input_is_refused_only_for_ticked_modules(self):
        bad = Targets(sweep="8.8.8.8", tls="bad;host", sites="bad|site")
        for modules in (["sweep"], ["tls"], ["audit"], []):
            with self.assertRaises(ValueError):
                build_plan(modules, bad)
        self.assertEqual(build_plan(["dns"], bad).stages, [])


class Scans(unittest.TestCase):
    def test_default_profile_on_a_good_network(self):
        report, analysis = run(profiles.IT_DEFAULT)
        self.assertEqual(len(report.results), 19)
        self.assertEqual(analysis.verdict, "healthy")
        self.assertIn("not select", analysis.summary)
        self.assertIn("Modules   : Physical", render_text(build_payload(report, analysis)))

    def test_partial_selection_never_claims_a_healthy_network(self):
        report, analysis = run(["vlan"])
        self.assertEqual(analysis.verdict, "scoped")
        self.assertIn("not a verdict", analysis.summary)

    def test_selected_but_unmeasurable_is_inconclusive(self):
        fake = FakeRunner()
        fake.snapshot = dict(fake.snapshot, adapters=[], errors=["adapters: denied"])
        _, analysis = run(["ip"], fake)
        self.assertNotIn(analysis.verdict, ("healthy", "scoped"))

    def test_everything_together(self):
        report, analysis = run(profiles.BY_KEY, targets=Targets(sites="intranet.corp.example.in"))
        ids = [r.check_id for r in report.results]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue({c.check_id for c in ALL_CHECKS} | {"latency", "lan_inventory", "tls_dpi"} <= set(ids))
        self.assertEqual(report.get("lan_port_23").status, Status.FAIL)
        order = [layer.value for layer in Layer]
        positions = [order.index(r.layer) for r in report.results]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(report.unselected, [])
        text = render_text(build_payload(report, analysis, anonymize=True))
        for secret in ("192.168.10.", "intranet.corp", "AA-BB-CC"):
            self.assertNotIn(secret, text)

    def test_one_broken_engine_does_not_stop_the_scan(self):
        def boom(*_):
            raise RuntimeError("nope")
        report = Scanner(FakeRunner()).scan(checks=[], stages=[Stage("x", "X", Layer.SEC, boom)])
        self.assertIn("could not complete", report.results[0].summary)

    def test_cancel_stops_the_engines(self):
        scanner = Scanner(FakeRunner())
        engines = fake_engines()
        calls = []

        def shake(host, port=443):
            calls.append(host)
            scanner.cancel()
            raise OSError("offline")
        engines.shake = shake
        report, _ = run(["tls", "audit"], engines=engines, scanner=scanner)
        self.assertTrue(report.cancelled)
        self.assertEqual(len(calls), 1)
        self.assertIsNone(report.get("dns_integrity"))

    def test_progress_only_moves_forward(self):
        seen = []
        plan = build_plan(profiles.BY_KEY, engines=fake_engines())
        Scanner(FakeRunner()).scan(checks=plan.checks, stages=plan.stages,
                                   progress=lambda done, total, *_: seen.append((done, total)))
        self.assertEqual([d for d, _ in seen], sorted(d for d, _ in seen))
        self.assertEqual(seen[-1][0], seen[-1][1])


class Latency(unittest.TestCase):
    def test_verdicts(self):
        fake = FakeRunner()
        measure = lambda: latency.measure(fake, "192.168.10.1", samples=4, interval=0)[0]
        self.assertEqual(measure().status, Status.PASS)
        fake.dead_ping = {"192.168.10.1"}
        self.assertEqual(measure().status, Status.PASS)       # silence alone may just be filtered ping
        fake.dead_ping = {"192.168.10.1", "1.1.1.1", "8.8.8.8"}
        fake.commands.clear()
        result = latency.measure(fake, "192.168.10.1", samples=15, interval=0)[0]
        self.assertEqual(result.status, Status.SKIP)
        self.assertEqual(len(fake.commands), 3 * latency.GIVE_UP)    # silent targets are not waited on
        self.assertEqual(len(result.details), 3)


if __name__ == "__main__":
    unittest.main()
