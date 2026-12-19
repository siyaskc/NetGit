import json
import tempfile
import unittest
from pathlib import Path

from core import ai_agent as ai
from core.connectors import ConfigStore, ConnectorError
from core.redact import Redactor
from core.scanner import Scanner
from engine import analyze
from tests.fakes import FakeLinuxRunner, FakeProtector, FakeRunner


def scanned(fake):
    report = Scanner(runner=fake).scan()
    return report, analyze(report.results)


def dns_broken_windows():
    fake = FakeRunner()
    fake.dead_dns, fake.system_dns = {"192.168.10.10", "192.168.10.11"}, False
    return scanned(fake)


def apipa_linux():
    fake = FakeLinuxRunner()
    fake.addr[1]["addr_info"][0].update(local="169.254.3.4", prefixlen=16)
    fake.routes = []
    return scanned(fake)


WINDOWS_ONLY = ("ipconfig", "Windows", "ncpa", "services.msc", "Event ID", "w32tm", "nslookup", "netstat")


class PlatformRules(unittest.TestCase):
    def all_text(self, analysis):
        diagnoses = [analysis.primary, *analysis.secondary]
        return " ".join(analysis.steps + [analysis.summary] + [d.cause + " ".join(d.steps) + d.fix_command
                                                                 for d in diagnoses if d])

    def test_windows_wording_is_unchanged(self):
        _, analysis = apipa_windows = scanned(FakeRunner())
        fake = FakeRunner()
        fake.snapshot["ip_addresses"][0].update(address="169.254.9.9", prefix=16)
        fake.snapshot["routes"] = []
        _, analysis = scanned(fake)
        text = self.all_text(analysis)
        self.assertIn("Windows assigned itself a 169.254.x.x (APIPA) address", text)
        self.assertIn("ipconfig /release", text)

    def test_linux_apipa_has_no_windows_wording(self):
        _, analysis = apipa_linux()
        text = self.all_text(analysis)
        self.assertEqual(analysis.primary.rule_id, "dhcp_failure")
        self.assertIn("nmcli", text)
        for word in WINDOWS_ONLY:
            self.assertNotIn(word, text, word)

    def test_linux_dns_failure_wording(self):
        fake = FakeLinuxRunner()
        fake.dead_dns, fake.system_dns = {"192.168.10.10", "192.168.10.11"}, False
        _, analysis = scanned(fake)
        text = self.all_text(analysis)
        self.assertEqual(analysis.primary.rule_id, "dns_failure")
        self.assertIn("dig @server", text)
        self.assertIn("resolvectl flush-caches", text)
        for word in WINDOWS_ONLY:
            self.assertNotIn(word, text, word)

    def test_linux_link_down_and_no_adapter(self):
        fake = FakeLinuxRunner()
        fake.addr = [fake.addr[0], fake.addr[2]]       # loopback and a down virtual bridge only
        _, analysis = scanned(fake)
        self.assertIn("Linux does not detect a physical network adapter", analysis.primary.cause)
        self.assertIn("lspci", " ".join(analysis.primary.steps))
        self.assertNotIn("Device Manager", " ".join(analysis.primary.steps))

    def test_linux_reboot_and_proxy_wording(self):
        fake = FakeLinuxRunner()
        fake.files["/var/run/reboot-required"] = ""
        _, analysis = scanned(fake)
        reboot = next(d for d in [analysis.primary, *analysis.secondary] if d.rule_id == "pending_reboot")
        self.assertIn("this system is waiting for a restart", reboot.cause)
        self.assertNotIn("Shut down", " ".join(reboot.steps))
        fake = FakeLinuxRunner()
        fake.env["https_proxy"] = "http://proxy.corp:3128"
        fake.tcp = "refused"
        _, analysis = scanned(fake)
        proxy = next(d for d in [analysis.primary, *analysis.secondary] if d.rule_id == "proxy_broken")
        self.assertIn("this system is set to use a proxy", proxy.cause)
        self.assertIn("env | grep -i proxy", " ".join(proxy.steps))

    def test_linux_no_firewall_is_not_a_fault(self):
        fake = FakeLinuxRunner()
        fake.active_units = {"NetworkManager"}
        _, analysis = scanned(fake)
        self.assertEqual(analysis.verdict, "healthy")

    def test_inconclusive_message_names_the_platform(self):
        class NoIp(FakeLinuxRunner):
            def run(self, args, timeout=20, encoding=None):
                from core.runner import CmdResult
                return CmdResult(-1, "", error="not installed")
        report = Scanner(runner=NoIp()).scan()
        analysis = analyze(report.results)
        self.assertEqual(analysis.verdict, "inconclusive")
        self.assertIn("root", analysis.summary)
        self.assertNotIn("Windows", analysis.summary)

    def test_results_carry_the_platform(self):
        report, _ = scanned(FakeLinuxRunner())
        self.assertTrue(all(r.facts["platform"] == "Linux" for r in report.results))


class Redaction(unittest.TestCase):
    SAMPLE = ("Host LAB-NODE 192.168.1.5 gw 192.168.1.1 dns 8.8.8.8 mac 3C:52:82:11:22:33 "
              "key=AIzaSyA1234567890abcdefghijklmnopqrstu path C:\\Users\\jdoe\\AppData /home/jdoe/.config "
              "mail me@corp.example.in srv fileserver.corp.local 2001:db8::1 Authorization: Bearer abcdefgh12345678 "
              "https://u:p@host.example.net/ password=hunter2 sk-abcdefghijklmnopqrstuvwx")

    def test_everything_sensitive_is_masked(self):
        out = Redactor({"LAB-NODE": "HOST", "jdoe": "USER"}).text(self.SAMPLE)
        for leak in ("LAB-NODE", "192.168.1.5", "192.168.1.1", "8.8.8.8", "3C:52", "AIzaSy", "jdoe",
                     "me@corp", "fileserver", "2001:db8", "abcdefgh12345678", "u:p@", "hunter2", "sk-abcdef"):
            self.assertNotIn(leak, out, leak)
        for kept in ("127.0.0.1",):
            self.assertIn(kept, Redactor().text(f"loopback {kept}"))

    def test_placeholders_are_stable_and_restorable(self):
        r = Redactor()
        first = r.text("gateway 10.0.0.1 reached from 10.0.0.7")
        second = r.text("10.0.0.1 again")
        self.assertEqual(first.split()[1], second.split()[0])
        self.assertEqual(r.restore(first), "gateway 10.0.0.1 reached from 10.0.0.7")
        self.assertEqual(r.counts()["PRIVATE-IP"], 2)

    def test_harmless_text_survives(self):
        text = "Check config.json, systemd-resolved.service and www.google.com on v4.0.0 (e.g. Wi-Fi)."
        self.assertEqual(Redactor().text(text), text)

    def test_scan_summary_is_redacted_before_cloud(self):
        report, analysis = dns_broken_windows()
        r = Redactor.for_report(report)
        out = r.text(ai.scan_summary(report, analysis))
        for leak in ("ACC-PC-07", "192.168.10.57", "192.168.10.10", "192.168.10.1", "corp.example.in", "anita"):
            self.assertNotIn(leak, out, leak)
        self.assertIn("<PRIVATE-IP-", out)


class Offline(unittest.TestCase):
    def test_answers_from_the_scan(self):
        report, analysis = dns_broken_windows()
        agent = ai.OfflineAgent()
        text = agent.answer("What's wrong with my network?", report, analysis).text
        self.assertIn("DNS", text)
        fix = agent.answer("How do I fix this?", report, analysis)
        self.assertIn("nslookup", fix.text)
        self.assertIn("never runs it", fix.text)
        self.assertIn("dns", fix.sources)

    def test_linux_scan_gets_linux_advice(self):
        report, analysis = apipa_linux()
        agent = ai.OfflineAgent()
        self.assertIn("nmcli", agent.answer("how do I fix this", report, analysis).text)
        commands = agent.answer("which commands can I use?", report, analysis).text
        self.assertIn("traceroute -n", commands)
        self.assertNotIn("ipconfig", commands)

    def test_without_a_scan_it_says_so_and_still_teaches(self):
        answer = ai.OfflineAgent("Linux").answer("what is APIPA and why does DHCP fail?")
        self.assertIn("169.254", answer.text)
        self.assertIn("Run a scan", answer.text)
        self.assertIn("Run a scan", ai.OfflineAgent().answer("what's wrong?").text)

    def test_healthy_and_unknown_questions(self):
        report, analysis = scanned(FakeRunner())
        agent = ai.OfflineAgent()
        self.assertIn("Nothing needs fixing", agent.answer("what should I do?", report, analysis).text)
        self.assertIn("Try:", agent.answer("zzz qqq", report, analysis).text)
        self.assertIn("Ask a question", agent.answer("   ").text)

    def test_security_question_reads_security_checks(self):
        fake = FakeRunner()
        fake.hosts_text = "127.0.0.1 localhost\n6.6.6.6 www.microsoft.com\n"
        report, analysis = scanned(fake)
        answer = ai.OfflineAgent().answer("is anything suspicious on this PC?", report, analysis)
        self.assertIn("hosts", answer.sources)
        self.assertIn("overrides", answer.text)

    def test_offline_agent_makes_no_network_calls(self):
        import socket
        real = socket.socket

        class Blocked(real):
            def connect(self, *a, **k):
                raise AssertionError("the offline agent opened a connection")
        socket.socket = Blocked
        try:
            report, analysis = dns_broken_windows()
            ai.OfflineAgent().answer("explain dns", report, analysis)
        finally:
            socket.socket = real

    def test_bilingual_quick_actions_topology_and_it_ticket(self):
        self.assertIn("en", ai.QUICK_ACTIONS)
        self.assertIn("ml", ai.QUICK_ACTIONS)
        self.assertGreaterEqual(len(ai.QUICK_ACTIONS["en"]), 4)
        self.assertGreaterEqual(len(ai.QUICK_ACTIONS["ml"]), 4)

        report, analysis = dns_broken_windows()
        agent = ai.OfflineAgent()
        ctx = {
            "hostname": "ACC-PC-07",
            "os": "Windows 11",
            "adapter": "Wi-Fi",
            "local_ip": "192.168.10.57",
            "gateway": "192.168.10.1",
            "topology_count": 4,
            "endpoint_summary": {"posture": "WARN", "critical": 0, "high": 2},
        }
        ticket = agent.answer("Prepare an IT Support ticket summary", report, analysis, host_context=ctx, lang="en")
        self.assertTrue(ticket.text)
        self.assertNotIn("ACC-PC-07", ticket.text)
        self.assertNotIn("192.168.10.57", ticket.text)

        topo_ans = agent.answer("Summarize discovered topology devices", report, analysis, host_context=ctx, lang="en")
        self.assertIn("4", topo_ans.text)

        ml_ctx_ans = agent.answer("What is my IP address and hostname?", None, None, host_context=ctx, lang="ml")
        self.assertIn("192.168.10.57", ml_ctx_ans.text)
        self.assertTrue(any("\u0d00" <= ch <= "\u0d7f" for ch in ml_ctx_ans.text))

        ml_scan_ans = agent.answer("Why is DNS failing?", report, analysis, host_context=ctx, lang="ml")
        self.assertTrue(any("\u0d00" <= ch <= "\u0d7f" for ch in ml_scan_ans.text))


class Recorder:
    def __init__(self, status=200, body=None):
        self.calls, self.status = [], status
        self.body = body if body is not None else json.dumps(
            {"candidates": [{"content": {"parts": [{"text": "Check <PRIVATE-IP-1> first."}]}}]}).encode()

    def request(self, method, url, headers, body=None, timeout=15):
        self.calls.append((method, url, headers, body))
        return self.status, self.body


class Cloud(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = ConfigStore(Path(self.tmp.name) / "config.json", FakeProtector())

    def enable(self, **settings):
        self.store.update({"ai_key": "AIzaSyExampleKey1234567890"},
                          {"ai_cloud": True, "ai_notice_ack": True, **settings})

    def test_off_by_default_and_needs_consent_and_key(self):
        assistant = ai.CloudAssistant(self.store, Recorder())
        self.assertIn("switched off", assistant.not_ready())
        self.store.update(settings={"ai_cloud": True})
        self.assertIn("privacy notice", assistant.not_ready())
        self.store.update(settings={"ai_notice_ack": True})
        self.assertIn("No API key", assistant.not_ready())
        with self.assertRaises(ConnectorError):
            assistant.ask("hello", None, None)

    def test_nothing_is_sent_while_disabled(self):
        http = Recorder()
        try:
            ai.CloudAssistant(self.store, http).ask("hello", None, None)
        except ConnectorError:
            pass
        self.assertEqual(http.calls, [])

    def test_request_is_redacted_and_key_stays_out_of_the_url(self):
        self.enable()
        report, analysis = dns_broken_windows()
        http = Recorder()
        answer = ai.CloudAssistant(self.store, http).ask(
            "Why can 192.168.10.57 not resolve names for ACC-PC-07? token sk-abcdefghijklmnopqrstuvwx", report, analysis)
        method, url, headers, body = http.calls[0]
        sent = body.decode()
        self.assertTrue(url.startswith("https://generativelanguage.googleapis.com/"))
        self.assertNotIn("AIzaSyExampleKey", url)
        self.assertEqual(headers["x-goog-api-key"], "AIzaSyExampleKey1234567890")
        for leak in ("192.168.10", "ACC-PC-07", "sk-abcdef", "corp.example.in", "anita"):
            self.assertNotIn(leak, sent, leak)
        self.assertIn("PRIVATE-IP", sent)
        self.assertEqual(answer.mode, "cloud")
        self.assertIn("192.168.10", answer.text)      # placeholders are swapped back on this PC only
        self.assertTrue(answer.redactions)

    def test_openai_compatible_request(self):
        self.enable(ai_provider="openai", ai_model="gpt-4o-mini", ai_endpoint="https://api.groq.com/openai/v1")
        http = Recorder(body=json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode())
        answer = ai.CloudAssistant(self.store, http).ask("hi", None, None)
        _, url, headers, body = http.calls[0]
        self.assertEqual(url, "https://api.groq.com/openai/v1/chat/completions")
        self.assertEqual(headers["Authorization"], "Bearer AIzaSyExampleKey1234567890")
        self.assertEqual(json.loads(body)["messages"][0]["role"], "system")
        self.assertEqual(answer.text, "ok")

    def test_endpoint_and_model_validation(self):
        self.assertEqual(ai.validate_endpoint("https://x.example/v1/"), "https://x.example/v1")
        self.assertEqual(ai.validate_endpoint("http://localhost:11434/v1"), "http://localhost:11434/v1")
        for bad in ("http://evil.example/v1", "https://u:p@x.example/v1", "https://x.example/v1?a=1", "ftp://x", ""):
            with self.assertRaises(ConnectorError, msg=bad):
                ai.validate_endpoint(bad)
        self.assertFalse(ai.valid_model("../../etc"))
        self.assertFalse(ai.valid_model("a b"))
        self.assertTrue(ai.valid_model("gemini-2.5-flash"))
        with self.assertRaises(ConnectorError):
            ai.validate_ai_key("has spaces in it")

    def test_http_errors_become_clean_messages_without_the_key(self):
        self.enable()
        for status, word in ((401, "API key"), (404, "not found"), (429, "quota"), (500, "HTTP 500")):
            with self.assertRaises(ConnectorError) as ctx:
                ai.CloudAssistant(self.store, Recorder(status=status)).ask("hi", None, None)
            self.assertIn(word, str(ctx.exception))
            self.assertNotIn("AIzaSy", str(ctx.exception))
        with self.assertRaises(ConnectorError):
            ai.CloudAssistant(self.store, Recorder(body=b"not json")).ask("hi", None, None)

    def test_hard_deadline(self):
        import time
        self.enable()

        class Slow:
            def request(self, *a, **k):
                time.sleep(2)
                return 200, b"{}"
        start = time.time()
        with self.assertRaises(ConnectorError) as ctx:
            ai.CloudAssistant(self.store, Slow(), deadline=0.2).ask("hi", None, None)
        self.assertIn("in time", str(ctx.exception))
        self.assertLess(time.time() - start, 1.5)

    def test_async_delivery_never_raises(self):
        results = []
        thread = ai.run_async(lambda: (_ for _ in ()).throw(ConnectorError("boom")), lambda k, v: results.append((k, v)))
        thread.join(2)
        thread = ai.run_async(lambda: 1 / 0, lambda k, v: results.append((k, v)))
        thread.join(2)
        self.assertEqual(results[0], ("error", "boom"))
        self.assertEqual(results[1][0], "error")
        self.assertIn("ZeroDivisionError", results[1][1])

    def test_key_is_stored_encrypted_not_in_plain_text(self):
        self.enable()
        raw = (Path(self.tmp.name) / "config.json").read_text()
        self.assertNotIn("AIzaSyExampleKey", raw)
        self.assertEqual(ConfigStore(Path(self.tmp.name) / "config.json", FakeProtector()).secret("ai_key"),
                         "AIzaSyExampleKey1234567890")

    def test_preview_matches_what_is_sent(self):
        self.enable()
        report, analysis = dns_broken_windows()
        http = Recorder()
        assistant = ai.CloudAssistant(self.store, http)
        preview = assistant.prepare("why 192.168.10.57?", report, analysis)
        assistant.ask("why 192.168.10.57?", report, analysis)
        self.assertIn(json.dumps(preview)[1:-1], http.calls[0][3].decode())


if __name__ == "__main__":
    unittest.main()
