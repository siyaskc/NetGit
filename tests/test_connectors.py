import base64
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from core import connectors as c
from core.models import Status
from core.scanner import Scanner
from engine import analyze
from tests.fakes import FakeProtector, FakeHttp, FakeRunner

KEY = "a1" * 32


def jwt(role):
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{part({'alg': 'HS256'})}.{part({'role': role})}.signature"


def report():
    fake = FakeRunner()
    fake.dead_dns, fake.system_dns = {"192.168.10.10", "192.168.10.11"}, False
    found = Scanner(fake).scan()
    return found, analyze(found.results)


class Storage(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = Path(self.folder.name) / "NetGit" / "config.json"

    def tearDown(self):
        self.folder.cleanup()

    def test_secrets_are_never_plain(self):
        store = c.ConfigStore(self.path, FakeProtector())
        store.update({"abuseipdb_key": KEY, "webhook_url": "https://hooks.slack.com/services/T/B/zzz"},
                     {"alert_auto": True})
        text = self.path.read_text()
        self.assertNotIn(KEY, text)
        self.assertNotIn("hooks.slack.com", text)
        again = c.ConfigStore(self.path, FakeProtector())
        self.assertEqual(again.secret("abuseipdb_key"), KEY)
        self.assertTrue(again.setting("alert_auto") and again.setting("sync_anonymize"))
        again.update({"abuseipdb_key": ""})
        self.assertFalse(c.ConfigStore(self.path, FakeProtector()).has("abuseipdb_key"))

    def test_no_encryption_means_no_storage(self):
        protector = c.DpapiProtector()
        protector.available = False
        store = c.ConfigStore(self.path, protector)
        with self.assertRaises(c.ConnectorError):
            store.update({"abuseipdb_key": KEY}, {"sync_auto": True})
        self.assertFalse(self.path.exists() or store.has("abuseipdb_key") or store.setting("sync_auto"))

    def test_damaged_file_is_set_aside(self):
        self.path.parent.mkdir(parents=True)
        self.path.write_text("{nonsense")
        store = c.ConfigStore(self.path, FakeProtector())
        self.assertIn("could not be read", store.warning)
        self.assertTrue(self.path.with_suffix(".json.bad").exists())


class Validation(unittest.TestCase):
    def test_urls_and_keys(self):
        self.assertEqual(c.webhook_kind("https://hooks.slack.com/services/x"), "slack")
        self.assertEqual(c.webhook_kind("https://prod-1.westus.logic.azure.com:443/workflows/a?sig=b"), "teams")
        for bad in ("http://hooks.slack.com/x", "file:///etc/passwd", "https://u:p@host/x", "https://a b/x", ""):
            with self.assertRaises(c.ConnectorError):
                c.webhook_kind(bad)
        self.assertEqual(c.validate_supabase_url("https://abc.supabase.co/rest/v1/"), "https://abc.supabase.co")
        for good in (jwt("anon"), "sb_publishable_abc123"):
            self.assertEqual(c.validate_supabase_key(good), good)
        for bad in (jwt("service_role"), "sb_secret_abc", "hello"):
            with self.assertRaises(c.ConnectorError):
                c.validate_supabase_key(bad)
        with self.assertRaises(c.ConnectorError):
            c.validate_api_key("abc\r\nX-Header: 1")

    def test_only_public_addresses_leave_the_pc(self):
        data = {"connections": [{"remote": ip, "port": 443, "process": "chrome"} for ip in
                                ("93.184.216.34", "93.184.216.34", "192.168.10.1", "127.0.0.1", "169.254.2.3",
                                 "100.64.0.1", "224.0.0.251", "::1", "fe80::1%5", "::ffff:10.0.0.1",
                                 "::ffff:1.2.3.4")], "neighbors": ["192.168.10.1", "ff02::1", "8.8.4.4"]}
        self.assertEqual([p.ip for p in c.external_peers(data)], ["93.184.216.34", "1.2.3.4", "8.8.4.4"])


class Threats(unittest.TestCase):
    peers = [c.Peer("1.2.3.4", 2, {443}, {"evil"}), c.Peer("93.184.216.34", 1, {443}, {"chrome"})]

    def check(self, http, abuse=KEY, vt=KEY, peers=None):
        return {r.title: r for r in c.check_peers(http, peers or self.peers, abuse, vt, c.RateLimiter(100),
                                                  threading.Event())}

    def test_verdicts(self):
        http = FakeHttp()
        http.bad = {"1.2.3.4"}
        found = self.check(http)
        self.assertEqual(found["1.2.3.4"].status, Status.FAIL)
        self.assertEqual(found["93.184.216.34"].status, Status.PASS)
        self.assertEqual(found["1.2.3.4"].fix_command, "netstat -ano | findstr 1.2.3.4")

    def test_failures_are_never_a_pass(self):
        http = FakeHttp()
        http.status["virustotal"] = 429
        found = self.check(http)
        self.assertEqual({r.status for r in found.values()}, {Status.INFO})
        self.assertEqual(sum("virustotal" in url for _, url, _, _ in http.calls), 1)   # stopped after 429
        http.status["abuseipdb"] = 401
        found = self.check(http)
        self.assertEqual({r.status for r in found.values()}, {Status.SKIP})
        self.assertNotIn(KEY, json.dumps([r.to_dict() for r in found.values()]))

    def test_limits_and_cancel(self):
        now = [0.0]
        limiter = c.RateLimiter(4, 60, clock=lambda: now[0])
        never = threading.Event()
        for _ in range(4):
            self.assertTrue(limiter.wait(never))
        self.assertEqual(limiter.delay(), 60)
        never.set()
        self.assertFalse(limiter.wait(never))
        now[0] = 61
        self.assertEqual(limiter.delay(), 0)
        http = FakeHttp()
        many = [c.Peer(f"93.184.216.{n}", 1) for n in range(1, 40)]
        self.assertEqual(len(self.check(http, vt="", peers=many)), c.MAX_LOOKUPS)
        with self.assertRaises(c.ConnectorError):
            self.check(http, abuse="", vt="")


class Outgoing(unittest.TestCase):
    def test_alert_payloads(self):
        found, analysis = report()
        self.assertTrue(c.is_critical(found))
        http = FakeHttp()
        title, lines = c.alert_lines(found, analysis, anonymize=True)
        self.assertNotIn("192.168.10.", title + "".join(lines))
        self.assertNotIn("ACC-PC-07", title + "".join(lines))
        self.assertEqual(c.send_webhook(http, "https://hooks.slack.com/services/x", title, lines), "Slack")
        text = json.loads(http.calls[-1][3])["text"]
        self.assertIn("&lt;HOST-1&gt;", text)
        self.assertNotIn("<", text)
        c.send_webhook(http, "https://x.logic.azure.com/workflows/y", "t", ["[a](http://evil)"])
        body = json.loads(http.calls[-1][3])
        self.assertEqual(body["attachments"][0]["content"]["type"], "AdaptiveCard")
        self.assertNotIn("](", http.calls[-1][3].decode())

    def test_webhook_error_hides_url(self):
        http = FakeHttp()
        http.status["hooks"] = 404
        with self.assertRaises(c.ConnectorError) as raised:
            c.send_webhook(http, "https://hooks.slack.com/services/SECRETPART", "t", [])
        self.assertNotIn("SECRETPART", str(raised.exception))

    def test_supabase(self):
        found, analysis = report()
        http = FakeHttp()
        from core.export import build_payload
        row = c.supabase_row(build_payload(found, analysis, True))
        for key, bearer in ((jwt("anon"), True), ("sb_publishable_abc123", False)):
            c.supabase_insert(http, "https://abc.supabase.co", key, row)
            method, url, headers, body = http.calls[-1]
            self.assertEqual(url, "https://abc.supabase.co/rest/v1/netgit_reports")
            self.assertEqual("Authorization" in headers, bearer)
            self.assertNotIn("192.168.10.", body.decode())
        http.status["supabase"] = 404
        with self.assertRaisesRegex(c.ConnectorError, "setup SQL"):
            c.supabase_insert(http, "https://abc.supabase.co", jwt("anon"), row)


class Documentation(unittest.TestCase):
    def test_readme_sql_matches_the_app(self):
        readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
        self.assertIn(c.SUPABASE_SQL, readme)


class RealHttp(unittest.TestCase):
    """The real urllib client against a local server."""

    def test_redirects_are_not_followed(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/stolen")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            status, _ = c.Http().request("GET", f"http://127.0.0.1:{server.server_port}/start", {"Key": KEY})
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual((status, seen), (302, ["/start"]))

    def test_connection_error_is_clean(self):
        with self.assertRaises(c.ConnectorError) as raised:
            c.Http().request("GET", "http://127.0.0.1:1/SECRETPART", {})
        self.assertNotIn("SECRETPART", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
