"""The built-in security engines, exercised against local sockets and test certificates."""
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.anonymize import Anonymizer
from core.models import Status
from engine import builtin_scanner as scan
from engine import http_dns_audit as web
from engine import tls_audit as tls

LOOPBACK = "127.0.0.1"


def by_id(results):
    return {r.check_id: r for r in results}


class Scanner(unittest.TestCase):
    def test_targets(self):
        self.assertEqual(len(scan.parse_sweep_targets("192.168.10.0/24")), 254)
        self.assertEqual(scan.parse_sweep_targets("10.0.0.5, 10.0.0.5"), ["10.0.0.5"])
        for bad in ("8.8.8.0/24", "10.0.0.0/16", "host.local", "", "10.0.0.1; calc", "0.0.0.0/0"):
            with self.assertRaises(scan.TargetError, msg=bad):
                scan.parse_sweep_targets(bad)
        self.assertEqual(scan.default_target("10.1.2.3", "10.0.0.0/8"), "10.1.2.0/24")
        self.assertEqual(scan.default_target("169.254.3.3", "169.254.0.0/16"), "")

    def test_real_sockets(self):
        with socket.socket() as server:
            server.bind((LOOPBACK, 0))
            server.listen()
            port = server.getsockname()[1]
            with socket.socket() as spare:
                spare.bind((LOOPBACK, 0))
                unused = spare.getsockname()[1]
            outcome = scan.Sweep([LOOPBACK], ports=(port, unused), namer=lambda ip: "").run()
        self.assertEqual([h.ports for h in outcome.hosts], [[port]])

    def sweep(self, open_ports, macs=None, **kwargs):
        def probe(ip, port):
            return "open" if port in open_ports.get(ip, ()) else "filtered"
        return scan.Sweep(scan.parse_sweep_targets("192.168.10.0/28"), "192.168.10.0/24",
                          arp=lambda ip: (macs or {}).get(ip, ""), probe=probe,
                          namer=lambda ip: "FILESRV.corp.example", **kwargs).run()

    def test_arp_finds_silent_hosts_and_risks(self):
        macs = {"192.168.10.1": "AA-00-00-00-00-01", "192.168.10.2": "AA-00-00-00-00-02",
                "192.168.10.3": "AA-00-00-00-00-02"}
        outcome = self.sweep({"192.168.10.2": (23, 445), "192.168.10.9": (23,)}, macs)
        self.assertEqual([h.ip[-1] for h in outcome.hosts], ["1", "2", "3"])   # .9 did not answer ARP
        found = by_id(scan.sweep_results(outcome))
        self.assertEqual(found["lan_port_23"].status, Status.FAIL)
        self.assertEqual(found["lan_shared_mac"].status, Status.WARN)
        redacted = Anonymizer(found["lan_inventory"].facts["sensitive"]).apply(found["lan_inventory"].details)
        self.assertNotIn("FILESRV", str(redacted))

    def test_without_arp_and_empty(self):
        outcome = self.sweep({"192.168.10.9": (3389,)})
        self.assertEqual([h.ip for h in outcome.hosts], ["192.168.10.9"])
        self.assertEqual(by_id(scan.sweep_results(outcome))["lan_port_3389"].status, Status.WARN)
        self.assertEqual(scan.sweep_results(self.sweep({}))[0].status, Status.SKIP)

    def test_cancel(self):
        sweep = scan.Sweep(["192.168.10.1"], probe=lambda *a: "open", namer=lambda ip: "")
        sweep.cancel()
        outcome = sweep.run()
        self.assertTrue(outcome.cancelled and not outcome.hosts)


@unittest.skipUnless(shutil.which("openssl"), "openssl is not available to make test certificates")
class Tls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.root = Path(cls.folder.name)
        (cls.root / "o.cnf").write_text("[req]\ndistinguished_name=dn\n[dn]\n")

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def openssl(self, *args):
        subprocess.run(["openssl", *args], check=True, capture_output=True, cwd=self.root)

    def issue(self, name, org, days=90):
        """A private CA named org and a localhost certificate signed by it."""
        config = ("-config", "o.cnf")
        self.openssl("req", *config, "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "400", "-keyout",
                     f"{name}-ca.key", "-out", f"{name}-ca.pem", "-subj", f"/O={org}/CN={org} CA",
                     "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
        self.openssl("req", *config, "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out",
                     f"{name}.csr", "-subj", "/CN=localhost")
        (self.root / f"{name}.ext").write_text(
            "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\n")
        self.openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{name}-ca.pem", "-CAkey", f"{name}-ca.key",
                     "-CAcreateserial", "-days", str(days), "-out", f"{name}.pem", "-extfile", f"{name}.ext")

    def serve(self, name):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.root / f"{name}.pem", self.root / f"{name}.key")

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                try:
                    with context.wrap_socket(self.request, server_side=True) as secure:
                        secure.recv(1)
                except (OSError, ssl.SSLError):
                    pass

        server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Handler)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def test_untrusted_and_trusted(self):
        self.issue("corp", "Fortinet")
        port = self.serve("corp")
        shake = tls.handshake("localhost", port)
        result = tls.judge("localhost", port, shake, False)
        self.assertEqual(result.status, Status.FAIL, result.summary)
        self.assertIn("Fortinet", result.summary)
        trusted = ssl.create_default_context(cafile=str(self.root / "corp-ca.pem"))
        result = tls.judge("localhost", port, tls.handshake("localhost", port, context=trusted), True)
        self.assertEqual(result.status, Status.WARN, result.summary)
        self.assertIn("SSL inspection", result.summary)
        self.assertEqual(tls.summarize([result]).status, Status.WARN)

    def test_expiry_dates_and_private_issuer(self):
        self.issue("own", "Example Office", days=10)
        port = self.serve("own")
        trusted = ssl.create_default_context(cafile=str(self.root / "own-ca.pem"))
        shake = tls.handshake("localhost", port, context=trusted)
        cert = tls.parse_certificate(shake.der)
        self.assertEqual((cert.subject, cert.issuer_org), ("localhost", "Example Office"))
        self.assertEqual(tls.judge("localhost", port, shake, False).summary, "The certificate expires in 9 day(s).")
        later = datetime.now(timezone.utc) + timedelta(days=30)
        self.assertEqual(tls.judge("localhost", port, shake, False, later).summary, "The certificate has expired.")

    def test_interception_across_sites(self):
        self.issue("mitm", "Acme Gateway")
        shake = tls.Handshake(ssl.PEM_cert_to_DER_cert((self.root / "mitm.pem").read_text()))
        results = tls.audit(public=("a.example.com", "b.example.com"), shaker=lambda h, p: shake)
        self.assertTrue(results[0].facts["intercepted"], results[0].summary)

    def test_unreachable_is_not_a_pass(self):
        def refuse(host, port):
            raise ConnectionRefusedError(111, "refused")
        self.assertEqual({r.status for r in tls.audit(shaker=refuse)}, {Status.SKIP})


class TlsInput(unittest.TestCase):
    def test_targets_and_garbage(self):
        self.assertEqual(tls.parse_tls_targets("intranet:8443, example.com"),
                         [("intranet", 8443), ("example.com", 443)])
        for bad in ("a b;c", "host:99999", "-x"):
            with self.assertRaises(ValueError, msg=bad):
                tls.parse_tls_targets(bad)
        for junk in (b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"hello world"):
            with self.assertRaises(ValueError):
                tls.parse_certificate(junk)


def dns_server(answers):
    """answers: name -> list of IPs; unknown names get NXDOMAIN."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            end = data.index(b"\0", 12)
            labels, at = [], 12
            while data[at]:
                labels.append(data[at + 1:at + 1 + data[at]].decode())
                at += 1 + data[at]
            found = answers.get(".".join(labels), [])
            head = data[:2] + struct.pack("!HHHHH", 0x8180 if found else 0x8183, 1, len(found), 0, 0)
            body = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip) for ip in found)
            sock.sendto(head + data[12:end + 5] + body, self.client_address)

    server = socketserver.ThreadingUDPServer((LOOPBACK, 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Dns(unittest.TestCase):
    def ask_through(self, answers):
        server = dns_server(answers)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return lambda _server, name: web.query(LOOPBACK, name, port=server.server_address[1])

    def test_honest_and_tampering(self):
        honest = self.ask_through({"one.one.one.one": ["1.1.1.1"], "dns.google": ["8.8.8.8", "8.8.4.4"]})
        self.assertEqual(web.resolver_integrity(["10.0.0.1"], honest).status, Status.PASS)
        self.assertEqual(web.nxdomain_hijack(["10.0.0.1"], honest).status, Status.PASS)
        liar = self.ask_through({"dns.google": ["10.6.6.6"]})
        self.assertEqual(web.resolver_integrity(["10.0.0.1"], liar).status, Status.FAIL)
        wildcard = lambda server, name: web.Reply(0, ["203.0.113.9"])
        self.assertEqual(web.nxdomain_hijack(["10.0.0.1"], wildcard).status, Status.WARN)

    def test_redirection_needs_a_working_network(self):
        self.assertEqual(web.transparent_dns(lambda s, n: None).status, Status.SKIP)
        self.assertEqual(web.transparent_dns(lambda s, n: web.Reply(0, ["1.1.1.1"])).status, Status.WARN)
        normal = lambda s, n: None if s == web.BLACKHOLE else web.Reply(0, ["1.1.1.1"])
        self.assertEqual(web.transparent_dns(normal).status, Status.PASS)

    def test_malformed_replies(self):
        for junk in (b"", b"\x00\x01\x81\x80\x00\x01\x00\x05\x00\x00\x00\x00\x3f", b"x" * 12):
            with self.assertRaises(ValueError):
                web.parse_reply(junk, 1)
        self.assertEqual(web.usable_servers(["fec0:0:0:ffff::1%1", "10.0.0.1", "10.0.0.1", "bad"]), ["10.0.0.1"])


class Http(unittest.TestCase):
    def test_tampering(self):
        good = lambda url: (200, {}, web.CONNECT_TEST_BODY)
        portal = lambda url: (302, {"location": "http://portal.hotel.example/login"}, b"")
        self.assertEqual(web.http_tampering(good).status, Status.PASS)
        self.assertEqual(web.http_tampering(portal).status, Status.WARN)

    def test_headers(self):
        full = {"strict-transport-security": "max-age=1", "content-security-policy": "frame-ancestors 'none'",
                "x-content-type-options": "nosniff", "referrer-policy": "no-referrer"}

        def site(headers, redirect=True):
            def get(url):
                if url.startswith("http://"):
                    return (301, {"location": "https://x/"}, b"") if redirect else (200, {}, b"")
                return 200, headers, b""
            return get
        self.assertEqual(web.security_headers("intranet.example", site(full)).status, Status.PASS)
        self.assertEqual(web.security_headers("intranet.example", site({})).status, Status.WARN)
        self.assertEqual(web.security_headers("intranet.example", site(full, False)).status, Status.WARN)
        self.assertEqual(web.parse_sites("https://a.example/path, b.example"), ["a.example", "b.example"])
        with self.assertRaises(ValueError):
            web.parse_sites("bad_host;rm")

    def test_real_client_does_not_follow_redirects(self):
        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.rfile.readline()
                self.wfile.write(b"HTTP/1.1 302 Found\r\nLocation: http://elsewhere.invalid/\r\n"
                                 b"Content-Length: 0\r\n\r\n")

        server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        status, headers, _ = web.fetch(f"http://{LOOPBACK}:{server.server_address[1]}/")
        self.assertEqual((status, headers["location"]), (302, "http://elsewhere.invalid/"))


if __name__ == "__main__":
    unittest.main()
