import io
import unittest

from engine import nmap_tool as nmap

XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun>
<host><status state="up"/><address addr="192.168.10.20" addrtype="ipv4"/>
<address addr="AA:BB:CC:00:11:22" addrtype="mac" vendor="Dell"/>
<hostnames><hostname name="fileserver"/></hostnames>
<ports>
<port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds"/>
<script id="smb-vuln-ms17-010" output="VULNERABLE:&#xa;  State: VULNERABLE"/></port>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="=cmd|calc" version="1.0"/>
<script id="http-csrf" output="Couldn't find any CSRF vulnerabilities."/></port>
</ports>
<os><osmatch name="Windows Server 2016" accuracy="95"/></os></host>
<host><status state="down"/><address addr="192.168.10.99" addrtype="ipv4"/></host>
</nmaprun>
"""


class FakeProcess:
    def __init__(self, stdout, stderr="", code=0, hang=False):
        self.stdout, self.stderr = io.StringIO(stdout), io.StringIO(stderr)
        self.returncode, self.hang, self.killed = code, hang, False

    def poll(self):
        return None if self.hang and not self.killed else self.returncode

    def kill(self):
        self.killed = True


class Targets(unittest.TestCase):
    def test_accepted(self):
        for text in ("192.168.1.0/24", "10.0.0.5", "fileserver01", "10.0.0.1-50", "10.0.0.5, 10.0.0.6"):
            self.assertTrue(nmap.parse_targets(text), text)

    def test_rejected(self):
        for text in ("", "-iL c:\\x", "--script=evil", "10.0.0.1;calc", "10.0.0.0/8", "300.1.1.1",
                     "10.0.0.9-3", "a|b", " ".join(["10.0.0.1"] * 9)):
            with self.assertRaises(ValueError, msg=text):
                nmap.parse_targets(text)

    def test_public(self):
        self.assertFalse(nmap.has_public_target(["192.168.1.0/24"]))
        self.assertTrue(nmap.has_public_target(["8.8.8.8"]))


class Execution(unittest.TestCase):
    def test_profiles_match_spec(self):
        command = nmap.build_command("nmap", nmap.PROFILES["services"], ["10.0.0.1"])
        self.assertEqual(command[1:3], ["-sV", "-F"])
        self.assertEqual(command[-1], "10.0.0.1")
        self.assertIn("-sn", nmap.PROFILES["discovery"].args)
        self.assertIn("-O", nmap.PROFILES["vuln"].args)

    def test_parse(self):
        (host,) = nmap.parse_xml(XML)
        self.assertEqual((host.address, host.hostname, host.vendor), ("192.168.10.20", "fileserver", "Dell"))
        self.assertEqual([p.vulnerable for p in host.ports], [True, False])
        self.assertIn("1 host(s) up, 2 open", nmap.summarize([host]))
        self.assertIn("'=cmd|calc 1.0", nmap.to_csv([host]))

    def test_run_and_progress(self):
        seen = []
        text = XML.replace("<nmaprun>", '<nmaprun>\n<taskprogress task="Ping Scan" time="1" percent="50.0"/>')
        scan = nmap.NmapScan("nmap", nmap.PROFILES["discovery"], ["10.0.0.1"],
                             popen=lambda *a, **k: FakeProcess(text))
        outcome = scan.run(lambda *p: seen.append(p))
        self.assertEqual((len(outcome.hosts), outcome.error), (1, ""))
        self.assertEqual(seen, [("Ping Scan", 50.0)])

    def test_failure_and_cancel(self):
        scan = nmap.NmapScan("nmap", nmap.PROFILES["vuln"], ["10.0.0.1"],
                             popen=lambda *a, **k: FakeProcess("", "Npcap is required\n", 1))
        self.assertIn("Npcap", scan.run().error)
        process = FakeProcess("", hang=True)
        scan = nmap.NmapScan("nmap", nmap.PROFILES["discovery"], ["10.0.0.1"], popen=lambda *a, **k: process)
        import threading
        threading.Timer(0.3, scan.cancel).start()
        self.assertTrue(scan.run().cancelled)
        self.assertTrue(process.killed)

    def test_missing(self):
        self.assertIsNone(nmap.find_nmap([]))


if __name__ == "__main__":
    unittest.main()
