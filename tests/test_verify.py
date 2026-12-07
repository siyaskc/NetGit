"""SHA-256 verification of downloads and the build script's checksum list."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import build
from core import updater
from core.connectors import ConnectorError
from tests.fakes import FakeHttp

A, B, C = "a" * 64, "b" * 64, "c" * 64


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Parsing(unittest.TestCase):
    def test_sha256sum_lines(self):
        text = f"{A}  netgit.exe\n{B} *netgit-linux-x86_64\n\n# comment\nnot a checksum line\n```\n"
        self.assertEqual(updater.parse_checksums(text), {"netgit.exe": A, "netgit-linux-x86_64": B})

    def test_rejects_path_tricks_and_bad_hashes(self):
        for line in (f"{A}  ../evil.exe", f"{A}  dir/evil.exe", f"{A[:-1]}  short.exe", f"{A}  a\\b.exe",
                     f"{'g' * 64}  x.exe"):
            self.assertEqual(updater.parse_checksums(line), {}, line)

    def test_duplicate_name_with_two_values_is_an_error(self):
        with self.assertRaises(ConnectorError):
            updater.parse_checksums(f"{A}  netgit.exe\n{B}  netgit.exe")
        self.assertEqual(updater.parse_checksums(f"{A}  netgit.exe\n{A.upper()}  netgit.exe"), {"netgit.exe": A})

    def test_normalize_pasted_hash(self):
        self.assertEqual(updater.normalize_hash(f"  SHA256:{A.upper()}\n"), A)
        self.assertEqual(updater.normalize_hash(" ".join([A[:32], A[32:]])), A)
        for bad in ("", "xyz", A[:-1], A + "0"):
            self.assertEqual(updater.normalize_hash(bad), "")


class ReleaseData(unittest.TestCase):
    def test_digest_and_description_must_agree(self):
        release = {"tag_name": "v4.0.0", "assets": [{"name": "netgit.exe", "digest": f"sha256:{A}"},
                                                    {"name": "bad.exe", "digest": "md5:123"}, "junk", {"name": "../x"}],
                   "body": f"```\n{A}  netgit.exe\n{B}  netgit-linux-x86_64\n```"}
        self.assertEqual(updater.release_checksums(release), {"netgit.exe": A, "netgit-linux-x86_64": B})
        release["body"] = f"{C}  netgit.exe"
        with self.assertRaises(ConnectorError):
            updater.release_checksums(release)

    def test_update_carries_checksums_but_survives_a_conflict(self):
        http = FakeHttp()
        http.release = {"tag_name": "v9.0.0", "assets": [{"name": "netgit.exe", "digest": f"sha256:{A}"}]}
        found = updater.check_for_update(http, "4.0.0")
        self.assertEqual(found.checksums, {"netgit.exe": A})
        http.release["body"] = f"{B}  netgit.exe"
        self.assertEqual(updater.check_for_update(http, "4.0.0").checksums, {})     # banner still shows

    def test_published_checksums(self):
        http = FakeHttp()
        with self.assertRaises(ConnectorError):
            updater.published_checksums(http)               # nothing published
        http.release = {"tag_name": "v4.0.0", "body": f"{A}  netgit.exe"}
        self.assertEqual(updater.published_checksums(http), ("4.0.0", {"netgit.exe": A}))
        http.release = {"tag_name": "v4.0.0", "assets": [{"name": "netgit.exe", "digest": f"sha256:{A}"}],
                        "body": f"{B}  netgit.exe"}
        with self.assertRaises(ConnectorError):
            updater.published_checksums(http)               # conflicting values: never trusted


class Files(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.dir = Path(self.folder.name)

    def tearDown(self):
        self.folder.cleanup()

    def make(self, name, data=b"payload"):
        path = self.dir / name
        path.write_bytes(data)
        return path

    def test_streaming_hash_matches_hashlib(self):
        big = self.make("big.bin", b"x" * (3 * (1 << 20) + 17))
        self.assertEqual(updater.sha256_file(big), sha(b"x" * (3 * (1 << 20) + 17)))
        self.assertEqual(updater.sha256_file(self.make("empty", b"")), sha(b""))

    def test_directories_and_missing_files_are_refused(self):
        with self.assertRaises(OSError):
            updater.sha256_file(self.dir)
        with self.assertRaises(OSError):
            updater.sha256_file(self.dir / "nope")

    def test_cancel(self):
        path = self.make("big.bin", b"x" * (1 << 20))
        with self.assertRaises(InterruptedError):
            updater.sha256_file(path, cancelled=lambda: True)

    def test_match_mismatch_and_renamed_download(self):
        good, other = b"genuine", b"tampered"
        sums = {"netgit.exe": sha(good), "netgit-linux-x86_64": sha(b"linux")}
        ok = updater.verify_file(self.make("netgit.exe", good), sums, version="4.0.0")
        self.assertTrue(ok.ok)
        self.assertIn("Verified", ok.message)
        bad = updater.verify_file(self.make("netgit.exe", other), sums, version="4.0.0")
        self.assertEqual((bad.status, bad.expected), ("mismatch", sha(good)))
        self.assertFalse(bad.ok)
        self.assertIn("DO NOT RUN", bad.message)
        renamed = updater.verify_file(self.make("netgit (1).exe", good), sums)
        self.assertEqual((renamed.status, renamed.asset), ("match", "netgit.exe"))
        unknown = updater.verify_file(self.make("random.exe", b"other"), sums)
        self.assertEqual(unknown.status, "unlisted")
        self.assertFalse(unknown.ok)

    def test_listed_name_with_wrong_hash_is_never_rescued_by_another_entry(self):
        data = b"linux build"
        sums = {"netgit.exe": sha(b"windows build"), "netgit-linux-x86_64": sha(data)}
        # a Linux binary renamed to netgit.exe must not pass as the Windows file
        result = updater.verify_file(self.make("netgit.exe", data), sums)
        self.assertEqual(result.status, "mismatch")

    def test_without_checksums_nothing_is_claimed(self):
        result = updater.verify_file(self.make("netgit.exe"), {})
        self.assertEqual(result.status, "unreferenced")
        self.assertFalse(result.ok)

    def test_pasted_value(self):
        path = self.make("anything.bin", b"abc")
        self.assertTrue(updater.verify_file(path, expected=f"SHA256:{sha(b'abc').upper()}").ok)
        self.assertEqual(updater.verify_file(path, expected=A).status, "mismatch")
        with self.assertRaises(ConnectorError):
            updater.verify_file(path, expected="not a hash")


class ChecksumList(unittest.TestCase):
    def test_build_writes_a_list_the_updater_and_sha256sum_both_read(self):
        with tempfile.TemporaryDirectory() as folder:
            names = ("netgit.exe", "NetGit-Setup-v4.0.0.exe", "netgit-linux-x86_64")
            for number, name in enumerate(names):
                (Path(folder) / name).write_bytes(bytes([number]) * 1000)
            destination = Path(folder) / "SHA256SUMS.txt"
            text = build.write_checksums([Path(folder) / n for n in names], destination)
            self.assertEqual(destination.read_text(), text)
            self.assertEqual(sorted(updater.parse_checksums(text)), sorted(names))
            for line in text.splitlines():              # exactly the sha256sum format: hash, two spaces, name
                digest, name = line.split("  ")
                self.assertEqual(digest, sha((Path(folder) / name).read_bytes()))
            self.assertEqual(text.count("\n"), 3)

    def test_refuses_missing_and_ambiguous_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaises(SystemExit):
                build.write_checksums([Path(folder) / "ghost.exe"], Path(folder) / "S.txt")
            with self.assertRaises(SystemExit):
                build.write_checksums([], Path(folder) / "S.txt")
            (Path(folder) / "a").mkdir()
            (Path(folder) / "b").mkdir()
            (Path(folder) / "a" / "x.exe").write_bytes(b"1")
            (Path(folder) / "b" / "x.exe").write_bytes(b"2")
            with self.assertRaises(SystemExit):
                build.write_checksums([Path(folder) / "a" / "x.exe", Path(folder) / "b" / "x.exe"],
                                      Path(folder) / "S.txt")


class CommandLine(unittest.TestCase):
    def test_verify_exit_codes(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        import cli
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "netgit.exe"
            path.write_bytes(b"abc")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(["verify", str(path), "--sha256", sha(b"abc")]), 0)
                self.assertEqual(cli.main(["verify", str(path), "--sha256", A]), 1)
                self.assertEqual(cli.main(["verify", str(Path(folder) / "missing"), "--sha256", A]), 2)


if __name__ == "__main__":
    unittest.main()
