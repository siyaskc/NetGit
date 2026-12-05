import unittest

from core import __version__, updater
from core.connectors import ConnectorError
from tests.fakes import FakeHttp


class Updates(unittest.TestCase):
    def check(self, release, current="2.0.0"):
        http = FakeHttp()
        http.release = release
        return updater.check_for_update(http, current)

    def test_newer_release(self):
        found = self.check({"tag_name": "v2.0.1", "html_url": "https://evil.example/x"})
        self.assertEqual(found.version, "2.0.1")
        self.assertEqual(found.url, "https://github.com/siyaskc/NetGit/releases/tag/v2.0.1")
        self.assertEqual(self.check({"tag_name": "v2.10"}, "2.9.0").version, "2.10")

    def test_nothing_newer(self):
        for release in (None, {"tag_name": "v2.0"}, {"tag_name": "v2.0.0"}, {"tag_name": "v1.9.9"},
                        {"tag_name": "build-12"}, {"tag_name": "v3.0 && calc"},
                        {"tag_name": "v3.0.0", "prerelease": True}, {"tag_name": "v3.0.0", "draft": True}):
            self.assertIsNone(self.check(release), release)

    def test_unknown_is_an_error_not_up_to_date(self):
        http = FakeHttp()
        http.status["api.github.com"] = 403
        with self.assertRaises(ConnectorError):
            updater.check_for_update(http)
        with self.assertRaises(ConnectorError):
            self.check({"unexpected": 1})

    def test_app_version_is_comparable(self):
        self.assertIsNotNone(updater.parse_version(__version__))


if __name__ == "__main__":
    unittest.main()
