import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from transport import Client, Cooldown, FetchError

API = "https://api.msrc.microsoft.com/cvrf/v3.0/"
VEX = "https://msrc.microsoft.com/csaf/vex/"


class TransportTest(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(TemporaryDirectory()))
        self.client = Client(self.state)
        self.https = self.enterContext(patch("transport.HTTPSConnection"))
        self.conn = self.https.return_value
        self.response = self.conn.getresponse.return_value.__enter__.return_value
        self.response.status = 200
        self.response.read.return_value = b"trial"
        self.headers = {}
        self.response.getheader.side_effect = self.headers.get
        self.clock = self.enterContext(patch("transport.time"))
        self.clock.time.return_value = 1_700_000_000
        self.clock.monotonic.return_value = 10

    def test_hosts_paths_media_and_pacing(self):
        for url, media in [
            (API + "updates", "application/json"),
            (API + "cvrf/2022-Nov", "application/xml"),
            (VEX + "changes.csv", "text/csv"),
            (VEX + "2025/msrc_cve-2007-3205.json", "application/json"),
            ("https://msrc.microsoft.com/csaf/advisories/2026/msrc_adv-1.json", "application/json"),
        ]:
            self.assertEqual(self.client.get(url), b"trial")
            req = self.conn.request.call_args
            self.assertEqual(req.args, ("GET", "/" + url.split("/", 3)[3]))
            self.assertIn(media, req.kwargs["headers"]["Accept"])
        self.assertEqual(self.clock.sleep.call_count, 4)
        self.clock.sleep.assert_called_with(1.0)

    def test_reject_off_scope_and_redirects(self):
        for url in [VEX + "../changes.csv", VEX + "changes.csv?x", API + "other",
                    API.replace("https:", "http:") + "updates", API.replace(".com", ".com.example") + "updates"]:
            with self.assertRaises(FetchError):
                self.client.get(url)
        self.https.assert_not_called()
        self.response.status = 302
        with self.assertRaisesRegex(FetchError, "HTTP 302"):
            self.client.get(API + "updates")
        self.assertEqual(self.conn.request.call_count, 1)

    def test_stop_then_resume_across_processes(self):
        self.response.status = 429
        self.headers["Retry-After"] = "30"
        for client in [self.client, Client(self.state)]:
            with self.assertRaises(Cooldown) as cm:
                client.get(VEX + "changes.csv")
            self.assertEqual(cm.exception.until, 1_700_000_030)
        self.assertEqual(self.conn.request.call_count, 1)
        self.clock.time.return_value += 31
        self.response.status = 200
        self.assertEqual(Client(self.state).get(API + "updates"), b"trial")

    def test_http_date_and_conservative_fallback(self):
        self.response.status = 503
        for value, delay in [("Tue, 14 Nov 2023 22:14:20 GMT", 60), ("", 900), ("invalid", 900)]:
            self.headers["Retry-After"] = value
            with self.assertRaises(Cooldown) as cm:
                self.client.get(API + "updates")
            self.assertEqual(cm.exception.until, 1_700_000_000 + delay)
            (self.state / "cooldown").unlink()

    def test_short_or_excessive_download(self):
        for length in ["100", "1000000000", "invalid"]:
            self.headers["Content-Length"] = length
            with self.assertRaises(FetchError):
                self.client.get(API + "updates")

    def test_gateway_with_retry_deadline_must_stop(self):
        self.response.status = 502
        self.headers["Retry-After"] = "65"
        with self.assertRaises(Cooldown) as raised:
            self.client.get(VEX + "changes.csv")
        self.assertEqual(raised.exception.until, 1_700_000_065)


if __name__ == "__main__":
    unittest.main()
