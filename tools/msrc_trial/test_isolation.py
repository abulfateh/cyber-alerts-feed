from pathlib import Path
import unittest


class Isolation(unittest.TestCase):
    def test_request(self):
        request = Path(__file__).with_name("request.txt").read_text().splitlines()
        self.assertIn(request[0], ("preflight", "collect", "audit", "incremental", "shadow"))
        self.assertNotIn("alerts.json", request)

    def test_working_paths(self):
        for directory in ("msrc-state", "trial-results"):
            self.assertFalse(Path(directory).is_symlink())
