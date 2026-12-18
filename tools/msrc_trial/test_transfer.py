import tempfile
import unittest
from pathlib import Path
from transfer import FILES, digest, pack, restore


class TrialTransfer(unittest.TestCase):
    def test_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "trial", Path(tmp) / "new"
            (src / "docs").mkdir(parents=True)
            for name in FILES:
                (src / name).write_text("{}")
            (src / "docs" / ("a"*64 + ".json")).write_text("{}")
            (src / "ignore").write_text("ignored")
            raw = pack(src)
            with self.assertRaises(ValueError):
                restore(dst, raw+b"0", digest(raw))
            restore(dst, raw, digest(raw))
            self.assertFalse((dst / "ignore").exists())
            self.assertEqual(pack(dst), raw)
            with self.assertRaises(ValueError):
                restore(dst, raw, digest(raw))
            (src / "in-flight.json").write_text("{}")
            with self.assertRaises(ValueError):
                pack(src)
