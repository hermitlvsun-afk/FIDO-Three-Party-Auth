"""Recheck supplementary timings independently of the main archive."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import roles


class RoleTimingTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="roles-reader-")
        self.addCleanup(work.cleanup)
        self.base = Path(work.name)/"roles"
        shutil.copytree("results/roles", self.base)
        self.path = self.base/"timing.csv"
        self.meta = self.base/"meta.json"
        self.primary = json.loads(Path("results/dual/meta.json").read_text())

    def test_load_both_modes(self):
        for mode in roles.MODES:
            settings = json.loads(Path("results", mode, "meta.json").read_text())
            _, series = roles.read(self.base, settings)
            for level in roles.LEVELS:
                for key in ("reg", "auth"):
                    self.assertEqual(len(series[mode][level][key]), 1200)

    def test_unmatched_platform_or_source(self):
        with self.assertRaisesRegex(ValueError, "measurement conditions"):
            roles.read(self.base, dict(self.primary, clock=["bad", "1"]))
        with patch.object(roles, "source", return_value="wrong"):
            with self.assertRaisesRegex(ValueError, "source or plan"):
                roles.read(self.base)

    def test_timing_hash(self):
        with self.path.open("a") as f:
            f.write("\n")
        with self.assertRaisesRegex(ValueError, "checksum"):
            roles.read(self.base)

    def test_timing_structure(self):
        lines = self.path.read_text().splitlines()
        metadata = json.loads(self.meta.read_text())
        row = lines[1].split(",")
        for rows in [lines[:-1], lines + [lines[-1]], lines[:1] + [lines[2]] + lines[2:],
                     *[lines[:1] + [",".join(row[:i] + [bad] + row[i+1:])] + lines[2:]
                       for i,bad in [(1, "1024"), (2, "8"), (4, "0"), (5, "-1"), (5, "2.1")]]]:
            self.path.write_text("\n".join(rows)+"\n")
            metadata["sha256"] = hashlib.sha256(self.path.read_bytes()).hexdigest()
            self.meta.write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, "trial order|extra record|invalid time"):
                roles.read(self.base)

    def test_group_order(self):
        data = json.loads(self.meta.read_text())
        data["groups"].reverse()
        self.meta.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError,"group order"):
            roles.read(self.base)


if __name__ == "__main__":
    unittest.main()
