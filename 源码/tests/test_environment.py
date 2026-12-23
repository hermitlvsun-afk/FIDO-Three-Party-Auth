"""Offline consistency checks. Run from the source root after make archive."""
import csv
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import single


class EnvironmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory(prefix="benchmark-metadata-")
        cls.addClassCleanup(scratch.cleanup)
        cls.records = Path(scratch.name) / "results"
        shutil.copytree("results", cls.records)

    def check_archive(self):
        return subprocess.run(["sh", "tools/check-meta.sh", str(self.records), "raw"],
                              text=True, capture_output=True)

    def test_archive(self):
        result = self.check_archive()
        self.assertEqual(result.returncode, 0, result.stderr)
        for mode in ("single", "dual"):
            with self.subTest(mode=mode):
                metadata = json.loads((self.records / mode / "meta.json").read_text())
                groups = single.comparison_data(self.records, metadata)
                self.assertEqual(sum(len(v) for v in groups.values()), 14)

    def test_mixed_primary(self):
        metadata, _, _ = single.load(self.records / "single")
        for field in ("cpu", "memory", "os", "arch", "cc", "flags", "clock", "source_sha256"):
            bad = metadata.copy()
            bad[field] = ["OTHER_CLOCK", "1"] if field == "clock" else "other"
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "measurement conditions"):
                single.comparison_data(self.records, bad)

    def test_mixed_controls(self):
        for stem in ("mlkem512", "web768", "signatures", "raw"):
            path = self.records / (stem + ".meta")
            original = path.read_text()
            lines = original.splitlines()
            self.assertTrue(lines[-4].startswith("cpu "))
            lines[-4] = "cpu different model"
            try:
                path.write_text("\n".join(lines) + "\n")
                result = self.check_archive()
                with self.subTest(stem=stem):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("environment mismatch", result.stderr)
            finally:
                path.write_text(original)

    def test_invalid_stages(self):
        base = self.records / "single"
        csv_path, json_path = base / "combined.csv", base / "meta.json"
        original, metadata = csv_path.read_bytes(), json_path.read_bytes()
        info = json.loads(metadata)
        with csv_path.open(newline="") as src:
            rows = list(csv.reader(src))
        first = rows[1].copy()
        try:
            for i in range(4, 16):
                rows[1] = first.copy()
                # A role may not exceed its enclosing stages even if it fits the total.
                stage = (i - 4) % 6
                if stage < 4:
                    rows[1][i] = "0"
                else:
                    begin = 4 if i < 10 else 10
                    a, b = (1, 2) if stage == 4 else (0, 3)
                    rows[1][i] = str(int(first[begin + a]) + int(first[begin + b]) + 1)
                with csv_path.open("w", newline="") as dst:
                    csv.writer(dst, lineterminator="\n").writerows(rows)
                info["sha256"][csv_path.name] = single.digest(csv_path)
                json_path.write_text(json.dumps(info))
                with self.subTest(field=rows[0][i]), self.assertRaisesRegex(ValueError, "combined.csv"):
                    single.load(base)
        finally:
            csv_path.write_bytes(original)
            json_path.write_bytes(metadata)


if __name__ == "__main__":
    unittest.main()
