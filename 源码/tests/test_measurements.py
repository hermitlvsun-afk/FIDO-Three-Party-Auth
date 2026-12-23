"""Check both readers against the same observations. Run from the source root."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class TimingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run(["make", "build/report"], check=True)
        cls.report = Path("build/report").resolve()
        work = tempfile.TemporaryDirectory(prefix="fido-reader-")
        cls.addClassCleanup(work.cleanup)
        cls.base = Path(work.name)
        (cls.base / "build").mkdir()
        (cls.base / "tools").symlink_to(Path("tools").resolve(), target_is_directory=True)
        shutil.copytree("results", cls.base / "results")
        cls.path = cls.base / "results/mlkem768.csv"
        cls.rows = cls.path.read_text().splitlines()

    def readers(self, rows, expect):
        self.path.write_text("\n".join(rows) + "\n")
        for cmd in (["awk", "-f", "tools/check-repeat.awk", self.path],
                    [self.report, "results", "raw.csv"]):
            result = subprocess.run(cmd, cwd=self.base, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0 if expect else 1, (cmd[0], result.stderr))
            # A file missing its last observation fails the awk END count
            # check. No individual row in that file is malformed.
            if not expect and (cmd[0] == self.report or len(rows) >= len(self.rows)):
                self.assertIn("Invalid benchmark record", result.stderr + result.stdout)

    def replace_first(self, col, value):
        row = self.rows[1].split(",")
        row[col] = value
        return self.rows[:1] + [",".join(row)] + self.rows[2:]

    def test_valid_observations(self):
        self.readers(self.rows, True)

    def test_each_time_is_a_positive_integer(self):
        for column in range(2, 15):
            for value in ("", "0", "-1", "1.5", "bad", "9007199254740992"):
                with self.subTest(column=column, value=value):
                    self.readers(self.replace_first(column, value), False)

    def test_role_fits_its_stages(self):
        row = [int(v) for v in self.rows[1].split(",")]
        for role, a, b in ((11, 4, 5), (12, 3, 6), (13, 8, 9), (14, 7, 10)):
            with self.subTest(role=role):
                self.readers(self.replace_first(role, str(row[a]+row[b]+1)), False)

    def test_unique_trials_and_shape(self):
        for rows in (self.rows[:-1], self.rows + self.rows[1:2],
                     self.rows[:1]+[self.rows[2]]+self.rows[2:],
                     self.replace_first(0, "1000"), self.replace_first(1, "01"),
                     self.replace_first(14, "1,2")):
            self.readers(rows, False)


if __name__ == "__main__":
    unittest.main()
