"""Optional policy and IPC checks. Run with python3 tests/test_profiles.py."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from itertools import combinations, product
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
import profiles


class ProfileTests(unittest.TestCase):
    def test_all_policy_combinations(self):
        levels = {512, 768, 1024}
        options = [set(c) for n in (1, 2, 3) for c in combinations(levels, n)]
        for server, client, device in product(options, repeat=3):
            common = server & client & device
            roles = server, client, device
            if common:
                self.assertEqual(profiles.choose(*roles), max(common))
            else:
                with self.assertRaises(ValueError):
                    profiles.choose(*roles)
            for saved in levels:
                if saved in common:
                    self.assertEqual(profiles.choose(*roles, registered=saved), saved)
                else:
                    with self.assertRaises(ValueError):
                        profiles.choose(*roles, registered=saved)

    def test_allowlist_syntax(self):
        self.assertEqual(profiles.allowlist("1024,512"), {512, 1024})
        for text in ("", "256", "0512", "512,512", "768,", ",512", "512, 768", "+512"):
            with self.assertRaises(argparse.ArgumentTypeError):
                profiles.allowlist(text)

    def run_cli(self, *args):
        return subprocess.run([sys.executable, profiles.__file__, *args], capture_output=True,
                              text=True, timeout=660)

    def test_rejected_policies_stop_before_build(self):
        common = ("--server", "512,768", "--client", "512,1024")
        for extra in (("--device", "768"), ("--device", "512", "--registered", "1024"),
                      ("--device", "512", "--registered", "512", "--registered", "768"),
                      ("--device", "512", "--registered", "0512"),
                      ("--device", "512", "--server", "512")):
            result = self.run_cli(*common, *extra)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, "")

    def test_repeated_mode_rejected(self):
        for mode in ("dual", "single"):
            r = self.run_cli("--server", "512", "--client", "512", "--device", "512",
                             "--mode", "dual", "--mode", mode, "--select-only")
            self.assertEqual(r.returncode, 2)
            self.assertFalse(r.stdout)

    def test_compiled_profile_must_match(self):
        with patch.object(profiles.subprocess, "run", return_value=Mock(returncode=0, stdout="512\n")):
            with self.assertRaises(RuntimeError):
                profiles.verify_profile("unused", 1024, 10)

    def test_default_profile_ipc(self):
        r = self.run_cli("--server", "1024", "--client", "1024", "--device", "1024")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["local policy=new profile=ML-KEM-1024 mode=single",
                                             "setup OK", "register OK", "login OK"])

    def test_selection_only(self):
        result = self.run_cli("--server", "512,768,1024", "--client", "768,1024",
                              "--device", "1024,768", "--select-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["local policy=new profile=ML-KEM-1024 mode=single"])

    def test_cleanup_before_ready(self):
        peers = [Mock(), Mock()]
        for peer in peers:
            peer.poll.return_value = None
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(profiles.subprocess, "Popen", side_effect=peers):
                with self.assertRaises(TimeoutError):
                    profiles.launch("unused", Path(folder) / "ipc", "single", timeout=0)
        for peer in peers:
            peer.kill.assert_called_once()
            peer.wait.assert_called_once()

    def test_isolated_builds_and_ipc(self):
        # Two launchers sharing a source tree must not mix parameters or FIFOs.
        with ThreadPoolExecutor(max_workers=2) as pool:
            fresh = pool.submit(self.run_cli, "--server", "512,768,1024", "--client", "768,1024",
                                "--device", "512,768", "--mode", "dual")
            locked = pool.submit(self.run_cli, "--server", "512,1024", "--client", "512,1024",
                                 "--device", "512,1024", "--registered", "512")
        for proc, line in ((fresh.result(), "local policy=new profile=ML-KEM-768 mode=dual"),
                           (locked.result(), "local policy=registered profile=ML-KEM-512 mode=single")):
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.splitlines(), [line, "setup OK", "register OK", "login OK"])


if __name__ == "__main__":
    unittest.main()
