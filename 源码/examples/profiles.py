"""Local application policy for selecting a compiled three-process demo.

The trusted launcher supplies all three allowlists. Nothing is negotiated on
the wire. --registered simulates a stored parameter constraint only. The IPC
example always creates a fresh account and does not restore any credentials.
"""
import argparse
import fcntl
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
LEVELS = ("512", "768", "1024")


class Once(argparse.Action):
    """Reject a second policy value instead of overriding the first."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f"{option_string} may be specified only once")
        setattr(namespace, self.dest, values)


def allowlist(text):
    parts = text.split(",")
    if any(p not in LEVELS for p in parts) or len(parts) != len(set(parts)):
        raise argparse.ArgumentTypeError("use distinct values from 512,768,1024")
    return frozenset(map(int, parts))


def choose(server, client, device, registered=None):
    common = server & client & device
    if registered is not None:
        if registered not in common:
            raise ValueError("registered profile is unavailable, refusing to switch")
        return registered
    if not common:
        raise ValueError("no profile allowed by all three roles")
    return max(common)


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError("time limit exceeded")
    return seconds


def make(folder, deadline, *args):
    env = os.environ.copy()
    for key in ("MAKEFLAGS", "GNUMAKEFLAGS", "MFLAGS", "MAKEFILES", "MAKEOVERRIDES"):
        env.pop(key, None)
    # A build may spawn compilers. The entire group belongs to this operation.
    p = subprocess.Popen(["make", *args], cwd=folder, start_new_session=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    try:
        log, _ = p.communicate(timeout=remaining(deadline))
    finally:
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
    if p.returncode:
        raise RuntimeError("build failed\n" + log.decode(errors="replace")[-2048:])


def build(work, level):
    # Serialize launchers for this source tree. Share only vendor dependencies.
    # Separate object files keep the application's default build untouched.
    deadline = time.monotonic() + 600
    with (ROOT / "Makefile").open("rb") as lock:
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(min(0.1, remaining(deadline)))
        make(ROOT, deadline, "deps")
        for name in ("Makefile", "include", "src", "examples"):
            (work / name).symlink_to(ROOT / name)
        (work / "build").mkdir()
        (work / "build/vendor").symlink_to(ROOT / "build/vendor")
        make(work, deadline, f"CFLAGS=-O2 -DFIDO_MLKEM={level}", "build/demo-roles_ipc")
    exe = work / "build/demo-roles_ipc"
    verify_profile(exe, level, remaining(deadline))
    return exe


def verify_profile(exe, expected, timeout):
    result = subprocess.run([exe, "--profile"], capture_output=True, text=True, timeout=timeout)
    if result.returncode or result.stdout.strip() != str(expected):
        raise RuntimeError(f"compiled credential profile does not match ML-KEM-{expected}")


def launch(exe, directory, mode, timeout=30):
    directory.mkdir(mode=0o700)
    deadline = time.monotonic() + timeout
    peers = {}

    def start(role):
        peers[role] = subprocess.Popen([exe, role, directory, mode],
                                       stdout=subprocess.PIPE, text=True)

    try:
        start("server")
        start("device")
        while not all((directory / (role + ".out")).is_fifo() for role in peers):
            if any(proc.poll() is not None for proc in peers.values()):
                raise RuntimeError("a role exited before becoming ready")
            time.sleep(min(0.01, remaining(deadline)))
        start("client")
        output = {}
        for role in ("client", "server", "device"):
            proc = peers[role]
            lines, _ = proc.communicate(timeout=remaining(deadline))
            if proc.returncode:
                raise RuntimeError(f"{role} failed with exit code {proc.returncode}")
            output[role] = lines.splitlines()
        if (output["client"] != ["setup OK", "register OK", "login OK"] or
                output["server"].count("server_finish accepted=1") != 2 or
                not {"device: PIN configured", "device: credential saved",
                     "device: counter updated"}.issubset(output["device"])):
            raise RuntimeError("incomplete three-role demonstration")
        print(*output["client"], sep="\n")
    finally:
        for proc in peers.values():
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for role in ("server", "client", "device"):
        parser.add_argument("--" + role, action=Once, type=allowlist, required=True, metavar="LIST",
                            help="comma-separated subset of 512,768,1024")
    parser.add_argument("--registered", action=Once, choices=LEVELS, help="require this exact profile")
    parser.add_argument("--mode", action=Once, choices=("single", "dual"))
    parser.add_argument("--select-only", action="store_true", help="skip build and IPC")
    args = parser.parse_args()
    args.mode = args.mode or "single"
    registered = int(args.registered) if args.registered else None
    try:
        selected = choose(args.server, args.client, args.device, registered)
    except ValueError as exc:
        parser.error(str(exc))
    source = "registered" if registered else "new"
    print(f"local policy={source} profile=ML-KEM-{selected} mode={args.mode}", flush=True)
    if not args.select_only:
        with tempfile.TemporaryDirectory(prefix="fido-profile-") as folder:
            work = Path(folder)
            launch(build(work, selected), work / "ipc", args.mode)


def interrupted(signum, frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("profile demonstration interrupted")
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        sys.exit(f"profile demonstration failed: {exc}")
