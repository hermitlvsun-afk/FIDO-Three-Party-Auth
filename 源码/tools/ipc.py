"""Measure complete local logins with three processes and independent accounts per batch."""
import subprocess
import tempfile
import time
from pathlib import Path


def measure_ipc(mode, batch):
    if mode not in ("single", "dual") or batch not in range(1, 7):
        raise ValueError("unexpected IPC group")
    exe = str(Path("build/ipc-1024").resolve())
    peers = []
    with tempfile.TemporaryDirectory(prefix=f"fido-{mode}-{batch}-") as folder:
        try:
            for role in ("server", "device"):
                peers.append(subprocess.Popen([exe, role, folder, mode],
                                              stdout=subprocess.DEVNULL))
            deadline = time.monotonic() + 20
            while not all((Path(folder) / (role + ".out")).is_fifo()
                          for role in ("server", "device")):
                if any(proc.poll() is not None for proc in peers) or time.monotonic() >= deadline:
                    raise RuntimeError("IPC peers did not start")
                time.sleep(0.01)
            result = subprocess.check_output([exe, "client", folder, mode, "200"],
                                             text=True, timeout=60).splitlines()
            for peer in peers:
                if peer.wait(timeout=10):
                    raise RuntimeError("IPC peer failed")
            if result[:3] != ["setup OK", "register OK", "login OK"] or len(result) != 203:
                raise ValueError("incomplete IPC measurement")
            values = []
            for i, row in enumerate(result[3:]):
                tag, index, value = row.split(",")
                if tag != "ipc_ns" or int(index) != i or int(value) <= 0:
                    raise ValueError("invalid IPC row")
                values.append(int(value))
            return values
        finally:
            for peer in peers:
                if peer.poll() is None:
                    peer.kill()
                peer.wait()
