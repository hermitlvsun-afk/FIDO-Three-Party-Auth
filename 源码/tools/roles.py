"""Time registration and repeated login using the three independent roles."""
import csv
import hashlib
import itertools
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

LEVELS = (512, 768, 1024)
MODES = ("single", "dual")
RUNS, WARM = 200, 30
PLAN = {"batches": 6, "warmup": WARM, "runs": RUNS, "distance": 128, "threshold": 150}
HEADER = ["mode", "kem", "batch", "trial", "register_ns", "login_ns"]


def order():
    for batch, levels in enumerate(itertools.permutations(LEVELS), 1):
        for kem in levels:
            for mode in MODES if batch % 2 else reversed(MODES):
                yield mode, kem, batch


def check(ok, what):
    if not ok:
        raise ValueError("Three-process measurement: " + what)


def source():
    return subprocess.check_output(["sh", "tools/check-meta.sh", "--roles-source"], text=True).strip()


def observation(exe, mode, repeat):
    """A new account, token, site and private FIFO directory for every registration."""
    with tempfile.TemporaryDirectory(prefix="fido-measure-") as work:
        peers = []
        try:
            for name in ("server", "device"):
                peers.append(subprocess.Popen([exe, name, work, mode], stdout=subprocess.DEVNULL))
            deadline = time.monotonic() + 20
            while not all((Path(work)/(r+".out")).is_fifo() for r in ("server", "device")):
                check(all(p.poll() is None for p in peers) and time.monotonic() < deadline, "startup")
                time.sleep(.001)
            args = [exe, "client", work, mode] + ([str(RUNS)] if repeat else [])
            lines = subprocess.check_output(args, text=True, timeout=60).splitlines()
            for peer in peers:
                check(peer.wait(timeout=10) == 0, "peer exit")
            check(len(lines) == 4 + (RUNS if repeat else 0) and lines[0] == "setup OK"
                  and lines[2:4] == ["register OK", "login OK"], "incomplete exchange")
            tag, value = lines[1].split(",")
            check(tag == "register_ns" and int(value) > 0, "registration")
            samples = []
            for j, line in enumerate(lines[4:]):
                key, trial, ns = line.split(",")
                check(key == "ipc_ns" and int(trial) == j and int(ns) > 0, "login")
                samples.append(int(ns))
            return int(value), samples
        finally:
            for peer in peers:
                if peer.poll() is None:
                    peer.kill()
                peer.wait()


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def collect(flags):
    dest = Path("build/roles")
    dest.mkdir(parents=True, exist_ok=True)
    fields = ("os", "arch", "cpu", "memory", "cc")
    values = subprocess.check_output(["sh", "tools/environment.sh"], text=True).splitlines()
    meta = dict(zip(fields, values))
    meta.update(flags=flags, plan=PLAN, groups=[], source_sha256=source(),
                clock=subprocess.check_output(["build/roles-1024", "--clock"], text=True).strip())
    rows = []
    for mode, kem, batch in order():
        exe = str(Path("build/roles-%d" % kem).resolve())
        check(subprocess.check_output([exe, "--profile"], text=True).strip() == str(kem), "profile")
        check(subprocess.check_output([exe, "--clock"], text=True).strip() == meta["clock"], "clock")
        group = dict(mode=mode, kem=kem, batch=batch, begin=stamp(), load1_begin=os.getloadavg()[0])
        reg = []
        for i in range(-WARM, RUNS):
            duration, login = observation(exe, mode, i == RUNS-1)
            if i >= 0:
                reg.append(duration)
        check(len(reg) == len(login) == RUNS, "batch size")
        rows.extend([mode, kem, batch, t, reg[t], login[t]] for t in range(RUNS))
        group.update(end=stamp(), load1_end=os.getloadavg()[0])
        meta["groups"].append(group)
        print("batch %d %s %d: %d registrations, %d logins" %
              (batch, mode, kem, len(reg), len(login)), flush=True)
    check(meta["source_sha256"] == source(), "source changed during measurement")
    path = dest/"timing.csv"
    with path.open("w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(HEADER)
        writer.writerows(rows)
    meta["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    (dest/"meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
    read(dest)


def read(dest, primary=None):
    meta = json.loads((dest/"meta.json").read_text(encoding="utf-8"))
    path = dest/"timing.csv"
    check(meta["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest(), "CSV checksum")
    check(meta["source_sha256"] == source() and meta["plan"] == PLAN, "source or plan")
    if primary is not None:
        check(all(meta[k] == primary[k] for k in ("cpu", "memory", "arch", "os", "cc", "flags"))
              and meta["clock"] == primary["clock"][0], "measurement conditions")
    groups = meta["groups"]
    check(len(groups) == len(list(order())), "group count")
    data = {mode: {k: {"reg": [], "auth": []} for k in LEVELS} for mode in MODES}
    with path.open(newline="") as f:
        rows = csv.reader(f)
        check(next(rows, None) == HEADER, "header")
        for group, (mode, k, batch) in zip(groups, order()):
            check((group["mode"], group["kem"], group["batch"]) == (mode, k, batch)
                  and group["end"] >= group["begin"] and min(group["load1_begin"], group["load1_end"]) >= 0,
                  "group order or environment")
            for i in range(RUNS):
                row = next(rows, [])
                check(len(row) == len(HEADER) and row[:4] == [mode, str(k), str(batch), str(i)], "trial order")
                for op, ns in zip(("reg", "auth"), row[4:]):
                    check(ns.isdigit() and 0 < int(ns) < 2**53, "invalid time")
                    data[mode][k][op].append(int(ns)/1000)
        check(next(rows, None) is None, "extra record")
    return meta, data


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "measure":
        collect(sys.argv[2])
    elif sys.argv[1:] == ["check"]:
        read(Path("results/roles"))
    else:
        raise SystemExit("roles.py measure FLAGS | check")
