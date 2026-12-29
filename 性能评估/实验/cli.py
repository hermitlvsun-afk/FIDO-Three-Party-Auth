"""从源码目录执行。每个账户都在独立的临时目录内。"""
import csv
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

os.environ.pop("FIDO_UV", None)
os.environ.pop("FIDO_TOUCH", None)

def execute(args, pin=None):
    cmd = ["./build/fido-demo", *args]
    if pin is not None:
        cmd.append("--ask-pin")
        pin = (pin + "\n").encode()
    start = perf_counter_ns()
    r = subprocess.run(cmd, input=pin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    elapsed = perf_counter_ns() - start
    return elapsed, r.returncode, r.stdout.decode()

def require(status, log, step, count, accept=True):
    expected = [f"device counter={count}",
                f"server counter={count} ML-KEM-1024 accepted={int(accept)}",
                f"{step} OK" if accept else "fido-demo: server rejected"]
    if status != int(not accept) or any(x not in log.splitlines() for x in expected):
        raise RuntimeError(f"{step} status={status}\n{log}")

def measure(out):
    files = {}
    with (out / "cli.csv").open("x", newline="") as f:
        rows = csv.writer(f)
        rows.writerow(["batch", "round", "mode", "action", "count", "elapsed_ns"])
        modes = ["single", "dual"]
        # 先预热十轮。每轮交换模式顺序，每种模式一个新账户。
        for i in range(-10, 200):
            for mode in modes:
                with TemporaryDirectory() as home:
                    for count, step in enumerate(("register", "login", "login")):
                        ns, status, log = execute([step, mode, home])
                        require(status, log, step, count)
                        sizes = {p.name:p.stat().st_size for p in (Path(home)/"credentials").iterdir()}
                        if sizes != files.setdefault(mode, sizes):
                            raise RuntimeError("credential file size changed")
                        if i >= 0:
                            rows.writerow([i//40+1, i%40+1, mode, step, count, ns])
            modes.reverse()
    with (out / "files.csv").open("x", newline="") as f:
        rows = csv.writer(f)
        rows.writerow(["mode", "name", "bytes"])
        for mode, sizes in files.items():
            for name in sorted(sizes):
                rows.writerow([mode, name, sizes[name]])

def decisions(out, mode):
    dual = mode=="dual"
    filename = "boundary.csv" if dual else "pin.csv"
    cases = [("ref",0), ("d150",1), ("d151",2), ("d150",None), ("d150",3)] if dual else [
            ("register",0), ("login",1), ("login",None), ("login",2)]
    with TemporaryDirectory() as home, (out/filename).open("x",newline="") as f:
        rows = csv.writer(f)
        rows.writerow(["input" if dual else "step", "pin", "exit", "touch", "accepted", "device", "server"])
        for name, count in cases:
            step = "register" if count==0 else "login"
            args = [step,mode,home]
            if dual:
                args += ["--feature",f"examples/features/{name}.bin"]
            _, rc, log = execute(args, "482952" if count is None else "482951")
            touch = log.count("touch (Validate)")
            if count is None:
                if rc!=1 or "Bind confirmation failed" not in log or touch or "counter=" in log:
                    raise RuntimeError(log)
                rows.writerow([name, "wrong", rc, touch, "", "", ""])
            else:
                require(rc,log,step,count,name!="d151")
                if touch!=1:
                    raise RuntimeError(log)
                rows.writerow([name,"ok",rc,touch,int(not rc),count,count])

def sockets(out):
    with (out/"sockets.csv").open("x",newline="") as f:
        rows = csv.writer(f)
        rows.writerow(["mode","action","total_B","write_sizes"])
        for mode in ("single","dual"):
            with TemporaryDirectory() as home:
                for count, step in enumerate(("register","login")):
                    cmd = ["./build/socket-count",step,mode,home]
                    r = subprocess.run(cmd, capture_output=True, text=True, check=True)
                    require(r.returncode,r.stdout,step,count)
                    amounts = r.stderr.split()
                    rows.writerow([mode,step,sum(map(int,amounts))," ".join(amounts)])

if __name__ == "__main__":
    target = Path(sys.argv[1])
    measure(target)
    decisions(target, "single")
    decisions(target, "dual")
    sockets(target)
