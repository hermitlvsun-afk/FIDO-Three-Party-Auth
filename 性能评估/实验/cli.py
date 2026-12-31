"""用单独的临时账户核对重启、PIN 重试和特征距离的边界。这里只记录功能结果。"""
import csv
import os
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def check(out, dual):
    mode = "dual" if dual else "single"
    filename = "boundary.csv" if dual else "pin.csv"
    cases = [("ref", 0), ("d150", 1), ("d151", 2), ("d150", None), ("d150", 3)] if dual else [
        ("register", 0), ("login", 1), ("login", None), ("login", 2)]
    env = os.environ.copy()
    for name in ("FIDO_UV", "FIDO_TOUCH"):
        env.pop(name, None)
    samples = Path("examples/features")
    if dual:
        ref = (samples / "ref.bin").read_bytes()
        for n in (150, 151):
            x = (samples / f"d{n}.bin").read_bytes()
            if len(ref) != 64 or len(x) != 64 or sum((a ^ b).bit_count() for a, b in zip(ref, x)) != n:
                raise ValueError("特征文件或距离有误")
    with TemporaryDirectory() as home, (out / filename).open("x", newline="") as f:
        rows = csv.writer(f, lineterminator="\n")
        rows.writerow(["input" if dual else "step", "pin", "exit", "touch", "accepted", "device", "server"])
        for name, count in cases:
            step = "register" if count == 0 else "login"
            args = ["./build/fido-demo", step, mode, home, "--ask-pin"]
            if dual:
                args += ["--feature", str(samples / f"{name}.bin")]
            r = subprocess.run(args, input="482952\n" if count is None else "482951\n",
                               text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
            log = r.stdout
            touch = log.count("touch (Validate)")
            if count is None:
                if r.returncode != 1 or "Bind confirmation failed" not in log or touch or "counter=" in log:
                    raise RuntimeError(log)
                rows.writerow([name, "wrong", r.returncode, touch, "", "", ""])
            else:
                accept = name != "d151"
                expected = [f"device counter={count}",
                            f"server counter={count} ML-KEM-1024 accepted={int(accept)}",
                            f"{step} OK" if accept else "fido-demo: server rejected"]
                if r.returncode != int(not accept) or touch != 1 or any(x not in log.splitlines() for x in expected):
                    raise RuntimeError(log)
                rows.writerow([name, "ok", r.returncode, touch, int(accept), count, count])


if __name__ == "__main__":
    for dual in (False, True):
        check(Path(sys.argv[1]), dual)
