"""核对每组的轮次、字节数和功能记录，从纳秒整数直接计算算术平均值。"""
import argparse
import csv
from collections import defaultdict
from decimal import Decimal
from pathlib import Path
import sys

KEM = {"ML-KEM-512": (800, 768), "ML-KEM-768": (1184, 1088), "ML-KEM-1024": (1568, 1568)}
SIG = {"Dilithium2": 2420, "Dilithium3": 3293, "Dilithium5": 4595,
       "Falcon-512": 666, "Falcon-1024": 1280,
       "SPHINCS+-SHAKE-128f-simple": 17088, "SPHINCS+-SHAKE-192f-simple": 35664,
       "SPHINCS+-SHAKE-256f-simple": 49856}
ORDER = [(m, k) for k in KEM for m in ("single", "dual")] + [("sig", s) for s in SIG]
CTAP = ("reboot offer setup_client setup_device site bind_start bind_device "
        "bind_finish bind_confirm auth validate").split()
API = "challenge command device response verify".split()
WIRES = "setup bind tag challenge command answer response".split()
TIME = CTAP + API
COLUMNS = ("experiment mode credential batch round position action ctr_T ctr_S clock_ns".split() +
           [k + "_ns" for k in TIME] + [k + "_B" for k in WIRES])


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check_decisions(folder):
    expected = {
        "pin.csv": ["step,pin,exit,touch,accepted,device,server", "register,ok,0,1,1,0,0",
                    "login,ok,0,1,1,1,1", "login,wrong,1,0,,,", "login,ok,0,1,1,2,2"],
        "boundary.csv": ["input,pin,exit,touch,accepted,device,server", "ref,ok,0,1,1,0,0",
                         "d150,ok,0,1,1,1,1", "d151,ok,1,1,0,2,2",
                         "d150,wrong,1,0,,,", "d150,ok,0,1,1,3,3"]}
    for fname, wanted in expected.items():
        require((folder / fname).read_text().splitlines() == wanted, fname)


def check_lengths(mode, alg, register, full, b):
    if mode == "sig":
        size = b[5] - 106
        require(0 < size <= SIG[alg] if alg.startswith("Falcon") else size == SIG[alg], alg)
        require(b == [0, 0, 0, 45, 45, 106 + size, 170 + size], (alg, b))
        return
    pk, q = KEM[alg]
    if register:
        base = [306, 2400, 32, 50, 88, 81 + pk, 113 + pk]
        extra = [0, 0, 0, 0, 1568, 1632, 1672]
    else:
        base = [0, 2400, 32, 13 + q, 45 + q, 138, 170]
        extra = [0, 0, 0, 32, 1568, 1632, 1704]
    if not full:
        base[:3] = [0, 0, 0]
    if mode == "dual":
        base = [x + y for x, y in zip(base, extra)]
    require(b == base, (mode, alg, b, base))


def metrics(row):
    mode, alg = row["mode"], row["credential"]
    reg = row["action"] == "register"
    t = {k: int(row[k + "_ns"]) for k in TIME}
    w = [int(row[k + "_B"]) for k in WIRES]
    blank = int(row["clock_ns"])
    require(blank >= 0 and min(t.values()) >= 0, "negative time")
    full = row["experiment"] == "combined"
    check_lengths(mode, alg, reg, full, w)
    if not full:
        require(not any(t[k] for k in CTAP), "unexpected CTAP data")
    if not reg:
        require(not any(t[k] for k in CTAP[1:5]), "login: unexpected setup")
    if mode != "dual" or not reg:
        require(not t["site"], "unexpected server key generation")
    T, C, S = t["device"], t["command"] + t["response"], t["challenge"] + t["verify"]
    setup = t["offer"] + t["setup_client"] + t["setup_device"]
    bind = t["bind_start"] + t["bind_device"] + t["bind_finish"] + t["bind_confirm"]
    command = t["auth"] + t["validate"]
    local = t["reboot"] + setup + bind + command
    require(sum(t.values()) == local + t["site"] + T + C + S, "sum mismatch")
    ns = dict(T=T, C=C, S=S, RT=T+C+S, **t, setup=setup, bind=bind, authorization=command)
    # 认证对照只覆盖 WebAuthn。其余列留空，避免把未测量的环节当作零耗时。
    ns["ctap"] = local
    ns["combined"] = sum(t.values())
    sizes = dict(zip(WIRES, w))
    sizes.update(CC=sum(w[3:]), combined=sum(w))
    return {**{k + "_ms": v for k, v in ns.items()},
            **{k + "_B": v for k, v in sizes.items()}, "clock_ns": blank}


def summarize(folder, smoke=False, batches=False):
    check_decisions(folder)
    seen = set()
    sums = defaultdict(lambda: defaultdict(int))
    counts = defaultdict(int)
    groups = 1 if smoke else 10
    rounds = 1 if smoke else 100
    with (folder / "api.csv").open(newline="") as f:
        rows = csv.DictReader(f)
        require(rows.fieldnames == COLUMNS, "api.csv: header")
        for n, row in enumerate(rows, 2):
            try:
                require(None not in row, "extra columns")
                mode, alg, action = (row[k] for k in ("mode", "credential", "action"))
                batch, turn, position = (int(row[k]) for k in ("batch", "round", "position"))
                require(1 <= batch <= groups and 1 <= turn <= rounds, "batch/round")
                experiment = row["experiment"]
                require(experiment in ("authentication", "combined"), "experiment")
                full = experiment == "combined"
                order = ORDER[:6] if full else ORDER
                require(1 <= position <= len(order), "position")
                j = (batch - 1) * rounds + turn - 1
                require(order[(j + position - 1) % len(order)] == (mode, alg), "rotation")
                require(action == "login" or (full and action == "register"), "action")
                expected = int(action == "login") if full else j + 1
                require(int(row["ctr_T"]) == int(row["ctr_S"]) == expected, "counter")
                key = (experiment, mode, alg, action, batch if batches else 0)
                ident = (experiment, mode, alg, action, batch, turn)
                require(ident not in seen, "duplicate")
                seen.add(ident)
                for k, value in metrics(row).items():
                    sums[key][k] += value
                counts[key] += 1
            except (ValueError, KeyError, TypeError) as e:
                raise ValueError(f"api.csv line {n}: {e}") from e
    expected_groups = [("authentication", m, a, "login") for m, a in ORDER]
    expected_groups += [("combined", m, a, op) for m, a in ORDER[:6] for op in ("register", "login")]
    for experiment, mode, alg, action in expected_groups:
        for batch in (range(1, groups + 1) if batches else [0]):
            key = (experiment, mode, alg, action, batch)
            count = counts[key]
            require(count == (rounds if batches else rounds * groups), ("missing", key, count))
            item = {"experiment": experiment, "mode": mode, "credential": alg, "action": action}
            if batches:
                item["batch"] = batch
            item["n"] = count
            for k, v in sums[key].items():
                private_time = k.endswith("_ms") and k[:-3] not in API + ["T", "C", "S", "RT"]
                private_size = k in {"setup_B", "bind_B", "tag_B", "combined_B"}
                if experiment == "authentication" and (private_time or private_size):
                    item[k] = ""
                elif k.endswith("_ms"):
                    item[k] = f"{Decimal(v) / (count * 1_000_000):.9f}"
                else:
                    item[k] = f"{Decimal(v) / count:.3f}"
            yield item


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("--smoke", action="store_true", help="仅检查每组一轮的试跑")
    p.add_argument("--batches", action="store_true", help="分批计算平均值")
    args = p.parse_args()
    result = list(summarize(args.folder, args.smoke, args.batches))
    out = csv.DictWriter(sys.stdout, result[0], lineterminator="\n")
    out.writeheader()
    out.writerows(result)
