"""Single- and dual-factor benchmark collection and report generation. Python >= 3.8."""
import csv
import hashlib
import io
import itertools
import json
import re
import shlex
import statistics
import subprocess
import sys
from pathlib import Path

LEVELS = (512, 768, 1024)
ORDERS = list(itertools.permutations(LEVELS))
N = 200
STAGES = ["begin", "bind", "response", "verify", "token", "server"]
TRIAL = ["kem", "batch", "trial", "setup_ns"] + [
    op + "_" + stage + "_ns" for op in ("reg", "auth") for stage in STAGES
]
WEB = ["kem", "batch", "count", "begin_ns", "client_ns", "token_ns", "verify_ns", "total_ns"]
IPC = ["batch", "trial", "login_ns"]
FILES = {"combined.csv": TRIAL, "web.csv": WEB, "ipc.csv": IPC}
BUILD = Path("build")
DUAL = "--dual" in sys.argv[1:]
MODE = "dual" if DUAL else "single"
REPORT = BUILD / (MODE + "-performance.tex")


def require(ok, context):
    if not ok:
        raise ValueError("Check " + MODE + "-factor input: " + str(context))


def output(cmd):
    return subprocess.check_output(cmd, text=True).strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_digest(archive=False):
    option = "--archive-source" if archive else "--source"
    value = output(["sh", "tools/check-meta.sh", option])
    require(re.fullmatch("[0-9a-f]{64}", value), "source SHA-256")
    return value


def collect(flags):
    sys.dont_write_bytecode = True
    from ipc import measure_ipc
    source = source_digest()
    base = BUILD / MODE
    base.mkdir(parents=True, exist_ok=True)
    system, arch, cpu, memory, compiler = output(["sh", "tools/environment.sh"]).splitlines()
    meta = dict(cpu=cpu, memory=memory, os=system, arch=arch, cc=compiler,
                flags=flags, order=ORDERS, warmup=30, runs=N, levels={}, steps=[], sha256={})
    meta["source_sha256"] = source
    meta["ipc"] = dict(kem=1024, batches=len(ORDERS), warmup=30, runs=N)
    meta["defines"] = ["_DARWIN_C_SOURCE", "FIDO_BENCH_RAW"] + (["FIDO_BENCH_DUAL"] if DUAL else [])
    if DUAL:
        meta["feature"] = dict(bytes=64, reference_byte=0, probe_byte=3, distance=128, threshold=150)
    rows = {f: [] for f in FILES}
    for batch, order in enumerate(ORDERS, 1):
        for k in order:
            lines = list(csv.reader(io.StringIO(output([str(BUILD / ("%s-%d" % (MODE, k)))]))))
            require(len(lines) == N + 5, k)
            clock, reg, auth, sizes, *samples = lines
            require([r[0] for r in lines[:4]] == ["clock", "reg", "auth", "sizes"], k)
            require(meta.setdefault("clock", clock[1:3]) == clock[1:3], "clock")
            meta["steps"].append(int(clock[3]))
            profile = dict(reg=list(map(int, reg[1:])), auth=list(map(int, auth[1:])),
                           sizes=list(map(int, sizes[1:])))
            require(meta["levels"].setdefault(str(k), profile) == profile, "lengths")
            for trial, line in enumerate(samples[:-1]):
                require(line[:2] == ["trial", str(trial)], "trial")
                rows["combined.csv"].append([k, batch] + line[1:])
            require(samples[-1][0] == "web", "web")
            rows["web.csv"].append([k, batch] + samples[-1][1:])
            if k == 1024:
                timings = measure_ipc(MODE, batch)
                require(len(timings) == N and min(timings) > 0, "IPC batch")
                rows["ipc.csv"].extend([batch, trial, elapsed] for trial, elapsed in enumerate(timings))
    require(source_digest() == source, "source changed during measurement")
    for name, header in FILES.items():
        path = base / name
        with path.open("w", newline="") as f:
            writer = csv.writer(f, lineterminator="\n")
            writer.writerow(header)
            writer.writerows(rows[name])
        meta["sha256"][name] = digest(path)
    (base / "meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    load(base)


def load(base):
    meta = json.loads((base / "meta.json").read_text(encoding="utf-8"))
    require(meta.get("source_sha256") == source_digest(archive=base.parent.name == "results"),
            "source revision differs from measurement; use matching sources or remeasure")
    require(meta.get("ipc") == dict(kem=1024, batches=len(ORDERS), warmup=30, runs=N), "IPC setup")
    if DUAL:
        require(meta["feature"] == dict(bytes=64, reference_byte=0, probe_byte=3, distance=128, threshold=150), "feature")
    require(meta["order"] == list(map(list, ORDERS)) and meta["runs"] == N and meta["warmup"] == 30, "plan")
    require(len(meta["steps"]) == 18 and min(meta["steps"]) > 0, "timer")
    data = {k: {"reg": [], "auth": [], "web": [], "setup": []} for k in LEVELS}
    ipc = []
    for name, header in FILES.items():
        path = base / name
        require(digest(path) == meta["sha256"][name], path)
        with path.open(newline="") as f:
            reader = csv.reader(f)
            require(next(reader, None) == header, path)
            if name == "ipc.csv":
                for b in range(1, len(ORDERS)+1):
                    for trial in range(N):
                        row = list(map(int, next(reader, [])))
                        require(len(row) == 3 and row[:2] == [b,trial] and row[2] > 0, path)
                        ipc.append(row[2]/1000)
                require(next(reader, None) is None, path)
                continue
            count = N if name == "combined.csv" else 1
            for b, order in enumerate(ORDERS, 1):
                for k in order:
                    for i in range(count):
                        row = list(map(int, next(reader, [])))
                        require(len(row) == len(header) and min(row) >= 0 and row[:2] == [k, b], path)
                        if name == "web.csv":
                            require(row[2] == N and sum(row[3:7]) == row[7] and min(row[3:]) > 0, path)
                            data[k]["web"].append([v / (N*1000) for v in row[3:]])
                        else:
                            require(row[2] == i and row[3] > 0, path)
                            data[k]["setup"].append(row[3]/1000)
                            for op, pos in [("reg", 4), ("auth", 10)]:
                                t = row[pos:pos+6]
                                total = sum(t[:4])
                                rest = total - t[4] - t[5]
                                require(min(t) > 0 and t[4] <= t[1] + t[2] and
                                        t[5] <= t[0] + t[3], path)
                                data[k][op].append([v/1000 for v in t + [rest, total]])
            require(next(reader, None) is None, path)
    for k in LEVELS:
        p = meta["levels"][str(k)]
        length, pk, sk, ct, dev, inc, site, account, old = p["sizes"]
        require(length == k and (pk,sk,ct) == {512:(800,1632,768),768:(1184,2400,1088),1024:(1568,3168,1568)}[k], k)
        extension = [32+pk,0,0,32+2*pk,ct+64,ct+136] if DUAL else [0]*6
        for op, sizes in [("reg",[98,1312,1152,164,106+pk,171+pk]),
                          ("auth",[98+ct,1312,1152,164+ct,138,203])]:
            require(p[op] == [a+b for a,b in zip(sizes, extension)], op)
        require((dev,inc,site,account,old) == (sk+275,sk+170,pk+sk+75,pk+ct+280,2*pk+sk+ct+284), "storage")
    return meta, data, ipc


def tex(s):
    special = {"\\": r"\textbackslash{}", "^": r"\textasciicircum{}", "~": r"\textasciitilde{}"}
    return "".join(special.get(c, "\\"+c if c in "&%$#_{}" else c) for c in s)


def fmt(x):
    return f"{x:.2f}" if isinstance(x, float) else str(x)


def table(rows):
    return "\n".join(" & ".join(map(fmt, row)) + r" \\" for row in rows)


def breakdown_chart(rows, traffic=False):
    # Values are accumulated in native units before conversion to centimetres.
    width = 10.25
    step = 1000 if traffic else 100 * (int(max(map(sum, rows))/500)+1)
    ticks = 7 if traffic else 5
    if traffic and max(map(sum, rows)) > step*ticks:
        step = 2000
        ticks = (max(map(sum, rows))+step-1)//step
    scale = width/(step*ticks)
    bottom, half = (-5.20, .30) if traffic else (-3.95, .39)
    unit = "通信量（字节）" if traffic else "耗时（微秒）"
    draw = [fr"\node at (11.55,.65) {{合计}};"]
    draw.append(fr"\node[left,font=\footnotesize] at (-.27,.65) {{{unit}}};")
    for j in range(ticks+1):
        x = j*step*scale
        draw.append(fr"\draw[guide] ({x:.4f},.35) -- ({x:.4f},{bottom});")
        draw.append(fr"\node[font=\footnotesize] at ({x:.4f},.65) {{{j*step}}};")
    for i, row in enumerate(rows):
        if traffic:
            y = -.12 - 2.0*(i//2) - .77*(i%2)
            if i%2==0:
                draw.append(fr"\node[left] at (-1.18,{y-.385}) {{{LEVELS[i//2]}}};")
            label = ("注册","认证")[i%2]
        else:
            y = -.2 - 1.58*i
            label = f"ML-KEM-{LEVELS[i]}"
        draw.append(fr"\node[left] at (-.08,{y:.4f}) {{{label}}};")
        left = 0
        for style, value in zip('ABCD',row):
            right = left + value*scale
            draw.append(fr"\path[fill=white,postaction={{marks{style}}}] ({left:.5f},{y-half:.4f}) rectangle ({right:.5f},{y+half:.4f});")
            if not traffic and style == 'B':
                share = 100*value/sum(row)
                draw.append(fr"\node[fill=white,inner sep=2.5pt] at ({(left+right)/2:.4f},{y:.4f}) {{{share:.1f}\%}};")
            left = right
        total = str(sum(row)) if traffic else f"{sum(row):.2f}"
        draw.append(fr"\node at (11.55,{y:.4f}) {{{total}}};")
    return "\n".join(draw)


# (Display column, actual liboqs category, full algorithm identifier, short label.)
SIGNATURES = (
    (512, 2, "Dilithium2", "Dilithium2"),
    (512, 1, "Falcon-512", "Falcon-512"),
    (512, 1, "SPHINCS+-SHAKE-128f-simple", "SPHINCS+ 128f"),
    (768, 3, "Dilithium3", "Dilithium3"),
    (768, 3, "SPHINCS+-SHAKE-192f-simple", "SPHINCS+ 192f"),
    (1024, 5, "Dilithium5", "Dilithium5"),
    (1024, 5, "Falcon-1024", "Falcon-1024"),
    (1024, 5, "SPHINCS+-SHAKE-256f-simple", "SPHINCS+ 256f"),
)


def checked_csv(path, header):
    with path.open(newline="") as f:
        reader = csv.reader(f)
        require(next(reader, None) == header.split(","), path)
        for row in reader:
            require(len(row) == len(header.split(",")), path)
            yield row


def comparison_data(root, meta):
    """Read 1,000 individual authentications per parameter set and mode."""
    subprocess.run(["sh", "tools/check-meta.sh", str(root), "--web"], check=True)

    def read_metadata(stem, lines, flags):
        path = root / (stem + ".meta")
        records = path.read_text(encoding="utf-8").splitlines()
        require(len(records) == lines+8, path)
        platform_name, cc, options, clock, cpu, memory, source, _ = records[lines:]
        require(platform_name == meta["os"] + " " + meta["arch"] and
                cpu == "cpu " + meta["cpu"] and memory == "memory " + meta["memory"] and
                cc == meta["cc"] and
                clock == "clock " + meta["clock"][0] and
                source == "source_sha256 " + meta["source_sha256"] and
                shlex.split(options) == flags, "measurement conditions: " + stem)
        return records[:lines]

    def record(rows, times, size, where):
        require(len(times) == 4 and min(times) > 0 and
                sum(times[:3]) == times[3] and times[3] > 0 and size > 0, where)
        rows.append(times + [size])

    # RT is in milliseconds for this table. CC is in bytes, including each
    # transport of each field once. Falcon produces variable-length signatures.
    def means(rows):
        require(len(rows) == 1000, "authentication sample size")
        values = [statistics.mean(col) for col in zip(*rows)]
        require(min(values) > 0, "authentication activity")
        return [x / 1_000_000 for x in values[:4]] + [values[-1]]

    flags = shlex.split(meta["flags"])
    grouped = {}
    for k, level in zip(LEVELS, (1, 3, 5)):
        stem = "web%d" % k
        profile = read_metadata(stem, 5, flags + ["-DFIDO_MLKEM=%d" % k])
        sizes = list(map(int, profile[0].split()))
        _, pk, sk, ct, *_ = meta["levels"][str(k)]["sizes"]
        require(sizes == [k,pk,sk,ct,ct+136], "profile " + stem)
        cc = []
        for dual in (0, 1):
            # Directions S-C, C-T, T-C, C-S in that order. Challenge excludes
            # the role adapter's copy of the already-registered site key.
            directions = list(map(int, profile[2+2*dual].split()))
            require(directions == [98+ct+dual*32, 1312+164+ct+dual*(32+2*pk),
                                   1152+138+dual*(ct+64), 203+dual*(ct+136)], stem)
            cc.append(sum(directions) - 1312 - 1152 - 32)
        modes = [[], []]
        path = root / (stem + ".csv")
        for row in checked_csv(path, "trial,dual,token_ns,client_ns,server_ns,total_ns"):
            i, d, *t = map(int,row)
            require(d in (0,1) and i == len(modes[d]), path)
            record(modes[d], t, cc[d], path)
        grouped[k] = [(level, name, means(rows)) for name, rows in
                      zip(("KEM 单因子","KEM 双因子"), modes)]
    require(read_metadata("signatures", 1, flags) == ["signatures 8 1000 30"], "signature plan")
    path = root / "signatures.csv"
    header = "level,algorithm,trial,token_ns,client_ns,server_ns,total_ns,sig_bytes,cc_bytes"
    samples = {name: [] for _, _, name, _ in SIGNATURES}
    categories = {name: level for _, level, name, _ in SIGNATURES}
    for row in checked_csv(path,header):
        level, name, trial, *values = row
        require(name in samples and int(level) == categories[name] and
                int(trial) == len(samples[name]), path)
        *t, length, cc = map(int,values)
        require(length > 0 and cc == 507 + 2*length, path)
        record(samples[name], t, cc, path)
    for k, level, name, label in SIGNATURES:
        grouped[k].append((level, label, means(samples[name])))
    return grouped



def comparison_fields(root, meta):
    """Show one implementation per report. The signature baseline measures time only."""
    grouped = comparison_data(root, meta)
    rows, ratios, totals, sessions = [], [], [], []
    for k in LEVELS:
        level, _, reference = grouped[k][int(DUAL)]
        sessions.append(reference[3]*1000)
        label = "ML-KEM-" + str(k)
        selected = [(level, label, reference)] + grouped[k][2:]
        for i, (category, name, values) in enumerate(selected):
            code = "2*" if category == 2 else str(category)
            if not i:
                if k != LEVELS[0]:
                    code = r"\midrule " + code
                name = r"\textbf{" + name + "}"
            rows.append([code, name] + [f"{x*1000:.2f}" for x in values[:4]])
            if i:
                ratios.append((k, name, values[0]/reference[0], values[3]/reference[3]))
                if level == category:
                    totals.append(values[3]/reference[3])
            if name == "Dilithium5":
                diltime = values[3]*1000
                diltoken = values[0]*1000
    return dict(comparisons=table(rows), comparisonchart=compare_plot(ratios),
                sequential=fmt(sessions[-1]), sigtime=fmt(diltime), sigtoken=fmt(diltoken),
                kemtoken=fmt(1000*reference[0]), sigmin=fmt(min(totals)), sigmax=fmt(max(totals)),
                sigfactor=fmt(diltime/sessions[-1]),
                serversig=fmt(1000*grouped[1024][2][2][2]), serverkem=fmt(1000*reference[2]),
                serial=sessions)


def compare_plot(rows):
    """Paired ratios on one common log scale. The numeric columns remain readable in print."""
    import math
    low = min(0, math.floor(math.log10(min(min(r[2:]) for r in rows))))
    high = max(low+1, math.ceil(math.log10(max(max(r[2:]) for r in rows))))
    def pos(v):
        return 4.35 + (v-low)*6.45/(high-low)
    draw = [r"\node[anchor=west] at (0,.88) {参数};",
            r"\node[anchor=west] at (1.25,.88) {签名方案};",
            r"\node at (12.08,.88) {认证器};",
            r"\node at (14.33,.88) {总耗时};"]
    for power in range(low, high+1):
        x = pos(power)
        draw.append(rf"\draw[guide] ({x:.3f},.43) -- ({x:.3f},-6.05);")
        draw.append(rf"\node at ({x:.3f},.88) {{$10^{{{power}}}$}};")
    previous = None
    gap = 0
    for i,(k, name, token, total) in enumerate(rows):
        if previous is not None and previous != k:
            gap += .32
            h = -.71*i - gap + .51
            draw.append(rf"\draw[guide] (0,{h:.3f}) -- (15.35,{h:.3f});")
        y = -.71*i - gap
        if previous != k:
            draw.append(rf"\node[anchor=west,font=\small\bfseries] at (0,{y:.3f}) {{{k}}};")
        previous = k
        if name == "Dilithium2":
            name += r"$^{*}$"
        a,b = pos(math.log10(token)),pos(math.log10(total))
        draw.extend([rf"\node[anchor=west] at (1.25,{y:.3f}) {{{name}}};",
                     rf"\draw[black!50,line width=.75pt] ({a:.3f},{y:.3f}) -- ({b:.3f},{y:.3f});",
                     rf"\fill[accent] ({a:.3f},{y:.3f}) circle (2.9pt);",
                     rf"\draw[black,line width=.85pt,fill=white] ({b:.3f},{y:.3f}) circle (2.65pt);",
                     rf"\node[anchor=east] at (12.93,{y:.3f}) {{{token:.2f}}};",
                     rf"\node[anchor=east] at (15.15,{y:.3f}) {{{total:.2f}}};"])
    return "\n".join(draw)


def roles_fields(root, meta, old):
    from roles import read
    measure, all_data = read(root / "roles", meta)
    series = all_data[MODE]
    default = series[1024]
    # A new collection can run the two series in either order.
    base, added = ("首测", "复测") if root.name == "results" else ("专项", "分组")
    avg = statistics.mean
    def summary(a):
        q = statistics.quantiles(a, n=100, method="inclusive")
        return [avg(a), q[49], q[94], q[98], max(a), sum(x > 1000 for x in a)]
    def parts(a):
        return [a[i:i+N] for i in range(0, len(a), N)]
    def concentration(a):
        counts = [sum(x > 1000 for x in part) for part in parts(a)]
        peak = max(counts)
        if not peak:
            return "六批均无超过 1 毫秒的记录"
        positions = "、".join(str(i+1) for i, n in enumerate(counts) if n==peak)
        if sum(counts) == 1:
            return f"仅第 {positions} 批有 1 次超过 1 毫秒"
        if sum(counts) == peak:
            return f"超过 1 毫秒的记录共 {peak} 次，均在第 {positions} 批"
        if counts.count(peak) > 1:
            return f"超过 1 毫秒的记录共 {sum(counts)} 次，第 {positions} 批各有 {peak} 次"
        return f"超过 1 毫秒的记录共 {sum(counts)} 次，其中 {peak} 次出现在第 {positions} 批"
    rows = []
    for k in LEVELS:
        for op, label in (("reg", "注册"), ("auth", "认证")):
            prefix = r"\midrule " if k != 512 and op == "reg" else ""
            rows.append([prefix+str(k) if op=="reg" else "", label] + summary(series[k][op]))
    reg, auth = default["reg"], default["auth"]
    batches = []
    for i, (a,b,c) in enumerate(zip(parts(old), parts(auth), parts(reg)),1):
        batches.append([i, avg(a), summary(a)[-1], avg(b), summary(b)[-1], avg(c), summary(c)[-1]])
    baseline, current, registration = map(summary, (old,auth,reg))
    if current[3] < baseline[3] and current[4] > baseline[4]:
        tail_note = (f"{added}的 P99 从 {fmt(baseline[3])} 降至 {fmt(current[3])} 微秒，"
                     f"单次最大值则从 {fmt(baseline[4])} 升至 {fmt(current[4])} 微秒。")
    else:
        tail_note = (f"两次认证的 P99 分别为 {fmt(baseline[3])} 和 {fmt(current[3])} 微秒，"
                     f"最大值分别为 {fmt(baseline[4])} 和 {fmt(current[4])} 微秒。")
    loads = [g[tag] for g in measure["groups"] if g["mode"] == MODE and g["kem"]==1024
             for tag in ("load1_begin","load1_end")]
    return dict(initial=base, extended=added, rolessha=measure["source_sha256"][:16], ipctable=table(rows), ipcbatches=table(batches),
                ipcreg=fmt(registration[0]), ipcauth=fmt(current[0]), ipc95=fmt(current[2]),
                tailnote=tail_note, reg95=fmt(registration[2]),
                regtail=concentration(reg), oldtail=concentration(old), newtail=concentration(auth),
                newslow=str(current[-1]), oldslow=str(baseline[-1]),
                loadlow=fmt(min(loads)), loadhigh=fmt(max(loads)),
                ipcdist=table([[base+"认证"]+baseline,[added+"认证"]+current,["本次注册"]+registration]))


def feature_rows(root):
    captions = {"lfw":"LFW","cfp":"CFP","cmupie":"CMU PIE",
                "colorferetfafb":"Color FERET","facescrub":"FaceScrub"}
    dist = root / "distances.csv"
    distances = checked_csv(dist, "dataset,declared,parsed,eligible,distance,same,other")
    checks = checked_csv(root / "features.csv",
                         "dataset,eligible,expected_accept,transact_accept,roles_accept,mismatches")
    rows, matches = [], []
    for dataset, label in captions.items():
        values = next(checks, [])
        require(values and values[0] == dataset, "features.csv: " + dataset)
        n, expected, combined, roles, mismatches = map(int, values[1:])
        accepted = 0
        for distance in range(513):
            row = next(distances, [])
            require(row and row[0] == dataset and int(row[4]) == distance and int(row[3]) == n, dist)
            if distance <= 150:
                accepted += int(row[5])
                if int(row[6]):
                    matches.append((label, distance, int(row[6])))
        require(expected == accepted == combined == roles and mismatches == 0, "feature checks: "+dataset)
        rows.append([label,n,expected,combined,roles,mismatches])
    require(next(checks,None) is None and next(distances,None) is None, "feature rows")
    totals = [sum(col) for col in zip(*(row[1:] for row in rows))]
    rows.append([r"\midrule 合计"] + totals)
    rejected = totals[0]-totals[1]
    worst = max(rows[:-1], key=lambda r:r[1]-r[2])
    if rejected:
        count = worst[1]-worst[2]
        details = (f"五组共拒绝 {rejected} 个同人样本。其中 {worst[0]} 有 {count} 个，"
                   f"占全部误拒绝的 {100*count/rejected:.1f}\\%，该组同人接受率为 {100*worst[2]/worst[1]:.3f}\\%。")
    else:
        details = "同人样本全部通过。"
    if matches:
        details += "异人配对中，" + "，".join(
            f"{name} 有 {n} 对的汉明距离为 {d} 位" for name,d,n in matches) + "，通过了特征比对。"
    return dict(features=table(rows), matchinfo=details, accepted=str(totals[1]), eligible=str(totals[0]),
                rejected=str(rejected), falsepairs=str(sum(n for _,_,n in matches)),
                pairs=str(sum(r[1]*(r[1]-1) for r in rows[:-1])))


def render(root, meta, data, ipc):
    avg = statistics.mean
    fields = {k: tex(meta[k]) for k in ("cpu","memory","cc","arch","flags")}
    fields.update(os=tex(meta["os"]), timer=tex(meta["clock"][0]),
                  resolution=str(int(meta["clock"][1])), step=str(min(meta["steps"])))
    fields["sourcesha"] = meta["source_sha256"][:16]
    fields["focusmode"] = "双因子" if DUAL else "单因子"
    fields.update(roles_fields(root, meta, ipc))
    fields.update(comparison_fields(root, meta))
    fields["mode"] = MODE
    fields["checksource"] = "--archive-source" if root.name == "results" else "--source"
    fields["sourcename"] = "归档主实验" if root.name == "results" else "本次主实验"
    fields["primaryfile"] = "raw.csv" if root.name == "results" else "repeat.csv"
    fields["modepath"] = root.name + "/" + MODE + "/"
    summaries, roles, phases, batches, web, timings = [], [], [], [], [], []
    flows, traffic, ledger, logical, sealed = [], [], [], [], []
    curves, webtests = [], []
    for k, color in zip(LEVELS, ("solid", "dashed", "densely dotted")):
        record = data[k]
        for op, name in [("setup","首次配置"),("reg","注册"),("auth","认证")]:
            if op=="setup":
                values=record[op]
            else:
                values = [row[-1] for row in record[op]]
                stats = [avg(col) for col in zip(*record[op])]
                roles.append([k,name,stats[4],stats[6],stats[5],stats[-1]])
                if op=="auth":
                    phases.append(stats[:4])
                    group = [avg(values[j:j+N]) for j in range(0,len(values),N)]
                    batches.append([k]+group)
                    q = statistics.quantiles(values, n=100, method="inclusive")
                    curves.append(r"\addplot[black," + color + ",thick,no marks] coordinates {" +
                                  " ".join(f"({i},{v:.4f})" for i,v in enumerate(q,1)) + "};")
                    if k==1024:
                        fields.update(low=fmt(min(group)),high=fmt(max(group)),
                                      share=f"{100*stats[1]/stats[-1]:.1f}",
                                      latency=fmt(stats[-1]), p95=fmt(q[94]),
                                      slow=str(sum(t>1000 for t in values)))
                if k==1024 and op=="reg":
                    fields.update(reg=fmt(stats[-1]), regshare=f"{100*stats[1]/stats[-1]:.1f}")
            if k==1024:
                q = statistics.quantiles(values, n=100, method="inclusive")
                summaries.append([name,avg(values),statistics.stdev(values),q[49],q[94],q[98],max(values)])
        timings.append([avg(row[-1] for row in record[op]) for op in ("reg","auth")])
        beg, client, token, verify, total = [avg(col) for col in zip(*record["web"])]
        web.append([k,token,client,beg+verify,total,timings[-1][1]])
        webtests.append([k, total, fields["serial"][len(webtests)]])
        profile=meta["levels"][str(k)]
        _, pk, sk, ct, dev, inc, site, acc, old = profile["sizes"]
        logical.append([k,pk,sk,ct,sk+104+(64 if DUAL else 0),pk+72+(ct+136 if DUAL else 0)])
        sealed.append([k,dev,inc,site,acc,old])
        for op, name in [("reg","注册"),("auth","认证")]:
            challenge, req, reply, command, answer, final = profile[op]
            if DUAL:
                # The role API attaches a site key to the logical challenge.
                challenge -= pk
            directions = [challenge,req+command,reply+answer,final]
            flows.append(directions)
            full = sum(directions)
            network = sum(profile[op])
            traffic.append([k,name,full-req-reply-32,req+reply+32,full,network,network+57])
            if k==1024:
                ledger.append([challenge,req,reply,command-32,32,answer,final,full])
    fields.update(curves="\n".join(curves),summary=table(summaries),roles=table(roles),batches=table(batches),web=table(web),
                  phaseplot=breakdown_chart(phases),flowplot=breakdown_chart(flows, traffic=True),
                  traffic=table(traffic), sizes=table(logical), sealed=table(sealed),
                  fullauth=str(ledger[1][-1]), first=fmt(timings[0][1]),
                  before=fmt(phases[0][0]+phases[0][2]),
                  after=fmt(phases[-1][0]+phases[-1][2]), clientmin=fmt(min(r[1] for r in data[1024]["web"])),
                  clientmax=fmt(max(r[1] for r in data[1024]["web"])))
    fields.update(webtests=table(webtests), authweb=str(traffic[-1][2]),
                  authframe=str(traffic[-1][-2]), regframe=str(traffic[-2][-2]),
                  authwire=str(traffic[-1][-1]), regwire=str(traffic[-2][-1]),
                  authcallback=str(sum(ledger[-1][i] for i in (0,1,2,6))),
                  firstshare=fmt(100*phases[0][1]/sum(phases[0])),
                  bindspread=fmt(max(p[1] for p in phases)-min(p[1] for p in phases)),
                  localreg95=fmt(summaries[1][4]))
    phase_rows = []
    for i, label in enumerate(["生成挑战","TEMPO 绑定","生成响应","验证与清理"]):
        row = [label]
        for op in ("reg","auth"):
            mean = avg(r[i] for r in data[1024][op])
            row.extend([mean, 100*mean/avg(r[-1] for r in data[1024][op])])
        phase_rows.append(row)
    fields["defaultphases"] = table(phase_rows)
    labels = [("S 到 C","挑战"), ("C 到 T","绑定请求"), ("T 到 C","绑定应答"),
              ("C 到 T","命令消息"), ("C 到 T","命令认证标签"), ("T 到 C","认证器响应消息"),
              ("C 到 S","提交的响应"), ("合计","组合协议逻辑通信量")]
    fields["ledger"]=table([[a,b,x,y] for (a,b),x,y in zip(labels,*ledger)])
    templates = Path("tools/templates")
    template = (templates / "performance.tex").read_text(encoding="utf-8")
    for name in ("comparison", "process", "reproduction"):
        template = template.replace("@"+name+"@", (templates / (name+".tex")).read_text(encoding="utf-8"))
    # Shared layout, with the protocol-specific paragraphs in separate source files.
    parts = (templates / (MODE+".tex")).read_text(encoding="utf-8").split("%% ")[1:]
    for part in parts:
        name, body = part.strip().split("\n", 1)
        template = template.replace("@" + name + "@", body)
    if DUAL:
        fields.update(feature_rows(root))
        supplement = (BUILD / "dual-supplement.tex").read_text(encoding="utf-8")
        paired, fields["tarvalue"], fields["farvalue"], supplement = (
            part.strip() for part in supplement.split("%%PART%%")
        )
        template = template.replace("@paired@", paired).replace("@supplement@", supplement)
    content = re.sub(r"@([a-z][a-z0-9]*)@", lambda m: str(fields[m[1]]), template)
    require(not re.search(r"@[a-z][a-z0-9]*@", content), "unexpanded template field")
    REPORT.write_text(content,encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1] == "measure":
        collect(sys.argv[2])
    elif sys.argv[1] in ("results", "build"):
        root = Path(sys.argv[1])
        render(root, *load(root / MODE))
    else:
        sys.exit("Usage: single.py measure FLAGS | build | results [--dual]")
