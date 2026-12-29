"""可选实验。在本机读取配套的量化前特征，只保留汇总计数。"""
import csv
import gzip
import hashlib
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from cli import execute, require

def pairs(path, mean):
    def pack(values):
        return int("".join("1" if x > m else "0" for x,m in zip(values,mean)),2)
    data = []
    with gzip.open(path,"rt") as f:
        count = int(next(f))
        for _ in range(count):
            n, dim = int(next(f)), int(next(f))
            if dim != 512 or not 0 <= n <= 5:
                raise ValueError("unexpected sample dimensions")
            samples = [[float(next(f)) for _ in range(512)] for j in range(n)]
            if n==5:
                data.append((pack(sum(t)/4 for t in zip(*samples[:4])), pack(samples[4])))
        if f.read().strip():
            raise ValueError("unexpected trailing data")
    return count, data

def trial(reference, query, expected):
    with TemporaryDirectory() as home:
        sample = Path(home)/"sample.bin"
        def run(step, bits, counter):
            sample.write_bytes(bits.to_bytes(64,"big"))
            _, status, log = execute([step,"dual",home,"--feature",str(sample)])
            require(status,log,step,counter,status==0)
            return status==0
        if not run("register",reference,0):
            raise RuntimeError("registration failed")
        ok = run("login",query,1)
        if not ok and not run("login",reference,2):
            raise RuntimeError("retry failed")
        return int(ok), int(ok!=expected)

def main(data, out):
    for item in Path(__file__).with_name("inputs.sha256").read_text().splitlines():
        checksum, name = item.split()
        if hashlib.sha256((data/name).read_bytes()).hexdigest()!=checksum:
            raise ValueError("input digest mismatch: "+name)
    mean = list(map(float,(data/"expect_all_CASIA.txt").read_text().split()))
    if len(mean)!=512:
        raise ValueError("invalid reference mean")
    with (out/"features.csv").open("x",newline="") as f, (out/"distances.csv").open("x",newline="") as g:
        rows, hist = csv.writer(f), csv.writer(g)
        rows.writerow(["dataset","read","eligible","offline","login","mismatch","retry_ok","other","other_pass"])
        hist.writerow(["dataset","distance","same","other"])
        for name in ("lfw","cfp","cmupie","colorferetfafb","facescrub"):
            count, group = pairs(data/(name+"_features.txt.gz"),mean)
            same, other = [0]*513, [0]*513
            passed = mismatch = 0
            for i,(ref,test) in enumerate(group):
                for j,(_,sample) in enumerate(group):
                    stats = same if i==j else other
                    stats[(ref^sample).bit_count()] += 1
                success, diff = trial(ref,test,(ref^test).bit_count()<=150)
                passed += success
                mismatch += diff
            for d in range(513):
                hist.writerow([name,d,same[d],other[d]])
            rows.writerow([name,count,len(group),sum(same[:151]),passed,mismatch,
                           len(group)-passed,sum(other),sum(other[:151])])
            f.flush()
            if mismatch:
                raise RuntimeError("inconsistent decisions")

if __name__=="__main__":
    main(Path(sys.argv[1]),Path(sys.argv[2]))
