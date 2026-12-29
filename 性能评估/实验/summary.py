"""python3 实验/summary.py 记录    或将记录换成本次复测的输出目录。"""
import csv
from pathlib import Path
from statistics import mean, median, quantiles
import sys

def read(folder,name):
    with (folder/(name+".csv")).open(newline="") as f:
        return [{k:int(v) if v.isdigit() else v for k,v in row.items()} for row in csv.DictReader(f)]

def need(valid, part):
    if not valid:
        raise ValueError("请检查 "+part)

def distribution(seq):
    return (mean(seq),median(seq),quantiles(seq,n=100,method="inclusive")[94],max(seq))

def cli_values(rows,mode,action,batch=0):
    return [r["elapsed_ns"]/1e6 for r in rows if r["mode"]==mode and (not batch or r["batch"]==batch)
            and (r["action"]==action or r["count"]==action)]

stages = "reboot setup site bind challenge command device response verify".split()
lengths = "setup bind tag challenge command answer response".split()

def api_values(rows,mode,kem,op):
    g=[r for r in rows if (r["mode"],r["kem"],r["action"])==(mode,kem,op)]
    need(sorted((r["batch"],r["round"]) for r in g)==[(i,j) for i in range(1,6) for j in range(1,101)],"api.csv")
    times=[mean(r[key+"_ns"] for r in g)/1000 for key in stages]
    sizes={tuple(r[key+"_B"] for key in lengths) for r in g}
    need(len(sizes)==1,"帧长")
    return times,list(sizes.pop())

def summarize(folder):
    cli,api,sockets,files=[read(folder,f) for f in ("cli","api","sockets","files")]
    need(len(cli)==1200 and len(api)==6000 and len(sockets)==4,"记录数")
    for r in api:
        need(sum(r[k+"_ns"] for k in stages)==r["total_ns"] and
             sum(r[k+"_B"] for k in lengths)==r["total_B"],"API 合计")
        need(r["setup_B"]==(306 if r["action"]=="register" else 0) and
             r["bind_B"]==2400 and r["tag_B"]==32,"协议消息")
    for m in ("single","dual"):
        print("\n"+m+"  三进程（ms）  均值 / 中位数 / P95 / 最大值")
        keys=[(r["batch"],r["round"],r["count"]) for r in cli if r["mode"]==m
              and r["action"]==("login" if r["count"] else "register") and r["elapsed_ns"]>0]
        need(sorted(keys)==[(i,j,k) for i in range(1,6) for j in range(1,41) for k in range(3)],"CLI 轮次")
        for a in ("register",1,2,"login"):
            print(a,*(f"{x:.3f}" for x in distribution(cli_values(cli,m,a))))
        print("五批登录中位数",*(f"{median(cli_values(cli,m,'login',i)):.3f}" for i in range(1,6)))
        print("API 均值（µs）", *stages,"total | 字节",*lengths,"total")
        for k in (512,768,1024):
            for op in ("register","login"):
                t,b=api_values(api,m,k,op)
                print(k,op,*(f"{x:.2f}" for x in t+[sum(t)]),"|",*b,sum(b))
                if k==1024:
                    sock,=[r for r in sockets if r["mode"]==m and r["action"]==op]
                    need(sock["total_B"]==sum(b)+45==sum(map(int,sock["write_sizes"].split())),"套接字写入")
        print("账户目录（字节）",sum(r["bytes"] for r in files if r["mode"]==m))
    for f, seq in [("pin",[0,1,None,2]),("boundary",[0,1,2,None,3])]:
        rows=read(folder,f)
        need(len(rows)==len(seq),f)
        for r,n in zip(rows,seq):
            fail=(n is None or r.get("input")=="d151")
            need(r["exit"]==int(fail) and r["touch"]==int(n is not None) and
                 r["device"]==r["server"]==("" if n is None else n) and
                 r["accepted"]==("" if n is None else int(not fail)),f)
    if not (folder/"features.csv").exists():
        return
    sets,hist=read(folder,"features"),read(folder,"distances")
    need(len(sets)==5 and len(hist)==2565,"特征记录")
    for s in sets:
        h=[r for r in hist if r["dataset"]==s["dataset"]]
        n=s["eligible"]
        need([r["distance"] for r in h]==list(range(513)) and
             sum(r["same"] for r in h)==n and sum(r["other"] for r in h)==n*(n-1)==s["other"] and
             sum(r["same"] for r in h[:151])==s["offline"]==s["login"]==n-s["retry_ok"] and
             sum(r["other"] for r in h[:151])==s["other_pass"] and s["mismatch"]==0,"特征判定")
    print("阈值、同人通过数、异人通过数（离线）")
    for threshold in (130,140,150,160,170,180):
        print(threshold,*(sum(r[k] for r in hist if r["distance"]<=threshold) for k in ("same","other")))

if __name__=="__main__":
    summarize(Path(sys.argv[1]))
