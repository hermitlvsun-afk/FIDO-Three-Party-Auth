#!/bin/sh
# 从配套源码重新测量。每次运行都使用独立结果目录。
set -eu
export LC_ALL=C
exp=$(cd "$(dirname "$0")" && pwd)
cd "$exp/../../源码"
shasum -a 256 -c "$exp/source.sha256"
make
make -f Makefile -f "$exp/bench.mk" bench
result=$(mktemp -d "$PWD/build/eval-XXXXXX")
printf '本轮记录写入 %s\n' "$result"
python3 -B "$exp/cli.py" "$result"
./build/api-bench > "$result/api.csv"
python3 -B "$exp/summary.py" "$result"
printf '复测完成，结果保存在 %s\n' "$result"
