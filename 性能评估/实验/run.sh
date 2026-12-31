#!/bin/sh
# 从非空目录启动也不会覆盖交付记录。
set -eu
case "$#" in
    0) ;;
    1) test "$1" = --smoke || { echo "usage: sh run.sh [--smoke]" >&2; exit 2; } ;;
    *) echo "usage: sh run.sh [--smoke]" >&2; exit 2 ;;
esac
export LC_ALL=C
exp=$(cd "$(dirname "$0")" && pwd)
cd "$exp/../../源码"
shasum -a 256 -c "$exp/source.sha256"
make
make -f Makefile -f "$exp/bench.mk" bench
result=$(mktemp -d "$PWD/build/eval-XXXXXX")
printf '本轮记录写入 %s\n' "$result"
python3 -B "$exp/cli.py" "$result"
./build/api-bench "$@" > "$result/api.csv"
python3 -B "$exp/summary.py" "$result" "$@" > "$result/summary.csv"
python3 -B "$exp/summary.py" "$result" "$@" --batches > "$result/batches.csv"
printf '结果保存在 %s\n' "$result"
