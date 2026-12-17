#!/bin/sh
set -eu
cd "$(dirname "$0")/源码"
make test benchmark
echo '两种组合模式均已完成 1000 轮。复测文件位于源码/build/repeat.csv。'
