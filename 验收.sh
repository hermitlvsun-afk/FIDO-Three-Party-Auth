#!/bin/sh
set -eu
cd "$(dirname "$0")/源码"
make test
