#!/bin/sh
set -eu
cd "$(dirname "$0")/源码"
export LC_ALL=C
for tool in make cmake cc ar tar shasum awk cmp mktemp mkfifo; do
  command -v "$tool" >/dev/null || { echo "Missing $tool. Install it or add it to PATH." >&2; exit 1; }
done
(cd results && shasum -a 256 -c SHA256SUMS)
make test demo dual restore recover test-build test-ipc test-restart benchmark
awk -f tools/check-repeat.awk build/repeat.csv
test "$(shasum -a 256 build/repeat.csv | awk '{print $1}')" = "$(tail -1 build/repeat.meta)"
sh tools/check-meta.sh results raw
roles_sha=$(sh tools/check-meta.sh --roles-source)
grep -Fq "\"source_sha256\": \"$roles_sha\"" results/roles/meta.json || {
    echo "Three-process measurement source mismatch" >&2
    exit 1
}
if [ -n "${DATA_DIR:-}" ]; then
    make DATA_DIR="$DATA_DIR" test-data verify-bio
elif [ -f data/expect_all_CASIA.txt ] || [ -f data/lfw_features.txt.gz ] || \
     [ -f data/cfp_features.txt.gz ] || [ -f data/cmupie_features.txt.gz ] || \
     [ -f data/colorferetfafb_features.txt.gz ] || [ -f data/facescrub_features.txt.gz ]; then
    make test-data verify-bio
else
    echo "No local feature inputs. Set DATA_DIR to enable both dataset tests."
fi
echo 'Functional tests and both IPC and restart modes passed. 1000 runs per mode in build/repeat.csv.'
