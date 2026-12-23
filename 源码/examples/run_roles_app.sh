#!/bin/sh
# A fresh process tree for every call. The script only cleans its own test data.
set -eu
umask 077
app=${1:-./build/demo-roles_app}
root=$(mktemp -d "${TMPDIR:-/tmp}/fido-roles.XXXXXXXX")
trap 'rm -rf -- "$root"' EXIT
trap 'exit 1' HUP INT TERM

check_run() {
    output=$("$app" "$1" "$mode" "$dir")
    printf '%s\n' "$output"
    printf '%s\n' "$output" | grep -Fqx "device counter=$2 version=$((2 + $2))"
    printf '%s\n' "$output" | grep -Fqx "server counter=$2 version=$((1 + $2))"
    printf '%s\n' "$output" | grep -Fqx "$1 OK"
    test ! -e "$dir/pending"
}

for mode in single dual; do
    dir="$root/$mode"
    mkdir "$dir"
    check_run register 0
    check_run login 1
    check_run login 2
    printf '%s restart passed\n' "$mode"
done
