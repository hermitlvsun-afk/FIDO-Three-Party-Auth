#!/bin/sh
# Exercise the real executable with cold and cached parameter changes.
set -eu
builder=$1
work=$(mktemp -d "${TMPDIR:-/tmp}/fido-build.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
for folder in Makefile include src examples; do
    ln -s "$PWD/$folder" "$work/$folder"
done
mkdir "$work/build"
ln -s "$PWD/build/vendor" "$work/build/vendor"
cd "$work"
for level in 512 768 1024 512 768 1024 512; do
    "$builder" -s "CFLAGS=-O2 -DFIDO_MLKEM=$level" build/demo-restore build/libfido.a
    case "$level" in
        512)  reg=3533; auth=3533 ;;
        768)  reg=3917; auth=3853 ;;
        1024) reg=4301; auth=4333 ;;
    esac
    output=$(./build/demo-restore)
    if [ "$output" != "register_bytes=$reg
login_bytes=$auth
restore: status=0" ]; then
        echo "Wrong build for ML-KEM-$level" >&2
        echo "$output" >&2
        exit 1
    fi
    echo "ML-KEM-$level registration=$reg login=$auth"
done
