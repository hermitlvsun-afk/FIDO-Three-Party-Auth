#!/bin/sh
set -eu
exe=$1
base=$2
flags=$3
shift 3
source_hash=$(sh tools/check-meta.sh --source)
environment=$(sh tools/environment.sh)
{
  IFS= read -r os
  IFS= read -r arch
  IFS= read -r cpu
  IFS= read -r memory
  IFS= read -r compiler
} <<EOF
$environment
EOF
trap 'rm -f "$base.csv.tmp" "$base.meta.tmp"' EXIT
lines=2001
if [ "${1:-}" = --signatures ]; then
  lines=8001
  shift
fi
"$exe" "$@" >"$base.csv.tmp"
test "$(wc -l <"$base.csv.tmp")" -eq "$lines"
if [ "$lines" -eq 2001 ] && [ "$#" -eq 0 ]; then
  awk -f tools/check-repeat.awk "$base.csv.tmp"
fi
{
  if [ "$lines" -eq 8001 ]; then
    printf 'signatures 8 1000 30\n'
  else
    "$exe" --profile
  fi
  printf '%s %s\n%s\n%s\n' "$os" "$arch" "$compiler" "$flags"
  printf 'clock %s\n' "$("$exe" --clock)"
  printf 'cpu %s\nmemory %s\n' "$cpu" "$memory"
  printf 'source_sha256 %s\n' "$source_hash"
  shasum -a 256 "$base.csv.tmp" | awk '{print $1}'
} >"$base.meta.tmp"
test "$source_hash" = "$(sh tools/check-meta.sh --source)" || {
  echo "Source changed during measurement" >&2
  exit 1
}
mv "$base.csv.tmp" "$base.csv"
mv "$base.meta.tmp" "$base.meta"
