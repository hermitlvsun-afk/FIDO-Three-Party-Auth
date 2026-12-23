#!/bin/sh
# Common measurement fields, one line each. Never store serials or hostnames.
set -eu
export LC_ALL=C
arch=$(uname -m)
case $(uname -s) in
  Darwin)
    os="macOS $(sw_vers -productVersion)"
    info=$(system_profiler SPHardwareDataType -json)
    field() {
        printf '%s\n' "$info" | plutil -extract "SPHardwareDataType.0.$1" raw -o - -
    }
    cpu=$(field chip_type 2>/dev/null || field cpu_type)
    memory=$(field physical_memory)
    ;;
  Linux)
    os="Linux $(uname -r)"
    cpu=$(awk -F ': *' '/^(model name|Hardware|Processor)[[:space:]]*:/ {print $2; exit}' /proc/cpuinfo)
    memory=$(awk '/^MemTotal:/ {print $2 " KiB"; exit}' /proc/meminfo)
    ;;
  *)
    echo "Hardware information unavailable for this platform" >&2
    exit 1
    ;;
esac
: "${CC:=cc}"
compiler=$($CC --version | head -1)
for item in "$os" "$arch" "$cpu" "$memory" "$compiler"; do
    test -n "$item" || { echo "Missing measurement environment field" >&2; exit 1; }
    printf '%s\n' "$item"
done
