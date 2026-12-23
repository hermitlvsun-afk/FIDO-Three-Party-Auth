#!/bin/sh
# Run from the source root. Keep the digest reproducible across checkout paths.
set -eu
export LC_ALL=C
manifest=$(shasum -a 256 Makefile include/*.h src/*.c src/internal/*.h src/pake/*.c \
    src/vendor/build.sh src/vendor/SHA256SUMS src/vendor/*.tar.gz \
    examples/roles_ipc.c tests/test_features.c tests/*.h tests/benchmark/*.c tools/measure.sh tools/check-meta.sh \
    tools/single.py tools/ipc.py tools/environment.sh tools/check-repeat.awk)
source_hash=$(printf '%s\n' "$manifest" | shasum -a 256 | awk '{print $1}')
# Verify the complete release before validating historical measurements.
# New measurements always use the live manifest, including the public header.
archive_source() {
    recorded=tools/versions/measurement.sha256
    delivered=tools/versions/delivery.sha256
    if ! printf '%s\n' "$manifest" | cmp -s - "$delivered"; then
        echo "Sources differ from the delivery manifest. Restore this release or remeasure." >&2
        exit 1
    fi
    # Verify the original IPC example with only the opt-in registration timer removed.
    old_ipc=$(awk '$2 == "examples/roles_ipc.c" {print $1}' "$recorded")
    test "$(sed '/^#ifdef FIDO_BENCH_REGISTER$/,/^#endif$/d' examples/roles_ipc.c | shasum -a 256 | awk '{print $1}')" = "$old_ipc" || {
        echo "Legacy IPC path changed." >&2
        exit 1
    }
    # The measured implementation must match the original manifest.
    awk 'NR==FNR { original[$2]=$1; next }
        !($2 in original) { exit 1 }
        $1 != original[$2] && $2 !~ /^(Makefile|examples\/roles_ipc\.c|include\/fido\.h|tools\/check-meta\.sh|tools\/single\.py)$/ { exit 1 }
        { delete original[$2] }
        END { for (path in original) exit 1 }' "$recorded" "$delivered" || {
        echo "Measurement and delivery manifests are inconsistent." >&2
        exit 1
    }
    shasum -a 256 "$recorded" | awk '{print $1}'
}
case "${1:-}" in
    --roles-source)
        # The supplementary run has its own collector and uses no main-experiment data.
        roles_manifest=$(shasum -a 256 Makefile include/*.h src/*.c src/internal/*.h src/pake/*.c \
            src/vendor/build.sh src/vendor/SHA256SUMS src/vendor/*.tar.gz \
            examples/roles_ipc.c tools/roles.py tools/environment.sh tools/check-meta.sh)
        printf '%s\n' "$roles_manifest" | shasum -a 256 | awk '{print $1}'
        exit 0 ;;
    --archive-source) archive_source; exit 0 ;;
    --source) printf '%s\n' "$source_hash"; exit 0 ;;
    --manifest) printf '%s\n' "$manifest"; exit 0 ;;
esac
if [ "$(basename "$1")" = results ]; then
    source_hash=$(archive_source)
fi
repeat_check="$PWD/tools/check-repeat.awk"
cd "$1"
shift
case "$1" in
    raw|repeat) set -- "$1" mlkem512 mlkem768 mlkem1024 web512 web768 web1024 signatures ;;
    --web) set -- web512 web768 web1024 signatures ;;
    *) echo "Unexpected benchmark group: $1" >&2; exit 1 ;;
esac
baseline=
for name do
    test -s "$name.meta" && test -s "$name.csv" || { echo "Missing $name.meta or $name.csv" >&2; exit 1; }
    sum=$(shasum -a 256 "$name.csv" | awk '{print $1}')
    test "$sum" = "$(tail -1 "$name.meta")" || { echo "Metadata mismatch for $name.csv" >&2; exit 1; }
    case "$name" in
        raw|repeat|mlkem*) awk -f "$repeat_check" "$name.csv" ;;
    esac
    # Match recorded environments to one another, not to the rebuilding host.
    # The parameter flag is the only expected difference across the groups.
    env_fields=$(awk -v name="$name" -v digest="$source_hash" '
        BEGIN { offset = name == "signatures" ? 1 : 5 }
        NR == 1 { kem = $1 }
        NR == offset+1 { if (!length) exit 1; print }
        NR == offset+2 { if (!length) exit 1; print }
        NR == offset+3 {
            if (name ~ /^(web|mlkem)/) {
                if (name != "web" kem && name != "mlkem" kem) exit 1
                if ($NF != "-DFIDO_MLKEM=" kem) exit 1
            }
            flags = ""
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^-DFIDO_MLKEM=/) {
                    if (name == "signatures" || $i != "-DFIDO_MLKEM=" kem || selected++) exit 1
                } else flags = flags " " $i
            }
            print flags
        }
        NR == offset+4 { if ($0 !~ /^clock CLOCK_MONOTONIC(_RAW)?$/) exit 1; print }
        NR == offset+5 { if ($0 !~ /^cpu .+/) exit 1; print }
        NR == offset+6 { if ($0 !~ /^memory .+/) exit 1; print }
        NR == offset+7 && $0 != "source_sha256 " digest { exit 1 }
        END { if (NR != offset+8) exit 1 }
    ' "$name.meta") || {
        echo "Invalid measurement metadata or source mismatch for $name.csv. Use matching sources or remeasure." >&2
        exit 1
    }
    if [ -z "$baseline" ]; then baseline=$env_fields; fi
    test "$env_fields" = "$baseline" || {
        echo "Measurement environment mismatch for $name.csv. Use one set of matching experiments." >&2
        exit 1
    }
done
