#!/bin/sh
# Run in fresh private directories. Never wait indefinitely on a FIFO peer.
set -eu
exe=${1:-./build/demo-roles_ipc}
umask 077
base=$(mktemp -d "${TMPDIR:-/tmp}/fido-ipc.XXXXXXXX")
server= device= client= timer= dir=
cleanup() {
    rc=$?
    trap - EXIT HUP INT TERM
    for pid in "$timer" "$client" "$device" "$server"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || :
            wait "$pid" 2>/dev/null || :
        fi
    done
    if [ "$rc" -ne 0 ] && [ -n "$dir" ]; then
        cat "$dir"/*.log >&2 || :
    fi
    rm -rf "$base"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
(
    n=0
    while [ "$n" -lt 60 ]; do sleep 1; n=$((n+1)); done
    echo "IPC test timeout" >&2
    kill -TERM "$$"
) </dev/null >/dev/null &
timer=$!

check_clean() {
    for name in server.in server.out device.in device.out device.fp; do
        if [ -e "$dir/$name" ]; then
            echo "IPC artifact left behind: $dir/$name" >&2
            exit 1
        fi
    done
}

case "$("$exe" --profile)" in
    512|768|1024) ;;
    *) echo "Missing compiled profile" >&2; exit 1 ;;
esac

for mode in single dual; do
    for op in client drop drop-result; do
        dir=$base/$mode-$op
        mkdir "$dir"
        role=server
        action=$op
        if [ "$op" = drop-result ]; then
            role=server-drop-result
            action=client
        fi
        "$exe" "$role" "$dir" "$mode" >"$dir/server.log" 2>&1 &
        server=$!
        "$exe" device "$dir" "$mode" >"$dir/device.log" 2>&1 &
        device=$!
        until [ -p "$dir/server.out" ] && [ -p "$dir/device.out" ]; do
            kill -0 "$server" && kill -0 "$device" || exit 1
            sleep 1
        done
        "$exe" "$action" "$dir" "$mode" >"$dir/client.log" 2>&1 &
        client=$!
        result=0
        wait "$client" || result=$?
        client=
        wait "$device"; device=
        wait "$server"; server=
        check_clean
        grep -qx 'setup OK' "$dir/client.log"
        grep -qx 'device: PIN configured' "$dir/device.log"
        grep -qx 'device: credential saved' "$dir/device.log"
        case "$op" in
            client)
                test "$result" -eq 0
                grep -qx 'register OK' "$dir/client.log"
                grep -qx 'login OK' "$dir/client.log"
                grep -qx 'device: counter updated' "$dir/device.log"
                test "$(grep -cx 'server_finish accepted=1' "$dir/server.log")" -eq 2 ;;
            drop)
                test "$result" -eq 0
                grep -qx 'registration response not submitted' "$dir/client.log"
                grep -qx 'server: cancelled before response' "$dir/server.log"
                if grep -q 'server_finish' "$dir/server.log"; then exit 1; fi ;;
            drop-result)
                test "$result" -eq 1
                grep -qx 'server_finish accepted=1' "$dir/server.log"
                grep -qx 'server: registration result not returned' "$dir/server.log"
                grep -q 'registration result unknown' "$dir/client.log"
                if grep -Eq 'register OK|registration rejected|not submitted' "$dir/client.log"; then
                    exit 1
                fi ;;
        esac
        echo "IPC $mode $op passed"
    done
done

# No client connects. Exercise both a normal termination request and a
# deadline while blocked in open(). Each peer owns different names.
dir=$base/no-client
mkdir "$dir"
"$exe" server "$dir" >"$dir/server.log" 2>&1 &
server=$!
FIDO_IPC_TIMEOUT=2 "$exe" device "$dir" >"$dir/device.log" 2>&1 &
device=$!
until [ -p "$dir/server.out" ] && [ -p "$dir/device.out" ]; do
    kill -0 "$server" && kill -0 "$device" || exit 1
    sleep 1
done
kill -TERM "$server"
result=0
wait "$server" || result=$?
server=
test "$result" -ne 0
grep -q 'IPC interrupted' "$dir/server.log"
result=0
wait "$device" || result=$?
device=
test "$result" -eq 124
grep -q 'IPC timeout' "$dir/device.log"
check_clean
echo "IPC termination and timeout cleanup passed"

# A stale pair of names can remain after an uncatchable peer exit. The
# client must time out and leave those names for their owner to clean up.
dir=$base/stale-peer
mkdir "$dir"
mkfifo "$dir/server.in" "$dir/server.out"
"$exe" device "$dir" >"$dir/device.log" 2>&1 &
device=$!
until [ -p "$dir/device.out" ]; do
    kill -0 "$device" || exit 1
    sleep 1
done
FIDO_IPC_TIMEOUT=1 "$exe" client "$dir" >"$dir/client.log" 2>&1 &
client=$!
result=0
wait "$client" || result=$?
client=
test "$result" -eq 124
grep -q 'IPC timeout' "$dir/client.log"
if wait "$device"; then exit 1; fi
device=
test -p "$dir/server.in" && test -p "$dir/server.out" || exit 1
rm "$dir/server.in" "$dir/server.out"
check_clean
echo "IPC early peer exit passed"
