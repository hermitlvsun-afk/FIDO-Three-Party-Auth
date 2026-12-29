#!/bin/sh
# 每次调用都重新启动三端。注册一次，再从同一个目录登录两次。
set -eu
app=${1:-./build/fido-demo}
samples=$(dirname "$0")/features
unset FIDO_TOUCH
cleanup() {
    store="$d/credentials"
    rm -f "$store"/site.pub "$store"/feature.required "$store"/device.key "$store"/device.state \
          "$store"/account.key "$store"/account.state
    rmdir "$store" "$d"
}
step() {
    msg=$("$app" "$1" "$mode" "$d")
    printf '%s\n' "$msg"
    printf '%s\n' "$msg" | grep -qx "device counter=$2"
    printf '%s\n' "$msg" | grep -q "^server counter=$2 "
}
for mode in single dual; do
    d=$(mktemp -d)
    echo "$mode"
    step register 0
    step login 1
    step login 2
    cleanup
done

# 仅使用合成样本和测试 PIN。第二因子在 150 位通过，151 位拒绝。
d=$(mktemp -d)
sample() {
    printf '%s\n' "$1" | "$app" "$2" dual "$d" --ask-pin --feature "$samples/$3.bin"
}
sample 482951 register ref
sample 482951 login d150
if msg=$(sample 482951 login d151 2>&1); then exit 1; fi
echo "$msg" | grep -q 'accepted=0'
if msg=$(sample 482952 login d150 2>&1); then exit 1; fi
echo "$msg" | grep -q 'Bind confirmation failed'
if echo "$msg" | grep -q 'touch (Validate)'; then exit 1; fi
echo "distance 151 and wrong PIN rejected"
cleanup
