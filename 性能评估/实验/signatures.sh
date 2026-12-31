#!/bin/sh
# 单独编译签名对照库，不改变 fido-demo 链接的 liboqs 和默认配置。
set -eu
export LC_ALL=C
if [ "$(uname -s)" = Darwin ] && [ -z "${SDKROOT:-}" ]; then
    SDKROOT=$(xcrun --sdk macosx --show-sdk-path)
    export SDKROOT
fi
list="SIG_dilithium_2;SIG_dilithium_3;SIG_dilithium_5;SIG_falcon_512;SIG_falcon_1024"
for k in 128 192 256; do list="$list;SIG_sphincs_shake_${k}f_simple"; done
# 选用签名算法的 ref 或 clean 实现。
set --
for alg in $(echo "$list" | tr ';' ' '); do
    case "$(uname -m):$alg" in
        arm64:SIG_sphincs*|aarch64:SIG_sphincs*) ;;
        arm64:*|aarch64:*) set -- "$@" "-DOQS_ENABLE_${alg}_aarch64=OFF" ;;
        x86_64:*) set -- "$@" "-DOQS_ENABLE_${alg}_avx2=OFF" ;;
    esac
done
cmake -S build/vendor/liboqs -B build/bench-oqs -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_FLAGS_RELEASE="-O2 -DNDEBUG" -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
    -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF -DOQS_USE_OPENSSL=OFF \
    "-DOQS_MINIMAL_BUILD=$list" "$@"
cmake --build build/bench-oqs --parallel "${JOBS:-4}"
