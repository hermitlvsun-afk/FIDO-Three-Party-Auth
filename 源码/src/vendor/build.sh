#!/bin/sh
set -eu
export LC_ALL=C
command -v cmake >/dev/null || { echo "Install CMake 3.31 and add cmake to PATH" >&2; exit 1; }
cd "$(dirname "$0")"
out="$(cd ../.. && pwd)/build/vendor"
jobs=${JOBS:-4}
shasum -a 256 -c SHA256SUMS
mkdir -p "$out"
rm -f "$out/.ready"
case "$(uname -sm)" in
  "Darwin arm64") platform=darwin64-arm64-cc ;;
  "Darwin x86_64") platform=darwin64-x86_64-cc ;;
  *) echo "Requires macOS" >&2; exit 1 ;;
esac
for archive in *.tar.gz; do tar xzf "$archive" -C "$out"; done
(
 cd "$out/openssl-3.0.18"
 perl Configure "$platform" no-shared no-tests --prefix="$out/openssl"
 make -j"$jobs" build_libs
)
(
 cd "$out/libsodium-stable"
 sh configure --disable-shared --enable-static
 make -j"$jobs" -C src/libsodium
)
cmake -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -S "$out/liboqs" -B "$out/oqs" -DCMAKE_BUILD_TYPE=Release \
 -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF \
 -DOQS_USE_OPENSSL=ON -DOPENSSL_USE_STATIC_LIBS=TRUE \
 -DOPENSSL_INCLUDE_DIR="$out/openssl-3.0.18/include" \
 -DOPENSSL_CRYPTO_LIBRARY="$out/openssl-3.0.18/libcrypto.a" \
 -DOPENSSL_SSL_LIBRARY="$out/openssl-3.0.18/libssl.a" \
 '-DOQS_MINIMAL_BUILD=KEM_kyber_512;KEM_kyber_768;KEM_kyber_1024'
cmake --build "$out/oqs" --parallel "$jobs"
test -s "$out/oqs/lib/liboqs.a"
test -s "$out/libsodium-stable/src/libsodium/.libs/libsodium.a"
test -s "$out/openssl-3.0.18/libcrypto.a"
touch "$out/.ready"
