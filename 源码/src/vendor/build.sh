#!/bin/sh
set -eu
export LC_ALL=C
# CMake may pass the absolute Apple clang path, bypassing the SDK launcher.
if [ "$(uname -s)" = Darwin ] && [ -z "${SDKROOT:-}" ]; then
  SDKROOT=$(xcrun --sdk macosx --show-sdk-path)
  export SDKROOT
fi
cd "$(dirname "$0")"
out="$(cd ../.. && pwd)/build/vendor"
jobs=${JOBS:-4}
mkdir -p "$out"
rm -f "$out/.ready"
shasum -a 256 -c SHA256SUMS
for archive in *.tar.gz; do tar xzf "$archive" -C "$out"; done
(
 cd "$out/libsodium-stable"
 sh configure --disable-shared --enable-static
 make -j"$jobs" -C src/libsodium
)
# Signature families are used only for the independent authentication baseline.
algs='KEM_kyber_768;SIG_dilithium_2;SIG_dilithium_3;SIG_dilithium_5'
algs="$algs;SIG_falcon_512;SIG_falcon_1024"
algs="$algs;SIG_sphincs_shake_128f_simple;SIG_sphincs_shake_192f_simple;SIG_sphincs_shake_256f_simple"
cmake -S "$out/liboqs" -B "$out/oqs" -DCMAKE_BUILD_TYPE=Release \
 -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF -DOQS_USE_OPENSSL=OFF \
 -DCMAKE_POLICY_VERSION_MINIMUM=3.5 "-DOQS_MINIMAL_BUILD=$algs"
cmake --build "$out/oqs" --parallel "$jobs"
# Isolate the portable reference implementation. Apply FIPS 203 algorithm 13, line 1.
cd "$out"
mkdir -p ref
cp liboqs/src/kem/ml_kem/*768-ipd_ref/* ref/
grep -q 'hash_g(buf, coins, KYBER_SYMBYTES);' ref/indcpa.c
sed 's/hash_g(buf, coins, KYBER_SYMBYTES);/uint8_t seed[33]; memcpy(seed, coins, 32); seed[32] = KYBER_K; hash_g(buf, seed, 33);/' ref/indcpa.c >ref/tmp
mv ref/tmp ref/indcpa.c
sed 's/pqcrystals_ml_kem_\([0-9]*\)_ipd_ref_/project_mlkem_\1_/' ref/params.h >ref/tmp
mv ref/tmp ref/params.h
rm -f libmlkem.a
for k in 2 3 4; do
 mkdir -p "ref$k"; rm -f "ref$k"/*.o
 (cd "ref$k"
 ${CC:-cc} -std=c11 -O2 -DKYBER_K="$k" -I../oqs/include -I../liboqs/src/common/pqclean_shims -c ../ref/*.c
 for f in *.o; do mv "$f" "$k-$f"; done
 ar rcs ../libmlkem.a "$k"-*.o)
done
touch .ready
