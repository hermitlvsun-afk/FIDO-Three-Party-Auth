/* Compile separately so private CPace routines remain internal. */
#include "../src/ctap.c"

#include "vectors/cpace_draft21.h"
#include <assert.h>
int main(void) {
    assert(sodium_init() >= 0);
    byte g[32], a[32], b[32], ka[32], kb[32], isk[64], zero[32] = {0};
    generator(g, tv_PRS, sizeof tv_PRS, tv_CI, sizeof tv_CI, tv_sid, sizeof tv_sid);
    assert(!memcmp(g, tv_g, 32));
    assert(!crypto_scalarmult_ristretto255(a, tv_ya, g) && !memcmp(a, tv_Ya, 32));
    assert(!crypto_scalarmult_ristretto255(b, tv_yb, g) && !memcmp(b, tv_Yb, 32));
    assert(!crypto_scalarmult_ristretto255(ka, tv_ya, b) && !memcmp(ka, tv_K, 32));
    assert(!crypto_scalarmult_ristretto255(kb, tv_yb, a) && !memcmp(kb, tv_K, 32));
    derive_isk(isk, tv_sid, sizeof tv_sid, ka, a, tv_ADa, sizeof tv_ADa, b, tv_ADb, sizeof tv_ADb);
    assert(!memcmp(isk, tv_ISK_IR, 64));
    assert(crypto_scalarmult_ristretto255(ka, tv_ya, tv_invalid) != 0);
    assert(crypto_scalarmult_ristretto255(ka, tv_ya, zero) != 0);
}
