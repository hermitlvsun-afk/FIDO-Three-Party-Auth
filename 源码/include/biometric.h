#pragma once
#include <stdint.h>
#include <stddef.h>
/* Pack 512 bits in a zeroed 64-byte array, most significant bit first.
 * For each i in [0, 511], pass the quantized bit once. A zero leaves the
 * destination unchanged. The caller selects samples and quantizes them. */
static inline void bio_set(uint8_t *p,size_t i,int bit) {
    p[i/8]|=(uint8_t)((!!bit)<<(7-i%8));
}
/* Hamming distance of two 64-byte arrays, in bits (0..512). */
static inline unsigned bio_distance(const uint8_t *a,const uint8_t *b) {
    unsigned d=0;
    for(size_t i=0;i<64;i++) d+=__builtin_popcount((unsigned)(a[i]^b[i]));
    return d;
}
