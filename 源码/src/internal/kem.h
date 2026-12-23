#pragma once
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
typedef uint8_t byte;
#define DECLARE_KEM(N) \
int project_mlkem_##N##_keypair(byte *,byte *); \
int project_mlkem_##N##_keypair_derand(byte *,byte *,const byte *); \
int project_mlkem_##N##_enc(byte *,byte *,const byte *); \
int project_mlkem_##N##_dec(byte *,const byte *,const byte *)
DECLARE_KEM(512);
DECLARE_KEM(768);
DECLARE_KEM(1024);
static inline unsigned coeff(const byte *p, size_t i) {
    p += 3*(i/2);
    return i%2 ? (p[1]>>4) | (p[2]<<4) : p[0] | ((p[1]&15)<<8);
}
static inline bool canonical(const byte *p, size_t n) {
    unsigned bad=0;
    for(size_t i=0;i<n;i++) bad |= coeff(p,i)>=3329;
    return !bad;
}
