#include "kem.h"
#include <oqs/oqs.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    OQS_init();
    byte seed[64],pk[1568],sk[3168],expected[1568],ct[1568],ss[32],k[32];
    for(unsigned i=0;i<64;i++) seed[i]=i;
    FILE *f=fopen("tests/mlkem.bin","rb");
    assert(f);
#define TEST(N,P,C) do { \
    assert(fread(expected,1,P,f)==P && fread(ct,1,C,f)==C && fread(k,1,32,f)==32); \
    assert(!project_mlkem_##N##_keypair_derand(pk,sk,seed) && !memcmp(pk,expected,P)); \
    assert(!project_mlkem_##N##_dec(ss,ct,sk) && !memcmp(ss,k,32)); \
} while(0)
    assert(!project_mlkem_512_keypair(pk,sk) && !project_mlkem_512_enc(ct,k,pk));
    assert(!project_mlkem_512_dec(ss,ct,sk) && !memcmp(ss,k,32));
    FILE *large=f;
    f=fopen("tests/mlkem512.bin","rb");
    assert(f);
    TEST(512,800,768);
    assert(fgetc(f)==EOF);
    fclose(f);
    f=large;
    TEST(768,1184,1088);
    TEST(1024,1568,1568);
    assert(fgetc(f)==EOF);
    fclose(f);
    OQS_destroy();
    puts("ML-KEM 512/768/1024 cross-library vectors passed");
}
