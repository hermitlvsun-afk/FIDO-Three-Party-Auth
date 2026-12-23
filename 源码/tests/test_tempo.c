#include "pake.h"
#include <sodium.h>
#include <oqs/oqs.h>
#include <stdio.h>
#include <assert.h>
#include <string.h>
/* Dedicated translation unit for deterministic testing of the internal codec. */
#include "../src/pake/tempo.c"
int main(void) {
    assert(sodium_init()>=0);
    OQS_init();
    FILE *f=fopen("tests/tempo.bin","rb");
    Pending p={0};
    Reply b;
    byte seed[64],pw[32],id[32]={0},r[96],v[T_BYTES],u[96],key[32],expected[32];
    assert(f && fread(&p.request,1,sizeof p.request,f)==sizeof p.request);
    assert(fread(&b,1,sizeof b,f)==sizeof b && fread(expected,1,32,f)==32);
    assert(fgetc(f)==EOF);
    fclose(f);
    for(unsigned i=0;i<64;i++) seed[i]=i;
    for(unsigned i=0;i<96;i++) r[i]=i;
    assert(!project_mlkem_768_keypair_derand(p.pk,p.sk,seed));
    crypto_hash_sha256(pw,(const byte *)"123456",6);
    p.ctx=context(p.request.sid,pw,id);
    shift(&p.ctx,p.request.rho,r,p.pk,v,false);
    mix(&p.ctx,&p.request,r,u);
    assert(!memcmp(v,p.request.v,sizeof v) && !memcmp(u,p.request.u,sizeof u));
    assert(pake_finish(&p,&b,key) && !memcmp(key,expected,32));
    OQS_destroy();
    puts("TEMPO v1 independent transcript passed");
}
