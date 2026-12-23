/* Arriaga, Barbosa, Jarecki, ePrint 2025/1399 Fig. 2.
 * Project profile v1: fixed width octet strings, SHAKE256, ML-KEM-768. */
#include "pake.h"
#include <oqs/sha3.h>
#include <sodium.h>
#include <string.h>
_Static_assert(sizeof(Context)==98 && sizeof(Request)==1312 && sizeof(Reply)==1152,"wire sizes");
static Context context(const byte *sid,const byte *pw,const byte *id) {
    Context x={.roles={'C','T'}};
    memcpy(x.sid,sid,32);
    memcpy(x.id,id,32);
    memcpy(x.pw,pw,32);
    return x;
}
static void hash(byte domain,const Context *ctx,const void *a,size_t an,
                 const void *b,size_t bn,const void *c,size_t cn,
                 const void *d,size_t dn,byte *out,size_t n) {
    static const byte suite[]="TEMPO-768-v1";
    OQS_SHA3_shake256_inc_ctx h;
    OQS_SHA3_shake256_inc_init(&h);
#define ADD(p,len) do { if(len) OQS_SHA3_shake256_inc_absorb(&h,(const byte *)(p),len); } while(0)
    ADD(suite,sizeof suite-1); ADD(&domain,1); ADD(ctx,sizeof *ctx);
    ADD(a,an); ADD(b,bn); ADD(c,cn); ADD(d,dn);
#undef ADD
    OQS_SHA3_shake256_inc_finalize(&h);
    OQS_SHA3_shake256_inc_squeeze(out,n,&h);
    OQS_SHA3_shake256_inc_ctx_release(&h);
}
/* H1 maps fixed-width 320-bit chunks to Z_q, with negligible reduction bias. */
static void shift(const Context *ctx,const byte *rho,const byte *r,const byte *src,
                  byte *dst,bool inverse) {
    byte wide[768*40];
    hash(1,ctx,rho,32,r,R_BYTES,NULL,0,NULL,0,wide,sizeof wide);
    for(size_t i=0;i<768;i+=2) {
        unsigned x[2];
        for(unsigned j=0;j<2;j++) {
            unsigned m=0;
            for(unsigned k=0;k<40;k++) m=(256*m+wide[40*(i+j)+k])%3329u;
            x[j]=(coeff(src,i+j)+(inverse?3329u-m:m))%3329u;
        }
        *dst++=(byte)x[0];
        *dst++=(byte)((x[0]>>8)|(x[1]<<4));
        *dst++=(byte)(x[1]>>4);
    }
    sodium_memzero(wide,sizeof wide);
}
static void mix(const Context *ctx,const Request *a,const byte *in,byte *out) {
    hash(2,ctx,a->rho,32,a->v,T_BYTES,NULL,0,NULL,0,out,R_BYTES);
    for(size_t i=0;i<R_BYTES;i++) out[i]^=in[i];
}
static void derive(const Context *ctx,const Request *a,const byte *pk,const byte *ct,
                   byte *ss,byte *tag,byte *key) {
    /* sid is already in ctx. apk = u || v || rho. */
    const byte *apk=(const byte *)a+32;
    hash(3,ctx,pk,EPK,apk,sizeof *a-32,ct,1088,ss,32,tag,TAG_BYTES);
    hash(4,ctx,pk,EPK,apk,sizeof *a-32,ct,1088,ss,32,key,32);
    sodium_memzero(ss,32);
}
bool pake_start(Pending *p,const byte pw[32],const byte id[32]) {
    Request *a=&p->request;
    byte r[R_BYTES];
    if(project_mlkem_768_keypair(p->pk,p->sk)) return false;
    randombytes_buf(a->sid,32);
    p->ctx=context(a->sid,pw,id);
    memcpy(a->rho,p->pk+T_BYTES,32);
    randombytes_buf(r,sizeof r);
    shift(&p->ctx,a->rho,r,p->pk,a->v,false);
    mix(&p->ctx,a,r,a->u);
    sodium_memzero(r,sizeof r);
    return true;
}
bool pake_reply(const Request *a,const byte pw[32],const byte id[32],Reply *b,byte key[32]) {
    if(!canonical(a->v,768)) return false;
    Context ctx=context(a->sid,pw,id);
    byte r[R_BYTES],pk[EPK],ss[32];
    mix(&ctx,a,a->u,r);
    shift(&ctx,a->rho,r,a->v,pk,true);
    memcpy(pk+T_BYTES,a->rho,32);
    bool ok=!project_mlkem_768_enc(b->ct,ss,pk);
    if(ok) derive(&ctx,a,pk,b->ct,ss,b->tag,key);
    sodium_memzero(&ctx,sizeof ctx);
    sodium_memzero(pk,sizeof pk);
    sodium_memzero(r,sizeof r);
    return ok;
}
bool pake_finish(Pending *p,const Reply *b,byte key[32]) {
    byte ss[32],tag[TAG_BYTES],fallback[32];
    bool ok=!project_mlkem_768_dec(ss,b->ct,p->sk);
    if(ok) {
        derive(&p->ctx,&p->request,p->pk,b->ct,ss,tag,key);
        randombytes_buf(fallback,32);
        byte mask=(byte)sodium_memcmp(tag,b->tag,sizeof tag);
        for(size_t i=0;i<32;i++) key[i]^=mask&(key[i]^fallback[i]);
        sodium_memzero(fallback,32);
        sodium_memzero(tag,sizeof tag);
    }
    sodium_memzero(p,sizeof *p);
    return ok;
}
