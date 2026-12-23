#include "wire.h"
#include <string.h>
FidoStatus device_transport(Device *d,Transport transfer,void *ctx) {
    if(!d) return FIDO_ARGUMENT;
    if(d->busy) return FIDO_STATE;
    d->transfer=transfer;
    d->transport_context=ctx;
    return FIDO_OK;
}
bool deliver_fixed(Device *d,MessageKind kind,const void *src,void *dst,size_t n) {
    if(!d->transfer) { memcpy(dst,src,n); return true; }
    return d->transfer(d->transport_context,kind,src,dst,n)==n;
}
#define SEND(x,n) do {memcpy(tx+i,x,n);i+=(n);} while(0)
#define READ(x,n) do {memcpy(x,rx+i,n);i+=(n);} while(0)
size_t pack_challenge(const Challenge *c,byte *tx) {
    size_t i=0;
    tx[i++]=c->dual; tx[i++]=c->enroll;
    SEND(c->rp,32); SEND(c->uid,32); SEND(c->ch,32);
    if(!c->enroll) SEND(c->phi,CT);
    if(c->dual) SEND(c->nonce,32);
    return i;
}
bool unpack_challenge(const byte *rx,size_t n,bool dual,bool enroll,Challenge *out) {
    Challenge expected={.dual=dual,.enroll=enroll};
    const Challenge *c=&expected;
    size_t i;
    if(n!=98u+(dual?32:0)+(enroll?0:CT) || rx[0]!=dual || rx[1]!=enroll) return false;
    *out=(Challenge){.dual=c->dual,.enroll=c->enroll};
    i=2;
    READ(out->rp,32); READ(out->uid,32); READ(out->ch,32);
    if(!c->enroll) READ(out->phi,CT);
    if(c->dual) READ(out->nonce,32);
    return true;
}
size_t pack_response(const Response *r,bool enroll,byte *tx) {
    size_t i=0,n=enroll?PK:32;
    tx[i++]=r->dual;
    SEND(r->cid,32); SEND(r->uid,32); SEND(r->ad,42); SEND(r->data,64); SEND(r->proof,n);
    if(r->dual) SEND(r->box,BOX);
    return i;
}
bool unpack_response(const byte *rx,size_t bytes,bool dual,bool enroll,Response *out) {
    size_t i,n=enroll?PK:32;
    if(bytes!=171+n+(dual?BOX:0) || rx[0]!=dual) return false;
    *out=(Response){.dual=dual};
    i=1;
    READ(out->cid,32); READ(out->uid,32); READ(out->ad,42); READ(out->data,64); READ(out->proof,n);
    if(out->dual) READ(out->box,BOX);
    return true;
}
