#include "fido.h"
#include "wire.h"
#include <sodium.h>
#include <stdlib.h>
#include <string.h>

/* The RPC layer carries a site public key with a dual challenge. The host
 * supplies the independently registered fingerprint and channel binding. */
struct ServerOp { Session session; };
struct DeviceOp {
    Device *device;
    byte rp[32];
    bool enroll;
    unsigned initial_failures;
    enum { WAIT_BIND, WAIT_COMMAND, REPLIED, ABORTED } phase;
};
_Static_assert(164+CT+2*PK+32 <= sizeof(((FidoFrame *)0)->data),"command capacity");
_Static_assert(171+PK+BOX <= sizeof(((FidoFrame *)0)->data),"response capacity");

FidoStatus server_start(Server *s,const byte tb[32],bool enroll,ServerOp **handle,FidoFrame *out) {
    if(!s || !tb || !handle || !out) return FIDO_ARGUMENT;
    if(s->busy || s->registered==enroll) return FIDO_STATE;
    ServerOp *op=calloc(1,sizeof *op);
    if(!op) return FIDO_INTERNAL;
    if(!begin(s,&op->session,tb,enroll)) {
        sodium_memzero(op,sizeof *op); free(op); return FIDO_INTERNAL;
    }
    s->busy=true;
    out->len=pack_challenge(&op->session.challenge,out->data);
    if(s->site->dual) {
        memcpy(out->data+out->len,s->site->pk,PK);
        out->len+=PK;
    }
    *handle=op;
    return FIDO_OK;
}
FidoStatus server_finish(ServerOp *op,const FidoFrame *in) {
    if(!op) return FIDO_ARGUMENT;
    Server *s=op->session.owner;
    Response r;
    bool ok=in && unpack_response(in->data,in->len,s->site->dual,
                                  op->session.challenge.enroll,&r) && verify(s,&op->session,&r);
    s->busy=false;
    sodium_memzero(op,sizeof *op); free(op);
    return ok ? FIDO_OK : FIDO_DENIED;
}
FidoStatus device_start(Device *d,const char *rp,bool enroll,DeviceOp **handle) {
    if(!d || !rp || !*rp || !handle) return FIDO_ARGUMENT;
    if(d->busy || !d->authorization.configured || selected_record(d)->registered==enroll)
        return FIDO_STATE;
    if(d->authorization.failures>=PIN_LIMIT) return FIDO_LOCKED;
    DeviceOp *op=calloc(1,sizeof *op);
    if(!op) return FIDO_INTERNAL;
    d->busy=true;
    if(!d->check(d->context,rp,enroll)) {
        d->busy=false; free(op); return FIDO_PRESENCE;
    }
    op->enroll=enroll;
    op->device=d;
    op->initial_failures=d->authorization.failures;
    crypto_generichash(op->rp,32,(const byte *)rp,strlen(rp),NULL,0);
    *handle=op;
    return FIDO_OK;
}

FidoStatus device_step(DeviceOp *op,const FidoFrame *in,FidoFrame *out) {
    if(!op || !in || !out || in==out) return FIDO_ARGUMENT;
    Device *d=op->device;
    out->len=0;
    if(op->phase==WAIT_BIND) {
        Request req;
        Reply reply;
        op->phase=ABORTED;
        if(in->len!=sizeof req) return FIDO_ARGUMENT;
        memcpy(&req,in->data,sizeof req);
        if(!bind_token(&d->authorization,&req,&reply)) return FIDO_DENIED;
        memcpy(out->data,&reply,sizeof reply);
        out->len=sizeof reply;
        op->phase=WAIT_COMMAND;
        return FIDO_OK;
    }
    if(op->phase!=WAIT_COMMAND) return FIDO_STATE;
    op->phase=ABORTED;
    const byte *m=in->data;
    if(in->len<4 || m[0]!=1 || m[1]!=op->enroll || m[2]>1 || m[3]!=1) return FIDO_DENIED;
    Challenge c={.dual=m[2],.enroll=op->enroll};
    size_t end=132+(c.enroll?0:CT), len=end+(c.dual?32+2*PK:0);
    if(in->len!=len+32 || sodium_memcmp(op->rp,m+4,32) ||
       !validate(&d->authorization,m,len,m+len)) return FIDO_DENIED;
    memcpy(c.rp,m+4,32); memcpy(c.uid,m+36,32);
    memcpy(c.ch,m+68,32);
    if(!c.enroll) memcpy(c.phi,m+132,CT);
    Response r={.dual=c.dual};
    memcpy(r.data,m+68,64);
    Delivery delivery;
    if(!token_reply(selected_record(d),&c,c.dual?m+end+32:NULL,&r,&delivery))
        return FIDO_DENIED;
    size_t n=c.enroll?PK:32;
    memcpy(out->data,r.cid,32); memcpy(out->data+32,r.uid,32);
    memcpy(out->data+64,r.ad,42); memcpy(out->data+106,r.proof,n);
    out->len=106+n;
    if(c.dual) {
        memcpy(out->data+out->len,&delivery,sizeof delivery);
        out->len+=sizeof delivery;
    }
    op->phase=REPLIED;
    return FIDO_OK;
}

FidoStatus device_finish_ex(DeviceOp *op,bool *changed) {
    if(changed) *changed=false;
    if(!op) return FIDO_ARGUMENT;
    Device *d=op->device;
    bool ok=op->phase==REPLIED;
    if(changed) *changed=ok || d->authorization.failures!=op->initial_failures;
    sodium_memzero(d->authorization.binding,32);
    d->authorization.bound=false;
    d->busy=false;
    sodium_memzero(op,sizeof *op); free(op);
    return ok?FIDO_OK:FIDO_DENIED;
}

FidoStatus device_finish(DeviceOp *op) {
    return device_finish_ex(op,NULL);
}

typedef struct { Client client; DeviceCall call; void *ctx; bool enroll; } ClientOp;
static bool request_command(void *opaque,const byte *m,size_t len,Response *r,Delivery *delivery) {
    ClientOp *op=opaque;
    FidoFrame tx={0},rx={0};
    if(len>sizeof tx.data-32 || !auth(&op->client,m,len,tx.data+len)) return false;
    memcpy(tx.data,m,len); tx.len=len+32;
    size_t n=op->enroll?PK:32;
    if(op->call(op->ctx,&tx,&rx)!=FIDO_OK ||
       rx.len!=106+n+(r->dual?sizeof *delivery:0)) return false;
    memcpy(r->cid,rx.data,32); memcpy(r->uid,rx.data+32,32);
    memcpy(r->ad,rx.data+64,42); memcpy(r->proof,rx.data+106,n);
    if(r->dual) memcpy(delivery,rx.data+106+n,sizeof *delivery);
    return true;
}

FidoStatus client_run(const char *rp,bool enroll,const char *pin,const byte fp[32],
                          const byte tb[32],const byte *feature,size_t fn,const FidoFrame *in,
                          DeviceCall call,void *ctx,FidoFrame *out,uint64_t *bound_at) {
    if(!rp || !*rp || !pin || !fp || !tb || !in || !call || !out || in==out ||
       fn!=(feature?BIO:0)) return FIDO_ARGUMENT;
    out->len=0;
    bool dual=feature!=NULL;
    size_t n=98+(enroll?0:CT)+(dual?32:0);
    Challenge c;
    if(in->len!=n+(dual?PK:0) || !unpack_challenge(in->data,n,dual,enroll,&c))
        return FIDO_DENIED;
    ClientOp op={.call=call,.ctx=ctx,.enroll=enroll};
    FidoFrame tx={0},rx={0};
    Reply b;
    Response r;
    bool ok=bind_start(&op.client,pin,fp);
    if(ok) {
        tx.len=sizeof(Request);
        memcpy(tx.data,&op.client.state.request,tx.len);
        ok=call(ctx,&tx,&rx)==FIDO_OK && rx.len==sizeof b;
    }
    if(ok) {
        memcpy(&b,rx.data,sizeof b);
        ok=bind_finish(&op.client,&b);
    }
    if(bound_at) *bound_at=now();
    if(ok) ok=build_response(NULL,rp,dual?in->data+n:NULL,&c,tb,true,feature,&r,&op,NULL,request_command);
    if(ok) out->len=pack_response(&r,enroll,out->data);
    sodium_memzero(&op,sizeof op);
    return ok?FIDO_OK:FIDO_DENIED;
}

FidoStatus client_respond(const char *rp,bool enroll,const char *pin,const byte fp[32],
                          const byte tb[32],const byte *feature,size_t fn,const FidoFrame *in,
                          DeviceCall call,void *ctx,FidoFrame *out) {
    return client_run(rp,enroll,pin,fp,tb,feature,fn,in,call,ctx,out,NULL);
}
