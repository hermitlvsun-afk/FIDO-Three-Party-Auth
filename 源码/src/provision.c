/* First-use device-authenticated channel. The expected fingerprint comes
 * from an independent inventory, never from the transport being checked. */
#include "wire.h"
#include <sodium.h>
#include <string.h>
#include <stdlib.h>

typedef struct { byte pk[1184], challenge[32]; } Offer;
typedef struct { byte proof[32], encryption[32], receipt[32]; } Keys;
typedef struct { byte fingerprint[32], challenge[32], ct[1088]; } Transcript;
_Static_assert(sizeof(Offer)==1216 && sizeof(Transcript)==1152 && sizeof(Keys)==96,
               "PIN setup byte layout");

Device *device_issue(Presence check,void *ctx,byte fingerprint[32]) {
    if(!fingerprint) return NULL;
    Device *d=device_new(check,ctx);
    if(!d) return NULL;
    if(project_mlkem_768_keypair(d->setup_pk,d->setup_sk)) {
        device_free(d);
        return NULL;
    }
    crypto_hash_sha256(fingerprint,d->setup_pk,sizeof d->setup_pk);
    d->issued=true;
    return d;
}

static bool derive(Keys *keys,byte digest[32],const Transcript *t,byte ss[32]) {
    static const char suite[]="FIDO/PIN/ML-KEM-768/v1";
    byte prk[32];
    crypto_hash_sha256(digest,(const byte *)t,sizeof *t);
    bool ok=!crypto_kdf_hkdf_sha256_extract(prk,digest,32,ss,32) &&
        !crypto_kdf_hkdf_sha256_expand((byte *)keys,sizeof *keys,suite,sizeof suite-1,prk);
    sodium_memzero(prk,sizeof prk);
    sodium_memzero(ss,32);
    return ok;
}

static bool token_open(byte pw[32],const byte box[80],const byte ad[32],const Keys *keys) {
    /* Exactly one fixed-size AEAD record under each fresh session key. */
    const byte nonce[24]={0};
    byte plain[64];
    bool ok=!crypto_aead_xchacha20poly1305_ietf_decrypt(
        plain,NULL,NULL,box,80,ad,32,nonce,keys->encryption) &&
        !plain[63] && pin_value(pw,(const char *)plain);
    if(ok) {
        size_t n=strlen((const char *)plain);
        ok=sodium_is_zero(plain+n,sizeof plain-n);
    }
    sodium_memzero(plain,sizeof plain);
    return ok;
}

struct SetupClient {
    enum { WAIT_OFFER, WAIT_PROOF, WAIT_RECEIPT, CLIENT_STOPPED } phase;
    byte expected[32], plain[64], digest[32], receipt[32];
    Keys keys;
};
struct SetupDevice {
    enum { WAIT_KEM, WAIT_PRESENCE, WAIT_RECORD, WRITTEN, DEVICE_STOPPED } phase;
    Device *device;
    Transcript transcript;
    byte digest[32];
    Keys keys;
};

FidoStatus setup_client_start(const byte expected[32],const char *pin,SetupClient **handle) {
    if(!expected || !pin || !handle) return FIDO_ARGUMENT;
    byte pw[32];
    bool valid=pin_value(pw,pin);
    sodium_memzero(pw,sizeof pw);
    if(!valid) return FIDO_ARGUMENT;
    SetupClient *op=calloc(1,sizeof *op);
    if(!op) return FIDO_INTERNAL;
    memcpy(op->expected,expected,32);
    memcpy(op->plain,pin,strlen(pin));
    op->phase=WAIT_OFFER;
    *handle=op;
    return FIDO_OK;
}

FidoStatus setup_device_start(Device *d,SetupDevice **handle,FidoFrame *out) {
    if(!d || !handle || !out) return FIDO_ARGUMENT;
    out->len=0;
    if(d->busy || !d->issued || d->authorization.configured) return FIDO_STATE;
    SetupDevice *op=calloc(1,sizeof *op);
    if(!op) return FIDO_INTERNAL;
    d->busy=true;
    op->device=d;
    op->phase=WAIT_KEM;
    crypto_hash_sha256(op->transcript.fingerprint,d->setup_pk,sizeof d->setup_pk);
    randombytes_buf(op->transcript.challenge,32);
    memcpy(out->data,d->setup_pk,sizeof d->setup_pk);
    memcpy(out->data+sizeof d->setup_pk,op->transcript.challenge,32);
    out->len=sizeof(Offer);
    *handle=op;
    return FIDO_OK;
}

FidoStatus setup_client_step(SetupClient *op,const FidoFrame *in,FidoFrame *out) {
    if(!op || !in || !out || in==out) return FIDO_ARGUMENT;
    out->len=0;
    if(op->phase==WAIT_OFFER) {
        Offer offer;
        Transcript t;
        byte ss[32];
        op->phase=CLIENT_STOPPED;
        if(in->len!=sizeof offer) return FIDO_DENIED;
        memcpy(&offer,in->data,sizeof offer);
        crypto_hash_sha256(t.fingerprint,offer.pk,sizeof offer.pk);
        if(sodium_memcmp(op->expected,t.fingerprint,32) || !canonical(offer.pk,768))
            return FIDO_DENIED;
        memcpy(t.challenge,offer.challenge,32);
        if(project_mlkem_768_enc(t.ct,ss,offer.pk)) {
            sodium_memzero(ss,sizeof ss);
            return FIDO_DENIED;
        }
        if(!derive(&op->keys,op->digest,&t,ss)) return FIDO_DENIED;
        memcpy(out->data,t.ct,sizeof t.ct);
        out->len=sizeof t.ct;
        op->phase=WAIT_PROOF;
        return FIDO_OK;
    }
    if(op->phase!=WAIT_PROOF) return FIDO_STATE;
    op->phase=CLIENT_STOPPED;
    if(in->len!=32 || crypto_auth_hmacsha256_verify(in->data,op->digest,32,op->keys.proof))
        return FIDO_DENIED;
    const byte nonce[24]={0};
    int rc=crypto_aead_xchacha20poly1305_ietf_encrypt(out->data,NULL,op->plain,64,
                                                      op->digest,32,NULL,nonce,op->keys.encryption);
    sodium_memzero(op->plain,sizeof op->plain);
    if(rc) return FIDO_DENIED;
    out->len=80;
    crypto_auth_hmacsha256(op->receipt,out->data,out->len,op->keys.receipt);
    sodium_memzero(&op->keys,sizeof op->keys);
    op->phase=WAIT_RECEIPT;
    return FIDO_OK;
}

FidoStatus setup_device_confirm(SetupDevice *op) {
    if(!op) return FIDO_ARGUMENT;
    if(op->phase!=WAIT_PRESENCE) return FIDO_STATE;
    op->phase=DEVICE_STOPPED;
    Device *d=op->device;
    if(!d->check || !d->check(d->context,FIDO_SETUP_CONTEXT,true)) return FIDO_PRESENCE;
    op->phase=WAIT_RECORD;
    return FIDO_OK;
}

FidoStatus setup_device_step(SetupDevice *op,const FidoFrame *in,FidoFrame *out) {
    if(!op || !in || !out || in==out) return FIDO_ARGUMENT;
    out->len=0;
    Device *d=op->device;
    if(op->phase==WAIT_KEM) {
        Transcript *t=&op->transcript;
        byte ss[32];
        op->phase=DEVICE_STOPPED;
        if(in->len!=sizeof t->ct) return FIDO_DENIED;
        memcpy(t->ct,in->data,sizeof t->ct);
        if(project_mlkem_768_dec(ss,t->ct,d->setup_sk)) {
            sodium_memzero(ss,sizeof ss);
            return FIDO_DENIED;
        }
        if(!derive(&op->keys,op->digest,t,ss)) return FIDO_DENIED;
        crypto_auth_hmacsha256(out->data,op->digest,32,op->keys.proof);
        out->len=32;
        op->phase=WAIT_PRESENCE;
        return FIDO_OK;
    }
    if(op->phase!=WAIT_RECORD) return FIDO_STATE;
    op->phase=DEVICE_STOPPED;
    byte local[32];
    if(in->len!=80 || !token_open(local,in->data,op->digest,&op->keys)) {
        sodium_memzero(local,sizeof local);
        return FIDO_DENIED;
    }
    memcpy(d->authorization.pw,local,32);
    sodium_memzero(local,sizeof local);
    memcpy(d->authorization.id,op->transcript.fingerprint,32);
    d->authorization.configured=true;
    sodium_memzero(d->setup_sk,sizeof d->setup_sk);
    d->issued=false;
    /* The device cannot roll back a completed write on receipt loss. */
    crypto_auth_hmacsha256(out->data,in->data,in->len,op->keys.receipt);
    out->len=32;
    op->phase=WRITTEN;
    return FIDO_OK;
}

FidoStatus setup_device_finish(SetupDevice *op) {
    if(!op) return FIDO_ARGUMENT;
    bool written=op->phase==WRITTEN;
    op->device->busy=false;
    sodium_memzero(op,sizeof *op);
    free(op);
    return written?FIDO_OK:FIDO_DENIED;
}

FidoStatus setup_client_finish(SetupClient *op,const FidoFrame *receipt) {
    if(!op) return FIDO_ARGUMENT;
    FidoStatus rc=FIDO_DENIED;
    if(op->phase==WAIT_RECEIPT)
        rc=receipt && receipt->len==32 && !sodium_memcmp(receipt->data,op->receipt,32)
            ?FIDO_OK:FIDO_UNCONFIRMED;
    sodium_memzero(op,sizeof *op);
    free(op);
    return rc;
}

static bool forward(Device *d,MessageKind kind,const FidoFrame *tx,FidoFrame *rx) {
    rx->len=tx->len;
    return deliver_fixed(d,kind,tx->data,rx->data,tx->len);
}

FidoStatus provision(Device *d,const byte expected[32],const char *pin) {
    if(!d || !expected || !pin) return FIDO_ARGUMENT;
    if(d->busy || !d->issued || d->authorization.configured) return FIDO_STATE;
    FidoFrame tx,rx;
    SetupClient *client=NULL;
    SetupDevice *token=NULL;
    FidoStatus rc=setup_client_start(expected,pin,&client);
    if(rc!=FIDO_OK) return rc;
    rc=setup_device_start(d,&token,&tx);
    if(rc!=FIDO_OK) {
        setup_client_finish(client,NULL);
        return rc;
    }
    rc=FIDO_DENIED;
    if(!forward(d,PIN_OFFER,&tx,&rx) || setup_client_step(client,&rx,&tx)!=FIDO_OK ||
       !forward(d,PIN_KEM,&tx,&rx) || setup_device_step(token,&rx,&tx)!=FIDO_OK ||
       !forward(d,PIN_PROOF,&tx,&rx) || setup_client_step(client,&rx,&tx)!=FIDO_OK)
        goto cancel;
    rc=setup_device_confirm(token);
    if(rc!=FIDO_OK) goto cancel;
    rc=FIDO_DENIED;
    if(!forward(d,PIN_RECORD,&tx,&rx) || setup_device_step(token,&rx,&tx)!=FIDO_OK)
        goto cancel;
    bool received=forward(d,PIN_RECEIPT,&tx,&rx);
    setup_device_finish(token);
    return setup_client_finish(client,received?&rx:NULL);
cancel:
    setup_device_finish(token);
    setup_client_finish(client,NULL);
    return rc;
}
