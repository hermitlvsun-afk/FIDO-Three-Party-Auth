/* Client, token and server registration and authentication. */
#include "wire.h"
#include <sodium.h>
#include <oqs/oqs.h>
#include <stdlib.h>
#include <string.h>

unsigned fido_credential_profile(void) { return FIDO_MLKEM; }

FidoStatus fido_init(void) {
    if(sodium_init()<0) return FIDO_INIT;
    OQS_init();
    return FIDO_OK;
}
Device *device_new(Presence check,void *context) {
    if(!check) return NULL;
    Device *d=calloc(1,sizeof *d);
    if(d) { d->check=check; d->context=context; }
    return d;
}
Server *server_new(const char *rp,bool dual,unsigned threshold) {
    if(!rp) return NULL;
    Server *s=calloc(1,sizeof *s);
    if(s && !init_server(s,rp,dual,threshold)) { server_free(s); return NULL; }
    return s;
}
void server_free(Server *s) {
    if(s) { clear_server(s); free(s); }
}
void device_free(Device *d) {
    if (!d) return;
    if (d->extra) {
        sodium_memzero(d->extra, d->extra_capacity * sizeof *d->extra);
        free(d->extra);
    }
    sodium_memzero(d,sizeof *d);
    free(d);
}

/* The one-call API is a local adapter over the same three roles. Only the
 * four historical transport messages cross Transport. Commands and device
 * replies are still encoded and checked by the two role endpoints. */
typedef struct {
    Device *device;
    DeviceOp *op;
    unsigned turn;
    uint64_t token_ns;
} LocalLink;

static FidoStatus exchange(void *context,const FidoFrame *in,FidoFrame *out) {
    LocalLink *link = context;
    if (link->turn >= 2) return FIDO_STATE;
    bool binding = link->turn++ == 0;
    FidoFrame request, reply;
    if (binding) {
        request.len = in->len;
        if (!deliver_fixed(link->device,TEMPO_REQUEST,in->data,request.data,in->len))
            return FIDO_DENIED;
        in = &request;
    }
    uint64_t start = now();
    FidoStatus rc = device_step(link->op,in,binding ? &reply : out);
    link->token_ns += now() - start;
    if (binding && rc == FIDO_OK) {
        if (!deliver_fixed(link->device,TEMPO_REPLY,reply.data,out->data,reply.len))
            return FIDO_DENIED;
        out->len = reply.len;
    }
    return rc;
}

FidoStatus transact_ex(Server *s,Device *d,const char *rp,const char *pin,
                       const byte *tb,size_t tn,bool enroll,const byte *feature,
                       size_t fn,Timings *times,FidoProgress *progress) {
    if (times) *times = (Timings){0};
    if (progress) *progress = (FidoProgress){0};
    if (!s || !d || !rp || !*rp || !pin || !tb || tn != 32 ||
        s->site->dual != (feature != NULL) || fn != (s->site->dual ? BIO : 0))
        return FIDO_ARGUMENT;
    if (s->busy || s->registered == enroll) return FIDO_STATE;

    LocalLink link = {.device=d};
    /* Reserve the account also during the application's presence callback. */
    s->busy = true;
    FidoStatus rc = device_start(d,rp,enroll,&link.op);
    s->busy = false;
    if (rc != FIDO_OK) return rc;

    uint64_t start = now();
    ServerOp *server = NULL;
    FidoFrame tx, rx;
    rc = server_start(s,tb,enroll,&server,&tx);
    if (rc != FIDO_OK) {
        device_finish(link.op);
        return rc;
    }

    /* The role API appends the site's key. The local adapter supplies that
     * suffix in-process, preserving the published legacy callback lengths. */
    size_t suffix = s->site->dual ? PK : 0;
    size_t length = tx.len - suffix;
    bool sent = deliver_fixed(d,CHALLENGE,tx.data,rx.data,length);
    if (suffix) memcpy(rx.data+length,tx.data+length,suffix);
    rx.len = tx.len;
    uint64_t challenged = now(), bound = challenged;
    bool ready = sent && client_run(rp,enroll,pin,d->authorization.id,tb,
                                    feature,fn,&rx,exchange,&link,&tx,&bound)==FIDO_OK;
    bool received = ready && deliver_fixed(d,RESPONSE,tx.data,rx.data,tx.len);
    if (received) rx.len = tx.len;
    uint64_t responded = now();
    rc = server_finish(server,received ? &rx : NULL);
    uint64_t verified = now();
    bool changed;
    bool committed = device_finish_ex(link.op,&changed) == FIDO_OK;
    if (times) *times = (Timings){challenged-start, bound-challenged, responded-bound,
                                  now()-responded, link.token_ns,
                                  challenged-start + (verified-responded)};
    if (progress) *progress = (FidoProgress){
        .device_committed=committed, .server_received=received,
        .server_accepted=rc==FIDO_OK, .device_state_changed=changed
    };
    return rc;
}

FidoStatus transact(Server *s,Device *d,const char *rp,const char *pin,
                    const byte *tb,size_t tn,bool enroll,const byte *feature,
                    size_t fn,Timings *times) {
    return transact_ex(s,d,rp,pin,tb,tn,enroll,feature,fn,times,NULL);
}
